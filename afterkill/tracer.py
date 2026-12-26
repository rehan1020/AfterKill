"""
afterkill/tracer.py — Phase 1: Process-tree tracking & long-horizon history.

Links fork/exec descendants into unified process trees keyed by ``root_pid``
and retains file-open and outbound-connect history in SQLite well beyond the
v1 2-second sliding window so multi-process exfiltration appears as one tree.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass
from typing import Any, Optional

from afterkill.db import AfterKillDB, now_ts

# Event types persisted in SQLite `events`
EV_FORK = "fork"
EV_EXEC = "exec"
EV_OPENAT = "openat"
EV_CONNECT = "connect"
EV_SENDTO = "sendto"


@dataclass(slots=True)
class _ProcNode:
    pid: int
    ppid: int
    root_pid: int
    comm: str
    exe: str
    cgroup_id: int
    started_ns: int


class ProcessTreeTracer:
    """Tracks multi-process trees across fork and exec into SQLite."""

    def __init__(self, db: AfterKillDB, retention_seconds: float = 3600.0) -> None:
        self.db = db
        self.retention_seconds = retention_seconds
        self._lock = threading.RLock()
        # In-memory cache per run_id: {pid: _ProcNode}
        self._procs: dict[str, dict[int, _ProcNode]] = {}

    def _ensure_proc(
        self,
        run_id: str,
        pid: int,
        ppid: int,
        comm: str,
        cgroup_id: int,
        ts_ns: int,
        exe: str = "",
    ) -> _ProcNode:
        rmap = self._procs.setdefault(run_id, {})
        existing = rmap.get(pid)
        if existing is not None:
            if comm and not existing.comm:
                existing.comm = comm
            if exe:
                existing.exe = exe
            if cgroup_id and not existing.cgroup_id:
                existing.cgroup_id = cgroup_id
            if ppid and existing.ppid == 0 and ppid != pid:
                existing.ppid = ppid
                existing.root_pid = self._resolve_root(run_id, pid, ppid)
            return existing

        # Infer root_pid from known parent inside this run's tree
        root_pid = pid
        if ppid in rmap and ppid != pid:
            root_pid = rmap[ppid].root_pid

        node = _ProcNode(
            pid=pid,
            ppid=ppid,
            root_pid=root_pid,
            comm=comm,
            exe=exe,
            cgroup_id=cgroup_id,
            started_ns=ts_ns,
        )
        rmap[pid] = node
        return node

    def _resolve_root(self, run_id: str, pid: int, ppid: int) -> int:
        rmap = self._procs.get(run_id, {})
        cur = ppid
        seen = {pid}
        root = pid
        while cur in rmap and cur not in seen:
            seen.add(cur)
            root = rmap[cur].root_pid
            parent_next = rmap[cur].ppid
            if parent_next == cur or parent_next not in rmap:
                root = cur
                break
            cur = parent_next
        return root

    def _persist_proc(self, run_id: str, node: _ProcNode) -> None:
        self.db.execute(
            """
            INSERT INTO processes (run_id, pid, ppid, root_pid, comm, exe, cgroup_id, started_ns)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(run_id, pid) DO UPDATE SET
                ppid = CASE WHEN excluded.ppid != 0 THEN excluded.ppid ELSE processes.ppid END,
                root_pid = excluded.root_pid,
                comm = CASE WHEN excluded.comm != '' THEN excluded.comm ELSE processes.comm END,
                exe = CASE WHEN excluded.exe != '' THEN excluded.exe ELSE processes.exe END,
                cgroup_id = CASE WHEN excluded.cgroup_id != 0 THEN excluded.cgroup_id ELSE processes.cgroup_id END
            """,
            (run_id, node.pid, node.ppid, node.root_pid, node.comm, node.exe, node.cgroup_id, node.started_ns),
        )

    def _recompute_roots(self, run_id: str) -> None:
        """Propagate root_pid cleanly when parent events arrive slightly after child events."""
        rmap = self._procs.get(run_id, {})
        changed: list[_ProcNode] = []
        for pid, node in rmap.items():
            new_root = self._resolve_root(run_id, pid, node.ppid)
            if new_root != node.root_pid:
                node.root_pid = new_root
                changed.append(node)
        for node in changed:
            self._persist_proc(run_id, node)

    def record_event(
        self,
        run_id: str,
        event_type: str,
        pid: int,
        ppid: int = 0,
        child_pid: int = 0,
        cgroup_id: int = 0,
        comm: str = "",
        path: str = "",
        dirfd: int = -100,
        flags: int = 0,
        ret: int = 0,
        dest_ip: str = "",
        dest_port: int = 0,
        addr_family: int = 0,
        timestamp_ns: int = 0,
    ) -> None:
        """Ingest one structured trace event (eBPF or synthetic in tests)."""
        ts_ns = timestamp_ns or int(now_ts() * 1e9)
        with self._lock:
            if event_type == EV_FORK and child_pid > 0:
                parent_node = self._ensure_proc(
                    run_id, pid=pid, ppid=ppid, comm="", cgroup_id=cgroup_id, ts_ns=ts_ns
                )
                self._persist_proc(run_id, parent_node)
                child_node = self._ensure_proc(
                    run_id,
                    pid=child_pid,
                    ppid=pid,
                    comm=comm,
                    cgroup_id=cgroup_id,
                    ts_ns=ts_ns,
                )
                child_node.ppid = pid
                child_node.root_pid = parent_node.root_pid
                self._persist_proc(run_id, child_node)
                self._recompute_roots(run_id)
            elif event_type == EV_EXEC:
                exec_comm = path.rsplit("/", 1)[-1][:15] if path else comm
                node = self._ensure_proc(
                    run_id,
                    pid=pid,
                    ppid=ppid,
                    comm=exec_comm or comm,
                    cgroup_id=cgroup_id,
                    ts_ns=ts_ns,
                    exe=path,
                )
                if exec_comm:
                    node.comm = exec_comm
                self._persist_proc(run_id, node)
                self._recompute_roots(run_id)
            else:
                node = self._ensure_proc(
                    run_id,
                    pid=pid,
                    ppid=ppid,
                    comm=comm,
                    cgroup_id=cgroup_id,
                    ts_ns=ts_ns,
                )
                self._persist_proc(run_id, node)
                self._recompute_roots(run_id)

            self.db.execute(
                """
                INSERT INTO events (
                    run_id, pid, ppid, cgroup_id, event_type, comm, path,
                    dirfd, flags, ret, dest_ip, dest_port, addr_family,
                    timestamp_ns, recorded_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    child_pid if (event_type == EV_FORK and child_pid > 0) else pid,
                    pid if (event_type == EV_FORK and child_pid > 0) else ppid,
                    cgroup_id,
                    event_type,
                    comm,
                    path,
                    dirfd,
                    flags,
                    ret,
                    dest_ip,
                    dest_port,
                    addr_family,
                    ts_ns,
                    now_ts(),
                ),
            )

    def record_trace_event(self, run_id: str, ev: Any) -> None:
        """Convenience adapter accepting ``ebpf.probes.TraceEvent``."""
        self.record_event(
            run_id=run_id,
            event_type=ev.event_type,
            pid=ev.pid,
            ppid=ev.ppid,
            child_pid=ev.child_pid,
            cgroup_id=ev.cgroup_id,
            comm=ev.comm,
            path=ev.path,
            dirfd=ev.dirfd,
            flags=ev.flags,
            ret=ev.ret,
            dest_ip=ev.dest_ip,
            dest_port=ev.dest_port,
            addr_family=ev.addr_family,
            timestamp_ns=ev.timestamp_ns,
        )

    def get_trees(self, run_id: str) -> list[dict[str, Any]]:
        """Return nested process trees for *run_id* with attached file & net events."""
        procs = self.db.query_all(
            "SELECT * FROM processes WHERE run_id = ? ORDER BY started_ns ASC, pid ASC",
            (run_id,),
        )
        events = self.db.query_all(
            "SELECT * FROM events WHERE run_id = ? ORDER BY timestamp_ns ASC, id ASC",
            (run_id,),
        )

        # Build canonical map + parent pointers from persisted rows
        by_pid: dict[int, dict[str, Any]] = {}
        for p in procs:
            by_pid[p["pid"]] = {
                "pid": p["pid"],
                "ppid": p["ppid"],
                "root_pid": p["root_pid"],
                "comm": p["comm"],
                "exe": p["exe"],
                "cgroup_id": p["cgroup_id"],
                "started_ns": p["started_ns"],
                "files_read": [],
                "files_failed": [],
                "connections": [],
                "children": [],
            }

        for ev in events:
            node = by_pid.get(ev["pid"])
            if node is None:
                continue
            if ev["event_type"] == EV_OPENAT and ev["path"]:
                rec = {
                    "path": ev["path"],
                    "dirfd": ev["dirfd"],
                    "flags": ev["flags"],
                    "ret": ev["ret"],
                    "timestamp_ns": ev["timestamp_ns"],
                }
                if ev["ret"] >= 0:
                    node["files_read"].append(rec)
                else:
                    node["files_failed"].append(rec)
            elif ev["event_type"] in (EV_CONNECT, EV_SENDTO) and ev["dest_ip"]:
                node["connections"].append(
                    {
                        "event_type": ev["event_type"],
                        "dest_ip": ev["dest_ip"],
                        "dest_port": ev["dest_port"],
                        "addr_family": ev["addr_family"],
                        "timestamp_ns": ev["timestamp_ns"],
                    }
                )

        # Attach children to parents; collect roots
        roots: list[dict[str, Any]] = []
        for pid, node in by_pid.items():
            ppid = node["ppid"]
            if ppid in by_pid and ppid != pid:
                by_pid[ppid]["children"].append(node)
            else:
                roots.append(node)

        # Attach rolled-up summary to each root
        for root in roots:
            all_pids: list[int] = []
            read_paths: list[str] = []
            connections: list[dict[str, Any]] = []
            stack = [root]
            while stack:
                cur = stack.pop()
                all_pids.append(cur["pid"])
                for f in cur["files_read"]:
                    read_paths.append(f["path"])
                connections.extend(cur["connections"])
                stack.extend(cur["children"])
            root["tree_pids"] = sorted(all_pids)
            root["tree_files_read"] = sorted(set(read_paths))
            root["tree_connections"] = connections

        return roots

    def get_tree_evidence(self, run_id: str) -> list[dict[str, Any]]:
        """Return flattened per-tree summaries for verdict correlation."""
        out: list[dict[str, Any]] = []
        for root in self.get_trees(run_id):
            out.append(
                {
                    "root_pid": root["pid"],
                    "comm": root["comm"],
                    "tree_pids": root["tree_pids"],
                    "files_read": root["tree_files_read"],
                    "connections": root["tree_connections"],
                }
            )
        return out

    def prune_expired(self) -> int:
        return self.db.prune_old_events(self.retention_seconds)

    def clear_run_cache(self, run_id: str) -> None:
        with self._lock:
            self._procs.pop(run_id, None)
