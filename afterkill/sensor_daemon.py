"""
afterkill/sensor_daemon.py — Root eBPF sensor & fixed-command runner daemon.

Runs as ``root`` and exposes a narrow Unix domain socket (default
``/run/afterkill/control.sock``, mode ``0660``, group ``afterkill``) so the
unprivileged web dashboard can trigger ONLY fixed, predefined actions:
  - ``{"cmd": "get_status"}``
  - ``{"cmd": "start_demo_run"}``
  - ``{"cmd": "approve_incident", "incident_id": "inc-..."}``

Enforces:
- Single active demo run at a time (mutex).
- Cgroup-scoped eBPF tracing AND cgroup-scoped kill switch.
- Complete sandbox container destruction and ephemeral secret wipe in ``finally``.
- Zero plaintext secret values written to SQLite, logs, or socket responses.
"""

from __future__ import annotations

import grp
import json
import logging
import os
import re
import secrets
import signal
import socket
import socketserver
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Optional

from afterkill.contain import ContainmentEngine, MockAuthClient
from afterkill.db import AfterKillDB, now_ts
from afterkill.feed import BreachFeedImporter
from afterkill.inventory import SecretInventory, sha256_text
from afterkill.mock_auth import MockAuthServer
from afterkill.receipt import ClosureGateError, ReceiptBuilder
from afterkill.sandbox import PodmanSandbox
from afterkill.tracer import EV_CONNECT, EV_EXEC, EV_FORK, EV_OPENAT, ProcessTreeTracer
from afterkill.verdict import CorrelationEngine
from core.killer import ProcessKiller

logger = logging.getLogger("afterkill.sensor")

_INCIDENT_ID_RE = re.compile(r"^inc-[0-9a-f]{12}$")


class DemoOrchestrator:
    """Coordinates a single end-to-end live AfterKill v2 demo run."""

    def __init__(
        self,
        db: AfterKillDB,
        state_dir: Path,
        network_name: str = "afterkill-net",
        image: str = "docker.io/library/alpine:latest",
        mock_auth_host: str = "127.0.0.1",
        mock_auth_port: int = 18081,
        protected_pids: Optional[set[int]] = None,
    ) -> None:
        self.db = db
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.tracer = ProcessTreeTracer(db)
        self.inventory = SecretInventory(db)
        self.feed = BreachFeedImporter(db, self.inventory)
        self.correlation = CorrelationEngine(db, self.inventory, self.feed)
        self.receipts = ReceiptBuilder(db, self.tracer, self.inventory)
        self.sandbox = PodmanSandbox(
            state_dir=self.state_dir,
            network_name=network_name,
            image=image,
        )

        # Dedicated loopback mock auth service (admin token stays strictly in memory)
        self._admin_token = secrets.token_urlsafe(32)
        self.mock_auth = MockAuthServer(
            admin_token=self._admin_token,
            host=mock_auth_host,
            port=mock_auth_port,
        )
        self.auth_client: Optional[MockAuthClient] = None
        self.contain: Optional[ContainmentEngine] = None

        self._run_lock = threading.Lock()
        self._active_run_id: Optional[str] = None
        self._active_cgroup_id: Optional[int] = None
        self._probe = None
        self._probe_thread: Optional[threading.Thread] = None
        self._event_lock = threading.Lock()
        self._seen_open_paths: set[str] = set()
        self._seen_connect: bool = False
        self._seen_pids: dict[int, int] = {}  # global_pid -> local_pid (in distro ns)
        self._protected_pids: set[int] = set(protected_pids or set())
        self._protected_pids.add(os.getpid())

        self.killer = ProcessKiller(
            dry_run=False,
            forensic_path=self.state_dir / "forensic_log.jsonl",
            require_cgroup_scope=True,
        )
        for p in self._protected_pids:
            self.killer._protected_pids.add(p)

    def start(self) -> None:
        self.mock_auth.start()
        self.auth_client = MockAuthClient(self.mock_auth.base_url, self._admin_token)
        self.contain = ContainmentEngine(self.db, self.inventory, self.auth_client)
        self.sandbox.cleanup_stale_sandboxes()
        self.sandbox.ensure_network_and_sink()

        # Start eBPF SyscallProbe in strict cgroup-scoped v2 trace mode
        from ebpf.probes import SyscallProbe

        self._probe = SyscallProbe(
            callback=None,
            trace_callback=self._on_trace_event,
            exclude_pids=self._protected_pids,
            require_cgroup_scope=True,
            emit_v1=False,
            trace_cgroup_filter=set(),
        )
        self.killer._blacklist_map = self._probe.blacklist_map
        self.killer._protected_pids.add(self._probe.global_pid)
        self._probe_thread = threading.Thread(target=self._probe.start, daemon=True)
        self._probe_thread.start()
        logger.info("AfterKill sensor daemon started (global_pid=%d, mock_auth=%s)", self._probe.global_pid, self.mock_auth.base_url)

    def stop(self) -> None:
        if self._probe is not None:
            self._probe.stop()
        if self._probe_thread is not None:
            self._probe_thread.join(timeout=2.0)
        self.sandbox.cleanup_stale_sandboxes()
        self.sandbox.stop_sink_and_network()
        self.mock_auth.stop()

    def get_status(self) -> dict[str, Any]:
        with self._run_lock:
            return {
                "busy": self._active_run_id is not None,
                "active_run_id": self._active_run_id,
                "sensor_pid": os.getpid(),
                "mock_auth_ok": self.mock_auth.state.health()["status"] == "ok",
                "sink_ip": self.sandbox.sink_ip,
                "lost_trace_samples": self._probe._lost_trace_samples if self._probe else 0,
            }

    def trigger_demo_run(self) -> tuple[bool, dict[str, Any]]:
        """Attempt to start one demo run asynchronously (single-run mutex)."""
        if not self._run_lock.acquire(blocking=False):
            return False, {"error": "run_in_progress", "active_run_id": self._active_run_id}

        run_id = time.strftime("%Y%m%d%H%M%S") + "-" + uuid.uuid4().hex[:6]
        self._active_run_id = run_id
        self.db.create_run(run_id, sink_ip=self.sandbox.sink_ip, sink_port=self.sandbox.sink_port)
        worker = threading.Thread(target=self._execute_run, args=(run_id,), daemon=True)
        worker.start()
        return True, {"run_id": run_id, "status": "started"}

    def _on_trace_event(self, ev: Any) -> None:
        run_id = self._active_run_id
        cgid = self._active_cgroup_id
        if not run_id or not cgid or ev.cgroup_id != cgid:
            return
        self.tracer.record_trace_event(run_id, ev)
        with self._event_lock:
            if ev.event_type == EV_FORK and ev.child_pid > 0:
                self._seen_pids.setdefault(ev.child_pid, 0)
            if ev.pid > 0:
                if ev.local_pid > 0:
                    self._seen_pids[ev.pid] = ev.local_pid
                else:
                    self._seen_pids.setdefault(ev.pid, 0)
            if ev.event_type == EV_OPENAT and ev.ret >= 0 and ev.path:
                self._seen_open_paths.add(ev.path)
            elif ev.event_type in (EV_CONNECT, "sendto") and ev.dest_ip == self.sandbox.sink_ip:
                self._seen_connect = True

    def _execute_run(self, run_id: str) -> None:
        assert self.auth_client is not None and self.contain is not None and self._probe is not None
        ephemeral = None
        attack_proc = None
        cgid: Optional[int] = None
        old_env_session = ""
        old_ssh_session = ""
        try:
            with self._event_lock:
                self._seen_open_paths.clear()
                self._seen_connect = False
                self._seen_pids.clear()

            sink_ip = self.sandbox.ensure_network_and_sink()
            sink_before = self.sandbox.read_sink_receipt_count()

            # 1. Generate disposable fake secrets (plaintext stays in RAM + ephemeral mount only)
            ephemeral = self.sandbox.prepare_fake_secrets(run_id)
            env_sec = self.inventory.register_secret(
                path="/sandbox/secrets/.env",
                fingerprint=ephemeral.api_key_fingerprint,
                file_fingerprint=ephemeral.env_file_fingerprint,
                owner="demo-app",
                service="demo-api",
                privilege="critical",
                rotation_method="mock_auth_rotate",
                status="active",
            )
            ssh_sec = self.inventory.register_secret(
                path="/sandbox/secrets/id_ed25519",
                fingerprint=ephemeral.ssh_key_fingerprint,
                file_fingerprint=ephemeral.ssh_key_fingerprint,
                owner="demo-ops",
                service="demo-ssh",
                privilege="high",
                rotation_method="mock_auth_rotate",
                status="active",
            )

            # Register ONLY SHA-256 fingerprints with mock_auth & open pre-attack sessions
            self.auth_client.register_service("demo-api", ephemeral.api_key_fingerprint, kind="api_key")
            self.auth_client.register_service("demo-ssh", ephemeral.ssh_key_fingerprint, kind="ssh_key")
            old_env_session = self.auth_client.issue_session("demo-api", ephemeral.api_key_value)["session_token"]
            old_ssh_session = self.auth_client.issue_session("demo-ssh", ephemeral.ssh_key_value)["session_token"]

            # 2. Boot fresh disposable offline container
            cid, container_pid, cgid = self.sandbox.start_container(run_id, ephemeral.secrets_dir)
            self._active_cgroup_id = cgid
            self.db.update_run_stage(run_id, "started", container_id=cid, cgroup_id=cgid)

            # Scope both eBPF trace filter AND kill switch strictly to this container's cgroup ID
            self._probe.set_trace_cgroups({cgid})
            self._probe.allow_kill_cgroup(cgid)
            self.killer.set_allowed_cgroups({cgid})

            # 3. Launch predefined multi-process exfiltration chain
            attack_proc = self.sandbox.run_predefined_attack(run_id, sink_ip=sink_ip)

            # Wait until BOTH secret reads and outbound connect to internal sink are observed (up to 10s)
            deadline = time.time() + 10.0
            while time.time() < deadline:
                with self._event_lock:
                    env_read = any(p.endswith("/sandbox/secrets/.env") for p in self._seen_open_paths)
                    ssh_read = any(p.endswith("/sandbox/secrets/id_ed25519") for p in self._seen_open_paths)
                    net_hit = self._seen_connect
                if env_read and ssh_read and net_hit:
                    break
                time.sleep(0.1)

            if not (env_read and ssh_read and net_hit):
                raise RuntimeError(
                    f"Incomplete telemetry observed: env_read={env_read}, ssh_read={ssh_read}, net_hit={net_hit}"
                )

            rules_matched = ["sensitive_file_access(2x)", "secret_exfil_to_network"]
            self.db.update_run_stage(
                run_id,
                "detected",
                summary_update={"rules_matched": rules_matched, "env_read": env_read, "ssh_read": ssh_read, "net_hit": net_hit},
            )
            self.db.log_audit("threat_detected", {"rules": rules_matched, "cgroup_id": cgid}, run_id=run_id)

            # 4. Kill switch: strictly terminate ONLY processes in the container's cgroup
            with self._event_lock:
                candidate_pids = sorted(self._seen_pids.items())
            killed_pids: list[int] = []
            for gpid, lpid in candidate_pids:
                # Never kill container init sleep 60 unless it participated; target attack PIDs inside cgroup
                if lpid == container_pid or gpid == container_pid:
                    continue
                if self.killer.kill(
                    gpid,
                    reason="RULES: " + ", ".join(rules_matched),
                    score=-0.5,
                    cgroup_id=cgid,
                    local_pid_override=lpid if lpid > 0 else None,
                ):
                    killed_pids.append(lpid if lpid > 0 else gpid)

            if attack_proc is not None:
                try:
                    attack_proc.wait(timeout=2.0)
                except Exception:  # noqa: BLE001
                    attack_proc.kill()
                    attack_proc.wait(timeout=1.0)

            self.db.update_run_stage(
                run_id,
                "killed",
                summary_update={"killed_pids": killed_pids, "attack_exit_code": attack_proc.returncode if attack_proc else None},
            )

            # Wait briefly for final trace events to flush from perf buffers
            time.sleep(0.25)
            sink_after = self.sandbox.read_sink_receipt_count()
            if sink_after > sink_before:
                self.db.record_sink_receipt(
                    run_id=run_id,
                    source_ip="internal-sandbox",
                    byte_count=0,
                    payload_sha256=self.sandbox.read_latest_sink_hash(),
                )

            # 5. Stage: traced — build unified multi-process tree from SQLite
            trees = self.tracer.get_trees(run_id)
            tree_ev = self.tracer.get_tree_evidence(run_id)
            # Filter out bare container init if attack tree exists
            self.db.update_run_stage(
                run_id,
                "traced",
                summary_update={"tree_count": len(trees), "total_events": self.db.query_one("SELECT COUNT(*) AS c FROM events WHERE run_id = ?", (run_id,))["c"]},
            )

            # Import synthetic offline breach bundle matching the fake .env ONLY,
            # leaving id_ed25519 unmatched so one demo run showcases BOTH
            # CONFIRMED_PATH (.env) and PRE_LEAK_WARNING (id_ed25519)!
            bundle = {
                "bundle_id": f"synthetic-demo-{run_id}",
                "source": "offline-synthetic-demo",
                "entries": [
                    {
                        "fingerprint": ephemeral.api_key_fingerprint,
                        "source_ref": f"synthetic-dump-{run_id}",
                        "reported_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    }
                ],
            }
            self.feed.import_bundle(bundle)

            incidents = self.correlation.correlate_run(
                run_id=run_id,
                tree_evidence=tree_ev,
                rules_matched=rules_matched,
                ml_score=-0.42,
                include_unobserved_breaches=False,
            )
            if not incidents:
                raise RuntimeError("No incidents correlated from observed process tree")

            # 6. Stage: rotated — rotate secrets and revoke active sessions
            rotated_count = 0
            proof_inputs = {
                env_sec["id"]: (ephemeral.api_key_value, old_env_session),
                ssh_sec["id"]: (ephemeral.ssh_key_value, old_ssh_session),
            }
            contained_ids: list[str] = []
            for inc in incidents:
                old_sec_val, old_sess_tok = proof_inputs.get(inc["secret_id"], ("", ""))
                res = self.contain.contain_incident(
                    incident_id=inc["incident_id"],
                    old_secret_value=old_sec_val,
                    old_session_token=old_sess_tok,
                )
                if res.get("rotated"):
                    rotated_count += 1
                    contained_ids.append(inc["incident_id"])

            if rotated_count == 0:
                raise RuntimeError("Expected at least one compromised secret to be rotated")

            self.db.update_run_stage(
                run_id,
                "rotated",
                summary_update={"rotated_secrets": rotated_count, "incident_ids": contained_ids},
            )

            # 7. Stage: verified — confirm ALL proofs returned HTTP 401/403
            all_verified = True
            for inc_id in contained_ids:
                rcpt = self.receipts.build_receipt(inc_id)
                if not rcpt["can_close"]:
                    all_verified = False
            if not all_verified:
                raise RuntimeError("Rejection proof failed for one or more rotated secrets")

            self.db.update_run_stage(run_id, "verified")

            # 8. Stage: closed — close every verified incident via closure gate
            for inc_id in contained_ids:
                self.receipts.close_incident(inc_id)

            # Confirm sink actually caught the exfil and verify zero secret leakage in DB
            for secret_val in (ephemeral.api_key_value, ephemeral.ssh_key_value, old_env_session, old_ssh_session):
                if secret_val and self.db.contains_plaintext(secret_val):
                    raise RuntimeError("SECURITY VIOLATION: plaintext secret detected in SQLite!")

            self.db.update_run_stage(
                run_id,
                "closed",
                status="completed",
                summary_update={
                    "incidents_closed": len(contained_ids),
                    "sink_receipts_added": max(0, sink_after - sink_before),
                    "plaintext_leak_check": "clean",
                },
                finished=True,
            )
            self.db.log_audit("demo_run_completed", {"incidents_closed": len(contained_ids)}, run_id=run_id)

        except Exception as exc:  # noqa: BLE001
            logger.exception("Demo run %s failed", run_id)
            self.db.update_run_stage(
                run_id,
                "failed",
                status="failed",
                error_message=str(exc)[:300],
                finished=True,
            )
            self.db.log_audit("demo_run_failed", {"error": str(exc)[:300]}, run_id=run_id)
        finally:
            # Wipe ephemeral secrets from RAM
            old_env_session = ""
            old_ssh_session = ""
            if ephemeral is not None:
                ephemeral.wipe_plaintext_refs()

            # Revoke cgroup from probe + killer and clear blacklist map
            self._probe.set_trace_cgroups(set())
            if cgid is not None:
                self._probe.revoke_kill_cgroup(cgid)
            self._probe.clear_blacklist()
            self.killer.set_allowed_cgroups(set())

            # Always destroy disposable container and ephemeral secrets dir
            self.sandbox.destroy_container(run_id, ephemeral.run_dir if ephemeral else None)
            self.tracer.clear_run_cache(run_id)
            self._active_cgroup_id = None
            self._active_run_id = None
            self._run_lock.release()

    def approve_incident(self, incident_id: str) -> tuple[bool, dict[str, Any]]:
        if not _INCIDENT_ID_RE.match(incident_id):
            return False, {"error": "invalid_incident_id"}
        assert self.contain is not None
        try:
            res = self.contain.contain_incident(incident_id, human_approved=True)
            return True, res
        except KeyError:
            return False, {"error": "incident_not_found"}
        except Exception as exc:  # noqa: BLE001
            return False, {"error": str(exc)[:200]}


class _UnixControlServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


def _make_ipc_handler(orch: DemoOrchestrator):
    class ControlHandler(socketserver.StreamRequestHandler):
        def handle(self) -> None:
            try:
                raw = self.rfile.readline(4096)
                if not raw:
                    return
                req = json.loads(raw.decode("utf-8"))
                cmd = req.get("cmd")
                if cmd == "get_status":
                    resp = {"ok": True, "data": orch.get_status()}
                elif cmd == "start_demo_run":
                    ok, data = orch.trigger_demo_run()
                    resp = {"ok": ok, "data": data}
                elif cmd == "approve_incident":
                    ok, data = orch.approve_incident(str(req.get("incident_id", "")))
                    resp = {"ok": ok, "data": data}
                else:
                    resp = {"ok": False, "data": {"error": "unsupported_command"}}
            except Exception as exc:  # noqa: BLE001
                resp = {"ok": False, "data": {"error": str(exc)[:200]}}
            self.wfile.write((json.dumps(resp) + "\n").encode("utf-8"))

    return ControlHandler


def run_daemon(
    db_path: Path,
    state_dir: Path,
    sock_path: Path,
    group_name: str = "afterkill",
    network_name: str = "afterkill-net",
    image: str = "docker.io/library/alpine:latest",
    mock_auth_port: int = 18081,
) -> int:
    if os.geteuid() != 0:
        raise RuntimeError("sensor_daemon must run as root to attach eBPF probes")

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    os.umask(0o007)

    sock_path.parent.mkdir(parents=True, exist_ok=True)
    if sock_path.exists():
        sock_path.unlink()

    db = AfterKillDB(db_path)
    # Allow unprivileged `afterkill` group to read SQLite WAL files (needs shm write)
    try:
        gid = grp.getgrnam(group_name).gr_gid
        state_dir.mkdir(parents=True, exist_ok=True)
        os.chown(state_dir, 0, gid)
        os.chmod(state_dir, 0o2775)
        for suffix in ("", "-wal", "-shm"):
            p = Path(str(db_path) + suffix)
            if p.exists():
                os.chown(p, 0, gid)
                os.chmod(p, 0o660)
        os.chown(sock_path.parent, 0, gid)
        os.chmod(sock_path.parent, 0o770)
    except KeyError:
        logger.warning("Group %s not found; leaving default ownership", group_name)

    orch = DemoOrchestrator(
        db=db,
        state_dir=state_dir,
        network_name=network_name,
        image=image,
        mock_auth_port=mock_auth_port,
    )
    orch.start()

    server = _UnixControlServer(str(sock_path), _make_ipc_handler(orch))
    try:
        gid = grp.getgrnam(group_name).gr_gid
        os.chown(sock_path, 0, gid)
        os.chmod(sock_path, 0o660)
    except KeyError:
        os.chmod(sock_path, 0o600)

    stop_event = threading.Event()

    def _sig(signum: int, frame: Any) -> None:
        stop_event.set()

    signal.signal(signal.SIGINT, _sig)
    signal.signal(signal.SIGTERM, _sig)

    serve_thread = threading.Thread(target=server.serve_forever, daemon=True)
    serve_thread.start()
    logger.info("IPC control socket listening on %s", sock_path)

    try:
        while not stop_event.is_set():
            time.sleep(0.25)
    finally:
        server.shutdown()
        server.server_close()
        if sock_path.exists():
            sock_path.unlink()
        orch.stop()
    return 0


def main() -> int:
    import config

    return run_daemon(
        db_path=config.AFTERKILL_DB_PATH,
        state_dir=config.AFTERKILL_STATE_DIR,
        sock_path=config.AFTERKILL_CONTROL_SOCK,
        network_name=config.SANDBOX_NETWORK_NAME,
        image=config.SANDBOX_IMAGE,
        mock_auth_port=config.MOCK_AUTH_PORT,
    )


if __name__ == "__main__":
    raise SystemExit(main())
