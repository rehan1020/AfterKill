"""
afterkill/db.py — SQLite storage layer for AfterKill v2.

Stores ONLY fingerprints (SHA-256) and paths for secrets — never plaintext
secret values. Uses WAL mode for safe concurrent reads from the unprivileged
web dashboard while the root sensor writes live run stages and incidents.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator, Optional

SCHEMA_SQL = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS runs (
    run_id TEXT PRIMARY KEY,
    status TEXT NOT NULL,
    current_stage TEXT NOT NULL,
    stages_json TEXT NOT NULL,
    container_id TEXT,
    cgroup_id INTEGER,
    sink_ip TEXT,
    sink_port INTEGER,
    error_message TEXT,
    summary_json TEXT NOT NULL DEFAULT '{}',
    started_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    finished_at REAL
);

CREATE TABLE IF NOT EXISTS processes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    pid INTEGER NOT NULL,
    ppid INTEGER NOT NULL,
    root_pid INTEGER NOT NULL,
    comm TEXT NOT NULL DEFAULT '',
    exe TEXT NOT NULL DEFAULT '',
    cgroup_id INTEGER NOT NULL DEFAULT 0,
    started_ns INTEGER NOT NULL,
    exited_ns INTEGER,
    UNIQUE(run_id, pid),
    FOREIGN KEY(run_id) REFERENCES runs(run_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_processes_run_root ON processes(run_id, root_pid);
CREATE INDEX IF NOT EXISTS idx_processes_run_ppid ON processes(run_id, ppid);

CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    pid INTEGER NOT NULL,
    ppid INTEGER NOT NULL,
    cgroup_id INTEGER NOT NULL DEFAULT 0,
    event_type TEXT NOT NULL,
    comm TEXT NOT NULL DEFAULT '',
    path TEXT NOT NULL DEFAULT '',
    dirfd INTEGER NOT NULL DEFAULT -100,
    flags INTEGER NOT NULL DEFAULT 0,
    ret INTEGER NOT NULL DEFAULT 0,
    dest_ip TEXT NOT NULL DEFAULT '',
    dest_port INTEGER NOT NULL DEFAULT 0,
    addr_family INTEGER NOT NULL DEFAULT 0,
    timestamp_ns INTEGER NOT NULL,
    recorded_at REAL NOT NULL,
    FOREIGN KEY(run_id) REFERENCES runs(run_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_events_run_ts ON events(run_id, timestamp_ns);
CREATE INDEX IF NOT EXISTS idx_events_run_pid ON events(run_id, pid);
CREATE INDEX IF NOT EXISTS idx_events_run_type ON events(run_id, event_type);

CREATE TABLE IF NOT EXISTS secrets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    path TEXT NOT NULL UNIQUE,
    fingerprint TEXT NOT NULL,
    file_fingerprint TEXT NOT NULL DEFAULT '',
    owner TEXT NOT NULL,
    service TEXT NOT NULL,
    privilege TEXT NOT NULL CHECK(privilege IN ('low', 'medium', 'high', 'critical')),
    rotation_method TEXT NOT NULL,
    active_key_version INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'active',
    last_rotated_at REAL,
    updated_at REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_secrets_fingerprint ON secrets(fingerprint);
CREATE INDEX IF NOT EXISTS idx_secrets_file_fp ON secrets(file_fingerprint);

CREATE TABLE IF NOT EXISTS breach_bundles (
    bundle_id TEXT PRIMARY KEY,
    source TEXT NOT NULL,
    imported_at REAL NOT NULL,
    entry_count INTEGER NOT NULL,
    matched_count INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS breach_entries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    bundle_id TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    source_ref TEXT NOT NULL DEFAULT '',
    reported_at TEXT NOT NULL DEFAULT '',
    UNIQUE(bundle_id, fingerprint),
    FOREIGN KEY(bundle_id) REFERENCES breach_bundles(bundle_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_breach_entries_fp ON breach_entries(fingerprint);

CREATE TABLE IF NOT EXISTS incidents (
    incident_id TEXT PRIMARY KEY,
    dedup_key TEXT NOT NULL UNIQUE,
    run_id TEXT,
    root_pid INTEGER,
    secret_id INTEGER,
    secret_path TEXT NOT NULL DEFAULT '',
    fingerprint TEXT NOT NULL,
    breach_match INTEGER NOT NULL DEFAULT 0,
    host_read INTEGER NOT NULL DEFAULT 0,
    host_connect INTEGER NOT NULL DEFAULT 0,
    rule_matched INTEGER NOT NULL DEFAULT 0,
    ml_only INTEGER NOT NULL DEFAULT 0,
    rules_json TEXT NOT NULL DEFAULT '[]',
    ml_score REAL,
    verdict TEXT NOT NULL,
    severity TEXT NOT NULL CHECK(severity IN ('low', 'medium', 'high', 'critical')),
    severity_score INTEGER NOT NULL DEFAULT 0,
    recommended_action TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN (
        'OPEN', 'AWAITING_APPROVAL', 'CONTAINED', 'VERIFIED', 'INVESTIGATE', 'CLOSED'
    )),
    approval_required INTEGER NOT NULL DEFAULT 0,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    closed_at REAL,
    FOREIGN KEY(secret_id) REFERENCES secrets(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_incidents_run ON incidents(run_id);
CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status);

CREATE TABLE IF NOT EXISTS incident_actions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id TEXT NOT NULL,
    action_type TEXT NOT NULL,
    status TEXT NOT NULL,
    detail_json TEXT NOT NULL DEFAULT '{}',
    created_at REAL NOT NULL,
    FOREIGN KEY(incident_id) REFERENCES incidents(incident_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS verification_proofs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id TEXT NOT NULL,
    proof_type TEXT NOT NULL,
    old_ref_fingerprint TEXT NOT NULL,
    http_status INTEGER NOT NULL,
    rejected INTEGER NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    verified_at REAL NOT NULL,
    FOREIGN KEY(incident_id) REFERENCES incidents(incident_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS sink_receipts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL DEFAULT '',
    source_ip TEXT NOT NULL,
    byte_count INTEGER NOT NULL,
    payload_sha256 TEXT NOT NULL,
    received_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT,
    incident_id TEXT,
    event TEXT NOT NULL,
    detail_json TEXT NOT NULL DEFAULT '{}',
    created_at REAL NOT NULL
);
"""


def now_ts() -> float:
    return time.time()


def dumps_json(value: Any) -> str:
    return json.dumps(value, separators=(",", ":"), sort_keys=True)


def assert_no_secret_values(payload: Any, forbidden_values: list[str] | set[str]) -> None:
    """Guardrail helper: raise ValueError if any forbidden plaintext secret appears."""
    if not forbidden_values:
        return
    text = payload if isinstance(payload, str) else json.dumps(payload, default=str)
    for secret in forbidden_values:
        if secret and secret in text:
            raise ValueError("Refusing to persist or log a plaintext secret value!")


class AfterKillDB:
    """Thread-safe SQLite wrapper with WAL mode and schema initialization."""

    def __init__(self, db_path: str | Path, readonly: bool = False) -> None:
        self.db_path = Path(db_path)
        self.readonly = readonly
        self._lock = threading.RLock()
        if not readonly:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        if self.readonly:
            uri = f"file:{self.db_path.as_posix()}?mode=ro"
            conn = sqlite3.connect(uri, uri=True, timeout=10.0, check_same_thread=False)
        else:
            conn = sqlite3.connect(str(self.db_path), timeout=10.0, check_same_thread=False)
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=NORMAL;")
            conn.execute("PRAGMA foreign_keys=ON;")
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.executescript(SCHEMA_SQL)
                conn.commit()
            finally:
                conn.close()

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            conn = self._connect()
            try:
                yield conn
                if not self.readonly:
                    conn.commit()
            except Exception:
                if not self.readonly:
                    conn.rollback()
                raise
            finally:
                conn.close()

    def query_all(self, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
        with self.transaction() as conn:
            rows = conn.execute(sql, params).fetchall()
            return [dict(r) for r in rows]

    def query_one(self, sql: str, params: tuple[Any, ...] = ()) -> Optional[dict[str, Any]]:
        with self.transaction() as conn:
            row = conn.execute(sql, params).fetchone()
            return dict(row) if row else None

    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> int:
        with self.transaction() as conn:
            cur = conn.execute(sql, params)
            return cur.rowcount

    def prune_old_events(self, retention_seconds: float, now: Optional[float] = None) -> int:
        """Delete raw events older than *retention_seconds* (default >> 2s window)."""
        cutoff = (now if now is not None else now_ts()) - retention_seconds
        return self.execute("DELETE FROM events WHERE recorded_at < ?", (cutoff,))

    def create_run(
        self,
        run_id: str,
        container_id: Optional[str] = None,
        cgroup_id: Optional[int] = None,
        sink_ip: Optional[str] = None,
        sink_port: Optional[int] = None,
    ) -> dict[str, Any]:
        ts = now_ts()
        stages = {
            "detected": None,
            "killed": None,
            "traced": None,
            "rotated": None,
            "verified": None,
            "closed": None,
        }
        self.execute(
            """
            INSERT INTO runs (run_id, status, current_stage, stages_json, container_id,
                              cgroup_id, sink_ip, sink_port, started_at, updated_at)
            VALUES (?, 'running', 'started', ?, ?, ?, ?, ?, ?, ?)
            """,
            (run_id, dumps_json(stages), container_id, cgroup_id, sink_ip, sink_port, ts, ts),
        )
        return self.get_run(run_id)  # type: ignore[return-value]

    def update_run_stage(
        self,
        run_id: str,
        stage: str,
        status: str = "running",
        summary_update: Optional[dict[str, Any]] = None,
        error_message: Optional[str] = None,
        container_id: Optional[str] = None,
        cgroup_id: Optional[int] = None,
        finished: bool = False,
    ) -> None:
        ts = now_ts()
        with self.transaction() as conn:
            row = conn.execute(
                "SELECT stages_json, summary_json FROM runs WHERE run_id = ?", (run_id,)
            ).fetchone()
            if not row:
                return
            stages = json.loads(row["stages_json"])
            summary = json.loads(row["summary_json"])
            if stage in stages and stages[stage] is None:
                stages[stage] = ts
            if summary_update:
                summary.update(summary_update)
            conn.execute(
                """
                UPDATE runs
                SET status = ?,
                    current_stage = ?,
                    stages_json = ?,
                    summary_json = ?,
                    error_message = COALESCE(?, error_message),
                    container_id = COALESCE(?, container_id),
                    cgroup_id = COALESCE(?, cgroup_id),
                    updated_at = ?,
                    finished_at = CASE WHEN ? THEN ? ELSE finished_at END
                WHERE run_id = ?
                """,
                (
                    status,
                    stage,
                    dumps_json(stages),
                    dumps_json(summary),
                    error_message,
                    container_id,
                    cgroup_id,
                    ts,
                    1 if finished else 0,
                    ts,
                    run_id,
                ),
            )

    def get_run(self, run_id: str) -> Optional[dict[str, Any]]:
        row = self.query_one("SELECT * FROM runs WHERE run_id = ?", (run_id,))
        if not row:
            return None
        row["stages"] = json.loads(row["stages_json"])
        row["summary"] = json.loads(row["summary_json"])
        return row

    def list_runs(self, limit: int = 20) -> list[dict[str, Any]]:
        rows = self.query_all("SELECT * FROM runs ORDER BY started_at DESC LIMIT ?", (limit,))
        for r in rows:
            r["stages"] = json.loads(r["stages_json"])
            r["summary"] = json.loads(r["summary_json"])
        return rows

    def log_audit(
        self,
        event: str,
        detail: Optional[dict[str, Any]] = None,
        run_id: Optional[str] = None,
        incident_id: Optional[str] = None,
    ) -> None:
        self.execute(
            """
            INSERT INTO audit_log (run_id, incident_id, event, detail_json, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (run_id, incident_id, event, dumps_json(detail or {}), now_ts()),
        )

    def record_sink_receipt(
        self, run_id: str, source_ip: str, byte_count: int, payload_sha256: str
    ) -> None:
        self.execute(
            """
            INSERT INTO sink_receipts (run_id, source_ip, byte_count, payload_sha256, received_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (run_id, source_ip, byte_count, payload_sha256, now_ts()),
        )

    def contains_plaintext(self, secret_value: str) -> bool:
        """Scan every table in SQLite to verify a secret value was NEVER stored."""
        if not secret_value:
            return False
        tables = self.query_all(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
        )
        with self.transaction() as conn:
            for t in tables:
                tname = t["name"]
                for row in conn.execute(f"SELECT * FROM {tname}").fetchall():
                    for val in row:
                        if val is not None and secret_value in str(val):
                            return True
        return False
