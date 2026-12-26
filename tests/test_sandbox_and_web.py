"""Tests for AfterKill v2 kill-switch isolation and polling web dashboard security."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from afterkill.db import AfterKillDB
from afterkill.inventory import SecretInventory, sha256_text
from afterkill.tracer import EV_CONNECT, EV_EXEC, EV_FORK, EV_OPENAT, ProcessTreeTracer
from afterkill.web import AfterKillWebApp, make_handler
from core.killer import ProcessKiller


def test_kill_switch_refuses_host_processes_when_cgroup_scoped(tmp_path: Path) -> None:
    """Kill switch MUST refuse dashboard, sensor, shell, and any PID outside allowed cgroup."""
    if os.name == "nt":
        pytest.skip("Linux cgroup test runs inside Fedora WSL2")

    killer = ProcessKiller(
        dry_run=False,
        forensic_path=tmp_path / "forensic.jsonl",
        allowed_cgroup_ids={999999999999},  # fake disposable sandbox cgroup ID
        require_cgroup_scope=True,
    )

    # Spawn a stand-in "dashboard/shell" process outside the fake sandbox cgroup
    standin = subprocess.Popen(["sleep", "10"])
    try:
        # 1. Cannot kill self (sensor)
        assert killer.kill(os.getpid(), "test", -1.0, cgroup_id=999999999999) is False
        # 2. Cannot kill stand-in dashboard/shell process (wrong cgroup!)
        assert killer.kill(standin.pid, "test", -1.0, cgroup_id=999999999999) is False
        # 3. Cannot kill stand-in even with no cgroup_id passed
        assert killer.kill(standin.pid, "test", -1.0) is False
        # 4. Cannot kill PID 1
        assert killer.kill(1, "test", -1.0, cgroup_id=999999999999) is False
        # Stand-in process MUST still be alive!
        assert standin.poll() is None

        # Verify forensic log recorded refusal reasons
        records = [json.loads(line) for line in (tmp_path / "forensic.jsonl").read_text().splitlines()]
        actions = {r["action"] for r in records}
        assert "PROTECTED_PID" in actions
        assert "OUT_OF_SCOPE_CGROUP" in actions
    finally:
        standin.terminate()
        standin.wait(timeout=3)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _open(req: urllib.request.Request):
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        resp = opener.open(req, timeout=5)
        return resp.status, resp.read().decode("utf-8"), dict(resp.headers)
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", errors="replace"), dict(exc.headers)


def test_web_dashboard_auth_ratelimit_polling_no_cdn(tmp_path: Path) -> None:
    db_path = tmp_path / "afterkill.db"
    db = AfterKillDB(db_path)
    tracer = ProcessTreeTracer(db)
    inv = SecretInventory(db)
    db.create_run("run-web-1")
    inv.register_secret("/sandbox/secrets/.env", sha256_text("fake_val_only_fp"), "app", "demo-api", "critical", "mock_auth_rotate")
    tracer.record_event("run-web-1", EV_EXEC, pid=100, ppid=1, comm="sh", path="/bin/sh", timestamp_ns=10)
    tracer.record_event("run-web-1", EV_FORK, pid=100, child_pid=101, comm="cat", timestamp_ns=20)
    tracer.record_event("run-web-1", EV_OPENAT, pid=101, ppid=100, comm="cat", path="/sandbox/secrets/.env", ret=3, timestamp_ns=30)
    tracer.record_event("run-web-1", EV_CONNECT, pid=101, ppid=100, comm="nc", dest_ip="10.89.0.2", dest_port=9000, addr_family=2, timestamp_ns=40)

    sock_path = tmp_path / "missing.sock"
    app = AfterKillWebApp(
        db_path=db_path,
        sock_path=sock_path,
        access_code="demo-pass-1234",
        run_cooldown_seconds=5.0,
        run_max_per_window=2,
        run_window_seconds=60.0,
        readonly_db=True,
    )
    server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(app))
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    base = f"http://127.0.0.1:{port}"
    try:
        # Unauthenticated API must be rejected (401)
        code, _, hdrs = _open(urllib.request.Request(f"{base}/api/state"))
        assert code == 401
        assert "default-src 'self'" in hdrs.get("Content-Security-Policy", "")

        # Unauthenticated root redirects to /login
        code, _, hdrs = _open(urllib.request.Request(f"{base}/"))
        assert code == 303 and hdrs.get("Location") == "/login"

        # Static assets are offline (no external http:// or https:// URLs, no SSE EventSource)
        code, css, _ = _open(urllib.request.Request(f"{base}/static/styles.css"))
        assert code == 200 and "http://" not in css and "https://" not in css
        code, js, _ = _open(urllib.request.Request(f"{base}/static/app.js"))
        assert code == 200
        assert "http://" not in js and "https://" not in js
        assert "EventSource" not in js  # polling only, NOT SSE!
        assert "WebSocket" not in js
        assert "setInterval" in js

        # Wrong access code rejected
        bad_data = urllib.parse.urlencode({"code": "wrong-code"}).encode()
        code, _, _ = _open(urllib.request.Request(f"{base}/login", data=bad_data, method="POST"))
        assert code == 401

        # Correct access code issues HttpOnly SameSite=Strict cookie
        good_data = urllib.parse.urlencode({"code": "demo-pass-1234"}).encode()
        code, _, hdrs = _open(urllib.request.Request(f"{base}/login", data=good_data, method="POST"))
        assert code == 303
        set_cookie = hdrs.get("Set-Cookie", "")
        assert "HttpOnly" in set_cookie and "SameSite=Strict" in set_cookie
        cookie_kv = set_cookie.split(";", 1)[0]

        # Dashboard HTML has NO file uploads, NO free-text inputs, NO external links
        code, html, _ = _open(urllib.request.Request(f"{base}/", headers={"Cookie": cookie_kv}))
        assert code == 200
        assert 'type="file"' not in html
        assert 'type="text"' not in html
        assert "<textarea" not in html
        assert "http://" not in html and "https://" not in html
        assert "Launch Attack Demo" in html
        assert "DEMO SANDBOX" in html
        assert "Live Kernel Event Feed" in html
        csrf = html.split('data-csrf="', 1)[1].split('"', 1)[0]

        # Polling endpoint returns state with process tree, live events, metrics, & inventory fingerprints only
        code, body, _ = _open(urllib.request.Request(f"{base}/api/state", headers={"Cookie": cookie_kv}))
        assert code == 200
        state = json.loads(body)
        assert state["latest_run"]["run_id"] == "run-web-1"
        assert len(state["latest_trees"]) == 1
        assert len(state["latest_events"]) >= 3
        assert state["metrics"]["total_runs"] == 1
        assert state["metrics"]["latest_event_count"] >= 3
        assert "fake_val_only_fp" not in body

        # CSRF required on POST /api/run
        code, _, _ = _open(urllib.request.Request(f"{base}/api/run", data=b"", method="POST", headers={"Cookie": cookie_kv}))
        assert code == 403

        # Valid CSRF triggers IPC (503 since mock sensor sock absent), then 2nd immediate call MUST be 429 rate-limited!
        req_run = urllib.request.Request(
            f"{base}/api/run", data=b"", method="POST",
            headers={"Cookie": cookie_kv, "X-CSRF-Token": csrf},
        )
        code1, _, _ = _open(req_run)
        assert code1 == 503
        code2, body2, hdrs2 = _open(req_run)
        assert code2 == 429
        assert "Retry-After" in hdrs2
        assert json.loads(body2)["error"] == "rate_limited"
    finally:
        server.shutdown()
        server.server_close()
