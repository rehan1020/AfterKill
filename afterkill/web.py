"""
afterkill/web.py — Unprivileged polling web dashboard for AfterKill v2.

Designed as a live, production-grade SOC/EDR console while running strictly in
isolated sandboxed demo mode (real eBPF tracing + disposable Podman container +
cgroup-scoped kill switch + loopback mock auth proofs).

Security design:
- Runs strictly without root (e.g. system user ``afterkill``).
- Passes ONLY fixed JSON commands to the root sensor daemon over a Unix socket.
- ZERO shell access, ZERO file uploads, ZERO free-text inputs (only the login
  access-code field and the single "Launch Attack Demo" button).
- Uses HTTP polling (NOT Server-Sent Events or WebSockets).
- Offline by default: ZERO external APIs, CDNs, fonts, or telemetry.
- Access-code auth (constant-time SHA-256 comparison), CSRF token protection,
  login + run-button rate limiting, strict Content-Security-Policy headers.
"""

from __future__ import annotations

import hmac
import json
import os
import re
import secrets
import socket
import threading
import time
from collections import deque
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Optional
from urllib.parse import parse_qs, urlparse

from afterkill.db import AfterKillDB
from afterkill.inventory import SecretInventory, sha256_text
from afterkill.receipt import ReceiptBuilder
from afterkill.tracer import ProcessTreeTracer

_INC_PATH_RE = re.compile(r"^/incident/(inc-[0-9a-f]{12})$")
_INC_API_RE = re.compile(r"^/api/incident/(inc-[0-9a-f]{12})$")


class SlidingRateLimiter:
    """Thread-safe per-key sliding-window rate limiter with cooldown."""

    def __init__(self, max_hits: int, window_seconds: float, cooldown_seconds: float = 0.0) -> None:
        self.max_hits = max_hits
        self.window_seconds = window_seconds
        self.cooldown_seconds = cooldown_seconds
        self._lock = threading.Lock()
        self._hits: dict[str, deque[float]] = {}

    def allow(self, key: str, now: Optional[float] = None) -> tuple[bool, int]:
        ts = time.time() if now is None else now
        cutoff = ts - self.window_seconds
        with self._lock:
            dq = self._hits.setdefault(key, deque())
            while dq and dq[0] < cutoff:
                dq.popleft()
            if self.cooldown_seconds > 0 and dq and (ts - dq[-1]) < self.cooldown_seconds:
                retry = int(max(1, self.cooldown_seconds - (ts - dq[-1]) + 0.999))
                return False, retry
            if len(dq) >= self.max_hits:
                retry = int(max(1, (dq[0] + self.window_seconds) - ts + 0.999))
                return False, retry
            dq.append(ts)
            return True, 0


class SensorIPCClient:
    """Sends ONLY fixed JSON commands to the root sensor daemon over Unix socket."""

    def __init__(self, sock_path: Path, timeout: float = 5.0) -> None:
        self.sock_path = Path(sock_path)
        self.timeout = timeout

    def _call(self, payload: dict[str, Any]) -> dict[str, Any]:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(self.timeout)
            s.connect(str(self.sock_path))
            s.sendall((json.dumps(payload) + "\n").encode("utf-8"))
            data = b""
            while not data.endswith(b"\n") and len(data) < 65536:
                chunk = s.recv(4096)
                if not chunk:
                    break
                data += chunk
        if not data:
            return {"ok": False, "data": {"error": "empty_sensor_response"}}
        return json.loads(data.decode("utf-8"))

    def get_status(self) -> dict[str, Any]:
        try:
            return self._call({"cmd": "get_status"})
        except OSError as exc:
            return {"ok": False, "data": {"error": f"sensor_unavailable: {exc}"}}

    def start_demo_run(self) -> dict[str, Any]:
        try:
            return self._call({"cmd": "start_demo_run"})
        except OSError as exc:
            return {"ok": False, "data": {"error": f"sensor_unavailable: {exc}"}}

    def approve_incident(self, incident_id: str) -> dict[str, Any]:
        if not re.match(r"^inc-[0-9a-f]{12}$", incident_id):
            return {"ok": False, "data": {"error": "invalid_incident_id"}}
        try:
            return self._call({"cmd": "approve_incident", "incident_id": incident_id})
        except OSError as exc:
            return {"ok": False, "data": {"error": f"sensor_unavailable: {exc}"}}


class SessionStore:
    """In-memory cookie session store with per-session CSRF tokens."""

    def __init__(self, access_code: str, ttl_seconds: float = 28800.0) -> None:
        if not access_code or len(access_code) < 6:
            raise ValueError("access_code must be at least 6 characters")
        self._code_hash = sha256_text(access_code)
        self._ttl = ttl_seconds
        self._lock = threading.Lock()
        self._sessions: dict[str, dict[str, Any]] = {}

    def verify_code(self, code: str) -> bool:
        return hmac.compare_digest(sha256_text(code), self._code_hash)

    def create(self) -> tuple[str, str]:
        sid = secrets.token_urlsafe(32)
        csrf = secrets.token_urlsafe(24)
        with self._lock:
            self._sessions[sid] = {"csrf": csrf, "expires_at": time.time() + self._ttl}
        return sid, csrf

    def get(self, sid: str) -> Optional[dict[str, Any]]:
        if not sid:
            return None
        with self._lock:
            sess = self._sessions.get(sid)
            if not sess:
                return None
            if sess["expires_at"] < time.time():
                self._sessions.pop(sid, None)
                return None
            return sess

    def delete(self, sid: str) -> None:
        with self._lock:
            self._sessions.pop(sid, None)


# =============================================================================
# Offline static assets (zero CDN / zero external URLs)
# =============================================================================

_STYLES_CSS = """
:root {
  --bg: #070b10;
  --bg-glow: #0d1520;
  --panel: #0e151f;
  --panel-elev: #131d2b;
  --panel-soft: #101925;
  --border: #1e2d40;
  --border-hi: #2d445f;
  --text: #e8eef6;
  --muted: #869bb3;
  --dim: #5d738d;
  --accent: #2ee6b4;
  --accent-bg: rgba(46, 230, 180, 0.11);
  --accent-dim: #176c56;
  --danger: #ff5c6c;
  --danger-bg: rgba(255, 92, 108, 0.13);
  --warn: #f5b947;
  --warn-bg: rgba(245, 185, 71, 0.13);
  --info: #5aa9ff;
  --info-bg: rgba(90, 169, 255, 0.13);
  --radius: 12px;
  --mono: ui-monospace, SFMono-Regular, "Cascadia Mono", Menlo, Consolas, monospace;
}
* { box-sizing: border-box; }
html, body { min-height: 100%; }
body {
  margin: 0;
  font-family: ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
  background: radial-gradient(circle at 12% 0%, #101d2d 0%, var(--bg) 44%), var(--bg);
  color: var(--text);
  line-height: 1.45;
  font-size: 14px;
}
a { color: var(--info); text-decoration: none; }
a:hover { text-decoration: underline; }
code, .mono { font-family: var(--mono); font-size: 0.79rem; word-break: break-all; }

/* Top Command Bar */
header {
  position: sticky;
  top: 0;
  z-index: 20;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 12px 20px;
  border-bottom: 1px solid var(--border);
  background: rgba(11, 17, 25, 0.94);
}
.brand { display: flex; align-items: center; gap: 11px; }
.logo {
  width: 34px;
  height: 34px;
  border-radius: 9px;
  display: grid;
  place-items: center;
  background: linear-gradient(145deg, rgba(46, 230, 180, 0.2), rgba(90, 169, 255, 0.12));
  border: 1px solid rgba(46, 230, 180, 0.45);
  color: var(--accent);
  font-weight: 800;
  font-family: var(--mono);
  font-size: 0.9rem;
  flex-shrink: 0;
}
.brand-title { display: flex; align-items: center; flex-wrap: wrap; gap: 7px; }
.brand h1 { margin: 0; font-size: 1.08rem; letter-spacing: 0.02em; font-weight: 700; }
.brand .tag { color: var(--muted); font-size: 0.78rem; margin-top: 1px; }
.ver { font-family: var(--mono); font-size: 0.72rem; color: var(--dim); padding: 1px 6px; border: 1px solid var(--border); border-radius: 5px; }
.demo-pill {
  font-family: var(--mono);
  font-size: 0.68rem;
  font-weight: 700;
  letter-spacing: 0.06em;
  color: var(--warn);
  background: var(--warn-bg);
  border: 1px solid rgba(245, 185, 71, 0.45);
  border-radius: 999px;
  padding: 2px 8px;
}
.hdr-right { display: flex; align-items: center; flex-wrap: wrap; gap: 10px; }
.telemetry-meta {
  display: flex;
  align-items: center;
  gap: 8px;
  font-family: var(--mono);
  font-size: 0.74rem;
  color: var(--muted);
  padding: 5px 10px;
  border: 1px solid var(--border);
  border-radius: 999px;
  background: var(--panel);
}
.dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  background: var(--dim);
  display: inline-block;
}
.dot.ok { background: var(--accent); box-shadow: 0 0 0 3px rgba(46, 230, 180, 0.18); animation: pulse 2s infinite; }
.dot.busy { background: var(--warn); box-shadow: 0 0 0 3px rgba(245, 185, 71, 0.22); animation: pulse 0.9s infinite; }
.dot.err { background: var(--danger); }
@keyframes pulse {
  0%, 100% { opacity: 1; }
  50% { opacity: 0.45; }
}

/* Layout */
main { max-width: 1260px; margin: 0 auto; padding: 18px 16px 44px; }
.card {
  background: linear-gradient(180deg, rgba(19, 29, 43, 0.7), rgba(14, 21, 31, 0.95));
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 16px;
  margin-bottom: 14px;
}
.card-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  margin-bottom: 12px;
}
.card h2 {
  margin: 0;
  font-size: 0.76rem;
  text-transform: uppercase;
  letter-spacing: 0.08em;
  color: var(--muted);
  font-weight: 700;
}
.card-sub { font-family: var(--mono); font-size: 0.72rem; color: var(--dim); }

/* Hero Launcher */
.hero {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
}
.hero-copy h2 { font-size: 1rem; text-transform: none; letter-spacing: 0; color: var(--text); margin-bottom: 4px; }
.hero-desc { color: var(--muted); font-size: 0.85rem; max-width: 680px; }
.btn {
  appearance: none;
  border: 1px solid var(--accent);
  background: linear-gradient(180deg, #1e8a6e, var(--accent-dim));
  color: #f4fffb;
  font-weight: 700;
  font-size: 0.9rem;
  letter-spacing: 0.01em;
  padding: 12px 22px;
  border-radius: 9px;
  cursor: pointer;
  transition: transform 0.12s ease, background 0.15s ease, border-color 0.15s ease;
  white-space: nowrap;
}
.btn:hover:not(:disabled) { background: var(--accent); color: #061210; transform: translateY(-1px); }
.btn:disabled { opacity: 0.48; cursor: not-allowed; }
.btn-ghost {
  background: var(--panel);
  border: 1px solid var(--border-hi);
  color: var(--muted);
  padding: 6px 12px;
  font-size: 0.79rem;
  font-weight: 600;
  border-radius: 7px;
  cursor: pointer;
}
.btn-ghost:hover { color: var(--text); border-color: var(--info); text-decoration: none; }

/* KPI Strip */
.kpi-grid {
  display: grid;
  grid-template-columns: repeat(6, minmax(0, 1fr));
  gap: 10px;
  margin-bottom: 14px;
}
@media (max-width: 1020px) { .kpi-grid { grid-template-columns: repeat(3, minmax(0, 1fr)); } }
@media (max-width: 560px) { .kpi-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); } }
.kpi {
  background: var(--panel);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 12px 14px;
}
.kpi-label { font-size: 0.7rem; text-transform: uppercase; letter-spacing: 0.06em; color: var(--dim); font-weight: 700; }
.kpi-val { font-family: var(--mono); font-size: 1.38rem; font-weight: 700; color: var(--text); margin-top: 4px; }
.kpi-val.accent { color: var(--accent); }
.kpi-val.warn { color: var(--warn); }
.kpi-note { font-size: 0.72rem; color: var(--muted); margin-top: 2px; }

/* Live 6-Stage Pipeline */
.stages {
  display: grid;
  grid-template-columns: repeat(6, minmax(110px, 1fr));
  gap: 8px;
  overflow-x: auto;
  padding-bottom: 2px;
}
.stage {
  position: relative;
  border: 1px solid var(--border);
  background: var(--panel-soft);
  border-radius: 9px;
  padding: 12px 10px;
  text-align: center;
  color: var(--dim);
}
.stage-num {
  font-family: var(--mono);
  font-size: 0.66rem;
  color: var(--dim);
  margin-bottom: 4px;
}
.stage-name { font-weight: 700; font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.05em; }
.stage-time { display: block; font-family: var(--mono); font-size: 0.71rem; margin-top: 5px; color: var(--dim); }
.stage.done {
  border-color: rgba(46, 230, 180, 0.55);
  background: var(--accent-bg);
  color: var(--accent);
}
.stage.done .stage-num, .stage.done .stage-time { color: #9ae8d2; }
.stage.active {
  border-color: var(--warn);
  background: var(--warn-bg);
  color: var(--warn);
  animation: stageGlow 1.1s ease-in-out infinite;
}
.stage.failed {
  border-color: var(--danger);
  background: var(--danger-bg);
  color: var(--danger);
}
@keyframes stageGlow {
  0%, 100% { box-shadow: 0 0 0 0 rgba(245, 185, 71, 0.15); }
  50% { box-shadow: 0 0 0 3px rgba(245, 185, 71, 0.25); }
}

/* Grids */
.grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(340px, 1fr)); gap: 14px; }
.grid-main { display: grid; grid-template-columns: minmax(0, 1.35fr) minmax(0, 1fr); gap: 14px; }
@media (max-width: 920px) {
  .grid-main { grid-template-columns: 1fr; }
  .stages { grid-template-columns: repeat(3, minmax(95px, 1fr)); }
}

/* Badges */
.badge {
  display: inline-block;
  padding: 2px 8px;
  border-radius: 999px;
  font-size: 0.69rem;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  white-space: nowrap;
}
.b-critical, .b-CONFIRMED_PATH, .b-err { background: var(--danger-bg); color: var(--danger); border: 1px solid rgba(255, 92, 108, 0.55); }
.b-high, .b-PRE_LEAK_WARNING, .b-OPEN, .b-AWAITING_APPROVAL, .b-INVESTIGATE, .b-running { background: var(--warn-bg); color: var(--warn); border: 1px solid rgba(245, 185, 71, 0.55); }
.b-medium, .b-UNKNOWN_ORIGIN, .b-info { background: var(--info-bg); color: var(--info); border: 1px solid rgba(90, 169, 255, 0.5); }
.b-low, .b-WATCH { background: rgba(134, 155, 179, 0.14); color: var(--muted); border: 1px solid var(--border-hi); }
.b-CLOSED, .b-VERIFIED, .b-ok, .b-completed { background: var(--accent-bg); color: var(--accent); border: 1px solid rgba(46, 230, 180, 0.5); }
.b-failed { background: var(--danger-bg); color: var(--danger); border: 1px solid rgba(255, 92, 108, 0.55); }

/* Severity Bar */
.sev-cell { display: flex; align-items: center; gap: 7px; }
.sev-bar { width: 46px; height: 6px; border-radius: 999px; background: #1d2a3a; overflow: hidden; flex-shrink: 0; }
.sev-fill { height: 100%; border-radius: 999px; background: var(--accent); }
.sev-fill.critical { background: var(--danger); }
.sev-fill.high { background: var(--warn); }
.sev-fill.medium { background: var(--info); }

/* Tables */
.table-wrap { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; font-size: 0.82rem; }
th, td { text-align: left; padding: 8px 9px; border-bottom: 1px solid rgba(30, 45, 64, 0.85); vertical-align: middle; }
th { color: var(--dim); font-size: 0.69rem; text-transform: uppercase; letter-spacing: 0.06em; font-weight: 700; white-space: nowrap; }
tbody tr:hover { background: rgba(255, 255, 255, 0.02); }

/* Dark themed scrollbars */
* { scrollbar-width: thin; scrollbar-color: #2d445f #080d14; }
*::-webkit-scrollbar { width: 8px; height: 8px; }
*::-webkit-scrollbar-track { background: #080d14; border-radius: 999px; }
*::-webkit-scrollbar-thumb { background: #263950; border-radius: 999px; border: 2px solid #080d14; }
*::-webkit-scrollbar-thumb:hover { background: #3b587a; }

/* Live Kernel Event Feed */
.feed-scroll {
  max-height: 290px;
  overflow-y: auto;
  border: 1px solid var(--border);
  border-radius: 9px;
  background: #080d14;
  padding: 6px 0;
  font-family: var(--mono);
  font-size: 0.75rem;
}
.ev-row {
  display: grid;
  grid-template-columns: 64px 66px 86px 1fr auto;
  gap: 8px;
  align-items: center;
  padding: 5px 10px;
  border-bottom: 1px solid rgba(30, 45, 64, 0.45);
}
.ev-row:last-child { border-bottom: none; }
.ev-row.ev-secret { background: rgba(255, 92, 108, 0.07); }
.ev-row.ev-net { background: rgba(245, 185, 71, 0.07); }
.ev-ts { color: var(--dim); }
.ev-type { font-weight: 700; font-size: 0.68rem; text-transform: uppercase; padding: 1px 6px; border-radius: 4px; text-align: center; }
.t-fork { background: rgba(134, 155, 179, 0.16); color: #b7c8dc; }
.t-exec { background: var(--info-bg); color: var(--info); }
.t-openat { background: var(--danger-bg); color: var(--danger); }
.t-connect, .t-sendto { background: var(--warn-bg); color: var(--warn); }
.ev-proc { color: var(--text); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.ev-detail { color: #b5c6d9; word-break: break-all; }
.ev-ret { color: var(--dim); white-space: nowrap; }
.ev-ret.ok { color: var(--accent); }
.ev-ret.fail { color: var(--danger); }
@media (max-width: 640px) {
  .ev-row { grid-template-columns: 56px 58px 1fr; }
  .ev-proc, .ev-ret { grid-column: 1 / -1; color: var(--dim); }
}

/* Visual Process Tree */
.tree { font-family: var(--mono); font-size: 0.78rem; }
.tree-node {
  position: relative;
  border-left: 2px solid var(--border-hi);
  margin-left: 14px;
  padding: 6px 0 2px 14px;
}
.tree-root { margin-left: 0; border-left: 2px solid var(--accent); padding-left: 12px; }
.tree-card {
  background: var(--panel-soft);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 7px 10px;
}
.tree-card.hit-secret { border-color: rgba(255, 92, 108, 0.55); background: rgba(255, 92, 108, 0.06); }
.tree-card.hit-net { border-color: rgba(245, 185, 71, 0.55); background: rgba(245, 185, 71, 0.06); }
.tree-head { display: flex; flex-wrap: wrap; align-items: center; gap: 7px; }
.tree-pid { color: var(--accent); font-weight: 700; }
.tree-comm { color: var(--text); font-weight: 700; }
.tree-exe { color: var(--dim); font-size: 0.72rem; }
.tree-tags { display: flex; flex-wrap: wrap; gap: 5px; margin-top: 5px; }
.chip {
  font-family: var(--mono);
  font-size: 0.69rem;
  padding: 2px 7px;
  border-radius: 5px;
  border: 1px solid var(--border);
  background: #0a1018;
  color: var(--muted);
}
.chip.secret { border-color: rgba(255, 92, 108, 0.55); color: var(--danger); }
.chip.net { border-color: rgba(245, 185, 71, 0.55); color: var(--warn); }

/* Audit Timeline */
.audit-list { list-style: none; margin: 0; padding: 0; max-height: 240px; overflow-y: auto; }
.audit-item {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  gap: 10px;
  padding: 7px 0;
  border-bottom: 1px solid rgba(30, 45, 64, 0.6);
  font-size: 0.79rem;
}
.audit-item:last-child { border-bottom: none; }
.audit-ev { font-family: var(--mono); color: var(--text); }
.audit-ts { font-family: var(--mono); font-size: 0.71rem; color: var(--dim); white-space: nowrap; }

/* Proof Cards on Receipt Page */
.proof-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 10px; }
.proof-card {
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 13px;
  background: var(--panel-soft);
}
.proof-card.pass { border-color: rgba(46, 230, 180, 0.55); background: var(--accent-bg); }
.proof-card.fail { border-color: var(--danger); background: var(--danger-bg); }
.proof-code { font-family: var(--mono); font-size: 1.35rem; font-weight: 800; margin: 4px 0; }
.proof-card.pass .proof-code { color: var(--accent); }
.proof-card.fail .proof-code { color: var(--danger); }

.meta-row { display: flex; flex-wrap: wrap; align-items: center; gap: 12px; font-size: 0.8rem; color: var(--muted); margin-top: 10px; }
.notice { padding: 10px 12px; border-radius: 8px; background: var(--panel-elev); border: 1px solid var(--border-hi); font-size: 0.83rem; margin-top: 10px; color: var(--text); }
.notice.ok { border-color: rgba(46, 230, 180, 0.5); background: var(--accent-bg); color: var(--accent); }
.notice.err { border-color: rgba(255, 92, 108, 0.55); background: var(--danger-bg); color: var(--danger); }
.muted { color: var(--muted); font-size: 0.82rem; }
.login-box { max-width: 400px; margin: 11vh auto; }
.login-box input[type=password] {
  width: 100%;
  padding: 12px;
  border-radius: 8px;
  border: 1px solid var(--border-hi);
  background: #080d14;
  color: var(--text);
  font-size: 1rem;
  font-family: var(--mono);
  margin: 8px 0 14px;
}
.login-box input[type=password]:focus { outline: none; border-color: var(--accent); }
.foot-note { text-align: center; color: var(--dim); font-size: 0.74rem; margin-top: 20px; font-family: var(--mono); }
"""

_APP_JS = r"""
(function () {
  "use strict";
  const STAGES = ["detected", "killed", "traced", "rotated", "verified", "closed"];
  const csrf = document.body.dataset.csrf || "";
  const pageMode = document.body.dataset.page || "dashboard";
  const incidentId = document.body.dataset.incidentId || "";
  let cooldownUntil = 0;

  function el(tag, attrs, children) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (k === "class") node.className = v;
        else if (k === "text") node.textContent = v;
        else node.setAttribute(k, v);
      }
    }
    if (children) {
      for (const c of children) {
        if (c == null) continue;
        node.appendChild(typeof c === "string" ? document.createTextNode(c) : c);
      }
    }
    return node;
  }

  function fmtClock(ts) {
    if (!ts) return "--:--:--";
    return new Date(ts * 1000).toTimeString().slice(0, 8);
  }

  function fmtDelta(ts, base) {
    if (!ts || !base) return "pending";
    const d = Math.max(0, ts - base);
    return `+${d.toFixed(2)}s`;
  }

  function shortFp(fp) {
    if (!fp) return "-";
    return fp.slice(0, 12) + "..." + fp.slice(-8);
  }

  function isSecretPath(p) {
    return !!(p && (p.includes("/sandbox/secrets/") || p.endsWith("/.env") || p.includes("id_ed25519")));
  }

  function updateLiveClock() {
    const clk = document.getElementById("live-clock");
    if (clk) clk.textContent = new Date().toTimeString().slice(0, 8);
  }

  function setNotice(msg, kind) {
    const n = document.getElementById("notice");
    if (!n) return;
    if (!msg) { n.hidden = true; return; }
    n.hidden = false;
    n.className = kind === "err" ? "notice err" : (kind === "ok" ? "notice ok" : "notice");
    n.textContent = msg;
  }

  function renderTreeNode(node, isRoot) {
    const cls = isRoot ? "tree-node tree-root" : "tree-node";
    const wrapper = el("div", { class: cls });
    const hasSecret = (node.files_read || []).some(f => isSecretPath(f.path));
    const hasNet = (node.connections || []).length > 0;
    const cardCls = "tree-card" + (hasSecret ? " hit-secret" : (hasNet ? " hit-net" : ""));

    const head = el("div", { class: "tree-head" }, [
      el("span", { class: "tree-pid", text: `PID ${node.pid}` }),
      el("span", { class: "tree-comm", text: node.comm || "proc" }),
      node.exe ? el("span", { class: "tree-exe", text: node.exe }) : null,
    ]);
    const tags = el("div", { class: "tree-tags" });
    for (const f of (node.files_read || [])) {
      if (isSecretPath(f.path) || f.path.includes("staged.dat")) {
        tags.appendChild(el("span", { class: "chip secret", text: `READ ${f.path} (fd=${f.ret})` }));
      }
    }
    for (const c of (node.connections || [])) {
      tags.appendChild(el("span", { class: "chip net", text: `${c.event_type.toUpperCase()} ${c.dest_ip}:${c.dest_port}` }));
    }
    const card = el("div", { class: cardCls }, [head]);
    if (tags.childNodes.length) card.appendChild(tags);
    wrapper.appendChild(card);

    if (node.children) {
      for (const ch of node.children) wrapper.appendChild(renderTreeNode(ch, false));
    }
    return wrapper;
  }

  function renderKpis(data) {
    const m = data.metrics || {};
    const pairs = [
      ["kpi-runs", String(m.total_runs || 0), `${m.completed_runs || 0} completed`],
      ["kpi-events", String(m.latest_event_count || 0), `${m.total_events || 0} total traced`],
      ["kpi-killed", String(m.killed_total || 0), "cgroup-scoped SIGKILL"],
      ["kpi-rotated", String(m.rotated_secrets || 0), `${m.secret_count || 0} tracked keys`],
      ["kpi-proofs", `${m.proofs_passed || 0}/${m.proofs_total || 0}`, "HTTP 401 verified"],
      ["kpi-sink", String(m.sink_receipts || 0), "SHA-256 only (no body)"],
    ];
    for (const [id, val, note] of pairs) {
      const v = document.getElementById(id);
      const n = document.getElementById(id + "-note");
      if (v) v.textContent = val;
      if (n) n.textContent = note;
    }
  }

  function renderEventFeed(events) {
    const box = document.getElementById("event-feed");
    if (!box) return;
    box.innerHTML = "";
    if (!events || !events.length) {
      box.appendChild(el("div", { class: "muted", style: "padding:12px;", text: "Waiting for sandboxed eBPF kernel events..." }));
      return;
    }
    const t0 = events[0].timestamp_ns;
    for (const ev of events) {
      const secHit = isSecretPath(ev.path);
      const netHit = ev.event_type === "connect" || ev.event_type === "sendto";
      const rowCls = "ev-row" + (secHit ? " ev-secret" : (netHit ? " ev-net" : ""));
      const dt = `+${((ev.timestamp_ns - t0) / 1e9).toFixed(3)}s`;
      let detail = ev.path || "";
      if (netHit) detail = ev.dest_ip ? `${ev.dest_ip}:${ev.dest_port}` : "(socket)";
      if (ev.event_type === "fork") detail = `forked child -> ${ev.pid}`;
      const retText = ev.event_type === "openat" ? (ev.ret >= 0 ? `fd=${ev.ret}` : `err=${ev.ret}`) : "";
      const retCls = "ev-ret" + (ev.event_type === "openat" ? (ev.ret >= 0 ? " ok" : " fail") : "");
      box.appendChild(el("div", { class: rowCls }, [
        el("span", { class: "ev-ts", text: dt }),
        el("span", { class: `ev-type t-${ev.event_type}`, text: ev.event_type }),
        el("span", { class: "ev-proc", text: `${ev.comm || "proc"}:${ev.pid}` }),
        el("span", { class: "ev-detail", text: detail }),
        el("span", { class: retCls, text: retText }),
      ]));
    }
  }

  function renderAudit(auditRows) {
    const ul = document.getElementById("audit-list");
    if (!ul) return;
    ul.innerHTML = "";
    if (!auditRows || !auditRows.length) {
      ul.appendChild(el("li", { class: "muted", text: "No audit transitions yet." }));
      return;
    }
    for (const row of auditRows) {
      const label = row.event.replace(/_/g, " ");
      ul.appendChild(el("li", { class: "audit-item" }, [
        el("span", { class: "audit-ev", text: label }),
        el("span", { class: "audit-ts", text: fmtClock(row.created_at) }),
      ]));
    }
  }

  function renderRecentRuns(runs) {
    const body = document.getElementById("runs-body");
    if (!body) return;
    body.innerHTML = "";
    if (!runs || !runs.length) {
      body.appendChild(el("tr", {}, [el("td", { colspan: "5", class: "muted", text: "No demo runs recorded yet." })]));
      return;
    }
    for (const r of runs.slice(0, 6)) {
      const dur = (r.finished_at && r.started_at) ? `${(r.finished_at - r.started_at).toFixed(1)}s` : "active";
      body.appendChild(el("tr", {}, [
        el("td", { class: "mono", text: r.run_id }),
        el("td", {}, [el("span", { class: `badge b-${r.status}`, text: r.status })]),
        el("td", { class: "mono", text: String((r.summary && r.summary.total_events) || 0) }),
        el("td", { class: "mono", text: dur }),
        el("td", { class: "mono", text: fmtClock(r.started_at) }),
      ]));
    }
  }

  function renderDashboard(data) {
    const btn = document.getElementById("launch-btn");
    const statusText = document.getElementById("sensor-text");
    const dot = document.getElementById("sensor-dot");
    const sensor = data.sensor || {};
    const busy = !!(sensor.data && sensor.data.busy);
    const cooling = Date.now() < cooldownUntil;

    if (statusText) statusText.textContent = sensor.ok ? (busy ? "CONTAINING" : "SENSOR LIVE") : "SENSOR OFFLINE";
    if (dot) dot.className = "dot " + (sensor.ok ? (busy ? "busy" : "ok") : "err");
    if (btn) {
      btn.disabled = busy || !sensor.ok || cooling;
      btn.textContent = busy ? "Containment Running..." : (cooling ? "Cooling Down..." : "Launch Attack Demo");
    }

    renderKpis(data);

    const run = data.latest_run;
    const stagesBox = document.getElementById("stages");
    const runMeta = document.getElementById("run-meta");
    if (stagesBox) {
      stagesBox.innerHTML = "";
      let activeMarked = false;
      for (let i = 0; i < STAGES.length; i++) {
        const st = STAGES[i];
        const ts = run && run.stages ? run.stages[st] : null;
        const failed = run && run.status === "failed" && !ts && st === "closed";
        let cls = "stage";
        if (ts) cls += " done";
        else if (failed) cls += " failed";
        else if (run && run.status === "running" && !activeMarked) {
          cls += " active";
          activeMarked = true;
        }
        stagesBox.appendChild(el("div", { class: cls }, [
          el("div", { class: "stage-num", text: `0${i + 1}` }),
          el("div", { class: "stage-name", text: st }),
          el("small", { class: "stage-time", text: failed ? "failed" : fmtDelta(ts, run ? run.started_at : null) }),
        ]));
      }
    }
    if (runMeta) {
      runMeta.innerHTML = "";
      if (run) {
        runMeta.appendChild(el("span", {}, [el("span", { class: `badge b-${run.status}`, text: run.status })]));
        runMeta.appendChild(el("span", { class: "mono", text: `run=${run.run_id}` }));
        if (run.cgroup_id) runMeta.appendChild(el("span", { class: "mono", text: `cgroup=${run.cgroup_id}` }));
        if (run.sink_ip) runMeta.appendChild(el("span", { class: "mono", text: `sink=${run.sink_ip}:${run.sink_port} (internal)` }));
        if (run.error_message) setNotice(`Run error: ${run.error_message}`, "err");
      } else {
        runMeta.appendChild(el("span", { text: "Idle — click Launch Attack Demo to spin up a fresh disposable offline container." }));
      }
    }

    // Event feed & process tree
    renderEventFeed(data.latest_events || []);
    const treeBox = document.getElementById("tree-box");
    if (treeBox) {
      treeBox.innerHTML = "";
      const trees = data.latest_trees || [];
      if (!trees.length) {
        treeBox.appendChild(el("div", { class: "muted", text: "No process tree recorded yet." }));
      } else {
        for (const t of trees) treeBox.appendChild(renderTreeNode(t, true));
      }
    }

    renderAudit(data.latest_audit || []);
    renderRecentRuns(data.recent_runs || []);

    // Incidents table
    const incBody = document.getElementById("incidents-body");
    if (incBody) {
      incBody.innerHTML = "";
      const incs = data.incidents || [];
      if (!incs.length) {
        incBody.appendChild(el("tr", {}, [el("td", { colspan: "6", class: "muted", text: "No incidents recorded yet." })]));
      } else {
        for (const inc of incs) {
          const link = el("a", { href: `/incident/${inc.incident_id}`, class: "mono", text: inc.incident_id });
          const proofOk = inc.proofs && inc.proofs.length >= 2 && inc.proofs.every(p => p.rejected);
          const sevBar = el("div", { class: "sev-cell" }, [
            el("div", { class: "sev-bar" }, [
              el("div", { class: `sev-fill ${inc.severity}`, style: `width:${Math.min(100, inc.severity_score)}%` }),
            ]),
            el("span", { class: "mono", text: `${inc.severity} ${inc.severity_score}` }),
          ]);
          incBody.appendChild(el("tr", {}, [
            el("td", {}, [link]),
            el("td", { class: "mono", text: inc.secret.path }),
            el("td", {}, [el("span", { class: `badge b-${inc.verdict}`, text: inc.verdict.replace(/_/g, " ") })]),
            el("td", {}, [sevBar]),
            el("td", {}, [el("span", { class: `badge ${proofOk ? "b-ok" : "b-high"}`, text: proofOk ? "401 PROVEN" : (inc.approval_required ? "NEEDS APPROVAL" : "PENDING") })]),
            el("td", {}, [el("span", { class: `badge b-${inc.status}`, text: inc.status })]),
          ]));
        }
      }
    }

    // Secret inventory (fingerprints only)
    const secBody = document.getElementById("secrets-body");
    if (secBody) {
      secBody.innerHTML = "";
      const secs = data.secrets || [];
      if (!secs.length) {
        secBody.appendChild(el("tr", {}, [el("td", { colspan: "5", class: "muted", text: "No fake secrets registered yet." })]));
      } else {
        for (const s of secs) {
          secBody.appendChild(el("tr", {}, [
            el("td", { class: "mono", text: s.path }),
            el("td", { text: `${s.service}` }),
            el("td", {}, [el("span", { class: `badge b-${s.privilege}`, text: s.privilege })]),
            el("td", { class: "mono", text: shortFp(s.fingerprint) }),
            el("td", {}, [el("span", { class: `badge ${s.status === "rotated" ? "b-ok" : "b-info"}`, text: `${s.status} v${s.active_key_version}` })]),
          ]));
        }
      }
    }
  }

  function renderReceipt(r) {
    const root = document.getElementById("receipt-root");
    if (!root) return;
    root.innerHTML = "";

    const head = el("div", { class: "card" }, [
      el("div", { class: "card-head" }, [
        el("h2", { text: `Incident Receipt — ${r.incident_id}` }),
        el("span", { class: `badge b-${r.status}`, text: r.status }),
      ]),
      el("div", { class: "meta-row" }, [
        el("span", { class: `badge b-${r.verdict}`, text: r.verdict.replace(/_/g, " ") }),
        el("span", { class: `badge b-${r.severity}`, text: `${r.severity} (${r.severity_score}/100)` }),
        el("span", { text: `Breach Feed: ${r.breach_match ? "MATCH" : "NO MATCH"}` }),
        el("span", { text: `Host Read: ${r.host_read ? "YES" : "NO"}` }),
        el("span", { text: `Outbound Connect: ${r.host_connect ? "YES" : "NO"}` }),
        el("span", { text: `Rule Match: ${r.rule_matched ? "YES" : "NO"}` }),
        el("span", { text: `ML Only: ${r.ml_only ? "YES (blocked auto-rotate)" : "NO"}` }),
      ]),
      el("div", { class: "meta-row" }, [
        el("span", { class: "mono", text: `rules=[${(r.rules || []).join(", ") || "none"}]` }),
        el("span", { class: "mono", text: `ml_score=${r.ml_score == null ? "n/a" : r.ml_score}` }),
        el("span", { class: "mono", text: `action=${r.recommended_action}` }),
      ]),
    ]);
    root.appendChild(head);

    const proofGrid = el("div", { class: "proof-grid" });
    if (r.proofs && r.proofs.length) {
      for (const p of r.proofs) {
        proofGrid.appendChild(el("div", { class: `proof-card ${p.rejected ? "pass" : "fail"}` }, [
          el("div", { class: "kpi-label", text: p.proof_type.replace(/_/g, " ") }),
          el("div", { class: "proof-code", text: `HTTP ${p.http_status}` }),
          el("div", { class: "muted", text: `${p.rejected ? "REJECTED (PROVEN DEAD)" : "PROOF FAILED"} — ${p.detail}` }),
          el("div", { class: "mono muted", style: "margin-top:4px;", text: `old_fp=${shortFp(p.old_ref_fingerprint)}` }),
        ]));
      }
    } else {
      proofGrid.appendChild(el("div", { class: "muted", text: "No rejection proofs recorded yet." }));
    }

    root.appendChild(el("div", { class: "card" }, [
      el("div", { class: "card-head" }, [
        el("h2", { text: "Rejection Proof Gate" }),
        el("span", { class: `badge ${r.can_close ? "b-ok" : "b-err"}`, text: r.can_close ? "GATE SATISFIED" : "BLOCKED" }),
      ]),
      proofGrid,
      el("div", {
        class: "notice " + (r.can_close ? "ok" : "err"),
        text: r.can_close
          ? "Closure gate satisfied: both the old secret and the old session token were rejected after rotation."
          : "Cannot close incident yet: " + (r.closure_block_reasons || []).join("; "),
      }),
    ]));

    root.appendChild(el("div", { class: "grid-2" }, [
      el("div", { class: "card" }, [
        el("div", { class: "card-head" }, [el("h2", { text: "Secret Reached (Fingerprints Only)" })]),
        el("div", { class: "table-wrap" }, [
          el("table", {}, [
            el("tbody", {}, [
              el("tr", {}, [el("th", { text: "Path" }), el("td", { class: "mono", text: r.secret.path })]),
              el("tr", {}, [el("th", { text: "Owner / Service" }), el("td", { text: `${r.secret.owner} / ${r.secret.service}` })]),
              el("tr", {}, [el("th", { text: "Privilege" }), el("td", {}, [el("span", { class: `badge b-${r.secret.privilege}`, text: r.secret.privilege })])]),
              el("tr", {}, [el("th", { text: "Rotation" }), el("td", { class: "mono", text: r.secret.rotation_method })]),
              el("tr", {}, [el("th", { text: "Exposed SHA-256" }), el("td", { class: "mono", text: r.secret.original_fingerprint })]),
              el("tr", {}, [el("th", { text: "Current SHA-256" }), el("td", { class: "mono", text: `${r.secret.fingerprint} (v${r.secret.active_key_version})` })]),
            ]),
          ]),
        ]),
      ]),
      el("div", { class: "card" }, [
        el("div", { class: "card-head" }, [el("h2", { text: "Attributed Process Tree" })]),
        el("div", { class: "tree" }, [
          r.process_tree ? renderTreeNode(r.process_tree, true) : el("div", { class: "muted", text: "No host process tree linked." }),
        ]),
      ]),
    ]));

    const actRows = (r.actions || []).map(a =>
      el("tr", {}, [
        el("td", { class: "mono", text: fmtClock(a.created_at) }),
        el("td", { class: "mono", text: a.action_type }),
        el("td", {}, [el("span", { class: `badge ${a.status === "done" ? "b-ok" : "b-high"}`, text: a.status })]),
        el("td", { class: "mono", text: JSON.stringify(a.detail) }),
      ])
    );
    root.appendChild(el("div", { class: "card" }, [
      el("div", { class: "card-head" }, [el("h2", { text: "Containment Action Log" })]),
      el("div", { class: "table-wrap" }, [
        el("table", {}, [
          el("thead", {}, [el("tr", {}, [el("th", { text: "Time" }), el("th", { text: "Action" }), el("th", { text: "Status" }), el("th", { text: "Details (No Secret Values)" })])]),
          el("tbody", {}, actRows.length ? actRows : [el("tr", {}, [el("td", { colspan: "4", class: "muted", text: "No actions yet." })])]),
        ]),
      ]),
    ]));
  }

  async function pollState() {
    try {
      const resp = await fetch("/api/state", { cache: "no-store" });
      if (resp.status === 401) { window.location.href = "/login"; return; }
      if (!resp.ok) return;
      renderDashboard(await resp.json());
    } catch (_) {
      setNotice("Polling temporarily unavailable...", "err");
    }
  }

  async function pollReceipt() {
    try {
      const resp = await fetch(`/api/incident/${incidentId}`, { cache: "no-store" });
      if (resp.status === 401) { window.location.href = "/login"; return; }
      if (!resp.ok) { setNotice("Incident not found.", "err"); return; }
      renderReceipt(await resp.json());
    } catch (_) {
      setNotice("Unable to load incident receipt.", "err");
    }
  }

  const launchBtn = document.getElementById("launch-btn");
  if (launchBtn) {
    launchBtn.addEventListener("click", async () => {
      launchBtn.disabled = true;
      setNotice("Spinning up disposable offline container & launching multi-process attack...", "info");
      try {
        const resp = await fetch("/api/run", {
          method: "POST",
          headers: { "X-CSRF-Token": csrf },
        });
        const body = await resp.json().catch(() => ({}));
        if (resp.status === 429) {
          const retry = Number(body.retry_after || 8);
          cooldownUntil = Date.now() + retry * 1000;
          setNotice(`Rate limited. Retry in ${retry}s.`, "err");
        } else if (resp.status === 409) {
          setNotice("A demo run is already in progress.", "err");
        } else if (!resp.ok) {
          setNotice(body.error || "Failed to launch run.", "err");
        } else {
          cooldownUntil = Date.now() + 8000;
          setNotice(`Run ${body.run_id} live — streaming real eBPF telemetry via polling.`, "ok");
        }
      } catch (_) {
        setNotice("Network error launching run.", "err");
      }
      pollState();
    });
  }

  updateLiveClock();
  setInterval(updateLiveClock, 1000);
  if (pageMode === "receipt" && incidentId) {
    pollReceipt();
    setInterval(pollReceipt, 1500);
  } else if (pageMode === "dashboard") {
    pollState();
    setInterval(pollState, 750);
  }
})();
"""


def _render_login_html(error_msg: str = "") -> bytes:
    err_html = f'<div class="notice err">{error_msg}</div>' if error_msg else ""
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AfterKill v2 — Access</title>
<link rel="stylesheet" href="/static/styles.css">
</head>
<body>
<main class="login-box">
  <div class="card">
    <div class="brand" style="margin-bottom:14px;">
      <div class="logo">AK</div>
      <div>
        <div class="brand-title"><h1>AfterKill</h1><span class="ver">v2</span><span class="demo-pill">DEMO SANDBOX</span></div>
        <div class="tag">Killing the process doesn’t un-steal the key.</div>
      </div>
    </div>
    <p class="muted" style="margin-top:0;">Enter the session access code to unlock the isolated sandbox console.</p>
    <form method="POST" action="/login">
      <label for="code" class="kpi-label">Access Code</label>
      <input id="code" name="code" type="password" autocomplete="current-password" required autofocus>
      <button type="submit" class="btn" style="width:100%">Unlock Console</button>
    </form>
    {err_html}
  </div>
  <div class="foot-note">Offline-first · Zero external CDNs · Fake secrets only</div>
</main>
</body>
</html>
""".encode("utf-8")


def _render_dashboard_html(csrf: str) -> bytes:
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AfterKill v2 — Live Demo Console</title>
<link rel="stylesheet" href="/static/styles.css">
</head>
<body data-page="dashboard" data-csrf="{csrf}">
<header>
  <div class="brand">
    <div class="logo">AK</div>
    <div>
      <div class="brand-title">
        <h1>AfterKill</h1>
        <span class="ver">v2</span>
        <span class="demo-pill">DEMO SANDBOX</span>
      </div>
      <div class="tag">Killing the process doesn’t un-steal the key.</div>
    </div>
  </div>
  <div class="hdr-right">
    <div class="telemetry-meta">
      <span id="sensor-dot" class="dot"></span>
      <span id="sensor-text">CONNECTING</span>
      <span>|</span>
      <span>POLL 750ms</span>
      <span>|</span>
      <span id="live-clock">--:--:--</span>
    </div>
    <form method="POST" action="/logout" style="margin:0">
      <input type="hidden" name="csrf" value="{csrf}">
      <button type="submit" class="btn-ghost">Lock</button>
    </form>
  </div>
</header>
<main>
  <div class="card">
    <div class="hero">
      <div class="hero-copy">
        <h2>Dark-Web Leak &amp; Exposed-Credential Early Warning Console</h2>
        <div class="hero-desc">Correlates breach-feed fingerprints with real eBPF host telemetry inside a fresh, offline Podman container holding fake <code>.env</code> and fake SSH key secrets. Real cgroup-scoped SIGKILL, cross-source deduplication, and real HTTP 401 rotation proofs — isolated entirely inside the demo sandbox.</div>
      </div>
      <button id="launch-btn" class="btn" type="button">Launch Attack Demo</button>
    </div>
    <div id="notice" class="notice" hidden></div>
    <div id="run-meta" class="meta-row"></div>
  </div>

  <div class="kpi-grid">
    <div class="kpi"><div class="kpi-label">Demo Runs</div><div id="kpi-runs" class="kpi-val">0</div><div id="kpi-runs-note" class="kpi-note">0 completed</div></div>
    <div class="kpi"><div class="kpi-label">Events Traced</div><div id="kpi-events" class="kpi-val accent">0</div><div id="kpi-events-note" class="kpi-note">0 total traced</div></div>
    <div class="kpi"><div class="kpi-label">Killed PIDs</div><div id="kpi-killed" class="kpi-val warn">0</div><div id="kpi-killed-note" class="kpi-note">cgroup-scoped SIGKILL</div></div>
    <div class="kpi"><div class="kpi-label">Secrets Rotated</div><div id="kpi-rotated" class="kpi-val accent">0</div><div id="kpi-rotated-note" class="kpi-note">0 tracked keys</div></div>
    <div class="kpi"><div class="kpi-label">Rejection Proofs</div><div id="kpi-proofs" class="kpi-val accent">0/0</div><div id="kpi-proofs-note" class="kpi-note">HTTP 401 verified</div></div>
    <div class="kpi"><div class="kpi-label">Sink Receipts</div><div id="kpi-sink" class="kpi-val">0</div><div id="kpi-sink-note" class="kpi-note">SHA-256 only (no body)</div></div>
  </div>

  <div class="card">
    <div class="card-head">
      <h2>Live Containment Pipeline</h2>
      <span class="card-sub">detected → killed → traced → rotated → verified → closed</span>
    </div>
    <div id="stages" class="stages"></div>
  </div>

  <div class="grid-main">
    <div class="card">
      <div class="card-head">
        <h2>Live Kernel Event Feed</h2>
        <span class="card-sub">eBPF fork / exec / open / connect</span>
      </div>
      <div id="event-feed" class="feed-scroll"></div>
    </div>
    <div class="card">
      <div class="card-head">
        <h2>Attributed Process Tree</h2>
        <span class="card-sub">multi-process correlation (&gt;2s)</span>
      </div>
      <div id="tree-box" class="tree"></div>
    </div>
  </div>

  <div class="card">
    <div class="card-head">
      <h2>Incidents &amp; Verification Receipts</h2>
      <span class="card-sub">click any incident ID for full proof receipt</span>
    </div>
    <div class="table-wrap">
      <table>
        <thead><tr><th>Incident</th><th>Secret Path</th><th>Verdict</th><th>Severity</th><th>Proof Gate</th><th>Status</th></tr></thead>
        <tbody id="incidents-body"></tbody>
      </table>
    </div>
  </div>

  <div class="grid-2">
    <div class="card">
      <div class="card-head">
        <h2>Secret Inventory (Fingerprints Only)</h2>
        <span class="card-sub">zero plaintext stored</span>
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Path</th><th>Service</th><th>Privilege</th><th>SHA-256</th><th>Status</th></tr></thead>
          <tbody id="secrets-body"></tbody>
        </table>
      </div>
    </div>
    <div class="card">
      <div class="card-head">
        <h2>Containment Audit &amp; Recent Runs</h2>
        <span class="card-sub">latest run transitions</span>
      </div>
      <ul id="audit-list" class="audit-list"></ul>
      <div class="table-wrap" style="margin-top:12px;">
        <table>
          <thead><tr><th>Run ID</th><th>Status</th><th>Events</th><th>Duration</th><th>Started</th></tr></thead>
          <tbody id="runs-body"></tbody>
        </table>
      </div>
    </div>
  </div>

  <div class="foot-note">AfterKill v2 · Sandbox Mode · Zero external APIs / CDNs · Polling UI · Unprivileged web tier</div>
</main>
<script src="/static/app.js"></script>
</body>
</html>
""".encode("utf-8")


def _render_receipt_html(csrf: str, incident_id: str) -> bytes:
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AfterKill v2 — Receipt {incident_id}</title>
<link rel="stylesheet" href="/static/styles.css">
</head>
<body data-page="receipt" data-csrf="{csrf}" data-incident-id="{incident_id}">
<header>
  <div class="brand">
    <div class="logo">AK</div>
    <div>
      <div class="brand-title"><h1>AfterKill</h1><span class="ver">v2</span><span class="demo-pill">DEMO SANDBOX</span></div>
      <div class="tag">Incident Receipt &amp; Proof Gate</div>
    </div>
  </div>
  <a class="btn-ghost" href="/">Back to Console</a>
</header>
<main>
  <div id="notice" class="notice" hidden></div>
  <div id="receipt-root"></div>
</main>
<script src="/static/app.js"></script>
</body>
</html>
""".encode("utf-8")


class AfterKillWebApp:
    """Self-contained unprivileged HTTP dashboard app."""

    def __init__(
        self,
        db_path: Path,
        sock_path: Path,
        access_code: str,
        run_cooldown_seconds: float = 8.0,
        run_max_per_window: int = 12,
        run_window_seconds: float = 600.0,
        readonly_db: bool = True,
    ) -> None:
        self.db_path = Path(db_path)
        self.readonly_db = readonly_db
        self.ipc = SensorIPCClient(sock_path)
        self.sessions = SessionStore(access_code=access_code)
        self.run_limiter = SlidingRateLimiter(
            max_hits=run_max_per_window,
            window_seconds=run_window_seconds,
            cooldown_seconds=run_cooldown_seconds,
        )
        self.login_limiter = SlidingRateLimiter(
            max_hits=10,
            window_seconds=300.0,
            cooldown_seconds=0.0,
        )

    def _open_db(self) -> Optional[AfterKillDB]:
        if not self.db_path.exists():
            return None
        return AfterKillDB(self.db_path, readonly=self.readonly_db)

    def build_state_payload(self) -> dict[str, Any]:
        sensor = self.ipc.get_status()
        db = self._open_db()
        if db is None:
            return {
                "sensor": sensor,
                "latest_run": None,
                "recent_runs": [],
                "latest_trees": [],
                "latest_events": [],
                "latest_audit": [],
                "incidents": [],
                "secrets": [],
                "metrics": {},
            }

        tracer = ProcessTreeTracer(db)
        inv = SecretInventory(db)
        receipts = ReceiptBuilder(db, tracer, inv)
        runs = db.list_runs(limit=12)
        latest_run = runs[0] if runs else None
        latest_run_id = latest_run["run_id"] if latest_run else None
        latest_trees = tracer.get_trees(latest_run_id) if latest_run_id else []
        secrets_list = inv.list_secrets()

        latest_events: list[dict[str, Any]] = []
        latest_audit: list[dict[str, Any]] = []
        if latest_run_id:
            latest_events = db.query_all(
                """
                SELECT event_type, pid, ppid, comm, path, ret, dest_ip, dest_port, timestamp_ns
                FROM events
                WHERE run_id = ?
                ORDER BY timestamp_ns ASC, id ASC
                LIMIT 60
                """,
                (latest_run_id,),
            )
            latest_audit = db.query_all(
                """
                SELECT event, created_at
                FROM audit_log
                WHERE run_id = ?
                ORDER BY id DESC
                LIMIT 12
                """,
                (latest_run_id,),
            )

        total_runs_row = db.query_one("SELECT COUNT(*) AS c FROM runs") or {"c": 0}
        completed_runs_row = db.query_one("SELECT COUNT(*) AS c FROM runs WHERE status = 'completed'") or {"c": 0}
        total_events_row = db.query_one("SELECT COUNT(*) AS c FROM events") or {"c": 0}
        latest_events_row = (
            db.query_one("SELECT COUNT(*) AS c FROM events WHERE run_id = ?", (latest_run_id,))
            if latest_run_id
            else {"c": 0}
        ) or {"c": 0}
        proofs_total_row = db.query_one("SELECT COUNT(*) AS c FROM verification_proofs") or {"c": 0}
        proofs_passed_row = db.query_one("SELECT COUNT(*) AS c FROM verification_proofs WHERE rejected = 1") or {"c": 0}
        sink_row = db.query_one("SELECT COUNT(*) AS c FROM sink_receipts") or {"c": 0}

        killed_total = 0
        for r in db.query_all("SELECT summary_json FROM runs"):
            try:
                killed_total += len(json.loads(r["summary_json"]).get("killed_pids", []))
            except (TypeError, ValueError):
                continue

        rotated_secrets = sum(1 for s in secrets_list if s["status"] == "rotated")

        return {
            "sensor": sensor,
            "latest_run": latest_run,
            "recent_runs": runs,
            "latest_trees": latest_trees,
            "latest_events": latest_events,
            "latest_audit": latest_audit,
            "incidents": receipts.list_incidents(limit=25),
            "secrets": secrets_list,
            "metrics": {
                "total_runs": total_runs_row["c"],
                "completed_runs": completed_runs_row["c"],
                "total_events": total_events_row["c"],
                "latest_event_count": latest_events_row["c"],
                "killed_total": killed_total,
                "secret_count": len(secrets_list),
                "rotated_secrets": rotated_secrets,
                "proofs_total": proofs_total_row["c"],
                "proofs_passed": proofs_passed_row["c"],
                "sink_receipts": sink_row["c"],
            },
        }

    def build_receipt_payload(self, incident_id: str) -> Optional[dict[str, Any]]:
        db = self._open_db()
        if db is None:
            return None
        tracer = ProcessTreeTracer(db)
        inv = SecretInventory(db)
        receipts = ReceiptBuilder(db, tracer, inv)
        try:
            return receipts.build_receipt(incident_id)
        except KeyError:
            return None


def make_handler(app: AfterKillWebApp):
    class DashboardHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _client_ip(self) -> str:
            remote = self.client_address[0]
            if remote in ("127.0.0.1", "::1"):
                cf_ip = self.headers.get("CF-Connecting-IP", "").strip()
                if cf_ip:
                    return cf_ip[:64]
            return remote

        def _is_https(self) -> bool:
            return self.headers.get("X-Forwarded-Proto", "").lower() == "https"

        def _set_security_headers(self) -> None:
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
            )
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")

        def _send(
            self,
            code: int,
            body: bytes,
            content_type: str,
            extra_headers: Optional[list[tuple[str, str]]] = None,
        ) -> None:
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self._set_security_headers()
            if extra_headers:
                for k, v in extra_headers:
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _send_json(
            self,
            code: int,
            payload: dict[str, Any],
            extra_headers: Optional[list[tuple[str, str]]] = None,
        ) -> None:
            self._send(code, json.dumps(payload).encode("utf-8"), "application/json; charset=utf-8", extra_headers)

        def _get_session(self) -> tuple[str, Optional[dict[str, Any]]]:
            cookie_hdr = self.headers.get("Cookie", "")
            if not cookie_hdr:
                return "", None
            c = SimpleCookie()
            try:
                c.load(cookie_hdr)
            except Exception:  # noqa: BLE001
                return "", None
            m = c.get("ak_session")
            if not m:
                return "", None
            sid = m.value
            return sid, app.sessions.get(sid)

        def _redirect(self, location: str, extra_headers: Optional[list[tuple[str, str]]] = None) -> None:
            hdrs = [("Location", location)]
            if extra_headers:
                hdrs.extend(extra_headers)
            self._send(303, b"", "text/plain; charset=utf-8", hdrs)

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path

            if path == "/health":
                self._send_json(200, {"status": "ok"})
                return
            if path == "/static/styles.css":
                self._send(200, _STYLES_CSS.encode("utf-8"), "text/css; charset=utf-8")
                return
            if path == "/static/app.js":
                self._send(200, _APP_JS.encode("utf-8"), "application/javascript; charset=utf-8")
                return
            if path == "/login":
                self._send(200, _render_login_html(), "text/html; charset=utf-8")
                return

            _, sess = self._get_session()
            if sess is None:
                if path.startswith("/api/"):
                    self._send_json(401, {"error": "authentication_required"})
                else:
                    self._redirect("/login")
                return

            if path == "/":
                self._send(200, _render_dashboard_html(sess["csrf"]), "text/html; charset=utf-8")
                return

            m_page = _INC_PATH_RE.match(path)
            if m_page:
                self._send(200, _render_receipt_html(sess["csrf"], m_page.group(1)), "text/html; charset=utf-8")
                return

            if path == "/api/state":
                self._send_json(200, app.build_state_payload())
                return

            m_api = _INC_API_RE.match(path)
            if m_api:
                rcpt = app.build_receipt_payload(m_api.group(1))
                if rcpt is None:
                    self._send_json(404, {"error": "incident_not_found"})
                else:
                    self._send_json(200, rcpt)
                return

            self._send_json(404, {"error": "not_found"})

        def do_POST(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path

            if path == "/login":
                ip = self._client_ip()
                ok, retry = app.login_limiter.allow(ip)
                if not ok:
                    self._send(
                        429,
                        _render_login_html(f"Too many attempts. Retry in {retry}s."),
                        "text/html; charset=utf-8",
                        [("Retry-After", str(retry))],
                    )
                    return
                length = int(self.headers.get("Content-Length", "0"))
                if length <= 0 or length > 2048:
                    self._send(400, _render_login_html("Invalid request."), "text/html; charset=utf-8")
                    return
                raw = self.rfile.read(length).decode("utf-8", errors="replace")
                form = parse_qs(raw)
                code = form.get("code", [""])[0]
                if not app.sessions.verify_code(code):
                    self._send(401, _render_login_html("Invalid access code."), "text/html; charset=utf-8")
                    return
                sid, _ = app.sessions.create()
                cookie = f"ak_session={sid}; HttpOnly; SameSite=Strict; Path=/"
                if self._is_https():
                    cookie += "; Secure"
                self._redirect("/", [("Set-Cookie", cookie)])
                return

            sid, sess = self._get_session()
            if sess is None:
                self._send_json(401, {"error": "authentication_required"})
                return

            if path == "/logout":
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(min(length, 2048)).decode("utf-8", errors="replace") if length > 0 else ""
                form = parse_qs(raw)
                tok = form.get("csrf", [""])[0]
                if not hmac.compare_digest(tok, sess["csrf"]):
                    self._send_json(403, {"error": "invalid_csrf"})
                    return
                app.sessions.delete(sid)
                self._redirect("/login", [("Set-Cookie", "ak_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0")])
                return

            if path == "/api/run":
                tok = self.headers.get("X-CSRF-Token", "")
                if not hmac.compare_digest(tok, sess["csrf"]):
                    self._send_json(403, {"error": "invalid_csrf"})
                    return
                ip = self._client_ip()
                ok, retry = app.run_limiter.allow(ip)
                if not ok:
                    self._send_json(429, {"error": "rate_limited", "retry_after": retry}, [("Retry-After", str(retry))])
                    return
                res = app.ipc.start_demo_run()
                if res.get("ok"):
                    self._send_json(202, res["data"])
                else:
                    err = res.get("data", {}).get("error", "launch_failed")
                    code = 409 if err == "run_in_progress" else 503
                    self._send_json(code, res.get("data", {"error": err}))
                return

            self._send_json(404, {"error": "not_found"})

    return DashboardHandler


def main() -> int:
    import config

    code = os.environ.get("AFTERKILL_ACCESS_CODE", "")
    code_file = os.environ.get("AFTERKILL_ACCESS_CODE_FILE", "")
    if not code and code_file:
        code = Path(code_file).read_text(encoding="utf-8").strip()
    if not code:
        raise SystemExit("ERROR: Set AFTERKILL_ACCESS_CODE or AFTERKILL_ACCESS_CODE_FILE before starting web dashboard.")

    app = AfterKillWebApp(
        db_path=config.AFTERKILL_DB_PATH,
        sock_path=config.AFTERKILL_CONTROL_SOCK,
        access_code=code,
    )
    server = ThreadingHTTPServer((config.DASHBOARD_HOST, config.DASHBOARD_PORT), make_handler(app))
    server.daemon_threads = True
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
