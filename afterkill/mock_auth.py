"""
afterkill/mock_auth.py — Phase 5: Local offline mock auth service.

Bound strictly to loopback (127.0.0.1) with zero external network calls.
Stores ONLY SHA-256 hashes of active/retired secrets and session tokens —
never plaintext values — and never logs request bodies or Authorization headers.
"""

from __future__ import annotations

import hmac
import json
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Optional
from urllib.parse import parse_qs, urlparse

from afterkill.inventory import sha256_text


class MockAuthState:
    """In-memory hashed credential and session registry."""

    def __init__(self, admin_token: str) -> None:
        if not admin_token or len(admin_token) < 16:
            raise ValueError("admin_token must be at least 16 characters")
        self._admin_token_hash = sha256_text(admin_token)
        self._lock = threading.RLock()
        # service -> {"hash": sha256, "version": int, "kind": str, "retired": list[str], "rotated_at": float|None}
        self._services: dict[str, dict[str, Any]] = {}
        # session_hash -> {"service": str, "created_at": float, "revoked": bool}
        self._sessions: dict[str, dict[str, Any]] = {}

    def verify_admin(self, token: str) -> bool:
        if not token:
            return False
        return hmac.compare_digest(sha256_text(token), self._admin_token_hash)

    def register_service(self, service: str, secret_fingerprint: str, kind: str = "api_key") -> dict[str, Any]:
        fp = secret_fingerprint.strip().lower()
        if len(fp) != 64 or any(c not in "0123456789abcdef" for c in fp):
            raise ValueError("secret_fingerprint must be a 64-char SHA-256 hex digest")
        with self._lock:
            existing = self._services.get(service)
            version = (existing["version"] + 1) if existing else 1
            retired = list(existing["retired"]) if existing else []
            if existing:
                retired.append(existing["hash"])
            self._services[service] = {
                "hash": fp,
                "version": version,
                "kind": kind,
                "retired": retired,
                "rotated_at": None,
            }
            return {"service": service, "fingerprint": fp, "key_version": version, "kind": kind}

    def issue_session(self, service: str, presented_secret: str) -> Optional[dict[str, Any]]:
        if not service or not presented_secret:
            return None
        cand_hash = sha256_text(presented_secret)
        with self._lock:
            svc = self._services.get(service)
            if not svc or not hmac.compare_digest(cand_hash, svc["hash"]):
                return None
            raw_token = f"aksess_{secrets.token_urlsafe(24)}"
            sess_hash = sha256_text(raw_token)
            self._sessions[sess_hash] = {
                "service": service,
                "created_at": time.time(),
                "revoked": False,
            }
            return {
                "session_token": raw_token,
                "session_fingerprint": sess_hash,
                "service": service,
                "key_version": svc["version"],
            }

    def verify_session(self, raw_token: str, service: Optional[str] = None) -> tuple[bool, str]:
        if not raw_token:
            return False, "missing_token"
        sess_hash = sha256_text(raw_token)
        with self._lock:
            sess = self._sessions.get(sess_hash)
            if not sess:
                return False, "unknown_session"
            if sess["revoked"]:
                return False, "session_revoked"
            if service and sess["service"] != service:
                return False, "service_mismatch"
            return True, "active"

    def verify_secret(self, service: str, presented_secret: str) -> tuple[bool, str]:
        if not service or not presented_secret:
            return False, "missing_credentials"
        cand_hash = sha256_text(presented_secret)
        with self._lock:
            svc = self._services.get(service)
            if not svc:
                return False, "unknown_service"
            if hmac.compare_digest(cand_hash, svc["hash"]):
                return True, "active"
            if any(hmac.compare_digest(cand_hash, old_fp) for old_fp in svc["retired"]):
                return False, "secret_rotated"
            return False, "invalid_secret"

    def rotate_service(self, service: str, new_secret_fingerprint: Optional[str] = None) -> dict[str, Any]:
        with self._lock:
            svc = self._services.get(service)
            if not svc:
                raise KeyError(f"Unknown service: {service}")
            old_fp = svc["hash"]
            if new_secret_fingerprint:
                new_fp = new_secret_fingerprint.strip().lower()
                if len(new_fp) != 64 or any(c not in "0123456789abcdef" for c in new_fp):
                    raise ValueError("new_secret_fingerprint must be a 64-char SHA-256 hex digest")
            else:
                # Generate fresh fake secret strictly inside memory, hash it, drop plaintext.
                ephemeral = f"ak_fake_rot_{secrets.token_urlsafe(24)}"
                new_fp = sha256_text(ephemeral)
                del ephemeral

            svc["retired"].append(old_fp)
            svc["hash"] = new_fp
            svc["version"] += 1
            svc["rotated_at"] = time.time()

            revoked = 0
            for sess in self._sessions.values():
                if sess["service"] == service and not sess["revoked"]:
                    sess["revoked"] = True
                    revoked += 1

            return {
                "service": service,
                "old_fingerprint": old_fp,
                "new_fingerprint": new_fp,
                "key_version": svc["version"],
                "sessions_revoked": revoked,
            }

    def revoke_sessions(self, service: str) -> dict[str, Any]:
        with self._lock:
            if service not in self._services:
                raise KeyError(f"Unknown service: {service}")
            revoked = 0
            for sess in self._sessions.values():
                if sess["service"] == service and not sess["revoked"]:
                    sess["revoked"] = True
                    revoked += 1
            return {"service": service, "sessions_revoked": revoked}

    def health(self) -> dict[str, Any]:
        with self._lock:
            active_sessions = sum(1 for s in self._sessions.values() if not s["revoked"])
            return {
                "status": "ok",
                "services_count": len(self._services),
                "active_sessions": active_sessions,
            }


def _make_handler(state: MockAuthState):
    class MockAuthHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            # Intentionally silent so secrets/tokens are never written to logs.
            return

        def _send_json(self, code: int, payload: dict[str, Any]) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > 65536:
                return {}
            raw = self.rfile.read(length)
            return json.loads(raw.decode("utf-8"))

        def _require_admin(self) -> bool:
            tok = self.headers.get("X-Admin-Token", "")
            if not state.verify_admin(tok):
                self._send_json(401, {"error": "unauthorized"})
                return False
            return True

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            if parsed.path == "/health":
                self._send_json(200, state.health())
                return
            if parsed.path == "/auth/verify":
                auth = self.headers.get("Authorization", "")
                token = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
                qs = parse_qs(parsed.query)
                service = qs.get("service", [None])[0]
                ok, reason = state.verify_session(token, service=service)
                self._send_json(200 if ok else 401, {"valid": ok, "reason": reason})
                return
            self._send_json(404, {"error": "not_found"})

        def do_POST(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            try:
                body = self._read_json()
            except (ValueError, UnicodeDecodeError):
                self._send_json(400, {"error": "invalid_json"})
                return

            if parsed.path == "/auth/token":
                res = state.issue_session(str(body.get("service", "")), str(body.get("secret", "")))
                if res is None:
                    self._send_json(401, {"error": "invalid_credentials"})
                    return
                self._send_json(200, res)
                return

            if parsed.path == "/api/secret-check":
                ok, reason = state.verify_secret(str(body.get("service", "")), str(body.get("secret", "")))
                self._send_json(200 if ok else 401, {"valid": ok, "reason": reason})
                return

            if parsed.path == "/admin/register":
                if not self._require_admin():
                    return
                try:
                    res = state.register_service(
                        service=str(body.get("service", "")).strip(),
                        secret_fingerprint=str(body.get("secret_fingerprint", "")),
                        kind=str(body.get("kind", "api_key")),
                    )
                except ValueError as exc:
                    self._send_json(400, {"error": str(exc)})
                    return
                self._send_json(200, res)
                return

            if parsed.path == "/admin/rotate":
                if not self._require_admin():
                    return
                try:
                    res = state.rotate_service(
                        service=str(body.get("service", "")).strip(),
                        new_secret_fingerprint=body.get("new_secret_fingerprint"),
                    )
                except KeyError:
                    self._send_json(404, {"error": "unknown_service"})
                    return
                except ValueError as exc:
                    self._send_json(400, {"error": str(exc)})
                    return
                self._send_json(200, res)
                return

            if parsed.path == "/admin/revoke-sessions":
                if not self._require_admin():
                    return
                try:
                    res = state.revoke_sessions(str(body.get("service", "")).strip())
                except KeyError:
                    self._send_json(404, {"error": "unknown_service"})
                    return
                self._send_json(200, res)
                return

            self._send_json(404, {"error": "not_found"})

    return MockAuthHandler


class MockAuthServer:
    """Managed threaded loopback mock auth HTTP server."""

    def __init__(self, admin_token: str, host: str = "127.0.0.1", port: int = 0) -> None:
        if host not in ("127.0.0.1", "localhost", "::1"):
            raise ValueError("MockAuthServer must bind strictly to loopback")
        self.state = MockAuthState(admin_token=admin_token)
        self.server = ThreadingHTTPServer((host, port), _make_handler(self.state))
        self.server.daemon_threads = True
        self.host = self.server.server_address[0]
        self.port = self.server.server_address[1]
        self._thread: Optional[threading.Thread] = None

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def start(self) -> None:
        self._thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
