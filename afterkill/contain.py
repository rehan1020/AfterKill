"""
afterkill/contain.py — Phase 5: Containment & automated rejection proof runner.

Calls the local mock auth service to rotate compromised secrets and invalidate
active sessions, updates inventory fingerprints, and proves that BOTH the old
secret and the old session token are rejected (HTTP 401/403).

Plaintext secrets used for ephemeral proof checks live strictly in volatile
function arguments and are NEVER written to SQLite, files, or logs.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any, Optional

from afterkill.db import AfterKillDB, dumps_json, now_ts
from afterkill.inventory import SecretInventory, sha256_text


def _http_json(
    method: str,
    url: str,
    payload: Optional[dict[str, Any]] = None,
    headers: Optional[dict[str, str]] = None,
    timeout: float = 5.0,
) -> tuple[int, dict[str, Any]]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req_headers = {"Accept": "application/json"}
    if data is not None:
        req_headers["Content-Type"] = "application/json"
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw) if raw else {}
        except ValueError:
            parsed = {"error": raw[:128]}
        return exc.code, parsed


class MockAuthClient:
    """Thin loopback HTTP client for MockAuthServer."""

    def __init__(self, base_url: str, admin_token: str) -> None:
        self.base_url = base_url.rstrip("/")
        self._admin_headers = {"X-Admin-Token": admin_token}

    def register_service(self, service: str, secret_fingerprint: str, kind: str = "api_key") -> dict[str, Any]:
        code, body = _http_json(
            "POST",
            f"{self.base_url}/admin/register",
            {"service": service, "secret_fingerprint": secret_fingerprint, "kind": kind},
            headers=self._admin_headers,
        )
        if code != 200:
            raise RuntimeError(f"mock_auth register failed ({code}): {body}")
        return body

    def issue_session(self, service: str, secret_value: str) -> dict[str, Any]:
        code, body = _http_json(
            "POST",
            f"{self.base_url}/auth/token",
            {"service": service, "secret": secret_value},
        )
        if code != 200:
            raise RuntimeError(f"mock_auth token issuance failed ({code}): {body}")
        return body

    def check_secret(self, service: str, secret_value: str) -> tuple[int, dict[str, Any]]:
        return _http_json(
            "POST",
            f"{self.base_url}/api/secret-check",
            {"service": service, "secret": secret_value},
        )

    def verify_session(self, session_token: str, service: Optional[str] = None) -> tuple[int, dict[str, Any]]:
        url = f"{self.base_url}/auth/verify"
        if service:
            url += f"?service={service}"
        return _http_json(
            "GET",
            url,
            headers={"Authorization": f"Bearer {session_token}"},
        )

    def rotate_service(self, service: str) -> dict[str, Any]:
        code, body = _http_json(
            "POST",
            f"{self.base_url}/admin/rotate",
            {"service": service},
            headers=self._admin_headers,
        )
        if code != 200:
            raise RuntimeError(f"mock_auth rotate failed ({code}): {body}")
        return body


class ContainmentEngine:
    """Executes policy-gated rotation, session revocation, and rejection proofs."""

    def __init__(self, db: AfterKillDB, inventory: SecretInventory, auth_client: MockAuthClient) -> None:
        self.db = db
        self.inventory = inventory
        self.auth_client = auth_client

    def contain_incident(
        self,
        incident_id: str,
        old_secret_value: Optional[str] = None,
        old_session_token: Optional[str] = None,
        human_approved: bool = False,
    ) -> dict[str, Any]:
        inc = self.db.query_one("SELECT * FROM incidents WHERE incident_id = ?", (incident_id,))
        if not inc:
            raise KeyError(f"Incident not found: {incident_id}")

        # Hard invariant: ML-only never triggers auto-rotation.
        if inc["ml_only"] == 1 and not human_approved:
            self._record_action(
                incident_id,
                "rotation_blocked_ml_only",
                "skipped",
                {"reason": "ML anomaly score alone must never trigger rotation"},
            )
            return {"incident_id": incident_id, "rotated": False, "reason": "ml_only_requires_human_approval"}

        if inc["approval_required"] == 1 and not human_approved:
            self._record_action(
                incident_id,
                "awaiting_human_approval",
                "pending",
                {"verdict": inc["verdict"]},
            )
            return {"incident_id": incident_id, "rotated": False, "reason": "human_approval_required"}

        sec = self.inventory.get_by_id(inc["secret_id"]) if inc["secret_id"] else None
        if not sec:
            raise RuntimeError(f"Incident {incident_id} has no linked inventory secret")

        service = sec["service"]
        rot = self.auth_client.rotate_service(service)

        self.inventory.update_rotated_fingerprint(
            secret_id=sec["id"],
            new_fingerprint=rot["new_fingerprint"],
            new_version=rot["key_version"],
        )

        self._record_action(
            incident_id,
            "rotate_secret",
            "done",
            {
                "service": service,
                "secret_path": sec["path"],
                "old_fingerprint": rot["old_fingerprint"],
                "new_fingerprint": rot["new_fingerprint"],
                "key_version": rot["key_version"],
            },
        )
        self._record_action(
            incident_id,
            "revoke_sessions",
            "done",
            {
                "service": service,
                "sessions_revoked": rot["sessions_revoked"],
            },
        )

        new_status = "INVESTIGATE" if inc["verdict"] == "UNKNOWN_ORIGIN" else "CONTAINED"
        self.db.execute(
            "UPDATE incidents SET status = ?, approval_required = 0, updated_at = ? WHERE incident_id = ?",
            (new_status, now_ts(), incident_id),
        )
        self.db.log_audit(
            event="secret_rotated_and_sessions_revoked",
            run_id=inc["run_id"],
            incident_id=incident_id,
            detail={
                "service": service,
                "old_fingerprint": rot["old_fingerprint"],
                "new_fingerprint": rot["new_fingerprint"],
                "sessions_revoked": rot["sessions_revoked"],
            },
        )

        proofs: list[dict[str, Any]] = []
        if old_secret_value is not None and old_session_token is not None:
            proofs = self.prove_rejection(
                incident_id=incident_id,
                service=service,
                old_secret_value=old_secret_value,
                old_session_token=old_session_token,
            )

        return {
            "incident_id": incident_id,
            "rotated": True,
            "service": service,
            "old_fingerprint": rot["old_fingerprint"],
            "new_fingerprint": rot["new_fingerprint"],
            "key_version": rot["key_version"],
            "sessions_revoked": rot["sessions_revoked"],
            "proofs": proofs,
        }

    def prove_rejection(
        self,
        incident_id: str,
        service: str,
        old_secret_value: str,
        old_session_token: str,
    ) -> list[dict[str, Any]]:
        """Verify BOTH the old secret and old session token return 401/403."""
        sec_code, sec_body = self.auth_client.check_secret(service, old_secret_value)
        sec_rejected = sec_code in (401, 403)
        sec_proof = self._record_proof(
            incident_id=incident_id,
            proof_type="old_secret_rejected",
            old_ref_fingerprint=sha256_text(old_secret_value),
            http_status=sec_code,
            rejected=sec_rejected,
            detail=str(sec_body.get("reason", "")),
        )

        sess_code, sess_body = self.auth_client.verify_session(old_session_token, service=service)
        sess_rejected = sess_code in (401, 403)
        sess_proof = self._record_proof(
            incident_id=incident_id,
            proof_type="old_session_rejected",
            old_ref_fingerprint=sha256_text(old_session_token),
            http_status=sess_code,
            rejected=sess_rejected,
            detail=str(sess_body.get("reason", "")),
        )

        if sec_rejected and sess_rejected:
            self.db.execute(
                "UPDATE incidents SET status = 'VERIFIED', updated_at = ? WHERE incident_id = ?",
                (now_ts(), incident_id),
            )
            self.db.log_audit(
                event="rejection_proven",
                incident_id=incident_id,
                detail={
                    "service": service,
                    "old_secret_status": sec_code,
                    "old_session_status": sess_code,
                },
            )
        return [sec_proof, sess_proof]

    def _record_action(
        self, incident_id: str, action_type: str, status: str, detail: dict[str, Any]
    ) -> None:
        self.db.execute(
            """
            INSERT INTO incident_actions (incident_id, action_type, status, detail_json, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (incident_id, action_type, status, dumps_json(detail), now_ts()),
        )

    def _record_proof(
        self,
        incident_id: str,
        proof_type: str,
        old_ref_fingerprint: str,
        http_status: int,
        rejected: bool,
        detail: str,
    ) -> dict[str, Any]:
        ts = now_ts()
        self.db.execute(
            """
            INSERT INTO verification_proofs (
                incident_id, proof_type, old_ref_fingerprint, http_status, rejected, detail, verified_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (incident_id, proof_type, old_ref_fingerprint, http_status, 1 if rejected else 0, detail, ts),
        )
        return {
            "incident_id": incident_id,
            "proof_type": proof_type,
            "old_ref_fingerprint": old_ref_fingerprint,
            "http_status": http_status,
            "rejected": rejected,
            "detail": detail,
            "verified_at": ts,
        }
