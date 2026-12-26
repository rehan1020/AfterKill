"""
afterkill/receipt.py — Phase 6: Incident receipt builder and closure gate.

An incident may transition to ``CLOSED`` ONLY after automated rejection proofs
show that BOTH the old secret and the old session token are rejected (HTTP 401/403).
"""

from __future__ import annotations

import json
from typing import Any, Optional

from afterkill.db import AfterKillDB, now_ts
from afterkill.inventory import SecretInventory
from afterkill.tracer import ProcessTreeTracer

REQUIRED_PROOFS = ("old_secret_rejected", "old_session_rejected")


class ClosureGateError(RuntimeError):
    """Raised when attempting to close an incident before rejection is proven."""


class ReceiptBuilder:
    """Builds complete incident receipts and enforces the closure gate."""

    def __init__(
        self,
        db: AfterKillDB,
        tracer: ProcessTreeTracer,
        inventory: SecretInventory,
    ) -> None:
        self.db = db
        self.tracer = tracer
        self.inventory = inventory

    def build_receipt(self, incident_id: str) -> dict[str, Any]:
        inc = self.db.query_one("SELECT * FROM incidents WHERE incident_id = ?", (incident_id,))
        if not inc:
            raise KeyError(f"Incident not found: {incident_id}")

        secret = self.inventory.get_by_id(inc["secret_id"]) if inc["secret_id"] else None
        actions = self.db.query_all(
            "SELECT action_type, status, detail_json, created_at FROM incident_actions WHERE incident_id = ? ORDER BY id ASC",
            (incident_id,),
        )
        for a in actions:
            a["detail"] = json.loads(a.pop("detail_json"))

        proofs = self.db.query_all(
            """
            SELECT proof_type, old_ref_fingerprint, http_status, rejected, detail, verified_at
            FROM verification_proofs
            WHERE incident_id = ?
            ORDER BY id ASC
            """,
            (incident_id,),
        )
        for p in proofs:
            p["rejected"] = bool(p["rejected"])

        process_tree: Optional[dict[str, Any]] = None
        if inc["run_id"]:
            trees = self.tracer.get_trees(inc["run_id"])
            if inc["root_pid"] is not None:
                for t in trees:
                    if t["pid"] == inc["root_pid"]:
                        process_tree = t
                        break
            if process_tree is None and trees:
                process_tree = trees[0]

        block_reasons = self._closure_block_reasons(inc, proofs)
        return {
            "incident_id": inc["incident_id"],
            "run_id": inc["run_id"],
            "status": inc["status"],
            "verdict": inc["verdict"],
            "severity": inc["severity"],
            "severity_score": inc["severity_score"],
            "recommended_action": inc["recommended_action"],
            "approval_required": bool(inc["approval_required"]),
            "breach_match": bool(inc["breach_match"]),
            "host_read": bool(inc["host_read"]),
            "host_connect": bool(inc["host_connect"]),
            "rule_matched": bool(inc["rule_matched"]),
            "rules": json.loads(inc["rules_json"]),
            "ml_only": bool(inc["ml_only"]),
            "ml_score": inc["ml_score"],
            "secret": {
                "path": secret["path"] if secret else inc["secret_path"],
                "fingerprint": secret["fingerprint"] if secret else inc["fingerprint"],
                "original_fingerprint": inc["fingerprint"],
                "owner": secret["owner"] if secret else "unknown",
                "service": secret["service"] if secret else "unknown",
                "privilege": secret["privilege"] if secret else "unknown",
                "rotation_method": secret["rotation_method"] if secret else "unknown",
                "active_key_version": secret["active_key_version"] if secret else 0,
                "status": secret["status"] if secret else "unknown",
            },
            "process_tree": process_tree,
            "actions": actions,
            "proofs": proofs,
            "can_close": len(block_reasons) == 0,
            "closure_block_reasons": block_reasons,
            "created_at": inc["created_at"],
            "updated_at": inc["updated_at"],
            "closed_at": inc["closed_at"],
        }

    def close_incident(self, incident_id: str) -> dict[str, Any]:
        receipt = self.build_receipt(incident_id)
        if not receipt["can_close"]:
            raise ClosureGateError(
                f"Cannot close {incident_id}: " + "; ".join(receipt["closure_block_reasons"])
            )
        ts = now_ts()
        self.db.execute(
            "UPDATE incidents SET status = 'CLOSED', closed_at = ?, updated_at = ? WHERE incident_id = ?",
            (ts, ts, incident_id),
        )
        self.db.log_audit(
            event="incident_closed",
            run_id=receipt["run_id"],
            incident_id=incident_id,
            detail={"verdict": receipt["verdict"], "proofs_count": len(receipt["proofs"])},
        )
        return self.build_receipt(incident_id)

    def list_incidents(self, run_id: Optional[str] = None, limit: int = 50) -> list[dict[str, Any]]:
        if run_id:
            rows = self.db.query_all(
                "SELECT incident_id FROM incidents WHERE run_id = ? ORDER BY severity_score DESC, created_at DESC LIMIT ?",
                (run_id, limit),
            )
        else:
            rows = self.db.query_all(
                "SELECT incident_id FROM incidents ORDER BY created_at DESC LIMIT ?",
                (limit,),
            )
        return [self.build_receipt(r["incident_id"]) for r in rows]

    @staticmethod
    def _closure_block_reasons(inc: dict[str, Any], proofs: list[dict[str, Any]]) -> list[str]:
        reasons: list[str] = []
        if inc["status"] == "CLOSED":
            return []
        if inc["status"] == "AWAITING_APPROVAL":
            reasons.append("awaiting human approval and containment")
        latest_by_type: dict[str, dict[str, Any]] = {}
        for p in proofs:
            latest_by_type[p["proof_type"]] = p
        for req in REQUIRED_PROOFS:
            p = latest_by_type.get(req)
            if p is None:
                reasons.append(f"missing verification proof: {req}")
            elif not p["rejected"] or p["http_status"] not in (401, 403):
                reasons.append(f"proof failed: {req} returned HTTP {p['http_status']}")
        return reasons
