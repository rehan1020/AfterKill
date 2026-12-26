"""
afterkill/verdict.py — Phase 4: Feed + host correlation and verdict engine.

Implements the exact four-row verdict matrix:

| Breach feed | Host evidence                     | Verdict          | Action                                        |
|-------------|-----------------------------------|------------------|-----------------------------------------------|
| Match       | Secret read + outbound connection | CONFIRMED_PATH   | Rotate and end sessions automatically         |
| No match    | Secret read + outbound connection | PRE_LEAK_WARNING | Rotate automatically if a detection rule hit  |
| Match       | No observed read                  | UNKNOWN_ORIGIN   | Rotate, then flag for investigation           |
| No match    | Read only                         | WATCH            | Ask for human approval                        |

Hard safety invariant:
    A machine-learning anomaly score alone (``ml_only=True`` with no matched
    deterministic detection rule) MUST NEVER trigger automatic rotation.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Any, Optional

from afterkill.db import AfterKillDB, dumps_json, now_ts
from afterkill.feed import BreachFeedImporter
from afterkill.inventory import SecretInventory

VERDICT_CONFIRMED_PATH = "CONFIRMED_PATH"
VERDICT_PRE_LEAK_WARNING = "PRE_LEAK_WARNING"
VERDICT_UNKNOWN_ORIGIN = "UNKNOWN_ORIGIN"
VERDICT_WATCH = "WATCH"

# Numeric score & label matrix: (verdict, privilege) -> (severity, score)
_SEVERITY_MATRIX: dict[tuple[str, str], tuple[str, int]] = {
    (VERDICT_CONFIRMED_PATH, "critical"): ("critical", 100),
    (VERDICT_CONFIRMED_PATH, "high"): ("critical", 92),
    (VERDICT_CONFIRMED_PATH, "medium"): ("high", 80),
    (VERDICT_CONFIRMED_PATH, "low"): ("high", 70),
    (VERDICT_PRE_LEAK_WARNING, "critical"): ("critical", 90),
    (VERDICT_PRE_LEAK_WARNING, "high"): ("high", 82),
    (VERDICT_PRE_LEAK_WARNING, "medium"): ("high", 70),
    (VERDICT_PRE_LEAK_WARNING, "low"): ("medium", 58),
    (VERDICT_UNKNOWN_ORIGIN, "critical"): ("critical", 88),
    (VERDICT_UNKNOWN_ORIGIN, "high"): ("high", 78),
    (VERDICT_UNKNOWN_ORIGIN, "medium"): ("high", 68),
    (VERDICT_UNKNOWN_ORIGIN, "low"): ("medium", 52),
    (VERDICT_WATCH, "critical"): ("high", 70),
    (VERDICT_WATCH, "high"): ("medium", 55),
    (VERDICT_WATCH, "medium"): ("medium", 42),
    (VERDICT_WATCH, "low"): ("low", 25),
}


@dataclass(frozen=True)
class VerdictResult:
    verdict: str
    severity: str
    severity_score: int
    recommended_action: str
    auto_rotate: bool
    approval_required: bool
    flag_investigate: bool
    ml_only: bool


def evaluate_verdict(
    breach_match: bool,
    host_read: bool,
    host_connect: bool,
    privilege: str,
    rule_matched: bool,
    ml_score: Optional[float] = None,
) -> VerdictResult:
    """Compute verdict, severity, and safe rotation decision."""
    priv = privilege.lower() if privilege.lower() in ("low", "medium", "high", "critical") else "medium"
    ml_only = (not rule_matched) and (ml_score is not None)

    if breach_match and host_read and host_connect:
        verdict = VERDICT_CONFIRMED_PATH
        severity, score = _SEVERITY_MATRIX[(verdict, priv)]
        # Hard rule: ML-only never triggers auto-rotation.
        if ml_only:
            return VerdictResult(
                verdict=verdict,
                severity=severity,
                severity_score=score,
                recommended_action="request_approval",
                auto_rotate=False,
                approval_required=True,
                flag_investigate=True,
                ml_only=True,
            )
        return VerdictResult(
            verdict=verdict,
            severity=severity,
            severity_score=score,
            recommended_action="rotate_and_end_sessions",
            auto_rotate=True,
            approval_required=False,
            flag_investigate=False,
            ml_only=False,
        )

    if (not breach_match) and host_read and host_connect:
        verdict = VERDICT_PRE_LEAK_WARNING
        severity, score = _SEVERITY_MATRIX[(verdict, priv)]
        if rule_matched:
            return VerdictResult(
                verdict=verdict,
                severity=severity,
                severity_score=score,
                recommended_action="rotate_and_end_sessions",
                auto_rotate=True,
                approval_required=False,
                flag_investigate=False,
                ml_only=False,
            )
        return VerdictResult(
            verdict=verdict,
            severity=severity,
            severity_score=score,
            recommended_action="request_approval",
            auto_rotate=False,
            approval_required=True,
            flag_investigate=False,
            ml_only=ml_only,
        )

    if breach_match and (not host_read):
        verdict = VERDICT_UNKNOWN_ORIGIN
        severity, score = _SEVERITY_MATRIX[(verdict, priv)]
        if ml_only:
            return VerdictResult(
                verdict=verdict,
                severity=severity,
                severity_score=score,
                recommended_action="request_approval",
                auto_rotate=False,
                approval_required=True,
                flag_investigate=True,
                ml_only=True,
            )
        return VerdictResult(
            verdict=verdict,
            severity=severity,
            severity_score=score,
            recommended_action="rotate_and_investigate",
            auto_rotate=True,
            approval_required=False,
            flag_investigate=True,
            ml_only=False,
        )

    # No breach match + read only (or default safe posture)
    verdict = VERDICT_WATCH
    severity, score = _SEVERITY_MATRIX[(verdict, priv)]
    return VerdictResult(
        verdict=verdict,
        severity=severity,
        severity_score=score,
        recommended_action="request_approval",
        auto_rotate=False,
        approval_required=True,
        flag_investigate=False,
        ml_only=ml_only,
    )


class CorrelationEngine:
    """Correlates breach feed fingerprints with host process-tree evidence."""

    def __init__(
        self,
        db: AfterKillDB,
        inventory: SecretInventory,
        feed: BreachFeedImporter,
    ) -> None:
        self.db = db
        self.inventory = inventory
        self.feed = feed

    def correlate_run(
        self,
        run_id: str,
        tree_evidence: list[dict[str, Any]],
        rules_matched: Optional[list[str]] = None,
        ml_score: Optional[float] = None,
        include_unobserved_breaches: bool = True,
    ) -> list[dict[str, Any]]:
        """Create or update incidents for a run from process trees + breach feed."""
        rules = list(rules_matched or [])
        rule_hit = len(rules) > 0
        breached_fps = self.feed.get_breached_fingerprints()
        seen_secret_ids: set[int] = set()
        results: list[dict[str, Any]] = []

        for tree in tree_evidence:
            root_pid = tree["root_pid"]
            files_read = tree.get("files_read", [])
            connections = tree.get("connections", [])
            has_connect = len(connections) > 0
            matched_secrets = self.inventory.match_paths(files_read)

            for sec in matched_secrets:
                seen_secret_ids.add(sec["id"])
                breach_match = (
                    sec["fingerprint"].lower() in breached_fps
                    or (sec["file_fingerprint"] and sec["file_fingerprint"].lower() in breached_fps)
                )
                vr = evaluate_verdict(
                    breach_match=breach_match,
                    host_read=True,
                    host_connect=has_connect,
                    privilege=sec["privilege"],
                    rule_matched=rule_hit,
                    ml_score=ml_score,
                )
                dedup_key = f"run:{run_id}:root:{root_pid}:secret:{sec['id']}"
                inc = self._upsert_incident(
                    dedup_key=dedup_key,
                    run_id=run_id,
                    root_pid=root_pid,
                    secret=sec,
                    breach_match=breach_match,
                    host_read=True,
                    host_connect=has_connect,
                    rule_matched=rule_hit,
                    rules=rules,
                    ml_score=ml_score,
                    vr=vr,
                )
                results.append(inc)

        if include_unobserved_breaches:
            for sec in self.inventory.list_secrets():
                if sec["id"] in seen_secret_ids:
                    continue
                breach_match = (
                    sec["fingerprint"].lower() in breached_fps
                    or (sec["file_fingerprint"] and sec["file_fingerprint"].lower() in breached_fps)
                )
                if not breach_match:
                    continue
                vr = evaluate_verdict(
                    breach_match=True,
                    host_read=False,
                    host_connect=False,
                    privilege=sec["privilege"],
                    rule_matched=rule_hit,
                    ml_score=ml_score,
                )
                dedup_key = f"run:{run_id}:unobserved:secret:{sec['id']}"
                inc = self._upsert_incident(
                    dedup_key=dedup_key,
                    run_id=run_id,
                    root_pid=None,
                    secret=sec,
                    breach_match=True,
                    host_read=False,
                    host_connect=False,
                    rule_matched=rule_hit,
                    rules=rules,
                    ml_score=ml_score,
                    vr=vr,
                )
                results.append(inc)

        return results

    def _upsert_incident(
        self,
        dedup_key: str,
        run_id: Optional[str],
        root_pid: Optional[int],
        secret: dict[str, Any],
        breach_match: bool,
        host_read: bool,
        host_connect: bool,
        rule_matched: bool,
        rules: list[str],
        ml_score: Optional[float],
        vr: VerdictResult,
    ) -> dict[str, Any]:
        ts = now_ts()
        status = "AWAITING_APPROVAL" if vr.approval_required else "OPEN"
        inc_id = f"inc-{uuid.uuid4().hex[:12]}"
        self.db.execute(
            """
            INSERT INTO incidents (
                incident_id, dedup_key, run_id, root_pid, secret_id,
                secret_path, fingerprint, breach_match, host_read, host_connect,
                rule_matched, ml_only, rules_json, ml_score, verdict, severity,
                severity_score, recommended_action, status, approval_required,
                created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(dedup_key) DO UPDATE SET
                breach_match = excluded.breach_match,
                host_read = excluded.host_read,
                host_connect = excluded.host_connect,
                rule_matched = excluded.rule_matched,
                ml_only = excluded.ml_only,
                rules_json = excluded.rules_json,
                ml_score = excluded.ml_score,
                verdict = excluded.verdict,
                severity = excluded.severity,
                severity_score = excluded.severity_score,
                recommended_action = excluded.recommended_action,
                approval_required = excluded.approval_required,
                updated_at = excluded.updated_at
            """,
            (
                inc_id,
                dedup_key,
                run_id,
                root_pid,
                secret["id"],
                secret["path"],
                secret["fingerprint"],
                1 if breach_match else 0,
                1 if host_read else 0,
                1 if host_connect else 0,
                1 if rule_matched else 0,
                1 if vr.ml_only else 0,
                dumps_json(rules),
                ml_score,
                vr.verdict,
                vr.severity,
                vr.severity_score,
                vr.recommended_action,
                status,
                1 if vr.approval_required else 0,
                ts,
                ts,
            ),
        )
        row = self.db.query_one("SELECT * FROM incidents WHERE dedup_key = ?", (dedup_key,))
        assert row is not None
        row["auto_rotate"] = vr.auto_rotate
        row["flag_investigate"] = vr.flag_investigate
        return row
