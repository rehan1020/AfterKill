"""
afterkill/feed.py — Phase 3: Synthetic offline breach-bundle importer.

Imports JSON breach bundles containing SHA-256 secret fingerprints (never
plaintext values), matches them against the local SecretInventory, and
deduplicates so importing the same bundle or fingerprint twice creates zero
duplicate incidents.
"""

from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Any, Optional

from afterkill.db import AfterKillDB, now_ts
from afterkill.inventory import SecretInventory


class BreachFeedImporter:
    """Offline breach-bundle parser, fingerprint matcher, and deduplicator."""

    def __init__(self, db: AfterKillDB, inventory: SecretInventory) -> None:
        self.db = db
        self.inventory = inventory

    def import_bundle_file(self, bundle_path: str | Path) -> dict[str, Any]:
        with open(bundle_path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        return self.import_bundle(data)

    def import_bundle(self, bundle: dict[str, Any]) -> dict[str, Any]:
        bundle_id = str(bundle["bundle_id"]).strip()
        if not bundle_id:
            raise ValueError("bundle_id must be non-empty")
        source = str(bundle.get("source", "synthetic-offline"))
        entries = bundle.get("entries", [])
        if not isinstance(entries, list):
            raise ValueError("entries must be a list")

        ts = now_ts()
        already_imported = (
            self.db.query_one("SELECT bundle_id FROM breach_bundles WHERE bundle_id = ?", (bundle_id,))
            is not None
        )

        matched_secrets: list[dict[str, Any]] = []
        new_entries = 0
        new_incidents = 0
        duplicate_sightings = 0

        self.db.execute(
            """
            INSERT INTO breach_bundles (bundle_id, source, imported_at, entry_count, matched_count)
            VALUES (?, ?, ?, ?, 0)
            ON CONFLICT(bundle_id) DO NOTHING
            """,
            (bundle_id, source, ts, len(entries)),
        )

        for entry in entries:
            fp = str(entry.get("fingerprint", "")).strip().lower()
            if len(fp) != 64 or any(c not in "0123456789abcdef" for c in fp):
                continue
            source_ref = str(entry.get("source_ref", bundle_id))
            reported_at = str(entry.get("reported_at", ""))

            inserted = self.db.execute(
                """
                INSERT INTO breach_entries (bundle_id, fingerprint, source_ref, reported_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(bundle_id, fingerprint) DO NOTHING
                """,
                (bundle_id, fp, source_ref, reported_at),
            )
            if inserted > 0:
                new_entries += 1

            sec = self.inventory.find_by_fingerprint(fp)
            if sec is not None:
                matched_secrets.append(sec)
                # Cross-source deduplication key: one feed incident per leaked secret
                # fingerprint even when reported by multiple scattered threat-intel feeds.
                dedup_key = f"breach:fp:{sec['fingerprint'].lower()}"
                severity, score = _feed_only_severity(sec["privilege"])
                inc_id = f"inc-{uuid.uuid4().hex[:12]}"
                created = self.db.execute(
                    """
                    INSERT INTO incidents (
                        incident_id, dedup_key, run_id, root_pid, secret_id,
                        secret_path, fingerprint, breach_match, host_read, host_connect,
                        rule_matched, ml_only, rules_json, verdict, severity,
                        severity_score, recommended_action, status, approval_required,
                        created_at, updated_at
                    ) VALUES (?, ?, NULL, NULL, ?, ?, ?, 1, 0, 0, 0, 0, '[]',
                              'UNKNOWN_ORIGIN', ?, ?, 'rotate_and_investigate', 'OPEN', 0, ?, ?)
                    ON CONFLICT(dedup_key) DO NOTHING
                    """,
                    (
                        inc_id,
                        dedup_key,
                        sec["id"],
                        sec["path"],
                        sec["fingerprint"],
                        severity,
                        score,
                        ts,
                        ts,
                    ),
                )
                if created > 0:
                    new_incidents += 1
                    self.db.log_audit(
                        event="breach_feed_incident_created",
                        incident_id=inc_id,
                        detail={"bundle_id": bundle_id, "source": source, "fingerprint": sec["fingerprint"], "secret_path": sec["path"]},
                    )
                else:
                    duplicate_sightings += 1
                    existing_inc = self.db.query_one("SELECT incident_id FROM incidents WHERE dedup_key = ?", (dedup_key,))
                    if existing_inc:
                        self.db.log_audit(
                            event="breach_sighting_deduplicated",
                            incident_id=existing_inc["incident_id"],
                            detail={"bundle_id": bundle_id, "source": source, "source_ref": source_ref},
                        )

        if not already_imported:
            self.db.execute(
                "UPDATE breach_bundles SET matched_count = ? WHERE bundle_id = ?",
                (len(matched_secrets), bundle_id),
            )

        return {
            "bundle_id": bundle_id,
            "source": source,
            "duplicate_bundle": already_imported,
            "entry_count": len(entries),
            "new_entries": new_entries,
            "matched_count": len(matched_secrets),
            "duplicate_sightings_collapsed": duplicate_sightings,
            "new_incidents": new_incidents,
            "matched_fingerprints": sorted({s["fingerprint"] for s in matched_secrets}),
        }

    def get_breached_fingerprints(self) -> set[str]:
        rows = self.db.query_all("SELECT DISTINCT fingerprint FROM breach_entries")
        return {r["fingerprint"] for r in rows}

    def is_fingerprint_breached(self, fingerprint: str, file_fingerprint: str = "") -> bool:
        fps = self.get_breached_fingerprints()
        return (fingerprint.lower() in fps) or (bool(file_fingerprint) and file_fingerprint.lower() in fps)

    def list_bundles(self) -> list[dict[str, Any]]:
        return self.db.query_all("SELECT * FROM breach_bundles ORDER BY imported_at DESC")


def _feed_only_severity(privilege: str) -> tuple[str, int]:
    mapping = {
        "low": ("medium", 55),
        "medium": ("high", 70),
        "high": ("high", 80),
        "critical": ("critical", 90),
    }
    return mapping.get(privilege.lower(), ("medium", 55))
