"""
afterkill/inventory.py — Phase 2: Secret inventory (fingerprints & paths only).

NEVER stores or logs plaintext secret values. Every secret is tracked strictly
by its filesystem path, SHA-256 fingerprint(s), owner, service, privilege
level, and rotation method.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any, Optional

from afterkill.db import AfterKillDB, now_ts

VALID_PRIVILEGES = ("low", "medium", "high", "critical")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def fingerprint_file(path: str | Path) -> str:
    """Compute SHA-256 of a file's raw bytes without retaining its contents."""
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


class SecretInventory:
    """SQLite-backed inventory of monitored fake demo secrets."""

    def __init__(self, db: AfterKillDB) -> None:
        self.db = db

    def register_secret(
        self,
        path: str,
        fingerprint: str,
        owner: str,
        service: str,
        privilege: str,
        rotation_method: str,
        file_fingerprint: str = "",
        active_key_version: int = 1,
        status: str = "active",
    ) -> dict[str, Any]:
        priv = privilege.lower()
        if priv not in VALID_PRIVILEGES:
            raise ValueError(f"Invalid privilege '{privilege}'; expected one of {VALID_PRIVILEGES}")
        if len(fingerprint) != 64 or any(c not in "0123456789abcdef" for c in fingerprint.lower()):
            raise ValueError("fingerprint must be a 64-character lowercase SHA-256 hex digest")

        fp = fingerprint.lower()
        file_fp = file_fingerprint.lower() if file_fingerprint else fp
        ts = now_ts()

        self.db.execute(
            """
            INSERT INTO secrets (
                path, fingerprint, file_fingerprint, owner, service,
                privilege, rotation_method, active_key_version, status, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(path) DO UPDATE SET
                fingerprint = excluded.fingerprint,
                file_fingerprint = excluded.file_fingerprint,
                owner = excluded.owner,
                service = excluded.service,
                privilege = excluded.privilege,
                rotation_method = excluded.rotation_method,
                active_key_version = excluded.active_key_version,
                status = excluded.status,
                updated_at = excluded.updated_at
            """,
            (path, fp, file_fp, owner, service, priv, rotation_method, active_key_version, status, ts),
        )
        return self.get_by_path(path)  # type: ignore[return-value]

    def register_file_secret(
        self,
        file_path: str | Path,
        owner: str,
        service: str,
        privilege: str,
        rotation_method: str,
        logical_path: Optional[str] = None,
        token_fingerprint: Optional[str] = None,
    ) -> dict[str, Any]:
        """Hash a file on disk and register only its fingerprint + metadata."""
        file_fp = fingerprint_file(file_path)
        fp = token_fingerprint or file_fp
        return self.register_secret(
            path=logical_path or str(file_path),
            fingerprint=fp,
            file_fingerprint=file_fp,
            owner=owner,
            service=service,
            privilege=privilege,
            rotation_method=rotation_method,
        )

    def update_rotated_fingerprint(
        self, secret_id: int, new_fingerprint: str, new_version: int
    ) -> None:
        if len(new_fingerprint) != 64:
            raise ValueError("new_fingerprint must be a 64-char SHA-256 hex digest")
        ts = now_ts()
        self.db.execute(
            """
            UPDATE secrets
            SET fingerprint = ?,
                active_key_version = ?,
                status = 'rotated',
                last_rotated_at = ?,
                updated_at = ?
            WHERE id = ?
            """,
            (new_fingerprint.lower(), new_version, ts, ts, secret_id),
        )

    def get_by_id(self, secret_id: int) -> Optional[dict[str, Any]]:
        return self.db.query_one("SELECT * FROM secrets WHERE id = ?", (secret_id,))

    def get_by_path(self, path: str) -> Optional[dict[str, Any]]:
        return self.db.query_one("SELECT * FROM secrets WHERE path = ?", (path,))

    def find_by_fingerprint(self, fingerprint: str) -> Optional[dict[str, Any]]:
        fp = fingerprint.lower()
        return self.db.query_one(
            "SELECT * FROM secrets WHERE fingerprint = ? OR file_fingerprint = ?",
            (fp, fp),
        )

    def list_secrets(self) -> list[dict[str, Any]]:
        return self.db.query_all("SELECT * FROM secrets ORDER BY service ASC, path ASC")

    def match_paths(self, paths: list[str] | set[str]) -> list[dict[str, Any]]:
        """Match observed openat paths against inventory (exact or basename fallback)."""
        secrets = self.list_secrets()
        matched: dict[int, dict[str, Any]] = {}
        for observed in paths:
            if not observed:
                continue
            for sec in secrets:
                sec_path = sec["path"]
                if observed == sec_path or observed.endswith("/" + sec_path.lstrip("/")):
                    matched[sec["id"]] = sec
        return list(matched.values())
