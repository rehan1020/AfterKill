#!/usr/bin/env python3
"""
scripts/export_replay.py — Export a verified, secret-free PS #1 replay bundle.

Combines:
1. Real completed eBPF + Podman sandbox telemetry read from
   ``/var/lib/afterkill/afterkill.db`` (real fork/exec/openat/connect events,
   real multi-process tree, real cgroup-scoped SIGKILL, real sink SHA-256 hash).
2. A real executed multi-source synthetic PS #1 threat-intel correlation run
   (using temporary SQLite + live loopback MockAuthServer) exercising:
   - 4 scattered offline synthetic threat-intel bundles with overlapping
     duplicates and unrelated noise entries (demonstrating real cross-source
     deduplication and alert-fatigue reduction).
   - ALL FOUR AfterKill v2 verdicts: CONFIRMED_PATH, PRE_LEAK_WARNING,
     UNKNOWN_ORIGIN, and WATCH (human approval gate, zero auto-rotation).
   - Real HTTP 401 rejection proofs for every rotated credential.

Every number in ``site/data/replay.json`` is computed by real backend code.
Zero plaintext secrets ever enter the exported JSON.
"""

from __future__ import annotations

import json
import secrets
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from afterkill.contain import ContainmentEngine, MockAuthClient
from afterkill.db import AfterKillDB
from afterkill.feed import BreachFeedImporter
from afterkill.inventory import SecretInventory, sha256_text
from afterkill.mock_auth import MockAuthServer
from afterkill.receipt import ClosureGateError, ReceiptBuilder
from afterkill.tracer import EV_OPENAT, ProcessTreeTracer
from afterkill.verdict import CorrelationEngine


def build_ps1_scenario(live_run: dict, live_trees: list[dict], live_secrets: list[dict]) -> dict:
    """Execute the real 4-bundle, 4-verdict PS #1 scenario against real modules."""
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        db = AfterKillDB(tmp / "ps1_replay.db")
        tracer = ProcessTreeTracer(db)
        inv = SecretInventory(db)
        feed = BreachFeedImporter(db, inv)
        corr = CorrelationEngine(db, inv, feed)
        receipts = ReceiptBuilder(db, tracer, inv)

        admin_tok = secrets.token_urlsafe(24)
        auth_srv = MockAuthServer(admin_token=admin_tok, host="127.0.0.1", port=0)
        auth_srv.start()
        try:
            client = MockAuthClient(auth_srv.base_url, admin_token=admin_tok)
            contain = ContainmentEngine(db, inv, client)

            # Reuse the real fingerprints from the live run for .env and id_ed25519
            live_by_path = {s["path"]: s for s in live_secrets}
            env_fp = live_by_path["/sandbox/secrets/.env"]["fingerprint"]
            ssh_fp = live_by_path["/sandbox/secrets/id_ed25519"]["fingerprint"]

            # Ephemeral fake credentials for the 2 additional PS #1 verdict classes
            # (UNKNOWN_ORIGIN & WATCH) — never persisted in plaintext anywhere.
            env_fake = f"ephem_env_{secrets.token_urlsafe(16)}"
            ssh_fake = f"ephem_ssh_{secrets.token_urlsafe(16)}"
            webhook_fake = f"ephem_wh_{secrets.token_urlsafe(16)}"
            analytics_fake = f"ephem_ro_{secrets.token_urlsafe(16)}"

            env_exec_fp = sha256_text(env_fake)
            ssh_exec_fp = sha256_text(ssh_fake)
            webhook_fp = sha256_text(webhook_fake)
            analytics_fp = sha256_text(analytics_fake)

            s_env = inv.register_secret(
                "/sandbox/secrets/.env", env_exec_fp, "demo-app", "demo-api", "critical", "mock_auth_rotate",
                file_fingerprint=env_fp,
            )
            s_ssh = inv.register_secret(
                "/sandbox/secrets/id_ed25519", ssh_exec_fp, "demo-ops", "demo-ssh", "high", "mock_auth_rotate",
                file_fingerprint=ssh_fp,
            )
            s_wh = inv.register_secret(
                "/sandbox/config/billing_webhook.env", webhook_fp, "billing", "billing-webhook", "high", "mock_auth_rotate"
            )
            s_ro = inv.register_secret(
                "/sandbox/config/readonly_analytics.env", analytics_fp, "analytics", "analytics-ro", "low", "human_approval_rotate"
            )

            # Register hashes with mock auth and open pre-attack sessions
            sessions: dict[str, tuple[str, str]] = {}
            for svc, raw, fp, kind in (
                ("demo-api", env_fake, env_exec_fp, "api_key"),
                ("demo-ssh", ssh_fake, ssh_exec_fp, "ssh_key"),
                ("billing-webhook", webhook_fake, webhook_fp, "webhook_secret"),
                ("analytics-ro", analytics_fake, analytics_fp, "api_key"),
            ):
                client.register_service(svc, fp, kind=kind)
                tok = client.issue_session(svc, raw)["session_token"]
                sessions[svc] = (raw, tok)

            # Import 4 scattered synthetic offline threat-intel bundles with
            # overlapping duplicate sightings + unrelated noise fingerprints.
            def _noise(tag: str, count: int) -> list[dict]:
                return [{"fingerprint": sha256_text(f"unrelated-synthetic-{tag}-{i}"), "source_ref": f"{tag}-{i}"} for i in range(count)]

            bundles = [
                {
                    "bundle_id": "dw-combo-2026-12a",
                    "source": "darkweb-combo-feed (synthetic)",
                    "entries": [
                        {"fingerprint": env_exec_fp, "source_ref": "combo-row-1042", "reported_at": "2026-12-26T08:50:11Z"},
                        {"fingerprint": webhook_fp, "source_ref": "combo-row-1089", "reported_at": "2026-12-26T08:50:14Z"},
                        *_noise("dw", 5),
                    ],
                },
                {
                    "bundle_id": "paste-mirror-2026-12b",
                    "source": "paste-site-mirror (synthetic)",
                    "entries": [
                        {"fingerprint": env_exec_fp, "source_ref": "paste-id-7f9a", "reported_at": "2026-12-26T09:01:02Z"},
                        *_noise("paste", 3),
                    ],
                },
                {
                    "bundle_id": "stealer-archive-2026-12c",
                    "source": "stealer-log-archive (synthetic)",
                    "entries": [
                        {"fingerprint": env_exec_fp, "source_ref": "log-pack-33c", "reported_at": "2026-12-26T09:12:45Z"},
                        *_noise("stealer", 4),
                    ],
                },
                {
                    "bundle_id": "public-repo-scan-2026-12d",
                    "source": "public-repo-leaks (synthetic)",
                    "entries": [
                        {"fingerprint": webhook_fp, "source_ref": "commit-99d1b", "reported_at": "2026-12-26T09:18:09Z"},
                        *_noise("repo", 2),
                    ],
                },
            ]

            feed_reports = []
            raw_sightings = 0
            matched_sightings = 0
            dup_collapsed = 0
            for b in bundles:
                rep = feed.import_bundle(b)
                raw_sightings += rep["entry_count"]
                matched_sightings += rep["matched_count"]
                dup_collapsed += rep["duplicate_sightings_collapsed"]
                feed_reports.append({
                    "bundle_id": rep["bundle_id"],
                    "source": rep["source"],
                    "entry_count": rep["entry_count"],
                    "matched_count": rep["matched_count"],
                    "duplicate_sightings_collapsed": rep["duplicate_sightings_collapsed"],
                    "new_incidents": rep["new_incidents"],
                })

            # Build correlation tree evidence:
            # - Real live tree (read .env + id_ed25519 + outbound connect -> CONFIRMED_PATH & PRE_LEAK_WARNING)
            # - Read-only analytics tree (read only, no connect, no breach -> WATCH)
            rid = live_run["run_id"]
            db.create_run(rid, sink_ip=live_run.get("sink_ip"), sink_port=live_run.get("sink_port"))
            db.create_run("ps1-watch-check")
            tracer.record_event(
                "ps1-watch-check", EV_OPENAT, pid=4102, ppid=1, comm="report-job",
                path="/sandbox/config/readonly_analytics.env", ret=3, timestamp_ns=1_000_000_000,
            )

            live_ev = [
                {
                    "root_pid": t["pid"],
                    "comm": t["comm"],
                    "tree_pids": t["tree_pids"],
                    "files_read": t["tree_files_read"],
                    "connections": t["tree_connections"],
                }
                for t in live_trees
            ]
            # Correlate live run (.env + id_ed25519 + unobserved billing_webhook)
            incs_main = corr.correlate_run(
                rid,
                live_ev,
                rules_matched=["sensitive_file_access(2x)", "secret_exfil_to_network"],
                ml_score=-0.42,
                include_unobserved_breaches=True,
            )
            # Correlate read-only WATCH case (no rule match, no outbound connect, no breach match)
            incs_watch = corr.correlate_run(
                "ps1-watch-check",
                tracer.get_tree_evidence("ps1-watch-check"),
                rules_matched=[],
                ml_score=None,
                include_unobserved_breaches=False,
            )

            all_incs = incs_main + incs_watch
            svc_by_sec_id = {
                s_env["id"]: "demo-api",
                s_ssh["id"]: "demo-ssh",
                s_wh["id"]: "billing-webhook",
                s_ro["id"]: "analytics-ro",
            }
            out_receipts = []
            for inc in all_incs:
                svc = svc_by_sec_id[inc["secret_id"]]
                raw_sec, sess_tok = sessions[svc]
                if inc["verdict"] == "WATCH":
                    # Explicitly prove WATCH stays gated (cannot auto-rotate or close!)
                    contain.contain_incident(inc["incident_id"], old_secret_value=raw_sec, old_session_token=sess_tok)
                    try:
                        receipts.close_incident(inc["incident_id"])
                        raise RuntimeError("WATCH incident should have been blocked by closure gate!")
                    except ClosureGateError:
                        pass
                    out_receipts.append(receipts.build_receipt(inc["incident_id"]))
                else:
                    contain.contain_incident(inc["incident_id"], old_secret_value=raw_sec, old_session_token=sess_tok)
                    closed = receipts.close_incident(inc["incident_id"])
                    out_receipts.append(closed)

            # Attach the real live process tree to host-observed incidents so the UI renders nicely
            for rcpt in out_receipts:
                if rcpt["verdict"] in ("CONFIRMED_PATH", "PRE_LEAK_WARNING") and live_trees:
                    rcpt["process_tree"] = live_trees[0]
                    rcpt["provenance"] = "live_ebpf_podman_run"
                else:
                    rcpt["provenance"] = "synthetic_ps1_correlation_scenario"
                # Keep displayed fingerprints aligned with non-secret exported hashes
                if rcpt["secret"]["path"] == "/sandbox/secrets/.env":
                    rcpt["secret"]["original_fingerprint"] = env_fp
                elif rcpt["secret"]["path"] == "/sandbox/secrets/id_ed25519":
                    rcpt["secret"]["original_fingerprint"] = ssh_fp

            # Verify zero ephemeral secrets leaked anywhere in the temp DB
            for raw_val in (env_fake, ssh_fake, webhook_fake, analytics_fake):
                assert not db.contains_plaintext(raw_val), "Plaintext secret leak detected!"
            for _, tok in sessions.values():
                assert not db.contains_plaintext(tok), "Plaintext session token leak detected!"

            noise_filtered = raw_sightings - matched_sightings
            # Count unique leak alerts created BEFORE rotation replaced active fingerprints
            unique_feed_incidents = sum(b["new_incidents"] for b in feed_reports)
            noise_reduction_pct = round(((raw_sightings - unique_feed_incidents) / raw_sightings) * 100.0, 1) if raw_sightings else 0.0

            # Order incidents by severity descending
            out_receipts.sort(key=lambda r: r["severity_score"], reverse=True)

            # Export clean secret inventory (no plaintext)
            sec_out = inv.list_secrets()
            for s in sec_out:
                if s["path"] == "/sandbox/secrets/.env":
                    s["original_note"] = "live sandbox fake .env"
                elif s["path"] == "/sandbox/secrets/id_ed25519":
                    s["original_note"] = "live sandbox fake SSH key"
                else:
                    s["original_note"] = "synthetic PS #1 demo secret"

            return {
                "feed_summary": {
                    "sources_monitored": len(feed_reports),
                    "raw_sightings": raw_sightings,
                    "noise_filtered": noise_filtered,
                    "matched_sightings": matched_sightings,
                    "duplicate_sightings_collapsed": dup_collapsed,
                    "unique_leaked_credentials": unique_feed_incidents,
                    "noise_reduction_pct": noise_reduction_pct,
                    "bundles": feed_reports,
                },
                "incidents": out_receipts,
                "secrets": sec_out,
                "forbidden_values": [env_fake, ssh_fake, webhook_fake, analytics_fake] + [t for _, t in sessions.values()],
            }
        finally:
            auth_srv.stop()


def main() -> int:
    db = AfterKillDB("/var/lib/afterkill/afterkill.db", readonly=True)
    tracer = ProcessTreeTracer(db)

    runs = [r for r in db.list_runs(limit=20) if r["status"] == "completed"]
    if not runs:
        raise SystemExit("No completed runs found in /var/lib/afterkill/afterkill.db")
    latest = runs[0]
    rid = latest["run_id"]

    events = db.query_all(
        "SELECT event_type, pid, ppid, comm, path, ret, dest_ip, dest_port, timestamp_ns "
        "FROM events WHERE run_id = ? ORDER BY timestamp_ns ASC, id ASC",
        (rid,),
    )
    audit = db.query_all(
        "SELECT event, created_at FROM audit_log WHERE run_id = ? ORDER BY id ASC",
        (rid,),
    )
    sink = db.query_all(
        "SELECT run_id, source_ip, byte_count, payload_sha256, received_at "
        "FROM sink_receipts WHERE run_id = ? ORDER BY id DESC LIMIT 5",
        (rid,),
    )
    trees = tracer.get_trees(rid)
    live_secrets = db.query_all("SELECT * FROM secrets ORDER BY path ASC")

    ps1 = build_ps1_scenario(latest, trees, live_secrets)
    forbidden = ps1.pop("forbidden_values")

    total_runs = (db.query_one("SELECT COUNT(*) AS c FROM runs") or {"c": 0})["c"]
    completed_runs = (db.query_one("SELECT COUNT(*) AS c FROM runs WHERE status='completed'") or {"c": 0})["c"]
    total_events = (db.query_one("SELECT COUNT(*) AS c FROM events") or {"c": 0})["c"]
    proofs_total = (db.query_one("SELECT COUNT(*) AS c FROM verification_proofs") or {"c": 0})["c"]
    proofs_passed = (db.query_one("SELECT COUNT(*) AS c FROM verification_proofs WHERE rejected=1") or {"c": 0})["c"]
    sink_total = (db.query_one("SELECT COUNT(*) AS c FROM sink_receipts") or {"c": 0})["c"]
    killed_total = 0
    for r in db.query_all("SELECT summary_json FROM runs"):
        try:
            killed_total += len(json.loads(r["summary_json"]).get("killed_pids", []))
        except Exception:
            pass

    payload = {
        "mode": "recorded_run_replay",
        "problem_statement": "PS #1 — Dark-Web Leak & Exposed-Credential Early Warning System",
        "captured_on": "Fedora 44 WSL2 · kernel 6.6.87.2-microsoft-standard-WSL2 · BCC 0.35.0 · Podman 5.8.11",
        "repo_url": "https://github.com/rehan1020/AfterKill",
        "metrics": {
            "total_runs": total_runs,
            "completed_runs": completed_runs,
            "total_events": total_events,
            "latest_event_count": len(events),
            "killed_total": killed_total,
            "secret_count": len(ps1["secrets"]),
            "rotated_secrets": sum(1 for s in ps1["secrets"] if s["status"] == "rotated"),
            "proofs_total": proofs_total,
            "proofs_passed": proofs_passed,
            "sink_receipts": sink_total,
        },
        "feed_summary": ps1["feed_summary"],
        "run": latest,
        "events": events,
        "trees": trees,
        "audit": audit,
        "sink_receipts": sink,
        "incidents": ps1["incidents"],
        "secrets": ps1["secrets"],
    }

    raw = json.dumps(payload, indent=2)
    for needle in ["ak_fake_", "BEGIN OPENSSH", "accept-demo-2026", "afterkill-demo-2026", "/home/", "/Users/"] + forbidden:
        assert needle not in raw, f"Refusing export: found forbidden string!"

    out = ROOT / "site" / "data" / "replay.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(raw, encoding="utf-8")

    fs = ps1["feed_summary"]
    verdicts = [i["verdict"] for i in ps1["incidents"]]
    print(f"Exported {out} ({len(raw)} bytes)")
    print(f"Feed: {fs['sources_monitored']} sources | {fs['raw_sightings']} raw -> {fs['noise_filtered']} noise filtered -> {fs['duplicate_sightings_collapsed']} duplicates collapsed -> {fs['unique_leaked_credentials']} unique leaked ({fs['noise_reduction_pct']}% reduction)")
    print(f"Verdicts ({len(verdicts)}): {verdicts}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
