"""Comprehensive unit & integration tests for AfterKill v2 Phases 1-6."""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from afterkill.contain import ContainmentEngine, MockAuthClient
from afterkill.db import AfterKillDB, assert_no_secret_values
from afterkill.feed import BreachFeedImporter
from afterkill.inventory import SecretInventory, sha256_text
from afterkill.mock_auth import MockAuthServer
from afterkill.receipt import ClosureGateError, ReceiptBuilder
from afterkill.tracer import EV_CONNECT, EV_EXEC, EV_FORK, EV_OPENAT, ProcessTreeTracer
from afterkill.verdict import (
    VERDICT_CONFIRMED_PATH,
    VERDICT_PRE_LEAK_WARNING,
    VERDICT_UNKNOWN_ORIGIN,
    VERDICT_WATCH,
    CorrelationEngine,
    evaluate_verdict,
)


@pytest.fixture
def env(tmp_path: Path):
    db = AfterKillDB(tmp_path / "afterkill.db")
    tracer = ProcessTreeTracer(db, retention_seconds=3600.0)
    inventory = SecretInventory(db)
    feed = BreachFeedImporter(db, inventory)
    corr = CorrelationEngine(db, inventory, feed)
    receipts = ReceiptBuilder(db, tracer, inventory)
    auth_server = MockAuthServer(admin_token="test-admin-token-0123456789", host="127.0.0.1", port=0)
    auth_server.start()
    client = MockAuthClient(auth_server.base_url, admin_token="test-admin-token-0123456789")
    contain = ContainmentEngine(db, inventory, client)
    try:
        yield {
            "tmp": tmp_path,
            "db": db,
            "tracer": tracer,
            "inventory": inventory,
            "feed": feed,
            "corr": corr,
            "receipts": receipts,
            "auth_server": auth_server,
            "client": client,
            "contain": contain,
        }
    finally:
        auth_server.stop()


# ---------------------------------------------------------------------------
# Phase 1: Trace — multi-process tree across >2s window
# ---------------------------------------------------------------------------
def test_phase1_multiprocess_tree_longer_than_2s(env) -> None:
    db: AfterKillDB = env["db"]
    tracer: ProcessTreeTracer = env["tracer"]
    db.create_run("run-p1")

    t0 = 1_000_000_000
    # sh (1000) -> forks python/reader (1001) -> reads .env at t0 + 0.1s
    # sh (1000) -> forks nc (1002) -> connects at t0 + 5.0s (well beyond 2s window!)
    tracer.record_event("run-p1", EV_EXEC, pid=1000, ppid=500, comm="sh", path="/bin/sh", timestamp_ns=t0)
    tracer.record_event("run-p1", EV_FORK, pid=1000, child_pid=1001, comm="sh", timestamp_ns=t0 + 100)
    tracer.record_event("run-p1", EV_EXEC, pid=1001, ppid=1000, comm="cat", path="/bin/cat", timestamp_ns=t0 + 200)
    tracer.record_event(
        "run-p1", EV_OPENAT, pid=1001, ppid=1000, comm="cat",
        path="/sandbox/secrets/.env", ret=3, timestamp_ns=t0 + 100_000_000,
    )
    # Failed open (ENOENT = -2) must NOT show up as a successful file read
    tracer.record_event(
        "run-p1", EV_OPENAT, pid=1001, ppid=1000, comm="cat",
        path="/sandbox/secrets/missing.key", ret=-2, timestamp_ns=t0 + 150_000_000,
    )
    tracer.record_event("run-p1", EV_FORK, pid=1000, child_pid=1002, comm="sh", timestamp_ns=t0 + 4_500_000_000)
    tracer.record_event("run-p1", EV_EXEC, pid=1002, ppid=1000, comm="nc", path="/usr/bin/nc", timestamp_ns=t0 + 4_600_000_000)
    tracer.record_event(
        "run-p1", EV_CONNECT, pid=1002, ppid=1000, comm="nc",
        dest_ip="10.89.0.2", dest_port=9000, addr_family=2, timestamp_ns=t0 + 5_000_000_000,
    )

    trees = tracer.get_trees("run-p1")
    assert len(trees) == 1, "Multi-process exfiltration must appear as ONE process tree"
    root = trees[0]
    assert root["pid"] == 1000
    assert root["tree_pids"] == [1000, 1001, 1002]
    assert root["tree_files_read"] == ["/sandbox/secrets/.env"]
    assert len(root["tree_connections"]) == 1
    assert root["tree_connections"][0]["dest_ip"] == "10.89.0.2"
    assert root["tree_connections"][0]["dest_port"] == 9000


# ---------------------------------------------------------------------------
# Phase 2: Inventory — zero stored secret values
# ---------------------------------------------------------------------------
def test_phase2_inventory_stores_fingerprints_only(env) -> None:
    tmp: Path = env["tmp"]
    db: AfterKillDB = env["db"]
    inv: SecretInventory = env["inventory"]

    fake_api = "ak_fake_demo_secret_987654321"
    fake_ssh = "-----BEGIN FAKE OPENSSH PRIVATE KEY-----\nDEMO-ONLY\n-----END FAKE OPENSSH PRIVATE KEY-----\n"

    env_file = tmp / ".env"
    env_file.write_text(f"DEMO_API_KEY={fake_api}\n", encoding="utf-8")
    ssh_file = tmp / "id_ed25519"
    ssh_file.write_text(fake_ssh, encoding="utf-8")

    s1 = inv.register_file_secret(
        env_file, owner="demo-app", service="demo-api", privilege="critical",
        rotation_method="mock_auth_rotate", logical_path="/sandbox/secrets/.env",
        token_fingerprint=sha256_text(fake_api),
    )
    s2 = inv.register_file_secret(
        ssh_file, owner="demo-ops", service="demo-ssh", privilege="high",
        rotation_method="mock_auth_rotate", logical_path="/sandbox/secrets/id_ed25519",
    )

    listed = inv.list_secrets()
    assert len(listed) == 2
    assert s1["fingerprint"] == sha256_text(fake_api)
    assert s2["fingerprint"] == sha256_text(fake_ssh)
    assert not db.contains_plaintext(fake_api)
    assert not db.contains_plaintext("BEGIN FAKE OPENSSH")
    with pytest.raises(ValueError):
        assert_no_secret_values({"oops": fake_api}, {fake_api})


# ---------------------------------------------------------------------------
# Phase 3: Feed — synthetic breach bundle + idempotent deduplication
# ---------------------------------------------------------------------------
def test_phase3_feed_deduplicates_double_import(env) -> None:
    tmp: Path = env["tmp"]
    db: AfterKillDB = env["db"]
    inv: SecretInventory = env["inventory"]
    feed: BreachFeedImporter = env["feed"]

    fake_api = "ak_fake_breach_001"
    fp = sha256_text(fake_api)
    inv.register_secret("/sandbox/secrets/.env", fp, "app", "demo-api", "critical", "mock_auth_rotate")

    bundle = {
        "bundle_id": "synthetic-bundle-2026-12",
        "source": "offline-synthetic",
        "entries": [
            {"fingerprint": fp, "source_ref": "paste-1", "reported_at": "2026-12-26T00:00:00Z"},
            {"fingerprint": sha256_text("unrelated-other-key"), "source_ref": "paste-2"},
        ],
    }
    bpath = tmp / "bundle.json"
    bpath.write_text(json.dumps(bundle), encoding="utf-8")

    r1 = feed.import_bundle_file(bpath)
    r2 = feed.import_bundle_file(bpath)

    assert r1["duplicate_bundle"] is False
    assert r1["matched_count"] == 1
    assert r1["new_incidents"] == 1

    assert r2["duplicate_bundle"] is True
    assert r2["new_entries"] == 0
    assert r2["new_incidents"] == 0
    assert r2["duplicate_sightings_collapsed"] == 1

    rows = db.query_all("SELECT * FROM incidents")
    assert len(rows) == 1
    assert not db.contains_plaintext(fake_api)


def test_phase3_cross_source_dedup_eliminates_alert_fatigue(env) -> None:
    db: AfterKillDB = env["db"]
    inv: SecretInventory = env["inventory"]
    feed: BreachFeedImporter = env["feed"]

    fake_api = "ak_fake_scattered_002"
    fp = sha256_text(fake_api)
    inv.register_secret("/sandbox/secrets/.env", fp, "app", "demo-api", "critical", "mock_auth_rotate")

    bundles = [
        {"bundle_id": "dw-combo-1", "source": "darkweb-combo-feed", "entries": [{"fingerprint": fp}, {"fingerprint": sha256_text("noise-a")}]},
        {"bundle_id": "paste-2", "source": "paste-site-mirror", "entries": [{"fingerprint": fp}, {"fingerprint": sha256_text("noise-b")}]},
        {"bundle_id": "stealer-3", "source": "stealer-log-archive", "entries": [{"fingerprint": fp}, {"fingerprint": sha256_text("noise-c")}]},
    ]
    results = [feed.import_bundle(b) for b in bundles]

    assert results[0]["new_incidents"] == 1
    assert results[1]["new_incidents"] == 0 and results[1]["duplicate_sightings_collapsed"] == 1
    assert results[2]["new_incidents"] == 0 and results[2]["duplicate_sightings_collapsed"] == 1
    assert len(db.query_all("SELECT * FROM incidents")) == 1
    assert len(db.query_all("SELECT * FROM breach_bundles")) == 3
    assert len(db.query_all("SELECT * FROM breach_entries WHERE fingerprint = ?", (fp,))) == 3


# ---------------------------------------------------------------------------
# Phase 4: Verdicts — all 4 verdicts + severity + ML-only invariant
# ---------------------------------------------------------------------------
def test_phase4_all_four_verdicts_and_ml_only_guard() -> None:
    # 1. Breach match + read + connect -> CONFIRMED_PATH -> auto rotate
    v1 = evaluate_verdict(True, True, True, "critical", rule_matched=True, ml_score=-0.3)
    assert v1.verdict == VERDICT_CONFIRMED_PATH
    assert v1.auto_rotate is True
    assert v1.severity == "critical"
    assert v1.severity_score == 100

    # 2. No breach match + read + connect + rule matched -> PRE_LEAK_WARNING -> auto rotate
    v2 = evaluate_verdict(False, True, True, "high", rule_matched=True, ml_score=-0.2)
    assert v2.verdict == VERDICT_PRE_LEAK_WARNING
    assert v2.auto_rotate is True
    assert v2.severity == "high"

    # 2b. No breach match + read + connect + NO rule (ML only) -> MUST NOT auto rotate!
    v2_ml = evaluate_verdict(False, True, True, "critical", rule_matched=False, ml_score=-0.9)
    assert v2_ml.verdict == VERDICT_PRE_LEAK_WARNING
    assert v2_ml.ml_only is True
    assert v2_ml.auto_rotate is False
    assert v2_ml.approval_required is True

    # 3. Breach match + no observed read -> UNKNOWN_ORIGIN -> rotate + investigate
    v3 = evaluate_verdict(True, False, False, "medium", rule_matched=False)
    assert v3.verdict == VERDICT_UNKNOWN_ORIGIN
    assert v3.auto_rotate is True
    assert v3.flag_investigate is True

    # 4. No breach match + read only -> WATCH -> human approval
    v4 = evaluate_verdict(False, True, False, "low", rule_matched=False)
    assert v4.verdict == VERDICT_WATCH
    assert v4.auto_rotate is False
    assert v4.approval_required is True
    assert v4.severity == "low"

    # Hard check: ML-only must NEVER trigger rotation even on CONFIRMED_PATH / UNKNOWN_ORIGIN
    v1_ml = evaluate_verdict(True, True, True, "critical", rule_matched=False, ml_score=-0.99)
    assert v1_ml.auto_rotate is False
    assert v1_ml.approval_required is True


# ---------------------------------------------------------------------------
# Phase 5 & 6: Containment, rejection proofs, and Receipt closure gate
# ---------------------------------------------------------------------------
def test_phase5_and_phase6_rotate_prove_and_gate_close(env) -> None:
    db: AfterKillDB = env["db"]
    tracer: ProcessTreeTracer = env["tracer"]
    inv: SecretInventory = env["inventory"]
    feed: BreachFeedImporter = env["feed"]
    corr: CorrelationEngine = env["corr"]
    client: MockAuthClient = env["client"]
    contain: ContainmentEngine = env["contain"]
    receipts: ReceiptBuilder = env["receipts"]

    fake_secret = "ak_fake_live_secret_xyz123"
    fp = sha256_text(fake_secret)
    inv.register_secret("/sandbox/secrets/.env", fp, "demo-app", "demo-api", "critical", "mock_auth_rotate")
    client.register_service("demo-api", fp, kind="api_key")
    sess = client.issue_session("demo-api", fake_secret)
    old_session = sess["session_token"]

    # Pre-rotation sanity: both secret & session currently accepted
    assert client.check_secret("demo-api", fake_secret)[0] == 200
    assert client.verify_session(old_session, "demo-api")[0] == 200

    # Record multi-process exfil + matching breach feed
    db.create_run("run-e2e")
    tracer.record_event("run-e2e", EV_EXEC, pid=2000, ppid=1, comm="sh", path="/bin/sh", timestamp_ns=100)
    tracer.record_event("run-e2e", EV_FORK, pid=2000, child_pid=2001, comm="cat", timestamp_ns=200)
    tracer.record_event("run-e2e", EV_OPENAT, pid=2001, ppid=2000, comm="cat", path="/sandbox/secrets/.env", ret=3, timestamp_ns=300)
    tracer.record_event("run-e2e", EV_FORK, pid=2000, child_pid=2002, comm="nc", timestamp_ns=400)
    tracer.record_event("run-e2e", EV_CONNECT, pid=2002, ppid=2000, comm="nc", dest_ip="10.89.0.2", dest_port=9000, addr_family=2, timestamp_ns=500)
    feed.import_bundle({"bundle_id": "b-e2e", "entries": [{"fingerprint": fp}]})

    incs = corr.correlate_run(
        "run-e2e",
        tracer.get_tree_evidence("run-e2e"),
        rules_matched=["sensitive_file_access(3x)", "reverse_shell"],
        ml_score=-0.42,
    )
    assert len(incs) == 1
    inc_id = incs[0]["incident_id"]
    assert incs[0]["verdict"] == VERDICT_CONFIRMED_PATH

    # Phase 6 gate: CANNOT close before rotation & rejection proof!
    with pytest.raises(ClosureGateError):
        receipts.close_incident(inc_id)

    # Phase 5: Rotate & prove old secret + old session rejected (HTTP 401)
    res = contain.contain_incident(
        inc_id,
        old_secret_value=fake_secret,
        old_session_token=old_session,
    )
    assert res["rotated"] is True
    assert res["sessions_revoked"] == 1
    assert len(res["proofs"]) == 2
    assert all(p["rejected"] and p["http_status"] == 401 for p in res["proofs"])

    # Direct check against mock_auth confirms both are dead
    assert client.check_secret("demo-api", fake_secret)[0] == 401
    assert client.verify_session(old_session, "demo-api")[0] == 401

    # Phase 6: Now closure MUST succeed and receipt includes full tree + actions + proofs
    closed = receipts.close_incident(inc_id)
    assert closed["status"] == "CLOSED"
    assert closed["can_close"] is True
    assert closed["process_tree"]["tree_pids"] == [2000, 2001, 2002]
    assert len(closed["actions"]) >= 2
    assert len(closed["proofs"]) == 2

    # Critical hygiene check: neither secret nor session token ever hit SQLite!
    assert not db.contains_plaintext(fake_secret)
    assert not db.contains_plaintext(old_session)


def test_phase5_ml_only_incident_cannot_auto_rotate(env) -> None:
    db: AfterKillDB = env["db"]
    inv: SecretInventory = env["inventory"]
    corr: CorrelationEngine = env["corr"]
    client: MockAuthClient = env["client"]
    contain: ContainmentEngine = env["contain"]

    fake_secret = "ak_fake_ml_only_secret"
    fp = sha256_text(fake_secret)
    inv.register_secret("/sandbox/secrets/.env", fp, "demo-app", "demo-ml", "critical", "mock_auth_rotate")
    client.register_service("demo-ml", fp)
    db.create_run("run-ml")

    incs = corr.correlate_run(
        "run-ml",
        [{"root_pid": 3000, "comm": "sh", "tree_pids": [3000], "files_read": ["/sandbox/secrets/.env"], "connections": [{"dest_ip": "10.89.0.2", "dest_port": 9000}]}],
        rules_matched=[],
        ml_score=-0.95,
    )
    inc_id = incs[0]["incident_id"]
    res = contain.contain_incident(inc_id, old_secret_value=fake_secret, old_session_token="unused")
    assert res["rotated"] is False
    assert client.check_secret("demo-ml", fake_secret)[0] == 200
