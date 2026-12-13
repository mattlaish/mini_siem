"""Regression contracts for the EH design transfer's first runnable slices."""
import hashlib
import io
import json
from datetime import datetime, timedelta, timezone
import pytest

import attack_coverage
import cloudflare_poller
import db
import detection
from test_ioc_saac import sample_finding
from test_operator_workflows import H, config, web


def test_reviewed_mapping_is_revision_bound_and_read_only(config, web, tmp_path, monkeypatch):
    _, client = web
    path = tmp_path / "enterprise.json"
    data = {"type": "bundle", "objects": [{"type": "attack-pattern", "name": "Synthetic",
             "x_mitre_domains": ["enterprise-attack"],
             "external_references": [{"source_name": "mitre-attack", "external_id": "T1059.001"}],
             "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "execution"}]}]}
    raw = json.dumps(data).encode()
    path.write_bytes(raw)
    digest = hashlib.sha256(raw).hexdigest()
    monkeypatch.setenv("MINISIEM_ATTACK_CATALOG", str(path))
    monkeypatch.setenv("MINISIEM_ATTACK_SHA256", digest)
    monkeypatch.setenv("MINISIEM_ATTACK_VERSION", "20.1")
    assert client.get("/attack-coverage?view=all").status_code == 200
    conn = db.connect(config)
    try:
        assert attack_coverage.read_mappings(conn) == {}
        assert conn.execute("SELECT value FROM app_config WHERE key=?", (detection.CONFIG_KEY,)).fetchone() is None
        conn.rollback()
        rule = next(rule for rule in detection.defaults()["rules"] if rule["enabled"])
        payload = {"technique": "T1059.001", "rule_id": rule["id"], "reason": "=synthetic",
                   "catalog_sha256": digest, "revision": 0}
        url = "/api/detection/attack-coverage/mappings"
        assert client.post(url, json=payload).status_code == 403
        assert client.post(url, headers=H, json=payload).status_code == 200
        assert attack_coverage.projection(conn, attack_coverage.catalog())["techniques"][0]["status"] == "MAPPED_UNVERIFIED"
        csv = client.get("/api/detection/attack-coverage.csv")
        assert csv.status_code == 200
        assert b"'=synthetic" in csv.data
        detection.save_config(conn, detection.load_config(conn), "tester")
        assert attack_coverage.projection(conn, attack_coverage.catalog())["techniques"][0]["status"] == "DISABLED_OR_DRIFTED"
        path.write_bytes(raw + b" ")
        assert client.get("/attack-coverage").status_code == 503
        assert attack_coverage.read_mappings(conn)
    finally:
        conn.close()


def test_cloudflare_preview_uses_fixed_destination_without_ingest(config, web, monkeypatch):
    _, client = web
    def fetch(request, **options):
        assert request.full_url == cloudflare_poller.ENDPOINT
        assert request.get_method() == "POST"
        assert request.get_header("Authorization") == "Bearer synthetic-token"
        body = json.loads(request.data)
        assert "synthetic-token" not in request.data.decode()
        assert options["max_bytes"] == 5 * 1024 * 1024
        return io.BytesIO(json.dumps({"data": {"viewer": {"zones": [{"firewallEventsAdaptive": [
            {"datetime": body["variables"]["filter"]["datetime_geq"], "clientIP": "2001:db8::1"}
        ]}]}}}).encode())
    monkeypatch.setattr(cloudflare_poller.outbound, "open_request", fetch)
    payload = {"auth_scheme": "cloudflare_graphql", "zone_id": "a" * 32, "client_secret": "synthetic-token"}
    result = client.post("/api/pollers/test", headers=H, json=payload)
    assert result.status_code == 200
    assert result.json["events"] == result.json["valid_client_ips"] == 1
    assert b"synthetic-token" not in result.data and b"2001:db8" not in result.data
    monkeypatch.setattr(cloudflare_poller.outbound, "open_request",
                        lambda *a, **k: io.BytesIO(b'{"errors":[{"message":"private provider error"}]}'))
    denied = client.post("/api/pollers/test", headers=H, json=payload)
    assert denied.status_code == 400 and b"private provider error" not in denied.data
    conn = db.connect(config)
    try:
        for query in ("SELECT COUNT(*) AS n FROM logs", "SELECT COUNT(*) AS n FROM api_pollers",
                      "SELECT COUNT(*) AS n FROM ingest_receipts"):
            assert conn.execute(query).fetchone()["n"] == 0
    finally:
        conn.close()


def test_new_only_policy_preserves_reviewed_alert_and_opens_new(config, web):
    _, client = web
    finding = sample_finding()
    finding["correlation"]["new_only"] = True
    conn = db.connect(config)
    try:
        first = detection.emit(conn, finding, 1, "192.0.2.10")
        assert detection.emit(conn, finding, 2, "192.0.2.10") == first
        result = client.post(f"/api/alerts/{first}/workflow", headers=H,
                             json={"status": "acknowledged", "evidence_revision": 2})
        assert result.status_code == 200
        second = detection.emit(conn, finding, 3, "192.0.2.10")
        assert first != second
        rows = conn.execute("SELECT workflow_status,log_ids FROM alerts ORDER BY id").fetchall()
        assert [(row["workflow_status"], row["log_ids"]) for row in rows] == [("acknowledged", "1,2"), ("new", "3")]
    finally:
        conn.close()


def test_advanced_predicate_uses_existing_rule_save_and_simulation(config, web):
    _, client = web
    cfg = detection.defaults()
    cfg["rules"].append({"id": "waf_test", "name": "WAF test", "kind": "match", "scope": "all",
                         "enabled": True, "severity": "warning", "predicate": {"all": [
                             {"any": [{"field": "field.action", "op": "eq", "value": "block"},
                                      {"field": "field.action", "op": "eq", "value": "deny"}]},
                             {"field": "field.score", "op": "gte", "value": 50},
                             {"not": {"field": "field.mode", "op": "eq", "value": "test"}},
                         ]}})
    saved = client.put("/api/detection/config", headers=H, json=cfg)
    assert saved.status_code == 200
    assert saved.json["rules"][-1]["predicate"] == cfg["rules"][-1]["predicate"]
    for event, expected in (
        ({"action": "deny", "score": 50, "mode": "live"}, True),
        ({"action": "deny", "score": 49, "mode": "live"}, False),
        ({"action": "deny", "score": 50}, False),
        ({"action": "deny", "score": 50, "mode": "test"}, False),
    ):
        simulated = client.post("/api/detection/simulate", headers=H, json={"event": event})
        assert simulated.status_code == 200
        assert any(row["rule_id"] == "waf_test" for row in simulated.json["findings"]) is expected
    cfg["rules"][-1]["predicate"] = {"not": {"not": {"not": {"not": {"not": {}}}}}}
    with pytest.raises(ValueError, match="four levels"):
        detection.validate_config(cfg)


def test_cloudflare_live_receipts_checkpoint_and_replay(config, web, monkeypatch):
    import api_poller
    import dashboard
    from event_work import store_batch
    from ingest_journal import Journal
    from listener import Storage

    _, client = web
    payload = {"name": "cloudflare-waf", "auth_scheme": "cloudflare_graphql", "client_id": "a" * 32,
               "client_secret": "fixture-token", "interval_seconds": 60, "initial_lookback_seconds": 60,
               "enabled": True}
    response = client.post("/api/pollers", headers=H, json=payload)
    assert response.status_code == 200, response.json
    rid = response.json["id"]
    saved = client.get("/api/pollers").json[0]
    assert saved["enabled"] == 0 and "fixture-token" not in str(saved)
    assert client.put(f"/api/pollers/{rid}", headers=H, json={"enabled": True}).status_code == 200
    monkeypatch.setattr(dashboard, "_POLLER_MANAGER", None)
    monkeypatch.setattr(api_poller.PollerManager, "start", lambda self: None)
    dashboard.start_poller_manager()
    mgr = dashboard._POLLER_MANAGER
    row = mgr.get_row(rid)
    initial = row["cursor"]
    assert row["client_secret"] != payload["client_secret"]
    monkeypatch.setattr(mgr, "hold_lease", lambda *a: True)
    start = cloudflare_poller.read_cursor(initial)["frontier"]
    item = {"datetime": datetime.fromtimestamp(start + 1, timezone.utc).isoformat(),
            "clientIP": "2001:db8::1", "clientRequestHTTPHost": "example.test", "action": "block"}
    monkeypatch.setattr(cloudflare_poller, "_fetch", lambda *a, **kw: [item, item])
    poller = api_poller._PollerThread(rid, mgr)
    assert poller._cycle(row, 60)
    assert poller._cycle(row, 60)
    journal = Journal(config)
    queued = journal.next_batch(0, 1)
    assert len(queued) == 1 and mgr.get_row(rid)["cursor"] == initial
    store = Storage(db_config=config)
    try:
        def fail_extract(_event):
            raise RuntimeError("fixture write failure")
        with pytest.raises(RuntimeError, match="fixture write failure"):
            store_batch(store, queued, fail_extract)
        assert mgr.get_row(rid)["cursor"] == initial
        assert store.conn.execute("SELECT COUNT(*) AS n FROM ingest_receipts").fetchone()["n"] == 0
        store_batch(store, queued, lambda _: {})
        committed = mgr.get_row(rid)
        assert committed["cursor"] != initial and committed["pulled_count"] == 1
        store_batch(store, queued, lambda _: {})
        journal.acknowledge(queued)
        assert store.conn.execute("SELECT COUNT(*) AS n FROM ingest_receipts").fetchone()["n"] == 1
        assert store.conn.execute("SELECT COUNT(*) AS n FROM event_work").fetchone()["n"] == 1
        log = dict(store.conn.execute("SELECT * FROM logs").fetchone())
        assert log["source_ip"] == "2001:db8::1" and log["peer_ip"] == "cloudflare-waf"
        assert json.loads(log["raw"]) == item
        result = client.get("/api/logs?src=2001%3Adb8%3A%3A1")
        assert result.status_code == 200 and "example.test" in result.get_data(as_text=True)
    finally:
        store.close()


def test_cloudflare_second_saturation_and_oldest_first_partial(monkeypatch):
    state = cloudflare_poller.initial_cursor(60, now=120)
    row = {"id": 1, "name": "test", "client_id": "a"*32, "cursor": state, "client_secret": "encrypted",
           "events_url": cloudflare_poller.ENDPOINT}
    monkeypatch.setattr(cloudflare_poller, "RUN_REQUESTS", 3)
    calls = []

    def full_page(_zone, _secret, since, until, *, limit, timeout):
        calls.append((int(since.timestamp()), int(until.timestamp())))
        return [{"datetime": since.isoformat(), "rayName": str(i)} for i in range(limit)]

    monkeypatch.setattr(cloudflare_poller, "_fetch", full_page)
    batch = cloudflare_poller.plan(row, "fixture", now=64)
    assert calls == [(60, 64), (60, 62), (60, 61)]
    assert batch["partial"] and batch["saturated"] == [60]
    assert batch["next"]["frontier"] == 61 and len(batch["events"]) == cloudflare_poller.PAGE_LIMIT
