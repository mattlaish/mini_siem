"""Operator progress, incident scope and saved-search permission boundaries."""
from datetime import datetime, timedelta, timezone
import json

import pytest

import collection_status as collection
import db
from ingest_journal import Journal
from listener import Storage, parse_syslog
from event_work import store_batch
from session_helpers import sign_in, set_role


@pytest.fixture
def config(tmp_path):
    cfg = db.config_from_path(str(tmp_path / "events.db"))
    cfg["_path"] = str(tmp_path / "db-config.json")
    (tmp_path / "db-config.json").write_text(json.dumps(cfg), encoding="utf-8")
    db.initialize(cfg)
    return cfg


def observation(config):
    journal = Journal(config)
    settings = collection.effective_settings(config)
    with journal.connect() as conn:
        conn.execute("INSERT INTO journal_runtime(id,settings) VALUES(1,?) ON CONFLICT(id) DO UPDATE SET settings=excluded.settings",
                     (json.dumps({"generation": "test", "effective_settings": settings}),))
    return {"listener": "READY", "ingest_workers_alive": 2, "detection_workers_alive": 1,
            "effective_settings": settings, "generation": "test"}


def test_source_progress_is_atomic_and_failure_is_stage_specific(config):
    live = observation(config)
    journal = Journal(config)
    journal.submit("source evidence", "Cloud-Source")
    store = Storage(db_config=config)
    try:
        batch = journal.next_batch(0, 1)
        store_batch(store, batch, lambda _: {})
        # Ambiguous replay still creates one unit of evidence/work.
        store_batch(store, batch, lambda _: {})
        journal.acknowledge(batch)
        journal.acknowledge(batch)
        store.conn.execute("UPDATE event_work SET rules_error='OperationalError',rules_attempts=1,rules_retry=9999999999,ioc_done=1")
        store.conn.commit()
        result = collection.describe(store.conn, config, live)
        source = result["sources"][0]
        assert source["source"] == "cloud-source" and source["stored"] == source["accepted"] == 1
        assert source["queued"] == 0 and source["checks"] == {"rules": 1, "ioc": 0, "forward": 1}
        assert result["stages"]["rules"]["state"] == "retrying"
        assert result["stages"]["ioc"]["state"] == "ready"
        assert result["failures"][0]["retry_at"] == 9999999999
        assert "OperationalError" not in result["failures"][0]["reason"]
    finally:
        store.close()


def test_activation_compares_all_effective_settings_and_rejects_stale_confirmation(config):
    live = observation(config)
    conn = db.connect(config)
    try:
        changed = {"detection_workers": 2, "spool_max_bytes": 1024**3, "source_assignments": {"192.0.2.1": 1}}
        result = collection.describe(conn, config, live, changed)
        assert set(result["settings"]["pending_changes"]) == set(changed)
        assert result["settings"]["state"] == "restart_required"
        live["listener"] = "STALE"
        assert collection.describe(conn, config, live, changed)["settings"]["state"] == "unknown"
    finally:
        conn.close()


def test_rate_sampling_uses_observed_counters_and_handles_worker_reset(config):
    observation(config)
    local = collection.local_snapshot(config)
    assert collection.sample_rates(local, None, 100)[0]["available"] is False
    _, previous = collection.sample_rates(local, None, 100)
    local["journal"].update(accepted=20, stored=10, queued=10)
    rates, previous = collection.sample_rates(local, previous, 105)
    assert rates["per_second"]["accepted"] == 4 and rates["per_second"]["stored"] == 2
    assert rates["receive_backlog_change"] == 10
    local["runtime"]["generation"] = "replacement"
    assert collection.sample_rates(local, previous, 110)[0]["available"] is False


def test_readonly_observations_refuse_a_buffer_for_another_database(config):
    from ingest_journal import directory, status_from_disk
    Journal(config).submit("retained input", "source")
    other = db.config_from_path(config["sqlite"]["path"] + ".other")
    other["ingest"] = {"spool_directory": str(directory(config))}
    assert collection.local_snapshot(other)["available"] is False
    assert status_from_disk(other) is None
    assert Journal(config).stats()["queued"] == 1
    conn = db.connect(config)
    try:
        live = {**observation(config), "rates": {"available": True}}
        result = collection.describe(conn, other, live)
        assert result["rates"]["available"] is False
        assert "another database" in result["observation_warning"]
    finally:
        conn.close()


def test_same_named_cloud_connections_have_explicit_combined_observations(config):
    live = observation(config)
    conn = db.connect(config)
    try:
        for name, error in (("Cloud", "OperationalError"), ("cloud", "")):
            conn.execute("INSERT INTO api_pollers(name,events_url,enabled,last_error) VALUES(?,?,1,?)",
                         (name, "https://example.invalid/events", error))
        conn.commit()
        source = collection.describe(conn, config, live)["sources"][0]
        assert source["source"] == "cloud" and len(source["connections"]) == 2
        assert source["state"] == "connection_failed"
        assert source["connections"][0]["failed"] and not source["connections"][1]["failed"]
    finally:
        conn.close()


@pytest.fixture
def web(config, monkeypatch):
    import dashboard
    from web_blueprints import workflow
    monkeypatch.setattr(dashboard, "DB_CONFIG", config)
    monkeypatch.setattr(workflow, "_cache", {})
    monkeypatch.setattr(dashboard.app, "_got_first_request", False)
    dashboard.init_auth(None)
    client = dashboard.app.test_client()
    sign_in(dashboard, client, csrf="flow")
    return dashboard, client


H = {"X-CSRF-Token": "flow"}


def test_saved_views_are_personal_or_admin_managed_and_require_csrf(web):
    dashboard, client = web
    assert client.post("/api/search-views", json={"name": "my view"}).status_code == 403
    set_role(dashboard, client, "viewer")
    assert client.post("/api/search-views", json={"name": "shared", "scope": "shared"}, headers=H).status_code == 403
    result = client.post("/api/search-views", json={"name": "My literal view", "query": "feq_query=%21special%2A%25&clock=received"}, headers=H)
    assert result.status_code == 200
    view_id = result.get_json()["id"]
    other = dashboard.app.test_client()
    sign_in(dashboard, other, "another", "viewer", csrf="flow")
    assert other.get("/api/search-views").get_json() == []
    assert other.delete("/api/search-views", json={"id": view_id}, headers=H).status_code == 404
    assert len(client.get("/api/search-views").get_json()) == 1
    assert client.post("/api/search-views", json={"name": "unsafe", "query": "return=https%3A%2F%2Fexample.com"}, headers=H).status_code == 400


def seed(config):
    now = datetime.now(timezone.utc).replace(microsecond=0)
    store = Storage(db_config=config)
    ids = []
    try:
        for delta in (0, -7200):
            event = parse_syslog("host activity", "cloud-source")
            event.update(hostname="WEB1", received_at=(now+timedelta(seconds=delta)).isoformat())
            ids.append(store.insert_log(event, fields={"user.name": "alice", "query": "!special*%"}))
        alert_id = store.insert_alert("synthetic_rule", "warning", "203.0.113.9", "Synthetic workflow evidence", ids[:1])
    finally:
        store.close()
    return now, ids, alert_id


def test_context_carries_entities_evidence_and_historical_window(web, config):
    _, client = web
    now, ids, alert_id = seed(config)
    context = client.get(f"/api/alerts/{alert_id}/context").get_json()
    pairs = [(e["kind"], e["value"]) for e in context["entities"]]      # each also carries its analyst label
    assert ("host", "WEB1") in pairs and ("account", "alice") in pairs
    assert context["evidence_ids"] == ids[:1] and context["sample"] == "host activity"
    assert datetime.fromisoformat(context["window"]["from"]) < now < datetime.fromisoformat(context["window"]["to"])


@pytest.mark.parametrize("kind,value", [("host", "WEB1"), ("account", "alice")])
def test_named_investigation_and_log_search_share_fixed_receipt_window(web, config, kind, value):
    _, client = web
    now, ids, _ = seed(config)
    period = {"from": (now-timedelta(minutes=5)).isoformat(), "to": (now+timedelta(minutes=5)).isoformat()}
    result = client.post("/api/investigate/ip", json={"ip": value, "entity_type": kind, **period}, headers=H)
    assert result.status_code == 200, result.get_json()
    assert [row["id"] for row in result.get_json()["events"]] == ids[:1]
    filters = {"hostname": value} if kind == "host" else {"feq_user.name": value}
    logs = client.get("/api/logs", query_string={**filters, **period, "clock": "received"}).get_json()
    assert [row["id"] for row in logs] == ids[:1]
    assert client.post("/api/investigate/ip", json={"ip": value, "entity_type": kind, "from": "2020-01-01T00:00:00Z", "to": "2021-01-01T00:00:00Z"}, headers=H).status_code == 400


def test_visual_operators_preserve_literal_punctuation_and_source_identity(web, config):
    _, client = web
    _, ids, _ = seed(config)
    for key, value in (("feq_query", "!special*%"), ("fpre_query", "!special*"), ("fcontains_query", "special*%")):
        rows = client.get("/api/logs", query_string={key: value, "peer": "cloud-source"}).get_json()
        assert {row["id"] for row in rows} == set(ids)
    assert client.get("/api/logs", query_string={"fcontains_query": "not-present"}).get_json() == []


def test_collection_read_access_does_not_grant_configuration_writes(web, config):
    dashboard, client = web
    observation(config)
    set_role(dashboard, client, "viewer")
    data = client.get("/api/collection").get_json()
    assert set(data["settings"]) == {"state"}
    assert client.get("/sources").status_code == 200
    assert client.post("/api/ingest-settings", json={"processes": 1}, headers=H).status_code == 403
