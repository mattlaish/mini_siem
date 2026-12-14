"""Acceptance for multi-source inventory, managed windows and delivery custody."""
from datetime import datetime, timedelta, timezone
import json

import attack_coverage
import db
import detection
import saac
from event_work import EventWorker, store_batch
from ingest_journal import Journal
from listener import Storage, parse_syslog
import ticket_delivery
from test_operator_workflows import H, config, web
import workers


def test_multisource_analysis_freezes_scope_and_interleaves_sources(config, web, monkeypatch):
    import attack_inventory
    _, client = web
    monkeypatch.setattr(attack_coverage, "catalog", lambda: ("20.1", "a" * 64, {}))
    monkeypatch.setattr(attack_inventory, "PAGE", 1)
    store = Storage(db_config=config)
    try:
        for source in ("source-a", "source-b", "source-a", "source-c"):
            store.insert_log(parse_syslog('{"message":"fixture"}', source), {"action": "deny"})
        store.conn.commit()
        url = "/api/detection/attack-coverage/analyses"
        overlap = {"sources": ["source-a", "source-a"], "hours": 24}
        assert client.post(url, headers=H, json=overlap).status_code == 400
        opened = client.post(url, headers=H, json={"sources": ["source-b", "source-a"], "hours": 24})
        assert opened.status_code == 200
        job = opened.json
        assert job["sources"] == ["source-a", "source-b"]
        route = url + "/" + job["id"] + "/resume"
        one = client.post(route, headers=H, json={}).json
        assert [part["scanned"] for part in one["source_results"]] == [1, 0]
        two = client.post(route, headers=H, json={}).json
        assert [part["scanned"] for part in two["source_results"]] == [1, 1]
        done = client.post(route, headers=H, json={}).json
        assert done["status"] == "COMPLETE" and done["scanned"] == 3
        assert done["fields"]["field.action"] == 3 and len(done["content_sha256"]) == 64
        assert all(len(part["content_sha256"]) == 64 for part in done["source_results"])
    finally:
        store.close()


def _rule(rule_id, value, execution):
    return {"id": rule_id, "name": rule_id, "kind": "match", "scope": "all", "enabled": True,
            "severity": "warning", "conditions": [{"field": "message", "op": "equals", "value": value}],
            "execution": execution}


def test_threshold_and_sequence_commit_complete_evidence_only(config):
    store = Storage(db_config=config)
    cfg = detection.defaults()
    cfg["rules"] += [
        _rule("threshold_fixture", "burst", {"mode": "threshold", "seconds": 60, "count": 2,
                                            "group_fields": ["source.ip"]}),
        _rule("sequence_fixture", "first", {"mode": "sequence", "seconds": 60, "group_fields": ["source.ip"],
                                           "then": {"field": "message", "op": "eq", "value": "second"}}),
    ]
    detection.save_config(store.conn, cfg, "fixture")
    journal = Journal(config)
    worker = EventWorker(config)
    try:
        def put(source, message):
            journal.submit(json.dumps({"message": message}), source)
            batch = journal.next_batch(0, 1)
            store_batch(store, batch, lambda _: {})
            journal.acknowledge(batch)
            assert worker.run_once("rules")
        put("source-a", "burst")
        put("source-b", "burst")
        put("source-a", "second")
        assert store.conn.execute("SELECT COUNT(*) AS n FROM alerts").fetchone()["n"] == 0
        put("source-a", "burst")
        put("source-a", "first")
        put("source-a", "second")
        rows = store.conn.execute("SELECT rule_name,log_ids FROM alerts ORDER BY id").fetchall()
        assert [tuple(row) for row in rows] == [("threshold_fixture", "1,4"), ("sequence_fixture", "5,6")]
    finally:
        worker.close()
        store.close()


def test_absence_latches_and_heartbeat_resets(config):
    from detection_windows import observe, tick_absence
    conn = db.connect(config)
    cfg = detection.defaults()
    rule = _rule("absence_fixture", "heartbeat", {"mode": "absence", "seconds": 60,
                                                "targets": [{"source": "collector-1", "host": "host-1"}]})
    cfg["rules"].append(rule)
    cfg = detection.save_config(conn, cfg, "fixture")
    activation = datetime.fromisoformat(cfg["updated_at"])
    try:
        for elapsed in (61, 62):
            tick_absence(conn, cfg, activation + timedelta(seconds=elapsed))
            conn.commit()
        assert conn.execute("SELECT COUNT(*) AS n FROM alerts WHERE rule_name='absence_fixture'").fetchone()["n"] == 1
        observe(conn, cfg, rule, {"fields": {"host.name": "host-1"}}, 42,
                {"received_at": (activation + timedelta(seconds=65)).isoformat(), "_receive_source": "collector-1"})
        tick_absence(conn, cfg, activation + timedelta(seconds=66))
        conn.commit()
        assert conn.execute("SELECT COUNT(*) AS n FROM alerts WHERE rule_name='absence_fixture'").fetchone()["n"] == 1
        tick_absence(conn, cfg, activation + timedelta(seconds=126))
        conn.commit()
        rows = conn.execute("SELECT log_ids FROM alerts WHERE rule_name='absence_fixture' ORDER BY id").fetchall()
        assert [row["log_ids"] for row in rows] == ["", "42"]
    finally:
        conn.close()


def test_ticket_delivery_intent_precedes_network_and_unknown_is_not_resent(config, web, monkeypatch):
    _, client = web
    conn = db.connect(config)
    try:
        alert_id = conn.insert_returning_id(
            "INSERT INTO alerts(created_at,rule_name,severity,description,log_ids) VALUES(?,?,?,?,?)",
            (datetime.now(timezone.utc).isoformat(), "correlation:test", "warning", "private field", "1"))
        conn.commit()
        timestamps = []
        settings = {"enabled": True, "url": "https://example.invalid/tickets"}
        def uncertain(_url, **kwargs):
            check = db.connect(config)
            try:
                row = check.execute("SELECT ticket_status FROM alerts WHERE id=?", (alert_id,)).fetchone()
                intent = ticket_delivery._read(check, alert_id)
                assert row["ticket_status"] == "sending"
                assert kwargs["headers"]["Idempotency-Key"] == intent["identity"]
                assert "private field" not in kwargs["body"]
                timestamps.append(intent["claimed_at"])
            finally:
                check.close()
            raise TimeoutError("fixture")
        monkeypatch.setattr(workers, "_http", uncertain)
        worker = workers.TicketWorker(lambda: db.connect(config), lambda: settings)
        assert worker.run_once() == worker.run_once() == 0 and len(timestamps) == 1
        route = f"/api/tickets/deliveries/{alert_id}"
        assert client.post(route, json={"action": "retry"}).status_code == 403
        assert client.post(route, headers=H, json={"action": "retry"}).status_code == 409
        assert client.post(route, headers=H, json={"action": "confirm", "reference": "TICKET-42"}).json["status"] == "created"
        assert client.post(route, headers=H, json={"action": "retry"}).status_code == 409
        assert client.get("/alert-delivery").status_code == 200
    finally:
        conn.close()


def test_held_incident_requires_explicit_evidence_review(config, web):
    _, client = web
    conn = db.connect(config)
    try:
        conn.execute("INSERT INTO app_config(key,value) VALUES(?,?)", ("ticket_enabled", "true"))
        conn.execute("INSERT INTO app_config(key,value) VALUES(?,?)", ("ticket_url", "https://example.invalid/tickets"))
        incident = {"policy_id": "fixture", "evidence": [{"log_id": 12}], "historical_review": True}
        alert_id = conn.insert_returning_id(
            "INSERT INTO alerts(created_at,rule_name,severity,description,log_ids,ticket_status) VALUES(?,?,?,?,?,?)",
            (datetime.now(timezone.utc).isoformat(), "correlation:fixture", "warning",
             "Incident" + saac.CORRELATION_MARKER + json.dumps(incident), "12", "held"))
        conn.commit()
        delivery = f"/api/tickets/deliveries/{alert_id}"
        workflow = f"/api/alerts/{alert_id}/workflow"
        assert client.post(delivery, headers=H, json={"action": "approve"}).status_code == 409
        assert client.post(workflow, headers=H, json={"status": "acknowledged"}).status_code == 409
        assert client.post(workflow, headers=H,
                           json={"status": "acknowledged", "evidence_revision": 1}).status_code == 200
        result = client.post(delivery, headers=H, json={"action": "approve"})
        assert result.status_code == 200 and result.json["status"] == "approved"
    finally:
        conn.close()


def test_tls_email_uses_same_intent_and_metadata_only(config, web, monkeypatch):
    import alert_mail
    from web_blueprints import tickets
    _, client = web
    for suffix, value in {"HOST": "relay.example.test", "FROM": "alerts@example.test",
                          "TO": "soc@example.test"}.items():
        monkeypatch.setenv("MINISIEM_ALERT_SMTP_" + suffix, value)
    monkeypatch.setenv("MINISIEM_ALERT_DELIVERY_TRANSPORT", "smtp")
    assert client.get("/api/tickets/config").json["transport"] == "smtp"
    conn = db.connect(config)
    try:
        conn.execute("INSERT INTO app_config(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                     ("ticket_enabled", "true"))
        alert_id = conn.insert_returning_id(
            "INSERT INTO alerts(created_at,rule_name,severity,description,log_ids) VALUES(?,?,?,?,?)",
            (datetime.now(timezone.utc).isoformat(), "fixture", "warning", "private command", "1,2"))
        conn.commit()
        messages = []
        def relay(settings, body, identity):
            mail = alert_mail._message(settings, body, identity)
            assert "private command" not in str(mail) and "Evidence references: 2" in str(mail)
            assert mail["Message-ID"] == "<" + identity + "@example.test>"
            messages.append(identity)
            return 250, "mail:" + identity
        monkeypatch.setattr(alert_mail, "send", relay)
        worker = workers.TicketWorker(lambda: db.connect(config), tickets.get_ticket_settings)
        assert worker.run_once() == 1 and worker.run_once() == 0 and len(messages) == 1
        row = conn.execute("SELECT ticket_status,ticket_ref FROM alerts WHERE id=?", (alert_id,)).fetchone()
        assert tuple(row) == ("created", "mail:" + messages[0])
    finally:
        conn.close()


def test_probe_compatible_sqlite_options_preserve_existing_database(tmp_path):
    import sqlite3
    new = db.config_from_path(str(tmp_path / "new.db"))
    db.initialize(new)
    conn = db.connect(new)
    try:
        assert conn.execute("PRAGMA auto_vacuum").fetchone()[0] == 2
        assert conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
    finally:
        conn.close()
    old_path = tmp_path / "old.db"
    with sqlite3.connect(old_path) as raw:
        raw.execute("CREATE TABLE retained(value TEXT)")
        raw.execute("INSERT INTO retained VALUES('evidence')")
    raw.close()
    old = db.config_from_path(str(old_path))
    db.initialize(old)
    conn = db.connect(old)
    try:
        assert conn.execute("PRAGMA auto_vacuum").fetchone()[0] == 0
        assert conn.execute("SELECT value FROM retained").fetchone()["value"] == "evidence"
    finally:
        conn.close()
    config_path = tmp_path / "db-config.json"
    config_path.write_text(json.dumps({"backend": "sqlite", "archive": {"hot_days": 18},
                                      "maintenance": {"incremental_vacuum_pages": 500}}))
    parsed = db.load_config(str(config_path))
    assert parsed["archive"]["hot_days"] == 18 and parsed["archive"]["mode"] == db.DEFAULT_CONFIG["archive"]["mode"]
    assert parsed["maintenance"]["incremental_vacuum_pages"] == 500
    assert parsed["maintenance"].keys() == db.DEFAULT_CONFIG["maintenance"].keys()
