"""Destination schema 45 acceptance for the expanded EH transfer."""
from datetime import datetime, timedelta, timezone

import attack_coverage
import detection
import detection_correlation
from event_work import EventWorker, store_batch
from ingest_journal import Journal
from listener import Storage, parse_syslog
import pytest
from test_operator_workflows import H, config, web


def test_source_inventory_resumes_and_never_scans_on_get(config, web, monkeypatch):
    import attack_inventory
    _, client = web
    monkeypatch.setattr(attack_coverage, "catalog", lambda: ("20.1", "a" * 64, {}))
    monkeypatch.setattr(attack_inventory, "PAGE", 1)
    store = Storage(db_config=config)
    try:
        for source in ("source-a", "source-b", "source-a"):
            store.insert_log(parse_syslog('{"app":"fixture","message":"sample"}', source), {"action": "deny"})
        store.conn.commit()
        url = "/api/detection/attack-coverage/analyses"
        body = {"source": "source-a", "hours": 24}
        assert client.post(url, json=body).status_code == 403
        job = client.post(url, headers=H, json=body).json
        assert job["status"] == "PENDING" and job["scanned"] == 0
        resume = url + "/" + job["id"] + "/resume"
        first = client.post(resume, headers=H, json={}).json
        assert first["status"] == "PENDING" and first["scanned"] == 1
        assert client.get("/attack-coverage").status_code == 200
        result = client.post(resume, headers=H, json={}).json
        assert result["status"] == "COMPLETE" and result["scanned"] == 2
        assert result["fields"]["field.action"] == 2 and len(result["content_sha256"]) == 64
        assert client.post(resume, headers=H, json={}).json == result
    finally:
        store.close()


def rule_config():
    cfg = detection.defaults()
    for rid, value in (("first_behavior", "first"), ("other_behavior", "second")):
        cfg["rules"].append({"id": rid, "name": rid, "kind": "match", "scope": "all", "enabled": True,
                             "severity": "warning", "conditions": [{"field": "message", "op": "contains", "value": value}]})
    return cfg


def test_correlation_error_keeps_first_layer_and_one_event_counts_once(config, web, monkeypatch):
    _, client = web
    assert client.put("/api/detection/config", headers=H, json=rule_config()).status_code == 200
    path = "/api/detection/correlation-policies"
    policy = {"name": "Fixture multi-hit", "mode": "combination", "scope": "log_source",
              "members": {"first_behavior": "one", "other_behavior": "two"}, "window_minutes": 10,
              "threshold": 2, "cooldown_minutes": 10, "severity": "error"}
    response = client.post(path, headers=H, json=policy)
    assert response.status_code == 200 and not response.json["enabled"]
    assert client.put(path + "/" + response.json["id"], headers=H, json={"enabled": True}).status_code == 200
    journal = Journal(config)
    store = Storage(db_config=config)
    worker = EventWorker(config)
    try:
        def put(line):
            journal.submit(line, "source-a")
            batch = journal.next_batch(0, 1)
            store_batch(store, batch, lambda _: {})
            journal.acknowledge(batch)
        put("first and second")
        assert worker.run_once("rules")
        def fail(*_):
            raise RuntimeError("correlation failure")
        with monkeypatch.context() as patch:
            patch.setattr(detection_correlation, "consume", fail)
            with pytest.raises(RuntimeError, match="correlation failure"):
                worker.run_once("correlation")
        assert store.conn.execute("SELECT COUNT(*) AS n FROM alerts").fetchone()["n"] == 2
        store.conn.execute("UPDATE event_work SET rules_retry=0 WHERE rules_done=2")
        store.conn.commit()
        assert worker.run_once("correlation")
        assert store.conn.execute("SELECT COUNT(*) AS n FROM alerts").fetchone()["n"] == 2
        put("second")
        assert worker.run_once("rules") and worker.run_once("correlation")
        incident = store.conn.execute("SELECT * FROM alerts WHERE rule_name LIKE 'correlation:%'").fetchone()
        assert incident and incident["ticket_status"] == "held" and len(incident["log_ids"].split(",")) == 2
        assert client.get("/detection-correlations").status_code == 200
    finally:
        worker.close()
        store.close()


def test_bad_rule_exclusion_leaves_first_layer_enabled():
    cfg = rule_config()
    rule = cfg["rules"][-1]
    exclusion = {"id": "test_scope", "reason": "approved test", "enabled": True,
                 "expires_at": (datetime.now(timezone.utc) + timedelta(days=1)).isoformat(),
                 "predicate": {"field": "host.name", "op": "eq", "value": "fixture"}}
    rule["rule_exclusions"] = [exclusion]
    detection.validate_config(cfg, strict=True)
    fields = {"host.name": "fixture", "message": "second"}
    assert detection.evaluate(cfg, fields)["suppressed"][0]["exclusion_id"] == "test_scope"
    exclusion["predicate"]["op"] = "bad"
    assert detection.evaluate(cfg, fields)["findings"][0]["rule_id"] == rule["id"]
