"""IOC publication, exact evidence, and revision-guarded alert actions."""

from datetime import datetime, timedelta, timezone

import db
import detection
import pytest
from listener import Storage, parse_syslog
from test_operator_workflows import H, config, web
from threatintel import IOCMatcher


def test_ioc_exact_match_policy_and_evidence(config, web):
    _, client = web
    publication = client.post("/api/iocs/import-quality", headers=H, json={
        "source": "Fixture",
        "records": [
            {"type": "url", "value": "https://example.test/Path?X=1", "confidence": 0, "tlp": "CLEAR"},
            {"type": "domain", "value": "example.test", "tlp": "WHITE"},
            {"type": "ip", "value": "2001:db8::8", "tlp": "AMBER"},
        ],
    })
    assert publication.status_code == 200, publication.get_json()
    assert publication.get_json()["created"] == 2
    assert publication.get_json()["restricted"] == 1
    assert client.put("/api/iocs/policy", headers=H, json={"minimum_confidence": 5, "unknown": "record_only"}).status_code == 200
    store = Storage(db_config=config)
    try:
        matcher = IOCMatcher(store, background=False)
        wrong = {"message": "https://example.test/path?X=1 notexample.test example.test.invalid"}
        assert all(hit["ioc_type"] != "url" for hit in matcher.check(wrong))
        assert not matcher.check({"message": "https://other.test/path/example.test"})
        ev = parse_syslog("https://example.test/Path?X=1", "192.0.2.10")
        log_id = store.insert_log(ev)
        assert matcher.process(log_id, ev) == 2
        assert matcher.process(log_id, ev) == 0
        assert store.conn.execute("SELECT COUNT(*) n FROM alerts").fetchone()["n"] == 0
        result = client.get("/api/iocs/explore", query_string={"type": "url", "value": "https://EXAMPLE.test/Path?X=1"}).get_json()
        assert result["indicator"]["quality"]["confidence"] == 0
        assert result["matches"][0]["evidence"]["decision"] == "BELOW_CONFIDENCE"
        assert result["matches"][0]["evidence"]["log_id"] == log_id
        assert result["matches"][0]["evidence"]["alert_id"] is None
        # Evidence lives with the match row; nothing is written per hit to app_config.
        assert store.conn.execute("SELECT COUNT(*) n FROM app_config WHERE key LIKE 'ioc_match_evidence_v1:%'"
                                  ).fetchone()["n"] == 0
        assert store.conn.execute("SELECT COUNT(*) n FROM ioc_matches WHERE evidence IS NOT NULL"
                                  ).fetchone()["n"] == 2
    finally:
        store.close()


def test_ioc_suppression_keeps_exact_match_and_restore_affects_future_events(config, web):
    _, client = web
    response = client.post("/api/iocs", headers=H, json={"value": "2001:db8::8", "ioc_type": "ip"})
    assert response.status_code == 200, response.get_json()
    ioc_id = response.get_json()["id"]
    route = f"/api/iocs/{ioc_id}/suppression"
    assert client.put(route, headers=H, json={"reason": "KNOWN_SERVICE", "note": "Fixture", "hours": 1}).status_code == 200
    store = Storage(db_config=config)
    try:
        matcher = IOCMatcher(store, background=False)
        ev = parse_syslog("network event", "192.0.2.10")
        first = store.insert_log(ev)
        assert matcher.process(first, ev, {"dst": "2001:0db8:0::8"}) == 1
        assert client.delete(route, headers=H).status_code == 200
        second = store.insert_log(ev)
        assert matcher.process(second, ev, {"dst": "2001:db8::8"}) == 1
        result = client.get("/api/iocs/explore", query_string={"type": "ip", "value": "2001:db8::8"}).get_json()
        promoted, suppressed = (row["evidence"] for row in result["matches"])
        assert promoted["alert_id"] and promoted["matched_fields"] == ["destination_ip"]
        assert suppressed["decision"] == "SUPPRESSED" and suppressed["alert_id"] is None
    finally:
        store.close()


def test_owner_setup_moves_legacy_match_evidence_out_of_app_config(config, web):
    import json
    _, client = web
    response = client.post("/api/iocs", headers=H, json={"value": "198.51.100.77", "ioc_type": "ip"})
    ioc_id = response.get_json()["id"]
    conn = db.connect(config)
    try:
        # A match recorded by an earlier release: evidence only in app_config.
        match_id = conn.insert_returning_id(
            "INSERT INTO ioc_matches(matched_at,ioc_id,ioc_type,ioc_value,threat,log_id) VALUES (?,?,?,?,?,?)",
            (datetime.now(timezone.utc).isoformat(), ioc_id, "ip", "198.51.100.77", "fixture", 42))
        legacy = {"ioc_id": ioc_id, "log_id": 42, "match_id": match_id, "decision": "RECORDED", "alert_id": None}
        conn.execute("INSERT INTO app_config(key,value) VALUES(?,?)",
                     (f"ioc_match_evidence_v1:42:{ioc_id}", json.dumps(legacy)))
        conn.commit()
        before = client.get("/api/iocs/explore", query_string={"type": "ip", "value": "198.51.100.77"}).get_json()
        assert before["matches"][0]["evidence"]["decision"] == "RECORDED"      # read through the fallback
        db.ensure_ioc_match_evidence_schema(conn)
        assert json.loads(conn.execute("SELECT evidence FROM ioc_matches WHERE id=?", (match_id,)
                                       ).fetchone()["evidence"])["decision"] == "RECORDED"
        assert conn.execute("SELECT COUNT(*) n FROM app_config WHERE key LIKE 'ioc_match_evidence_v1:%'"
                            ).fetchone()["n"] == 0
        after = client.get("/api/iocs/explore", query_string={"type": "ip", "value": "198.51.100.77"}).get_json()
        assert after["matches"][0]["evidence"]["match_id"] == match_id
    finally:
        conn.close()


def sample_finding():
    return {
        "rule_id": "account_change", "config_revision": 1, "reason": "Account changed",
        "severity": "critical", "event_time_utc": datetime.now(timezone.utc).isoformat(),
        "fields": {"host.name": "dc1", "field.actor": "operator", "field.target": "account",
                   "field.session": "session1", "field.operation": "add"},
        "correlation": {"window_seconds": 20, "fields": {
            role: "field." + role for role in ("actor", "target", "session", "operation")
        }},
    }


@pytest.mark.parametrize("different", ["actor", "target", "session", "operation", "missing", "expired"])
def test_uncertain_or_different_operation_creates_distinct_alert(config, different):
    import copy
    conn = db.connect(config)
    try:
        original = sample_finding()
        changed = copy.deepcopy(original)
        if different == "missing":
            del changed["fields"]["field.session"]
        elif different == "expired":
            changed["event_time_utc"] = (datetime.fromisoformat(original["event_time_utc"]) + timedelta(seconds=21)).isoformat()
        else:
            changed["fields"]["field." + different] += "_different"
        assert detection.emit(conn, original, 1, "192.0.2.10") != detection.emit(conn, changed, 2, "192.0.2.10")
    finally:
        conn.close()


def test_saac_requires_review_after_new_evidence_and_does_not_merge_closed(config, web):
    _, client = web
    finding = sample_finding()
    conn = db.connect(config)
    try:
        alert = detection.emit(conn, finding, 1, "192.0.2.10")
        url = f"/api/alerts/{alert}/workflow"
        assert client.post(url, headers=H, json={"status": "acknowledged", "evidence_revision": 1}).status_code == 200
        assert detection.emit(conn, finding, 2, "192.0.2.10") == alert
        stale_close = client.post(url, headers=H, json={"status": "closed", "evidence_revision": 1})
        assert stale_close.status_code == 409 and "evidence requires review" in stale_close.get_json()["error"]
        assert client.post(url, headers=H, json={"status": "resolved", "evidence_revision": 1,
                                                 "review_evidence": True}).status_code == 409
        latest = client.get(f"/api/detection/alerts/{alert}/evidence").get_json()["alert"]
        assert latest["workflow_status"] == "new"
        assert latest["detection_evidence"]["renotify_revision"] == 2
        assert client.get("/api/alert-review-notices").get_json()[0]["alert_id"] == alert
        assert client.post(url, headers=H, json={"status": "resolved", "evidence_revision": 2}).status_code == 409
        assert client.post(url, headers=H, json={"status": "resolved", "evidence_revision": 2,
                                                 "review_evidence": True}).status_code == 400   # no outcome
        assert client.post(url, headers=H, json={"status": "resolved", "evidence_revision": 2, "outcome": "true_positive",
                                                 "review_evidence": True}).status_code == 200
        assert client.post(url, headers=H, json={"status": "closed", "evidence_revision": 2}).status_code == 200
        assert detection.emit(conn, finding, 3, "192.0.2.10") != alert
    finally:
        conn.close()
