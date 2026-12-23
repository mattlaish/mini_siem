"""{{handoff_summary}} in ticket templates: stable alert hand-off text."""
import json
from datetime import datetime, timezone

import pytest

import alert_handoff
import db
import detection
import entity_labels
import ticket_delivery
import workers
from listener import Storage, parse_syslog


@pytest.fixture
def conn(tmp_path):
    cfg = db.config_from_path(str(tmp_path / "t.db"))
    db.initialize(cfg)
    store = Storage(db_config=cfg)
    try:
        event = parse_syslog("<134>Dec 20 12:00:00 DC01 sshd: failed login RAWONLY-55", "198.51.100.7")
        event["hostname"] = "DC01"
        log_id = store.insert_log(event)
        store.conn.commit()
    finally:
        store.close()
    c = db.connect(cfg)
    evidence = {"reason": "Repeated failures", "fields": {"host.name": "DC01", "user.name": "svc"}}
    c.insert_returning_id(
        "INSERT INTO alerts(created_at,rule_name,severity,source_ip,description,log_ids) VALUES(?,?,?,?,?,?)",
        (datetime.now(timezone.utc).isoformat(), "ssh_bruteforce", "critical", "198.51.100.7",
         "6 failed logins" + detection.EVIDENCE_MARKER + json.dumps(evidence), str(log_id)))
    entity_labels.save(c, "host", "dc01", {"label": "Domain controller", "criticality": "critical",
                                           "owner": "IT ops", "note": "private note"}, "alice")
    c.commit()
    yield c
    c.close()


def settings(template):
    return {"enabled": True, "url": "https://tickets.invalid/api", "template": template, "min_severity": "warning"}


def build(alert, st):
    return ticket_delivery.payload(alert, st, workers.render_template, workers.DEFAULT_TICKET_TEMPLATE)


def test_placeholder_fills_a_valid_payload_with_stable_parts(conn):
    st = settings(json.dumps({"title": "[SIEM] {{rule_name}}", "description": "{{handoff_summary}}"}))
    intent, body = ticket_delivery.start(conn, 1, st, build, lambda row: True, 3)
    text = json.loads(body)["description"]
    assert text.startswith("Alert #1: ssh_bruteforce (critical)")
    assert "Why it fired: Repeated failures" in text and "- host.name: DC01" in text
    assert "host: DC01 (Domain controller, importance critical)" in text
    assert "mini-SIEM event IDs (1): 1" in text
    assert "private note" not in text and "IT ops" not in text and "RAWONLY-55" not in text


def test_summary_does_not_change_with_notes_or_status(conn):
    alert = conn.execute("SELECT * FROM alerts WHERE id=1").fetchone()
    before = alert_handoff.ticket_summary(conn, alert)
    conn.execute("INSERT INTO alert_workflow_events(alert_id,at,actor,from_status,to_status,assignee,note,outcome) "
                 "VALUES(1,?,?,?,?,?,?,?)", (datetime.now(timezone.utc).isoformat(), "alice", "new", "acknowledged", "", "n", ""))
    conn.execute("UPDATE alerts SET workflow_status='acknowledged', ai_analysis='later analysis' WHERE id=1")
    conn.commit()
    assert alert_handoff.ticket_summary(conn, conn.execute("SELECT * FROM alerts WHERE id=1").fetchone()) == before


def test_not_built_unless_the_template_asks_and_long_text_is_shortened(conn, monkeypatch):
    monkeypatch.setattr(alert_handoff, "ticket_summary", lambda *a: (_ for _ in ()).throw(AssertionError("built")))
    intent, body = ticket_delivery.start(conn, 1, settings(workers.DEFAULT_TICKET_TEMPLATE), build, lambda row: True, 3)
    assert "ssh_bruteforce" in body
    monkeypatch.undo()
    monkeypatch.setattr(alert_handoff, "TICKET_SUMMARY_LIMIT", 120)
    text = alert_handoff.ticket_summary(conn, conn.execute("SELECT * FROM alerts WHERE id=1").fetchone())
    assert len(text) <= 120 and text.endswith("(shortened; see mini-SIEM)")


def test_correlation_incidents_still_send_metadata_only(conn):
    conn.execute("UPDATE alerts SET rule_name='correlation:burst' WHERE id=1")
    conn.commit()
    st = settings(json.dumps({"description": "{{handoff_summary}}"}))
    body = json.loads(build(dict(conn.execute("SELECT * FROM alerts WHERE id=1").fetchone()), st))
    assert set(body) == {"alert_id", "rule", "severity", "created_at", "evidence_count"}
