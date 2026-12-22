"""Alert outcome: required when resolving, corrected while done, cleared on reopen."""
import sqlite3
from datetime import datetime, timezone

import pytest

import alert_workflow
import db
from session_helpers import sign_in

H = {"X-CSRF-Token": "t"}


@pytest.mark.parametrize("current,target,requested,existing,expected", [
    ("new", "resolved", "false_positive", "", "false_positive"),
    ("investigating", "resolved", "TRUE_POSITIVE", "", "true_positive"),
    ("resolved", "closed", "", "benign", "benign"),            # kept
    ("resolved", "closed", "duplicate", "benign", "duplicate"),  # corrected
    ("closed", "closed", "unknown", "benign", "unknown"),
    ("resolved", "investigating", "", "benign", ""),           # reopen clears
    ("new", "acknowledged", "", "", ""),
])
def test_next_outcome(current, target, requested, existing, expected):
    assert alert_workflow.next_outcome(current, target, requested, existing) == expected


def test_next_outcome_refusals():
    with pytest.raises(alert_workflow.OutcomeRequired):
        alert_workflow.next_outcome("new", "resolved", "", "")
    with pytest.raises(ValueError):
        alert_workflow.next_outcome("new", "investigating", "benign", "")
    with pytest.raises(ValueError):
        alert_workflow.normalize_outcome("maybe")


@pytest.fixture
def app(tmp_path, monkeypatch):
    import dashboard
    cfg = db.config_from_path(str(tmp_path / "outcome.db"))
    monkeypatch.setattr(dashboard, "DB_CONFIG", cfg)
    dashboard.init_auth(None)
    db.initialize(cfg)
    conn = db.connect(cfg)
    for _ in range(3):
        conn.execute("INSERT INTO alerts(created_at,rule_name,severity,source_ip,description,log_ids) "
                     "VALUES(?,?,?,?,?,?)", (datetime.now(timezone.utc).isoformat(), "ssh_bruteforce",
                                             "critical", "203.0.113.5", "burst", ""))
    conn.commit()
    conn.close()
    client = dashboard.app.test_client()
    sign_in(dashboard, client, "alice", "analyst")
    return client


def test_api_requires_records_corrects_and_clears_the_outcome(app):
    url = "/api/alerts/1/workflow"
    missing = app.post(url, json={"status": "resolved"}, headers=H)
    assert missing.status_code == 400 and "outcome" in missing.get_json()["error"]
    assert app.post(url, json={"status": "resolved", "outcome": "maybe"}, headers=H).status_code == 400
    assert app.post(url, json={"status": "acknowledged", "outcome": "benign"}, headers=H).status_code == 409
    done = app.post(url, json={"status": "resolved", "outcome": "false_positive", "note": "scanner"}, headers=H)
    assert done.status_code == 200 and done.get_json()["workflow_outcome"] == "false_positive"
    closed = app.post(url, json={"status": "closed"}, headers=H).get_json()
    assert closed["workflow_outcome"] == "false_positive"
    fixed = app.post(url, json={"outcome": "benign"}, headers=H).get_json()
    assert fixed["workflow_status"] == "closed" and fixed["workflow_outcome"] == "benign"
    reopened = app.post(url, json={"status": "investigating"}, headers=H).get_json()
    assert reopened["workflow_outcome"] == ""
    history = [(e["to_status"], e["outcome"]) for e in app.get(url).get_json()["events"]]
    assert history == [("resolved", "false_positive"), ("closed", "false_positive"),
                       ("closed", "benign"), ("investigating", "")]


def test_bulk_resolve_needs_one_outcome_for_all(app):
    body = {"ids": [1, 2, 3], "status": "resolved"}
    assert app.post("/api/alerts/workflow/bulk", json=body, headers=H).status_code == 400
    done = app.post("/api/alerts/workflow/bulk", json={**body, "outcome": "duplicate"}, headers=H).get_json()
    assert sorted(done["updated"]) == [1, 2, 3]
    rows = app.get("/api/alerts").get_json()
    assert {a["workflow_outcome"] for a in rows} == {"duplicate"}
    again = app.post("/api/alerts/workflow/bulk", json={"ids": [1], "outcome": "duplicate"}, headers=H).get_json()
    assert again["unchanged"] == [1]


def test_owner_setup_adds_outcome_columns_to_an_existing_database(tmp_path):
    path = tmp_path / "old.db"
    raw = sqlite3.connect(path)
    raw.execute("""CREATE TABLE alerts (id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL,
                   rule_name TEXT NOT NULL, severity TEXT NOT NULL, source_ip TEXT, description TEXT,
                   log_ids TEXT, workflow_status TEXT DEFAULT 'resolved')""")
    raw.execute("""CREATE TABLE alert_workflow_events (id INTEGER PRIMARY KEY AUTOINCREMENT, alert_id INTEGER NOT NULL,
                   at TEXT NOT NULL, actor TEXT, from_status TEXT, to_status TEXT, assignee TEXT, note TEXT)""")
    raw.execute("INSERT INTO alerts(created_at,rule_name,severity) VALUES('2026-01-01','r','warning')")
    raw.commit()
    raw.close()
    conn = db.connect(db.config_from_path(str(path)))
    try:
        db.ensure_alert_workflow_schema(conn)
        db.ensure_alert_workflow_schema(conn)        # idempotent
        assert conn.execute("SELECT workflow_outcome FROM alerts").fetchone()["workflow_outcome"] == ""
        assert "outcome" in {r[1] for r in conn.execute("PRAGMA table_info(alert_workflow_events)")}
    finally:
        conn.close()
