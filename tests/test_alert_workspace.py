"""13.3 alert investigation workspace: pages, timeline, pivots, hand-off summary."""
import json
from datetime import datetime, timedelta, timezone

import pytest

import db
from listener import Storage, parse_syslog
from session_helpers import sign_in

H = {"X-CSRF-Token": "t"}
RAW_MARKER = "RAWONLY-7731"


@pytest.fixture
def app(tmp_path, monkeypatch):
    import dashboard
    cfg = db.config_from_path(str(tmp_path / "ws.db"))
    monkeypatch.setattr(dashboard, "DB_CONFIG", cfg)
    dashboard.init_auth(None)
    db.initialize(cfg)
    store = Storage(db_config=cfg)
    ids = []
    try:
        base = datetime.now(timezone.utc) - timedelta(minutes=30)
        for i in range(60):
            event = parse_syslog(f"<134>Oct 15 14:00:00 web01 sshd: failed login for root {RAW_MARKER}", "198.51.100.7")
            event["received_at"] = (base + timedelta(seconds=i)).isoformat()
            ids.append(store.insert_log(event))
        store.conn.commit()
    finally:
        store.close()
    conn = db.connect(cfg)
    log_ids = ",".join(map(str, ids + [999999]))            # last one is not in hot storage
    alert = conn.insert_returning_id(
        "INSERT INTO alerts(created_at,rule_name,severity,source_ip,description,log_ids) VALUES(?,?,?,?,?,?)",
        (datetime.now(timezone.utc).isoformat(), "ssh_bruteforce", "critical", "198.51.100.7", "61 failed logins", log_ids))
    conn.execute("INSERT INTO audit_log(at,username,source_ip,action,target,detail) VALUES(?,?,?,?,?,?)",
                 (datetime.now(timezone.utc).isoformat(), "ticket-worker", "", "ticket_delivery_result", str(alert),
                  json.dumps({"status": "created", "reference": "SEC-12"})))
    conn.commit()
    conn.close()
    client = dashboard.app.test_client()
    sign_in(dashboard, client, "alice", "analyst")
    return dashboard, client, alert, ids


def test_page_and_apis_for_analysts_and_viewers_but_not_site_viewers(app):
    dashboard, client, alert, _ = app
    page = client.get(f"/alerts/{alert}")
    assert page.status_code == 200 and b"alert_workspace.js" in page.data
    viewer = dashboard.app.test_client()
    sign_in(dashboard, viewer, "victor", "viewer")
    assert viewer.get(f"/api/alerts/{alert}/timeline").status_code == 200
    site = dashboard.app.test_client()
    sign_in(dashboard, site, "sam", "site_viewer")
    for path in (f"/alerts/{alert}", f"/api/alerts/{alert}/timeline", f"/api/alerts/{alert}/summary",
                 f"/api/alerts/{alert}/evidence-events", f"/api/alerts/{alert}/pivots?kind=ip&entity=198.51.100.7"):
        assert site.get(path).status_code in (302, 403), path
    assert client.get("/api/alerts/424242/timeline").status_code == 404


def test_evidence_pages_newest_first_and_mark_archived_ids(app):
    _, client, alert, ids = app
    first = client.get(f"/api/alerts/{alert}/evidence-events?page=1").get_json()
    assert first["total"] == 61 and first["pages"] == 2 and len(first["events"]) == 50
    assert first["events"][0] == {"id": 999999, "available": False}
    assert first["events"][1]["id"] == ids[-1] and first["events"][1]["available"] is True
    second = client.get(f"/api/alerts/{alert}/evidence-events?page=2").get_json()
    assert [e["id"] for e in second["events"]] == sorted(ids, reverse=True)[49:]


def test_timeline_merges_events_workflow_and_ticket_history_in_order(app):
    _, client, alert, _ = app
    client.post(f"/api/alerts/{alert}/workflow", json={"note": "checking the source"}, headers=H)
    entries = client.get(f"/api/alerts/{alert}/timeline").get_json()["entries"]
    kinds = [e["kind"] for e in entries]
    # 60 receipts: the first and last 25 plus one "10 more" line.
    assert kinds.count("event") == 51 and "workflow" in kinds and "ticket" in kinds and "alert" in kinds
    assert any(e["title"] == "10 more events received" for e in entries)
    times = [e["at"] for e in entries]
    assert times == sorted(times)
    note = next(e for e in entries if e["kind"] == "workflow")
    assert note["title"] == "Note" and "checking the source" in note["detail"]
    ticket = next(e for e in entries if e["kind"] == "ticket")
    assert "reference SEC-12" in ticket["detail"]


def test_pivots_only_for_the_alerts_own_entities(app):
    _, client, alert, _ = app
    entities = client.get(f"/api/alerts/{alert}/context").get_json()["entities"]
    assert ("ip", "198.51.100.7") in [(e["kind"], e["value"]) for e in entities]
    ip = client.get(f"/api/alerts/{alert}/pivots?kind=ip&entity=198.51.100.7").get_json()
    assert ip["evidence_count"] >= 1 and len(ip["events"]) <= 20
    assert all(len(e["message"]) <= 301 for e in ip["events"])
    assert client.get(f"/api/alerts/{alert}/pivots?kind=ip&entity=203.0.113.99").status_code == 400


def test_summary_carries_ids_notes_and_no_raw_event_text(app):
    _, client, alert, ids = app
    client.post(f"/api/alerts/{alert}/workflow", json={"status": "resolved", "outcome": "true_positive",
                                                       "note": "blocked at firewall"}, headers=H)
    md = client.get(f"/api/alerts/{alert}/summary?format=md").get_json()["text"]
    assert md.startswith(f"# Alert #{alert}: ssh_bruteforce (critical)")
    assert "outcome true_positive" in md and "blocked at firewall" in md and str(ids[0]) in md
    assert RAW_MARKER not in md
    data = client.get(f"/api/alerts/{alert}/summary?format=json").get_json()
    assert data["evidence_ids"][:2] == ids[:2] and data["outcome"] == "true_positive"
    assert client.get(f"/api/alerts/{alert}/summary?format=html").status_code == 400


def test_plain_notes_no_longer_overwrite_the_resolution_note(app):
    _, client, alert, _ = app
    url = f"/api/alerts/{alert}/workflow"
    done = client.post(url, json={"status": "resolved", "outcome": "benign", "note": "expected scan"}, headers=H).get_json()
    assert done["workflow_resolution_note"] == "expected scan"
    later = client.post(url, json={"note": "follow-up only"}, headers=H).get_json()
    assert later["workflow_resolution_note"] == "expected scan"
    reopened = client.post(url, json={"status": "investigating"}, headers=H).get_json()
    assert reopened["workflow_resolution_note"] == ""
    notes = [e["note"] for e in client.get(url).get_json()["events"]]
    assert notes == ["expected scan", "follow-up only", ""]


def test_timeline_keeps_history_on_busy_alerts(app, monkeypatch):
    from web_blueprints import alert_workspace
    _, client, alert, _ = app
    monkeypatch.setattr(alert_workspace, "TIMELINE_LIMIT", 5)
    for i in range(3):
        client.post(f"/api/alerts/{alert}/workflow", json={"note": f"note {i}"}, headers=H)
    entries = client.get(f"/api/alerts/{alert}/timeline").get_json()["entries"]
    notes = [e for e in entries if e["kind"] == "workflow"]
    assert len(notes) == 3 and notes[-1]["detail"].endswith("note 2")
