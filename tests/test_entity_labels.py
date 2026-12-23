"""Analyst entity labels: storage, permissions and the five places they appear."""
import json
from datetime import datetime, timezone

import pytest

import ai_soc
import db
import detection
import entity_labels
from listener import Storage, parse_syslog
from session_helpers import sign_in

H = {"X-CSRF-Token": "t"}


@pytest.fixture
def app(tmp_path, monkeypatch):
    import dashboard
    cfg = db.config_from_path(str(tmp_path / "labels.db"))
    monkeypatch.setattr(dashboard, "DB_CONFIG", cfg)
    dashboard.init_auth(None)
    db.initialize(cfg)
    store = Storage(db_config=cfg)
    try:
        event = parse_syslog("<134>Dec 20 12:00:00 DC01 sshd: failed login", "198.51.100.7")
        event["hostname"] = "DC01"
        log_id = store.insert_log(event, {"user.name": "svc-backup"})
        store.conn.commit()
    finally:
        store.close()
    evidence = {"reason": "test", "fields": {"host.name": "DC01", "user.name": "svc-backup"}, "evidence_revision": 1}
    conn = db.connect(cfg)
    alert = conn.insert_returning_id(
        "INSERT INTO alerts(created_at,rule_name,severity,source_ip,description,log_ids) VALUES(?,?,?,?,?,?)",
        (datetime.now(timezone.utc).isoformat(), "ssh_bruteforce", "critical", "198.51.100.7",
         "burst" + detection.EVIDENCE_MARKER + json.dumps(evidence), str(log_id)))
    conn.insert_returning_id(
        "INSERT INTO alerts(created_at,rule_name,severity,source_ip,description,log_ids) VALUES(?,?,?,?,?,?)",
        (datetime.now(timezone.utc).isoformat(), "telemetry_silence", "warning", "dc01", "silent", ""))
    conn.commit()
    conn.close()
    client = dashboard.app.test_client()
    sign_in(dashboard, client, "alice", "analyst")
    return dashboard, client, cfg, alert


def put(client, kind, value, **body):
    return client.put(f"/api/entity-labels/{kind}/{value}", json=body, headers=H)


def test_keys_are_canonical_and_case_insensitive(tmp_path):
    cfg = db.config_from_path(str(tmp_path / "k.db"))
    db.initialize(cfg)
    conn = db.connect(cfg)
    try:
        entity_labels.save(conn, "ip", "2001:DB8:0::1", {"label": "VPN gateway", "criticality": "high"}, "alice")
        entity_labels.save(conn, "host", "Web01", {"label": "Web server"}, "alice")
        assert entity_labels.get(conn, "ip", "2001:db8::1")["label"] == "VPN gateway"
        found = entity_labels.lookup(conn, [("host", "WEB01"), ("ip", "2001:db8::1"), ("ip", "not-ip")])
        assert len(found) == 2 and entity_labels.label_for(found, "host", "web01")["criticality"] == "medium"
        for body in ({"label": ""}, {"label": "x" * 61}, {"label": "ok", "criticality": "urgent"},
                     {"label": "ok", "note": "n" * 501}, {"label": 5}):
            with pytest.raises(ValueError):
                entity_labels.save(conn, "host", "web01", body, "alice")
    finally:
        conn.close()


def test_api_roles_audit_and_profile(app):
    dashboard, analyst, cfg, _ = app
    saved = put(analyst, "host", "dc01", label="Domain controller", criticality="critical", owner="IT ops", note="Tier 0")
    assert saved.status_code == 200 and saved.get_json()["value"] == "dc01"
    assert put(analyst, "host", "dc01", label="").status_code == 400
    viewer = dashboard.app.test_client()
    sign_in(dashboard, viewer, "victor", "viewer")
    assert put(viewer, "host", "dc01", label="x").status_code == 403
    assert viewer.delete("/api/entity-labels/host/dc01", headers=H).status_code == 403
    site = dashboard.app.test_client()
    sign_in(dashboard, site, "sam", "site_viewer")
    assert site.get("/api/entities/host/DC01").status_code == 403
    profile = viewer.get("/api/entities/host/DC01").get_json()
    assert profile["label"]["label"] == "Domain controller" and profile["label"]["owner"] == "IT ops"
    conn = db.connect(cfg)
    actions = [r["action"] for r in conn.execute("SELECT action FROM audit_log WHERE action LIKE 'entity_label%'")]
    conn.close()
    assert actions == ["entity_label_changed"]
    removed = analyst.delete("/api/entity-labels/host/DC01", headers=H).get_json()
    assert removed == {"ok": True, "removed": True}
    assert viewer.get("/api/entities/host/dc01").get_json()["label"] is None


def test_labels_reach_queue_context_summary(app):
    _, client, _, alert = app
    put(client, "host", "DC01", label="Domain controller", criticality="critical", owner="IT ops", note="secret note")
    put(client, "ip", "198.51.100.7", label="Partner VPN", criticality="low")
    put(client, "account", "SVC-BACKUP", label="Service account", criticality="high")
    rows = {a["rule_name"]: a for a in client.get("/api/alerts?status=all").get_json()}
    assert {l["label"] for l in rows["ssh_bruteforce"]["entity_labels"]} == {"Partner VPN", "Domain controller", "Service account"}
    assert [l["label"] for l in rows["telemetry_silence"]["entity_labels"]] == ["Domain controller"]
    context = client.get(f"/api/alerts/{alert}/context").get_json()
    labelled = {e["kind"]: e["label"]["label"] for e in context["entities"] if e["label"]}
    assert labelled == {"ip": "Partner VPN", "host": "Domain controller", "account": "Service account"}
    assert client.get(f"/api/alerts/{alert}/pivots?kind=host&entity=DC01").status_code == 200
    md = client.get(f"/api/alerts/{alert}/summary").get_json()["text"]
    assert "host: DC01 (Domain controller, importance critical)" in md
    assert "secret note" not in md and "IT ops" not in md
    data = client.get(f"/api/alerts/{alert}/summary?format=json").get_json()
    assert all(set((e["label"] or {}).keys()) <= {"label", "criticality"} for e in data["entities"])


def test_ai_triage_gets_label_and_importance_but_not_owner_or_note(app):
    _, client, cfg, alert = app
    put(client, "host", "DC01", label="Domain controller", criticality="critical", owner="Jane Doe", note="Tier 0 asset")
    conn = db.connect(cfg)
    try:
        ctx = ai_soc.gather_alert_context(conn, alert)
    finally:
        conn.close()
    text = "\n".join(m["content"] for m in ai_soc.build_triage_messages(ctx))
    assert "=== ANALYST ENTITY LABELS ===" in text
    assert "host: DC01; label: Domain controller; importance: critical" in text
    assert "Jane Doe" not in text and "Tier 0 asset" not in text
    strict = "\n".join(m["content"] for m in ai_soc.redact_outbound_messages(ai_soc.build_triage_messages(ctx), "strict"))
    label_line = next(line for line in strict.splitlines() if "label: Domain controller" in line)
    assert "DC01" not in label_line and "<hostname-redacted>" in label_line


def test_log_search_rows_carry_labels_for_source_host_and_destination(app):
    _, client, _, _ = app
    put(client, "host", "dc01", label="Domain controller", criticality="critical", owner="IT ops", note="private")
    put(client, "ip", "198.51.100.7", label="Partner VPN", criticality="low")
    items = client.get("/api/logs?page=1&scope=all").get_json()["items"]
    labels = items[0]["entity_labels"]
    assert labels["host"] == {"label": "Domain controller", "criticality": "critical", "owner": "IT ops"}
    assert labels["source"]["label"] == "Partner VPN" and "destination" not in labels
    assert "note" not in labels["host"]
