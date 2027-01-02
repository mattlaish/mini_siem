"""Review follow-ups for the 2026-12-28 update.

1. The background triage worker honours the AI egress approval with the real
   settings builder (dashboard._triage_settings), not only with a hand-built
   settings dict.
2. The rule-exclusion draft/preview judge events on the fields stored at
   ingest, and fall back to re-parsing raw only when none are stored.
"""
import json
import os
import sys
from datetime import datetime, timezone

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

import ai_soc  # noqa: E402
import ai_worker  # noqa: E402
import db  # noqa: E402
import detection  # noqa: E402
import normalize  # noqa: E402
from session_helpers import sign_in  # noqa: E402

CSRF = {"X-CSRF-Token": "t"}


@pytest.fixture()
def web(tmp_path, monkeypatch):
    import dashboard
    cfg = db.config_from_path(str(tmp_path / "followups.db"))
    monkeypatch.setattr(dashboard, "DB_CONFIG", cfg)
    dashboard.init_auth(None)
    client = dashboard.app.test_client()
    sign_in(dashboard, client)
    return dashboard, client, cfg


# ---------------------------------------------------------------- AI egress


def _external_ai(dashboard, key="sk-test-followup-000000"):
    dashboard.save_ai_config({"ai_enabled": "true", "ai_auto_triage": "true", "ai_mode": "external",
                              "ai_base_url": "https://api.openai.com/v1", "ai_model": "gpt-4.1-mini",
                              "ai_api_key": key})


def _pending_alert(cfg):
    conn = db.connect(cfg)
    try:
        conn.execute("INSERT INTO alerts(created_at,rule_name,severity,source_ip,description,log_ids,ai_status)"
                     " VALUES(?,?,?,?,?,?,?)",
                     (datetime.now(timezone.utc).isoformat(), "r1", "high", "203.0.113.4", "d", "", "pending"))
        conn.commit()
    finally:
        conn.close()


def _egress_row(cfg, value=None, delete=False):
    conn = db.connect(cfg)
    try:
        if delete:
            conn.execute("DELETE FROM app_config WHERE key='ai_egress_approved'")
        elif value is not None:
            conn.execute("INSERT INTO app_config(key,value) VALUES('ai_egress_approved',?) "
                         "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (value,))
        conn.commit()
        row = conn.execute("SELECT value FROM app_config WHERE key='ai_egress_approved'").fetchone()
        return row["value"] if row else None
    finally:
        conn.close()


@pytest.fixture()
def sent(monkeypatch):
    calls = []

    def fake_chat(self, *args, **kwargs):
        calls.append(self.endpoint)
        return '{"verdict": "benign"}'

    monkeypatch.setattr(ai_soc.LLMClient, "chat", fake_chat)
    return calls


def _run_worker(dashboard):
    return ai_worker.TriageWorker(dashboard.get_conn, dashboard._triage_settings).run_once()


def test_worker_with_real_settings_sends_nothing_when_egress_not_approved(web, sent):
    dashboard, _client, cfg = web
    _external_ai(dashboard)
    _egress_row(cfg, "false")
    _pending_alert(cfg)
    assert _run_worker(dashboard) == 0
    assert sent == []


def test_worker_sends_once_egress_is_approved(web, sent):
    dashboard, _client, cfg = web
    _external_ai(dashboard)
    _egress_row(cfg, "true")
    _pending_alert(cfg)
    _run_worker(dashboard)
    assert sent and all(url.startswith("https://api.openai.com/") for url in sent)


def test_existing_external_install_is_approved_once_and_keeps_triaging(web, sent):
    dashboard, _client, cfg = web
    _external_ai(dashboard)
    assert _egress_row(cfg, delete=True) is None   # upgraded install: no approval row yet
    _pending_alert(cfg)
    _run_worker(dashboard)
    assert sent
    assert _egress_row(cfg) == "true"


def test_external_without_saved_key_and_no_row_fails_closed(web, sent):
    dashboard, _client, cfg = web
    _external_ai(dashboard, key="")
    _egress_row(cfg, delete=True)
    _pending_alert(cfg)
    assert _run_worker(dashboard) == 0
    assert sent == []
    assert _egress_row(cfg) is None


def test_local_ai_is_not_gated_by_egress(web, sent):
    dashboard, _client, cfg = web
    dashboard.save_ai_config({"ai_enabled": "true", "ai_auto_triage": "true", "ai_mode": "local",
                              "ai_base_url": "http://localhost:11434/v1", "ai_model": "qwen2.5:7b",
                              "ai_api_key": ""})
    _egress_row(cfg, "false")
    _pending_alert(cfg)
    _run_worker(dashboard)
    assert sent and sent[0].startswith("http://localhost:11434/")


def test_routes_and_worker_share_one_egress_decision(web, sent):
    dashboard, client, cfg = web
    _external_ai(dashboard)
    _egress_row(cfg, "false")
    reply = client.post("/api/ai/chat", json={"question": "anything new?"}, headers=CSRF)
    assert reply.status_code == 400
    assert "egress" in reply.get_json()["error"].lower()
    assert sent == []


# ------------------------------------------------------- exclusion preview


def _custom_rule(monkeypatch):
    original = detection.load_config_or_fallback

    def with_rule(conn):
        result = original(conn)
        config = dict(result[0])
        config["rules"] = list(config.get("rules", [])) + [{
            "id": "r_custom", "name": "Custom", "kind": "match", "enabled": True, "severity": "high",
            "where": {"field": "source.ip", "op": "exists"}}]
        return (config,) + tuple(result[1:])

    monkeypatch.setattr(detection, "load_config_or_fallback", with_rule)


def _log(conn, message, stored=None):
    now = datetime.now(timezone.utc).isoformat()
    log_id = conn.insert_returning_id(
        "INSERT INTO logs(received_at,source_ip,peer_ip,format,hostname,app_name,message,raw)"
        " VALUES(?,?,?,?,?,?,?,?)",
        (now, "198.51.100.7", "198.51.100.7", "json", "fw01", "poller", message, message))
    if stored:
        normalize.write_fields(conn, log_id, stored)
    return log_id


def test_exclusion_preview_uses_stored_fields_and_falls_back_to_raw(web, monkeypatch):
    dashboard, client, cfg = web
    _custom_rule(monkeypatch)
    conn = db.connect(cfg)
    try:
        # Stored at ingest from a JSON/poller source; the raw text has no key=value pairs.
        stored_log = _log(conn, "poller event without inline fields", {"Action": "blocked"})
        # Old row without stored fields: only the raw re-parse can find the value.
        raw_log = _log(conn, "action=blocked")
        other_log = _log(conn, "noise", {"Action": "allowed"})
        alert_id = conn.insert_returning_id(
            "INSERT INTO alerts(created_at,rule_name,severity,source_ip,description,log_ids) VALUES(?,?,?,?,?,?)",
            (datetime.now(timezone.utc).isoformat(), "r_custom", "high", "198.51.100.7", "x", str(stored_log)))
        conn.commit()
    finally:
        conn.close()

    reply = client.post(f"/api/detection/alerts/{alert_id}/exclusion/preview", headers=CSRF,
                        json={"predicate": {"field": "field.action", "op": "eq", "value": "blocked"}, "hours": 24})
    assert reply.status_code == 200, reply.get_json()
    body = reply.get_json()
    assert body["evidence_checked"] == 1 and body["evidence_matched"] == 1
    assert body["recent_scanned"] == 3 and body["recent_matched"] == 2
    assert {s["id"] for s in body["samples"]} == {stored_log, raw_log}
    assert other_log not in {s["id"] for s in body["samples"]}

    draft = client.get(f"/api/detection/alerts/{alert_id}/exclusion-draft")
    assert draft.status_code == 200 and draft.get_json()["eligible"] is True


def test_stored_fields_by_log_reads_one_batch():
    import sqlite3
    from web_blueprints import detection as det_bp

    class _Conn:
        backend = "sqlite"

        def __init__(self):
            self.raw = sqlite3.connect(":memory:")
            self.raw.row_factory = sqlite3.Row
            self.raw.execute("CREATE TABLE log_fields(log_id INTEGER, field TEXT, value TEXT)")
            self.raw.executemany("INSERT INTO log_fields VALUES(?,?,?)",
                                 [(1, "a", "x"), (1, "b", "y"), (2, "a", "z")])
            self.statements = 0

        def execute(self, sql, params=()):
            self.statements += 1
            return self.raw.execute(sql, params)

    conn = _Conn()
    assert det_bp._stored_fields_by_log(conn, [2, 1, 1, 3]) == {1: {"a": "x", "b": "y"}, 2: {"a": "z"}}
    assert conn.statements == 1
    assert det_bp._stored_fields_by_log(conn, []) == {}
    assert json.dumps(det_bp._stored_fields_by_log(conn, [1]))


# ----------------------------------------------------------- detection queue


def test_detection_queue_reads_the_live_listener_snapshot(web):
    """The blueprint's db_config service is a function; passing it uncalled
    made every queue page report "'function' object has no attribute 'get'"."""
    _dashboard, client, _cfg = web
    body = client.get("/api/detection/queue-issues").get_json()
    details = " ".join(str(i.get("detail", "")) for i in body.get("issues", []))
    assert "'function'" not in details
    assert not any(i.get("title") == "Live listener snapshot unavailable" for i in body.get("issues", []))
    page = client.get("/detection-queue")
    assert page.status_code == 200 and b"'function' object" not in page.data
