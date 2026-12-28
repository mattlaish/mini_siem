"""End-to-end regression tests for every finding in the audit report."""
import json
import sys
import types
from datetime import datetime, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
TESTS_DIR = ROOT / "tests"
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

import ai_secret
import ai_worker
import db
import detection
import detection_correlation
from session_helpers import set_role, sign_in

H = {"X-CSRF-Token": "audit"}


@pytest.fixture
def web(tmp_path, monkeypatch):
    import dashboard
    cfg = db.config_from_path(str(tmp_path / "audit.db"))
    monkeypatch.setattr(dashboard, "DB_CONFIG", cfg)
    monkeypatch.setattr(dashboard.app, "_got_first_request", False)
    dashboard.init_auth(None)
    client = dashboard.app.test_client()
    sign_in(dashboard, client, csrf="audit")
    return dashboard, client, cfg


def test_item1_existing_openai_key_preserved_across_profile_switches(web):
    dashboard, client, _cfg = web
    # Simulate legacy install: key exists ONLY in active slot, no per-profile slot yet
    dashboard.save_ai_config({
        "ai_enabled": "true",
        "ai_mode": "external",
        "ai_base_url": "https://api.openai.com/v1",
        "ai_model": "gpt-4o-mini",
        "ai_api_key": "sk-legacy-openai-123456",
    })
    conn = dashboard.get_conn()
    try:
        conn.execute("DELETE FROM app_config WHERE key LIKE 'ai_profile_key_%' OR key IN ('ai_default_profile', 'ai_profiles', 'ai_egress_approved')")
        conn.commit()
    finally:
        conn.close()

    # Switch to Custom (with no new key)
    r1 = client.post("/api/ai/config", headers=H, json={
        "ai_default_profile": "custom",
        "ai_mode": "local",
        "ai_base_url": "http://127.0.0.1:11434/v1",
        "ai_model": "llama3",
    })
    assert r1.status_code == 200, r1.get_json()

    # Switch back to OpenAI
    r2 = client.post("/api/ai/config", headers=H, json={
        "ai_default_profile": "openai",
        "ai_mode": "external",
        "ai_base_url": "https://api.openai.com/v1",
        "ai_model": "gpt-4o-mini",
        "ai_egress_approved": True,
    })
    assert r2.status_code == 200, r2.get_json()
    assert dashboard.get_ai_config()["ai_api_key"] == "sk-legacy-openai-123456"


def test_item2_egress_check_resulting_state_and_worker_fail_closed(web, monkeypatch):
    dashboard, client, _cfg = web
    # AI already ON in local mode
    r_on = client.post("/api/ai/config", headers=H, json={
        "ai_enabled": True,
        "ai_mode": "local",
        "ai_base_url": "http://127.0.0.1:11434/v1",
        "ai_model": "qwen2.5:7b",
    })
    assert r_on.status_code == 200

    # Switch to external WITHOUT egress approval while AI is already ON -> 400
    r_bad = client.post("/api/ai/config", headers=H, json={
        "ai_default_profile": "openai",
        "ai_mode": "external",
        "ai_base_url": "https://api.openai.com/v1",
        "ai_model": "gpt-4o-mini",
        "ai_egress_approved": False,
    })
    assert r_bad.status_code == 400

    # Worker with ai_egress_approved='false' refuses external calls
    conn = dashboard.get_conn()
    try:
        conn.execute(
            "INSERT INTO app_config(key,value) VALUES('ai_egress_approved','false') "
            "ON CONFLICT(key) DO UPDATE SET value='false'"
        )
        conn.execute(
            "INSERT INTO alerts(created_at,rule_name,severity,source_ip,description,log_ids,ai_status)"
            " VALUES(?,?,?,?,?,?,?)",
            (datetime.now(timezone.utc).isoformat(), "r1", "high", "1.2.3.4", "d", "", "pending"),
        )
        conn.commit()
    finally:
        conn.close()

    called = []
    class _FakeLLM:
        mode = "external"
        def chat(self, *a, **kw):
            called.append(1)
            return "should not run"

    worker = ai_worker.TriageWorker(
        get_conn=dashboard.get_conn,
        get_settings=lambda: {"enabled": True, "auto_triage": True, "mode": "external", "llm": _FakeLLM()},
    )
    assert worker.run_once() == 0
    assert called == []


def test_item3_any_ip_deduplicates_same_evidence_and_lists_both_ips(web):
    dashboard, _client, _cfg = web
    conn = dashboard.get_conn()
    try:
        rules = [
            {"id": "r_a", "name": "Rule A", "kind": "match", "enabled": True, "severity": "warning",
             "where": {"field": "source.ip", "op": "exists"}},
            {"id": "r_b", "name": "Rule B", "kind": "match", "enabled": True, "severity": "warning",
             "where": {"field": "source.ip", "op": "exists"}},
        ]
        # Build minimal policy referencing two hashed rules
        r1_sha = "a" * 64
        r2_sha = "b" * 64
        now_ts = int(datetime.now(timezone.utc).timestamp())
        policy = {
            "id": "p_anyip",
            "name": "Same Evidence Dedup",
            "enabled": True,
            "enabled_at": now_ts - 60,
            "scope": "any_ip",
            "mode": "combination",
            "severity": "critical",
            "window_minutes": 10,
            "cooldown_minutes": 30,
            "threshold": 2,
            "rules": {"r_a": r1_sha, "r_b": r2_sha},
            "members": {"r_a": "fam_a", "r_b": "fam_b"},
        }
        conn.execute(
            "INSERT INTO app_config(key,value) VALUES(?,?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (detection_correlation.CONFIG_KEY, json.dumps({"p_anyip": policy})),
        )
        conn.execute(
            "INSERT INTO app_config(key,value) VALUES(?,?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            ("managed_correlation_state:p_anyip", json.dumps({"groups": {}, "watermark": 0})),
        )
        conn.commit()

        env1 = {
            "log_id": 101, "received": now_ts, "event_time": now_ts, "input_sha256": "1" * 64,
            "hits": [{"rule": "r_a", "rule_sha256": r1_sha, "excluded": False}],
            "scopes": {"any_ip": ["203.0.113.10", "198.51.100.20"]},
        }
        env2 = {
            "log_id": 102, "received": now_ts + 5, "event_time": now_ts + 5, "input_sha256": "2" * 64,
            "hits": [{"rule": "r_b", "rule_sha256": r2_sha, "excluded": False}],
            "scopes": {"any_ip": ["203.0.113.10", "198.51.100.20"]},
        }
        detection_correlation.consume(conn, env1)
        detection_correlation.consume(conn, env2)
        conn.commit()

        alerts = conn.execute("SELECT source_ip, description FROM alerts WHERE rule_name='correlation:p_anyip'").fetchall()
        assert len(alerts) == 1, f"expected 1 deduped incident, got {len(alerts)}"
        detail = json.loads(alerts[0]["description"].split(detection_correlation.MARKER, 1)[1])
        assert set(detail["matched_ips"]) == {"203.0.113.10", "198.51.100.20"}
        assert alerts[0]["source_ip"] in {"203.0.113.10", "198.51.100.20"}
    finally:
        conn.close()


def test_item4_analyst_allowed_viewer_denied_reputation_lookup(web):
    dashboard, client, _cfg = web
    set_role(dashboard, client, "analyst")
    r_analyst = client.post("/api/ioc-reputation/lookup", headers=H, json={"indicator": "8.8.8.8"})
    # No provider configured -> 400 (NOT 403!)
    assert r_analyst.status_code != 403

    set_role(dashboard, client, "viewer")
    r_viewer = client.post("/api/ioc-reputation/lookup", headers=H, json={"indicator": "8.8.8.8"})
    assert r_viewer.status_code == 403


def test_item5_worker_capacity_real_app_no_error(web):
    _dashboard, client, _cfg = web
    r = client.get("/api/detection/worker-capacity")
    assert r.status_code == 200
    data = r.get_json()
    assert data["error"] is None
    assert data["status"] in ("ok", "watch", "scale_up")
    assert "processes" in data["configured"]
    assert "processes" in data["recommended"]
    r_html = client.get("/worker-capacity")
    assert r_html.status_code == 200
    assert b"Capacity scan failed" not in r_html.data


def test_smaller_reputation_history_uses_audit_log(web):
    dashboard, client, _cfg = web
    r_put = client.put("/api/ioc-reputation/providers/virustotal", headers=H, json={
        "enabled": True, "api_key": "dummy-vt-key-1234567890",
        "cache_seconds": 300, "max_per_min": 4, "max_per_day": 500,
    })
    assert r_put.status_code == 200
    r_lk = client.post("/api/ioc-reputation/lookup", headers=H, json={
        "indicator": "8.8.8.8", "providers": ["virustotal"], "public_confirm": False,
    })
    assert r_lk.status_code == 200

    conn = dashboard.get_conn()
    try:
        rows = conn.execute("SELECT action, target, username FROM audit_log WHERE action='ioc_reputation_lookup'").fetchall()
        assert len(rows) == 1
        assert rows[0]["target"] == "8.8.8.8"
        assert rows[0]["username"] == "admin"
    finally:
        conn.close()

    r_hist = client.get("/api/ioc-reputation/history")
    assert r_hist.status_code == 200
    hrows = r_hist.get_json()["rows"]
    assert len(hrows) == 1
    assert hrows[0]["indicator"] == "8.8.8.8"
