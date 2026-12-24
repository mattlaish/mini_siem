"""13.4 entity profiles: bounded, read-only context for an IP, host or account."""
from datetime import timedelta

import pytest

import db
import entity_context
from entity_fixture import NOW, build
from session_helpers import sign_in


@pytest.fixture
def cfg(tmp_path):
    cfg = db.config_from_path(str(tmp_path / "e.db"))
    db.initialize(cfg)
    build(cfg)
    return cfg


def profile(cfg, kind, value, days=7):
    conn = db.connect(cfg)
    try:
        return entity_context.profile(conn, kind, value, (NOW - timedelta(days=days)).isoformat(), NOW.isoformat(), now=NOW)
    finally:
        conn.close()


def test_account_profile_hosts_alerts_and_spread_signal(cfg):
    p = profile(cfg, "account", "ALICE")                     # case-insensitive
    assert p["events"] == 11 and not p["capped"] and not p["incomplete"]
    hosts = {h["value"]: h["count"] for h in p["together"]["hosts"]}
    assert hosts["web01"] == 5 and len(hosts) == 7
    assert p["together"]["source_ips"] == [{"value": "198.51.100.4", "count": 11}]
    assert p["alerts"]["open"] == 1 and p["alerts"]["highest_open_severity"] == "critical"
    texts = " | ".join(s["text"] for s in p["signals"])
    assert "1 open alert, highest critical" in texts and "6 hosts on 2026-12-20, usually 1 per day" in texts
    assert sum(d["count"] for d in p["per_day"]) == 11 and len(p["per_day"]) == 8


def test_ip_profile_new_signal_threat_intel_and_alert_by_source(cfg):
    p = profile(cfg, "ip", "203.0.113.77")
    assert p["events"] == 1 and p["together"]["destinations"] == [{"value": "10.0.0.5", "count": 1}]
    kinds = {s["kind"] for s in p["signals"]}
    assert {"new", "threat_intel"} <= kinds and "alerts" not in kinds       # its alert is resolved
    assert p["alerts"]["total"] == 1 and p["threat_intel"]["indicators"][0]["threat"] == "botnet C2"
    old = profile(cfg, "ip", "198.51.100.200")
    assert old["events"] == 1 and "new" not in {s["kind"] for s in old["signals"]}


def test_host_profile_lists_accounts_and_senders(cfg):
    p = profile(cfg, "host", "WEB01")
    accounts = {a["value"] for a in p["together"]["accounts"]}
    assert accounts == {"alice", "bob"} and p["threat_intel"] is None
    assert {s["app"] for s in p["sources"]} == {"sshd", "nginx"}


def test_caps_and_validation(cfg, monkeypatch):
    monkeypatch.setattr(entity_context, "EVENT_CAP", 3)
    p = profile(cfg, "account", "alice")
    assert p["capped"] is True and p["events"] == 3
    assert "new" not in {s["kind"] for s in p["signals"]}                   # not judged on partial data
    conn = db.connect(cfg)
    try:
        for kind, value, start in (("ip", "not-an-ip", None), ("user", "x", None), ("host", "", None),
                                   ("host", "web01", (NOW - timedelta(days=40)).isoformat())):
            with pytest.raises(ValueError):
                entity_context.profile(conn, kind, value, start, NOW.isoformat(), now=NOW)
    finally:
        conn.close()


def test_api_and_page_roles(cfg, monkeypatch):
    import dashboard
    monkeypatch.setattr(dashboard, "DB_CONFIG", cfg)
    dashboard.init_auth(None)
    viewer = dashboard.app.test_client()
    sign_in(dashboard, viewer, "victor", "viewer")
    window = {"from": (NOW - timedelta(days=7)).isoformat(), "to": NOW.isoformat()}
    r = viewer.get("/api/entities/account/alice", query_string=window)
    assert r.status_code == 200 and r.get_json()["events"] == 11
    assert viewer.get("/api/entities/ip/nope").status_code == 400
    page = viewer.get("/entity?kind=host&value=web01").get_data(as_text=True)
    assert "entity.js" in page and 'href="/entity"' in page
    site = dashboard.app.test_client()
    sign_in(dashboard, site, "sam", "site_viewer")
    assert site.get("/api/entities/account/alice").status_code == 403


def test_ai_triage_gets_compact_profiles_once_per_run(cfg, monkeypatch):
    import ai_soc
    conn = db.connect(cfg)
    alert = conn.execute("SELECT id FROM alerts WHERE rule_name='ssh_bruteforce'").fetchone()["id"]
    conn.execute("UPDATE alerts SET created_at=? WHERE id=?", (NOW.isoformat(), alert))
    conn.commit()
    calls, prompts = [], []
    original = entity_context.ai_lines
    monkeypatch.setattr(entity_context, "ai_lines", lambda *a, **k: calls.append(1) or original(*a, **k))

    class LLM:
        def chat(self, messages, max_tokens=900):
            prompts.append("\n".join(m["content"] for m in messages))
            return "DECISION: BENIGN"
    try:
        result = ai_soc.run_progressive_triage(conn, alert, LLM())
    finally:
        conn.close()
    assert len(calls) == 1 and len(prompts) == len(result["stages"]) >= 1
    section = prompts[-1].split("=== ENTITY CONTEXT (7 DAYS BEFORE THE ALERT) ===")[1].split("===")[0]
    assert "ip: 198.51.100.4; events in 7 days before the alert:" in section
    assert "seen with" in section and "open alerts: 1 (highest critical)" in section
    assert "ws03" not in section                            # other hosts are counted, not listed
    strict = ai_soc.redact_outbound_text(section, "strict")
    assert "198.51.100.4" not in strict and "seen with" in strict
