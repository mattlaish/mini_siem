"""13.6 SOC metrics: definitions, API access and the page."""
import pytest

import db
import soc_metrics
from session_helpers import sign_in
from soc_metrics_fixture import NOW, build


@pytest.fixture
def conn(tmp_path):
    cfg = db.config_from_path(str(tmp_path / "m.db"))
    db.initialize(cfg)
    c = db.connect(cfg)
    build(c)
    yield c
    c.close()


def test_percentile_interpolates():
    assert soc_metrics.percentile([10, 20, 30, 40], 0.5) == 25
    assert soc_metrics.percentile([5], 0.9) == 5
    assert soc_metrics.percentile([], 0.5) is None


def test_volume_and_window(conn):
    d = soc_metrics.compute(conn, "7d", now=NOW)
    assert d["volume"]["total"] == 44                       # open_old (10 days) is outside
    assert len(d["volume"]["per_day"]) == 7 and d["volume"]["per_day"][-1]["day"] == "2026-12-20"
    assert sum(day["total"] for day in d["volume"]["per_day"]) == 44
    assert d["volume"]["by_severity"]["error"] == 1
    assert soc_metrics.compute(conn, "30d", now=NOW)["volume"]["total"] == 45
    with pytest.raises(ValueError):
        soc_metrics.compute(conn, "1y", now=NOW)


def test_time_to_acknowledge_and_resolve_use_the_first_transition(conn):
    d = soc_metrics.compute(conn, "7d", now=NOW)
    ack, resolve = d["time_to_acknowledge"], d["time_to_resolve"]
    assert ack["count"] == 2 and ack["median_seconds"] == 900.0                  # 10 and 20 minutes
    assert resolve["count"] == 2 and resolve["median_seconds"] == 2700.0          # 60 and 30 minutes
    assert d["renotifications"] == 1


def test_outcomes_rules_and_noise(conn):
    d = soc_metrics.compute(conn, "7d", now=NOW)
    assert d["outcomes"] == {"false_positive": 9, "true_positive": 5, "benign": 27, "not_recorded": 1}
    rules = {r["rule"]: r for r in soc_metrics.compute(conn, "30d", now=NOW)["rules"]}
    assert rules["noisy_rule"]["noisy"] is True and rules["noisy_rule"]["noise_share"] == 0.8
    assert rules["quiet_rule"]["noisy"] is False                                  # 19 < 20
    assert rules["ssh_bruteforce"]["ticketed"] == 1
    assert rules["web_server_shell"]["resolved"] == 2 and rules["web_server_shell"]["with_outcome"] == 1
    assert d["noisy_rules"] == ["noisy_rule"]


def test_backlog_is_current_state_with_age_buckets_and_workload(conn):
    d = soc_metrics.compute(conn, "7d", now=NOW)
    b = d["backlog"]
    assert b["open_total"] == 3
    assert b["by_status"] == {"new": 1, "acknowledged": 1, "investigating": 1}
    assert b["by_age"] == {"under_1h": 1, "under_1d": 1, "under_7d": 0, "older": 1}
    assert b["oldest_created_at"].startswith("2026-12-10")
    workload = {w["assignee"]: w for w in d["workload"]}
    assert workload["alice"] == {"assignee": "alice", "open": 2, "resolved": 1}
    assert workload["bob"]["resolved"] == 1 and workload["unassigned"]["open"] == 1
    assert d["workload"][-1]["assignee"] == "unassigned"


@pytest.fixture
def app(tmp_path, monkeypatch):
    import dashboard
    from web_blueprints import soc_metrics as routes
    cfg = db.config_from_path(str(tmp_path / "api.db"))
    monkeypatch.setattr(dashboard, "DB_CONFIG", cfg)
    dashboard.init_auth(None)
    db.initialize(cfg)
    routes._cache.clear()
    return dashboard


def test_api_and_page_are_for_analysts_and_admins(app):
    analyst = app.app.test_client()
    sign_in(app, analyst, "alice", "analyst")
    r = analyst.get("/api/soc/metrics?window=7d")
    assert r.status_code == 200 and r.get_json()["window"] == "7d"
    assert analyst.get("/api/soc/metrics?window=2d").status_code == 400
    page = analyst.get("/soc-metrics").get_data(as_text=True)
    assert "soc_metrics.js" in page and 'href="/soc-metrics"' in page
    viewer = app.app.test_client()
    sign_in(app, viewer, "victor", "viewer")
    assert viewer.get("/api/soc/metrics").status_code == 403
    page = viewer.get("/soc-metrics").get_data(as_text=True)
    assert "analyst or administrator role is needed" in page and "soc_metrics.js" not in page
    assert 'href="/soc-metrics"' not in viewer.get("/security-alerts").get_data(as_text=True)
    site = app.app.test_client()
    sign_in(app, site, "sam", "site_viewer")
    assert site.get("/api/soc/metrics").status_code == 403


def test_noisy_threshold_is_an_admin_setting(app):
    from soc_metrics_fixture import build
    H = {"X-CSRF-Token": "t"}
    conn = db.connect(app.DB_CONFIG)
    try:
        build(conn)
        assert soc_metrics.compute(conn, "30d", now=NOW)["noisy_rules"] == ["noisy_rule"]
        admin = app.app.test_client()
        sign_in(app, admin, "ada", "admin")
        for bad in ({"min_resolved": 0, "share": 0.5}, {"min_resolved": 5, "share": 1.5},
                    {"min_resolved": "5", "share": 0.5}, {"min_resolved": True, "share": 0.5}):
            assert admin.put("/api/soc/metrics/noisy-threshold", json=bad, headers=H).status_code == 400
        saved = admin.put("/api/soc/metrics/noisy-threshold", json={"min_resolved": 19, "share": 1}, headers=H)
        assert saved.status_code == 200 and saved.get_json() == {"min_resolved": 19, "share": 1.0}
        d = soc_metrics.compute(conn, "30d", now=NOW)
        assert d["noisy_rules"] == ["quiet_rule"] and d["noisy_threshold"]["min_resolved"] == 19
        analyst = app.app.test_client()
        sign_in(app, analyst, "alice", "analyst")
        assert analyst.put("/api/soc/metrics/noisy-threshold", json={"min_resolved": 5, "share": 0.5},
                           headers=H).status_code == 403
    finally:
        conn.close()
