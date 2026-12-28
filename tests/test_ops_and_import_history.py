import json
import sqlite3
import types

from flask import Flask

from web_blueprints import detection as det_bp
from web_blueprints import ioc_feeds as ioc_bp


def _make_conn():
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.execute("CREATE TABLE app_config (key TEXT PRIMARY KEY, value TEXT)")
    conn.execute(
        """CREATE TABLE ioc_feeds (
            id INTEGER PRIMARY KEY, name TEXT, url TEXT, severity TEXT,
            refresh_hours INTEGER, enabled INTEGER, last_fetch_at TEXT,
            last_status TEXT, last_added INTEGER
        )"""
    )
    conn.execute("CREATE TABLE alerts (id INTEGER PRIMARY KEY, ai_status TEXT)")
    return conn


def test_ioc_import_history(monkeypatch):
    app = Flask(__name__)
    conn = _make_conn()
    conn.executemany(
        "INSERT INTO ioc_feeds VALUES (?,?,?,?,?,?,?,?,?)",
        [
            (1, "OK Feed", "https://feed.example/list?key=secret", "warning", 6, 1, "2026-12-28T05:00:00Z", "ok: imported 12", 12),
            (2, "Bad Feed", "https://bad.example/api", "critical", 12, 1, "2026-12-28T04:00:00Z", "HTTP 500 timeout", 0),
            (3, "New Feed", "https://new.example/txt", "notice", 0, 0, None, None, 0),
        ],
    )
    monkeypatch.setattr(ioc_bp, "_svc", types.SimpleNamespace(get_conn=lambda: conn))
    with app.app_context():
        out = ioc_bp.ioc_import_history().get_json()
    assert out["summary"]["total_feeds"] == 3
    assert out["summary"]["enabled_feeds"] == 2
    assert out["summary"]["error_feeds"] == 1
    assert out["summary"]["never_fetched"] == 1
    assert out["summary"]["total_last_added"] == 12
    assert out["rows"][0]["name"] == "OK Feed"
    assert "secret" not in out["rows"][0]["url"]


def test_detection_queue_issues_healthy_and_degraded(monkeypatch):
    conn = _make_conn()
    monkeypatch.setattr(det_bp, "_svc", types.SimpleNamespace(get_conn=lambda: conn, db_config=lambda: {}))
    healthy = det_bp._build_detection_queue_issues(conn)
    assert healthy["state"] == "healthy"

    conn.execute(
        "INSERT INTO app_config VALUES (?, ?)",
        (
            "listener_status",
            json.dumps({
                "detection_workers": 4,
                "detection_workers_alive": 2,
                "event_work": {"retrying": 3, "pending": 10},
                "journal": {"blocked_sources": 1},
                "dropped_events": 5,
                "failed_events": 2,
                "worker_errors": 1,
            }),
        ),
    )
    conn.execute("INSERT INTO alerts VALUES (1, 'error'), (2, 'pending'), (3, NULL)")
    degraded = det_bp._build_detection_queue_issues(conn)
    assert degraded["state"] == "degraded"
    assert degraded["issue_count"] >= 5
    assert degraded["ai_queue"]["failed"] == 1
    assert degraded["ai_queue"]["pending"] == 2


def test_worker_capacity(monkeypatch):
    monkeypatch.setattr(det_bp, "_svc", types.SimpleNamespace(get_conn=_make_conn, db_config=lambda: {}))
    cap = det_bp._build_worker_capacity()
    assert cap["error"] is None
    assert cap["status"] in ("ok", "watch", "scale_up")
    assert isinstance(cap["scan"], dict)
    assert isinstance(cap["recommended"], dict)
    assert isinstance(cap["configured"], dict)
