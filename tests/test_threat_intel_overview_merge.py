import flask  # use real Flask
"""Focused unit tests for merged EH-SIEM Threat Intel overview, active suppressions, and multi-filter Explorer."""
import importlib
import json
import sqlite3
import sys
import types
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def _load_ioc_blueprint():
    if "flask" not in sys.modules:
        flask = types.ModuleType("flask")

        class _BP:
            def __init__(self, *a, **kw):
                self.routes = []

            def _reg(self, method, rule):
                def deco(fn):
                    self.routes.append((method, rule, fn.__name__))
                    return fn
                return deco

            def get(self, rule):
                return self._reg("GET", rule)

            def post(self, rule):
                return self._reg("POST", rule)

            def put(self, rule):
                return self._reg("PUT", rule)

            def delete(self, rule):
                return self._reg("DELETE", rule)

            def route(self, rule, **kw):
                return self._reg("ROUTE", rule)

        flask.Blueprint = _BP
        flask.jsonify = lambda *a, **kw: (a, kw)
        flask.request = types.SimpleNamespace()
        flask.session = {}
        flask.redirect = lambda x: x
        flask.url_for = lambda *a, **kw: ""
        flask.current_app = types.SimpleNamespace()
        flask.g = types.SimpleNamespace()
        sys.modules["flask"] = flask
    # preserve registered web_blueprints.ioc_feeds module instance
    return importlib.import_module("web_blueprints.ioc_feeds")


def test_threat_intel_overview_suppressions_and_explorer_tokens():
    html = (ROOT / "templates" / "threatintel.html").read_text(encoding="utf-8")
    js = (ROOT / "static" / "ioc-explorer.js").read_text(encoding="utf-8")
    py = (ROOT / "web_blueprints" / "ioc_feeds.py").read_text(encoding="utf-8")
    for token in (
        'id="stSuppressed"',
        'id="stMatches7d"',
        'id="stFeeds"',
        'id="ovPolicyText"',
        'id="iocMultiSearch"',
        'id="iocSuppressionsList"',
    ):
        assert token in html, f"missing {token} in templates/threatintel.html"
    for endpoint in ("/api/ioc-overview", "/api/ioc-suppressions", "/api/ioc-search"):
        assert endpoint in js, f"missing {endpoint} in static/ioc-explorer.js"
        assert endpoint in py, f"missing {endpoint} in web_blueprints/ioc_feeds.py"


def test_load_active_suppressions_filters_expired():
    mod = _load_ioc_blueprint()
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.execute("CREATE TABLE app_config (key TEXT PRIMARY KEY, value TEXT)")
    conn.execute(
        "CREATE TABLE iocs (id INTEGER PRIMARY KEY, ioc_type TEXT, value TEXT, value_norm TEXT, "
        "threat TEXT, source TEXT, severity TEXT, enabled INTEGER)"
    )
    conn.execute(
        "INSERT INTO iocs VALUES (1,'ip','1.2.3.4','1.2.3.4','C2','manual','high',1)"
    )
    conn.execute(
        "INSERT INTO iocs VALUES (2,'domain','old.example','old.example','Phish','manual','warning',1)"
    )
    conn.execute(
        "INSERT INTO app_config VALUES (?, ?)",
        ("ioc_suppression_v1:1", json.dumps({"reason": "FALSE_POSITIVE", "note": "known scanner", "expires_at": "2099-01-01T00:00:00+00:00"})),
    )
    conn.execute(
        "INSERT INTO app_config VALUES (?, ?)",
        ("ioc_suppression_v1:2", json.dumps({"reason": "STALE_INTELLIGENCE", "note": "expired", "expires_at": "2020-01-01T00:00:00+00:00"})),
    )
    rows, active_ids = mod._load_active_suppressions(conn)
    conn.close()
    assert active_ids == {1}
    assert len(rows) == 1
    assert rows[0]["value"] == "1.2.3.4"
    assert rows[0]["reason"] == "FALSE_POSITIVE"
