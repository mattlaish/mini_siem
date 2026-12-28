import flask  # use real Flask
"""Unit tests for the merged Telemetry Health diagnostics page and API."""
import importlib
import json
import sqlite3
import sys
import types
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def _load_detection_blueprint():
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

        flask.Blueprint = _BP
        flask.Response = object
        flask.jsonify = lambda *a, **kw: (a, kw)
        flask.render_template = lambda *a, **kw: (a, kw)
        flask.request = types.SimpleNamespace()
        flask.session = {}
        flask.redirect = lambda x: x
        flask.url_for = lambda *a, **kw: ""
        flask.current_app = types.SimpleNamespace()
        flask.g = types.SimpleNamespace()
        sys.modules["flask"] = flask
    # preserve registered web_blueprints.detection module instance
    return importlib.import_module("web_blueprints.detection")


def test_telemetry_diagnostics_nav_and_template_present():
    base = (ROOT / "templates" / "base.html").read_text(encoding="utf-8")
    html = (ROOT / "templates" / "telemetry_diagnostics.html").read_text(encoding="utf-8")
    py = (ROOT / "web_blueprints" / "detection.py").read_text(encoding="utf-8")
    assert "'/telemetry-diagnostics'" in base
    assert "Needs attention" in html
    assert "Condition &amp; gap diagnostics" in html
    assert "/api/detection/telemetry-diagnostics" in py


def test_build_telemetry_diagnostics_groups_issues():
    mod = _load_detection_blueprint()
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.execute("CREATE TABLE app_config (key TEXT PRIMARY KEY, value TEXT)")
    conn.execute(
        "CREATE TABLE source_profiles (id INTEGER PRIMARY KEY, name TEXT, match_type TEXT, "
        "match_value TEXT, map_host TEXT, map_message TEXT, map_app TEXT, map_msgid TEXT, "
        "map_severity TEXT, map_timestamp TEXT, priority INTEGER, enabled INTEGER)"
    )
    conn.execute(
        "INSERT INTO source_profiles VALUES (1,'FW-Generic','source_ip','10.0.0.1','','','','','','',100,1)"
    )
    conn.execute(
        "INSERT INTO app_config VALUES (?, ?)",
        (mod.TELEMETRY_KEY, json.dumps({
            "HOST-A|security_4688": {
                "status": "silent",
                "last_received_at": "2026-12-20T00:00:00+00:00",
                "checked_at": datetime.now(timezone.utc).isoformat(),
            }
        })),
    )
    conn.execute(
        "INSERT INTO app_config VALUES (?, ?)",
        (mod.UNPROFILED_KEY, json.dumps({
            "WIN-NEW": {"last_seen": "2026-12-28T00:00:00+00:00", "sources": ["security_4688"]}
        })),
    )
    res = mod._build_telemetry_diagnostics(conn, source_filter="1")
    conn.close()
    assert res["summary"]["stale_or_silent"] == 1
    assert res["summary"]["unprofiled_hosts"] == 1
    assert res["summary"]["needs_attention"] == 3
    stages = {item["stage"] for item in res["needs_attention"]}
    assert stages == {"Transport / Silence", "Configuration", "Parser"}
    assert res["selected_source"]["name"] == "FW-Generic"
