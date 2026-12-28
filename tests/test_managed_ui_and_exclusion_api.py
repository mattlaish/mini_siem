import flask  # use real Flask
"""Focused unit tests for Feature A (Managed Detection visual builders) and Feature B (alert rule exclusion)."""
import sys
import types
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import detection
import detection_predicate


def _load_blueprint_module():
    """Import web_blueprints.detection with a lightweight flask stub when Flask isn't installed."""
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
        sys.modules["flask"] = flask

    import importlib
    # preserve registered web_blueprints.detection module instance
    return importlib.import_module("web_blueprints.detection")


def test_feature_a_markup_and_js_present():
    html = (ROOT / "templates" / "detection.html").read_text(encoding="utf-8")
    js = (ROOT / "static" / "detection.js").read_text(encoding="utf-8")
    for token in (
        'id="mdModePanel"',
        'name="mdExecMode"',
        'id="mdThresholdFields"',
        'id="mdAbsenceFields"',
        'id="mdPredicateBuilder"',
        'id="mdPredCombine"',
        'id="mdPredRows"',
    ):
        assert token in html, f"missing {token} in detection.html"
    for fn in ("initMdBuilders", "collectMdExecution", "collectMdPredicate", "MD_OPS"):
        assert fn in js, f"missing {fn} in static/detection.js"
    for op in detection_predicate.OPERATORS:
        assert f"['{op}'" in js, f"operator {op} missing from MD_OPS"


def test_feature_b_markup_js_and_routes_present():
    html = (ROOT / "templates" / "alert_workspace.html").read_text(encoding="utf-8")
    js = (ROOT / "static" / "alert_workspace.js").read_text(encoding="utf-8")
    py = (ROOT / "web_blueprints" / "detection.py").read_text(encoding="utf-8")
    for token in (
        'id="awExclusionPanel"',
        'id="awExcConditions"',
        'id="awExcPreview"',
        'id="awExcCreate"',
        'id="awExcExpires"',
    ):
        assert token in html, f"missing {token} in alert_workspace.html"
    for token in ("/exclusion-draft", "/exclusion/preview", "/exclusion"):
        assert token in js, f"missing {token} in static/alert_workspace.js"
        assert token in py, f"missing {token} in web_blueprints/detection.py"


def test_exclusion_helpers_and_validation():
    mod = _load_blueprint_module()
    assert mod._valid_exclusion_field("host.name")
    assert mod._valid_exclusion_field("source.ip")
    assert mod._valid_exclusion_field("field.action")
    assert not mod._valid_exclusion_field("bogus.nonexistent")

    suggested = mod._suggest_exclusion_conditions({
        "host.name": "WIN-01",
        "source.ip": "10.0.0.5",
        "process.name": "powershell.exe",
        "unknown.key": "ignored",
        "user.name": "",
    })
    assert [c["field"] for c in suggested] == ["host.name", "source.ip", "process.name"]
    predicate = {"all": suggested}
    detection_predicate.validate(predicate, mod._valid_exclusion_field)
    assert detection_predicate.evaluate(predicate, {
        "host.name": "WIN-01",
        "source.ip": "10.0.0.5",
        "process.name": "powershell.exe",
    }) is True
    assert detection_predicate.evaluate(predicate, {
        "host.name": "WIN-02",
        "source.ip": "10.0.0.5",
        "process.name": "powershell.exe",
    }) is False

    excl = {
        "id": "excl_a1_12345",
        "enabled": True,
        "reason": "Known scheduled task",
        "ticket": "CHG-100",
        "expires_at": "2027-01-27T00:00:00+00:00",
        "predicate": predicate,
    }
    assert detection._validate_rule_exclusion(excl) == "excl_a1_12345"
