import flask  # use real Flask
"""Unit tests for native Gemini support, multi-provider profiles, presets, and clear/reset on /ai."""
import importlib
import sqlite3
import sys
import types
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import ai_soc


def _load_ai_blueprint():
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
        flask.jsonify = lambda *a, **kw: (a, kw)
        flask.request = types.SimpleNamespace()
        flask.session = {}
        flask.redirect = lambda x: x
        flask.url_for = lambda *a, **kw: ''
        flask.current_app = types.SimpleNamespace()
        flask.g = types.SimpleNamespace()
        sys.modules["flask"] = flask
    # preserve registered web_blueprints.ai module instance
    return importlib.import_module("web_blueprints.ai")


def test_gemini_llm_client_endpoint_payload_and_response():
    client = ai_soc.LLMClient(
        "https://generativelanguage.googleapis.com/v1beta",
        "gemini-2.5-flash",
        api_key="test-key",
        api_style="auto",
        external_mode=True,
    )
    assert client.api_style == "gemini"
    assert client.endpoint == "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent"

    payload = client._payload(
        [
            {"role": "system", "content": "Be concise"},
            {"role": "user", "content": "Analyze alert"},
            {"role": "assistant", "content": "Prior reply"},
        ],
        temperature=0.2,
        max_tokens=512,
    )
    assert payload["systemInstruction"] == {"parts": [{"text": "Be concise"}]}
    assert payload["contents"][0]["role"] == "user"
    assert payload["contents"][1]["role"] == "model"
    assert payload["generationConfig"]["maxOutputTokens"] == 512

    text = client._response_text({
        "candidates": [{
            "content": {
                "parts": [
                    {"text": "hidden chain", "thought": True},
                    {"text": "Final answer"},
                ]
            }
        }]
    })
    assert text == "Final answer"

    usage = client._usage({
        "usageMetadata": {
            "promptTokenCount": 120,
            "candidatesTokenCount": 30,
            "totalTokenCount": 150,
            "cachedContentTokenCount": 10,
            "thoughtsTokenCount": 5,
        }
    })
    assert usage == {
        "input_tokens": 120,
        "output_tokens": 30,
        "total_tokens": 150,
        "cached_tokens": 10,
        "reasoning_tokens": 5,
    }


def test_gemini_rejects_invalid_model_name():
    with pytest.raises(ValueError, match="Gemini model name"):
        ai_soc.LLMClient(
            "https://generativelanguage.googleapis.com/v1beta",
            "gemini:bad/model",
            api_key="test-key",
            api_style="gemini",
            external_mode=True,
        )


def test_ai_profiles_state_and_template_fields():
    mod = _load_ai_blueprint()
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.execute("CREATE TABLE app_config (key TEXT PRIMARY KEY, value TEXT)")
    default_profile, profiles, key_status, egress_approved = mod._load_profiles_state(
        conn,
        {"ai_mode": "external", "ai_base_url": "https://generativelanguage.googleapis.com/v1beta", "ai_model": "gemini-2.5-flash", "ai_api_key": "secret"},
    )
    conn.close()
    assert default_profile == "gemini"
    assert set(profiles) == {"local", "openai", "gemini", "custom"}
    assert key_status["gemini"] is True
    assert key_status["openai"] is False
    assert egress_approved is True

    preset_ids = {p["id"] for p in mod.AI_PRESETS}
    assert {"ollama", "lmstudio", "openai", "gemini", "groq", "openrouter"} <= preset_ids

    html = (ROOT / "templates" / "ai.html").read_text(encoding="utf-8")
    for token in ('id="aiProfile"', 'id="aiPreset"', 'value="gemini"', 'id="egressApproved"', 'id="clearKeyCfg"', 'id="clearProfileCfg"'):
        assert token in html, f"missing {token} in templates/ai.html"
