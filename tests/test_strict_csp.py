"""Strict script policy: nonce-only inline scripts, no inline handlers."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HANDLER = re.compile(r"\son[a-z]+\s*=", re.I)


def test_templates_have_no_inline_handlers_and_every_inline_script_has_the_nonce():
    for page in (ROOT / "templates").glob("*.html"):
        text = page.read_text(encoding="utf-8")
        assert not HANDLER.search(re.sub(r"<script[^>]*>.*?</script>", "", text, flags=re.S)), page.name
        for tag in re.findall(r"<script(?![^>]*\ssrc=)[^>]*>", text):
            assert 'nonce="{{ csp_nonce() }}"' in tag, (page.name, tag)
        for body in re.findall(r"<script[^>]*>(.*?)</script>", text, flags=re.S):
            # JavaScript-built markup must use data-action, not onclick=...
            assert not re.search(r"""\son(click|change|submit|input|error|load)=["'\\$]""", body), page.name
    for script in (ROOT / "static").glob("*.js"):
        assert not re.search(r"""\son(click|change|submit|input|error|load)=["'\\$]""",
                             script.read_text(encoding="utf-8")), script.name


def test_policy_header_uses_a_fresh_nonce_and_no_unsafe_inline_scripts(tmp_path, monkeypatch):
    import dashboard
    import db

    monkeypatch.setattr(dashboard, "DB_CONFIG", db.config_from_path(str(tmp_path / "siem.db")))
    client = dashboard.app.test_client()
    first = client.get("/login").headers["Content-Security-Policy"]
    second = client.get("/login").headers["Content-Security-Policy"]
    script = first.split("script-src", 1)[1].split(";", 1)[0]
    assert "'unsafe-inline'" not in script and "'unsafe-eval'" not in script
    nonce = re.search(r"'nonce-([A-Za-z0-9_-]{20,})'", script).group(1)
    assert nonce not in second
    for directive in ("object-src 'none'", "base-uri 'none'", "frame-ancestors 'none'"):
        assert directive in first
