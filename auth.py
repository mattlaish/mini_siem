"""
mini-SIEM authentication
========================
Adds a login layer in front of the dashboard, which otherwise has none.

Three methods, each independently enabled in auth-config.json:

  * local   — username/password stored (hashed) in the DB. Seeds a
              default admin/admin on first run and FORCES a password
              change before anything else can be used.
  * oauth   — OpenID Connect (OAuth2) via Authlib. Works with Google,
              Azure AD/Entra, Okta, Auth0, Keycloak, or any OIDC
              provider that publishes a discovery document.
  * saml    — SAML 2.0 SSO via python3-saml (OneLogin). Works with
              Okta, Azure AD, ADFS, etc.

Local auth needs no extra packages (werkzeug ships with Flask).
OAuth needs:  pip install authlib
SAML  needs:  pip install python3-saml   (plus system libs xmlsec1/libxml2)
Both are imported lazily, so if you only use local auth you install
nothing extra.

SECURITY NOTES
--------------
* Passwords are hashed with werkzeug (pbkdf2). The default admin/admin
  is a first-run bootstrap only — the app refuses to function until it
  is changed.
* OAuth and SAML are implemented with established libraries rather than
  hand-rolled, because incorrect signature/assertion validation is a
  common and severe auth-bypass class. They are config-driven and must
  be tested against your real IdP before you rely on them.
* The session cookie is signed with a secret persisted in the DB
  (auto-generated once). Serve the dashboard over HTTPS in production so
  the cookie can't be sniffed.
"""

import json
import os
import secrets
import hashlib
import hmac
from datetime import datetime, timezone
from functools import wraps

from flask import session, redirect, url_for, request, jsonify, current_app, g

from werkzeug.security import generate_password_hash, check_password_hash


# --------------------------------------------------------------------------
# Config
# --------------------------------------------------------------------------

DEFAULT_AUTH_CONFIG = {
    "session_secret": "",
    "local_auth": {"enabled": True},
    "oauth": {
        "enabled": False, "provider_name": "SSO", "discovery_url": "",
        "client_id": "", "client_secret": "", "scopes": "openid email profile",
    },
    "saml": {
        "enabled": False, "sp_entity_id": "mini-siem",
        "sp_acs_url": "http://localhost:8080/auth/saml/acs",
        "idp_entity_id": "", "idp_sso_url": "", "idp_x509cert": "",
    },
}


def load_auth_config(config_path: str = None) -> dict:
    candidates = []
    if config_path:
        candidates.append(config_path)
    here = os.path.dirname(os.path.abspath(__file__))
    candidates.append(os.path.join(here, "auth-config.json"))

    for path in candidates:
        if path and os.path.exists(path):
            with open(path) as f:
                user_cfg = json.load(f)
            merged = json.loads(json.dumps(DEFAULT_AUTH_CONFIG))
            for k, v in user_cfg.items():
                if isinstance(v, dict) and k in merged:
                    merged[k].update(v)
                else:
                    merged[k] = v
            return merged
    return json.loads(json.dumps(DEFAULT_AUTH_CONFIG))


# --------------------------------------------------------------------------
# User store (uses the same db abstraction; table created in db.py schema)
# --------------------------------------------------------------------------

DEFAULT_ADMIN_USER = "admin"
DEFAULT_ADMIN_PASS = "admin"


def seed_default_admin(conn):
    """Create admin/admin on first run, flagged must_change_password.

    Never overwrites an existing admin identity: if a bootstrap admin already
    exists (for example one carried across during a SQLite -> PostgreSQL
    migration), seeding is skipped so the operator's real credentials are
    preserved.
    """
    import db as _db
    if _db.ensure_admin_bootstrap_safe(conn):
        return
    row = conn.execute("SELECT COUNT(*) AS c FROM users").fetchone()
    count = row["c"] if isinstance(row, dict) else row[0]
    if count == 0:
        conn.execute(
            """INSERT INTO users (username, password_hash, role, auth_source,
                                  must_change_password, created_at)
               VALUES (?,?,?,?,?,?)""",
            (DEFAULT_ADMIN_USER, generate_password_hash(DEFAULT_ADMIN_PASS),
             "admin", "local", 1, datetime.now(timezone.utc).isoformat()))
        conn.commit()


def get_user(conn, username: str):
    return conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()


def verify_local(conn, username: str, password: str):
    """Return the user row on success, else None."""
    user = get_user(conn, username)
    if not user:
        return None
    if user["auth_source"] != "local" or not user["password_hash"]:
        return None
    if check_password_hash(user["password_hash"], password):
        return user
    return None


def set_password(conn, username: str, new_password: str):
    conn.execute(
        "UPDATE users SET password_hash=?, must_change_password=0 WHERE username=?",
        (generate_password_hash(new_password), username))
    conn.commit()


def upsert_sso_user(conn, username: str, source: str):
    """Ensure a user record exists for someone authenticated via SSO."""
    if not username or source not in ("oauth", "saml"):
        raise ValueError("SSO identity is missing or invalid")
    existing = get_user(conn, username)
    if existing and existing["auth_source"] != source:
        raise ValueError("SSO identity conflicts with an existing account")
    if not existing:
        from site_access import ROLE, restrict_new_sso

        role = ROLE if restrict_new_sso(conn) else "viewer"
        conn.execute(
            """INSERT INTO users (username, password_hash, role, auth_source,
                                  must_change_password, created_at)
               VALUES (?,?,?,?,?,?)""",
            (username, "", role, source, 0,
             datetime.now(timezone.utc).isoformat()))
        conn.commit()
    return get_user(conn, username)


# --------------------------------------------------------------------------
# Session helpers + route guard
# --------------------------------------------------------------------------

def get_or_create_secret(conn) -> str:
    """Persist the Flask session secret in app_config so sessions survive
    restarts. Prefers an explicit value from auth-config.json if set."""
    row = conn.execute("SELECT value FROM app_config WHERE key='session_secret'").fetchone()
    if row and row["value"]:
        return row["value"]
    secret = secrets.token_hex(32)
    conn.execute(
        "INSERT INTO app_config(key,value) VALUES('session_secret',?) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (secret,))
    conn.commit()
    return secret


def current_user():
    return session.get("user")


def current_role():
    """Only the verified database principal grants privileges."""
    if not session.get("user"):
        return None
    return getattr(g, "auth_role", None)


def session_stamp(user):
    """Bind a cookie to this account incarnation and credentials, without DDL."""
    material = json.dumps([user["username"], user["auth_source"], user["created_at"],
                           user["password_hash"]], default=str)
    key = current_app.secret_key
    if isinstance(key, str): key = key.encode("utf-8")
    return hmac.new(key, material.encode("utf-8"), hashlib.sha256).hexdigest()


def refresh_session(conn):
    """Keep the password-changing browser; stale peers fail their next request."""
    user = get_user(conn, session.get("user"))
    session["auth_stamp"] = session_stamp(user)
    session["must_change"] = bool(user["must_change_password"])


def is_admin():
    return current_role() == "admin"


def login_user(username: str, source: str = "local", must_change: bool = False,
               role: str = None, *, verified_user=None):
    conn = _CONN_FACTORY()
    try:
        user = get_user(conn, username)
        if not user or user["auth_source"] != source:
            raise ValueError("Account no longer available")
        stamp = session_stamp(user)
        if verified_user is not None and not hmac.compare_digest(stamp, session_stamp(verified_user)):
            raise ValueError("Credentials changed during login; sign in again")
    finally:
        conn.close()
    session.clear()
    session["user"] = username
    session["auth_source"] = source
    session["must_change"] = bool(user["must_change_password"])
    session["role"] = user["role"] or "viewer"
    session["auth_stamp"] = stamp
    session["csrf_token"] = secrets.token_hex(32)


def logout_user():
    session.clear()


# endpoints reachable without being logged in
KNOWN_ROLES = ("admin", "analyst", "viewer", "site_viewer")

PUBLIC_ENDPOINTS = {
    "login", "do_login", "logout", "static",
    "oauth_login", "oauth_callback",
    "saml_login", "saml_acs", "saml_metadata",
    "healthz",
    # Fixed machine-only routes: their blueprint requires a scoped reader token.
    # Browser cookies never authorize these endpoints.
    "dashboard_connector.health", "dashboard_connector.capabilities",
    "dashboard_connector.resource", "dashboard_connector.reject_mutation",
    "dashboard_connector.not_found",
    "api_ingest",  # endpoint still requires its own API key
    "probes.machine",  # fixed HTTPS endpoints with dedicated Probe credentials
}


_CONN_FACTORY = None


def set_conn_factory(factory):
    """Let the host app (dashboard) provide a DB-connection factory so guard
    helpers can read runtime config like the idle-timeout setting."""
    global _CONN_FACTORY
    _CONN_FACTORY = factory


def make_guard(app):
    """Global before_request guard: unauthenticated users are sent to
    /login (pages) or get 401 (api). Logged-in users who still owe a
    password change are pinned to the change-password page. Enforces an
    idle-session timeout when one is configured."""
    import time as _time
    if app.extensions.get("minisiem_auth_guard"):
        return
    app.extensions["minisiem_auth_guard"] = True

    @app.before_request
    def _guard():
        endpoint = request.endpoint or ""
        if endpoint in PUBLIC_ENDPOINTS:
            return None
        if not current_user():
            if request.path.startswith("/api/"):
                return jsonify({"error": "authentication required"}), 401
            return redirect(url_for("login", next=request.path))

        try:
            conn = _CONN_FACTORY()
            try:
                user = get_user(conn, current_user())
                idle_limit = _idle_timeout_seconds(conn)
            finally:
                conn.close()
            valid = (user is not None and user["auth_source"] == session.get("auth_source")
                     and hmac.compare_digest(str(session.get("auth_stamp", "")), session_stamp(user)))
        except Exception:
            current_app.logger.warning("Session verification unavailable")
            return jsonify(error="Account verification temporarily unavailable"), 503
        if not valid:
            session.clear()
            if request.path.startswith("/api/"):
                return jsonify(error="Session revoked; sign in again"), 401
            return redirect(url_for("login", next=request.path))
        if user["role"] not in KNOWN_ROLES:
            # Fail closed: a role this release does not know (for example one
            # written by a newer release) must never be read as "viewer".
            current_app.logger.warning("Refusing session for unrecognized role")
            session.clear()
            if request.path.startswith("/api/"):
                return jsonify(error="This account's role is not supported by this version"), 403
            return redirect(url_for("login"))
        g.auth_role = user["role"]
        session["role"] = g.auth_role
        session["must_change"] = bool(user["must_change_password"])

        # Idle-session timeout: if configured (> 0 minutes) and the gap since
        # the last request exceeds it, log the user out. Value is read from
        # app_config so it's changeable from the UI without a restart.
        if idle_limit > 0:
            now = _time.time()
            last = session.get("last_activity")
            if last is not None and (now - last) > idle_limit:
                session.clear()
                if request.path.startswith("/api/"):
                    return jsonify({"error": "session expired due to inactivity"}), 401
                return redirect(url_for("login", next=request.path))
            # Only genuine user activity resets the idle clock. Background
            # auto-refresh polls send X-Background-Poll so they DON'T keep an
            # unattended session alive — the whole point of an idle timeout.
            # (Expiry above is still checked on every request, poll or not.)
            is_background = request.headers.get("X-Background-Poll") == "1"
            if not is_background or last is None:
                session["last_activity"] = now

        # force password change before anything else
        if session.get("must_change") and endpoint not in ("change_password", "do_change_password"):
            if request.path.startswith("/api/"):
                return jsonify({"error": "password change required"}), 403
            return redirect(url_for("change_password"))
        if g.auth_role == "site_viewer":
            # Deny by default. Global log/alert, archive, derived analytics,
            # and third-party connector routes remain outside this workspace.
            if endpoint == "index":
                return redirect(url_for("site_access.workspace"))
            allowed = {"site_access.workspace", "site_access.query", "site_access.evidence",
                       "site_access.export", "change_password", "do_change_password",
                       "users_api.api_users_password"}
            if endpoint not in allowed:
                return jsonify(error="This account can only access its site workspace"), 403
        if request.method not in ("GET", "HEAD", "OPTIONS"):
            read_only = {"detection_api.simulate", "api_playbooks_run", "api_investigate_ip", "api_profiles_preview"}
            self_service = {"do_change_password", "users_api.api_users_password", "workflow.change_view"}
            soc = {"api_alert_workflow_update", "api_alert_workflow_bulk", "ai_api.api_ai_triage", "ai_api.api_ai_chat",
                   "entities.set_label", "entities.delete_label",
                   "reports_api.run", "api_iocs_create", "api_iocs_import", "api_iocs_update",
                   "api_norm_columns_set", "ioc_feeds_api.fetch_feed", "ioc_feeds_api.lookup_reputation",
                   # Persisted telemetry scans need analyst RBAC and the normal
                   # dashboard CSRF check, like other SOC write operations.
                   "detection_api.coverage_analysis"}
            if endpoint not in read_only | self_service:
                allowed = ("admin", "analyst") if endpoint in soc else ("admin",)
                if g.auth_role not in allowed:
                    callback = current_app.extensions.get("minisiem_permission_denied")
                    if callback: callback(endpoint, g.auth_role)
                    return jsonify(error="Insufficient role for this action"), 403
        if endpoint == "users_api.api_users_list" and g.auth_role != "admin":
            return jsonify(error="Administrator role required"), 403
        return None


def _idle_timeout_seconds(conn=None) -> int:
    """Configured idle-session timeout in seconds (0 = disabled). Stored as
    minutes in app_config key 'idle_timeout_minutes'."""
    owns = conn is None
    if owns and _CONN_FACTORY is None:
        return 0
    try:
        if owns:
            conn = _CONN_FACTORY()
        row = conn.execute(
            "SELECT value FROM app_config WHERE key='idle_timeout_minutes'").fetchone()
        if row and str(row[0]).strip():
            mins = int(float(row[0]))
            return max(0, mins) * 60
    except Exception:
        pass
    finally:
        if owns and conn is not None:
            try:
                conn.close()
            except Exception:
                pass
    return 0


# --------------------------------------------------------------------------
# OAuth / OIDC (Authlib)
# --------------------------------------------------------------------------

def build_oauth(app, cfg: dict):
    """Returns an Authlib OAuth registry with one provider named 'sso',
    or raises RuntimeError with a clear message if misconfigured/missing
    dependency."""
    try:
        from authlib.integrations.flask_client import OAuth
    except ImportError as exc:
        raise RuntimeError("OAuth enabled but Authlib is not installed. Run: pip install authlib") from exc
    o = cfg["oauth"]
    if not o.get("discovery_url") or not o.get("client_id"):
        raise RuntimeError("OAuth enabled but discovery_url/client_id are not set in auth-config.json")
    oauth = OAuth(app)
    oauth.register(
        name="sso",
        client_id=o["client_id"],
        client_secret=o.get("client_secret", ""),
        server_metadata_url=o["discovery_url"],
        client_kwargs={"scope": o.get("scopes", "openid email profile")},
    )
    return oauth


def oauth_identity(token, userinfo) -> str:
    """Extract a stable username from an OIDC token/userinfo."""
    for claim in ("email", "preferred_username", "sub"):
        if userinfo and userinfo.get(claim):
            return userinfo[claim]
    raise ValueError("SSO provider did not return an identity")


# --------------------------------------------------------------------------
# SAML 2.0 (python3-saml)
# --------------------------------------------------------------------------

def _saml_settings(cfg: dict) -> dict:
    s = cfg["saml"]
    return {
        "strict": True,
        "debug": False,
        "sp": {
            "entityId": s["sp_entity_id"],
            "assertionConsumerService": {
                "url": s["sp_acs_url"],
                "binding": "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST",
            },
            "NameIDFormat": "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
        },
        "idp": {
            "entityId": s["idp_entity_id"],
            "singleSignOnService": {
                "url": s["idp_sso_url"],
                "binding": "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect",
            },
            "x509cert": s["idp_x509cert"],
        },
    }


def build_saml_auth(flask_request, cfg: dict):
    """Construct a python3-saml Auth object for the current request, or
    raise RuntimeError with a clear message on missing dep/config."""
    try:
        from onelogin.saml2.auth import OneLogin_Saml2_Auth
    except ImportError as exc:
        raise RuntimeError(
            "SAML enabled but python3-saml is not installed. "
            "Run: pip install python3-saml  (needs system libs xmlsec1/libxml2)."
        ) from exc
    s = cfg["saml"]
    if not s.get("idp_sso_url") or not s.get("idp_x509cert"):
        raise RuntimeError("SAML enabled but idp_sso_url/idp_x509cert are not set in auth-config.json")

    url_data = flask_request
    req = {
        "https": "on" if url_data.scheme == "https" else "off",
        "http_host": url_data.host,
        "server_port": url_data.environ.get("SERVER_PORT"),
        "script_name": url_data.path,
        "get_data": url_data.args.copy(),
        "post_data": url_data.form.copy(),
    }
    return OneLogin_Saml2_Auth(req, _saml_settings(cfg))

# Bootstrap policy hardening required: do not auto-create users on existing deployments.
