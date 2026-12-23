"""Operator collection views and permission-scoped reusable searches."""
import copy
import hashlib
import json
import ingest_settings_store
import re
import threading
import time
from urllib.parse import parse_qsl, urlencode
import uuid
from datetime import datetime, timedelta, timezone
import ipaddress

from flask import Blueprint, jsonify, render_template, request
import auth
import collection_status
import db
from telemetry_sampling import SampleCache, SampleUnavailable

bp = Blueprint("workflow", __name__)
_svc = None
_cache = {}
_lock = threading.Lock()
_work_samples = SampleCache()


def configure(services):
    global _svc
    _svc = services


@bp.app_template_global("field_reference_tables")
def _field_reference_tables():
    """Log Search field reference tables (templates/includes/field_reference.html)."""
    import field_reference
    return field_reference.tables()


@bp.app_context_processor
def _field_reference_context():
    import field_reference
    return {"field_reference_context": {"windows": field_reference.WINDOWS_CONTEXT_FIELDS,
                                        "fortigate": field_reference.FORTIGATE_CONTEXT_FIELDS}}


def collection(conn, config, listener, saved):
    key = (str(collection_status.directory(config)), json.dumps(saved, sort_keys=True),
           collection_status.target_identity(config), listener.get("generation"), listener.get("listener"))
    with _lock:
        cached = _cache.get(key)
        if cached and time.monotonic() - cached[0] < 5:
            return copy.deepcopy(cached[1])
    work_observation = None
    if conn.backend == "postgres":
        work_key = (key[0], key[2], key[3], config["postgres"].get("user"))
        def read_work():
            local = collection_status.local_snapshot(config)
            stored = {row["source"]: row["stored"] for row in local["sources"]}
            return db.read_dashboard_sample(conn, config, collection_status.work_snapshot), stored

        try:
            work_observation = _work_samples.get(
                work_key, read_work
            )
        except SampleUnavailable:
            work_observation = (None, None)
        except Exception as exc:
            if not db.is_statement_timeout(exc):
                raise
            work_observation = (None, None)
    result = collection_status.describe(conn, config, listener, saved, work_observation)
    with _lock:
        if len(_cache) > 8:
            _cache.clear()
        _cache[key] = (time.monotonic(), copy.deepcopy(result))
    return result


@bp.get("/sources")
def sources_page():
    return render_template("sources.html")


@bp.get("/api/sources/properties")
def source_properties_list():
    """Names, aliases and tags of log sources (everyone who can see Sources)."""
    import source_properties
    conn = _svc.get_conn()
    try:
        return jsonify(properties=source_properties.all_properties(conn))
    finally:
        conn.close()


@bp.put("/api/sources/properties")
def source_properties_save():
    """Administrators only (auth.py default write guard); audited. Empty values clear the source."""
    import source_properties
    conn = _svc.get_conn()
    try:
        key, stored = source_properties.save(conn, request.get_json(silent=True), auth.current_user() or "unknown")
        conn.commit()
    except ValueError as exc:
        conn.rollback()
        return jsonify(error=str(exc)), 400
    finally:
        conn.close()
    if stored is None:
        _svc.audit("source_properties_cleared", target=key, detail="name, aliases and tags removed")
    else:
        _svc.audit("source_properties_changed", target=key,
                   detail=f"name={stored['name']!r}; aliases={len(stored['aliases'])}; tags={','.join(stored['tags'])}")
    return jsonify(source=key, properties=stored)


def alert_context_data(conn, alert_id):
    """Entities, window and evidence IDs for one alert (see alert_handoff.context)."""
    import alert_handoff
    return alert_handoff.context(conn, alert_id)


@bp.get("/api/alerts/<int:alert_id>/context")
def alert_context(alert_id):
    conn = _svc.get_conn()
    try:
        data = alert_context_data(conn, alert_id)
        if data is None:
            return jsonify(error="Alert not found"), 404
        return jsonify(data)
    finally:
        conn.close()


@bp.get("/api/collection")
def collection_api():
    import runtime_health
    config = _svc.db_config()
    conn = _svc.get_conn()
    try:
        saved = ingest_settings_store.saved_settings(conn, config)
        result = collection(conn, config, runtime_health.listener_snapshot_from_db(conn), saved)
        result["settings"]["writable"] = True
        if auth.current_role() != "admin":
            result["settings"] = {"state": result["settings"]["state"]}
        return jsonify(result)
    except (ValueError, OSError):
        return jsonify(error="Collection settings could not be evaluated. Check System Health."), 503
    finally:
        conn.close()


def _view_key(scope):
    actor = auth.current_user()
    if not actor:
        raise ValueError("Sign in to manage saved searches")
    return "search_views_shared_v1" if scope == "shared" else "search_views_user_" + hashlib.sha256(actor.encode()).hexdigest()


def _clean_query(query):
    if not isinstance(query, str) or len(query) > 12000:
        raise ValueError("Search address is too long")
    allowed = {"q", "src", "host", "dest", "sev", "from", "to", "time_preset", "scope", "sort", "dir", "src_port", "dst_port", "peer", "op", "f", "clock", "entity_ip"}
    pairs = parse_qsl(query.lstrip("?"), keep_blank_values=True, max_num_fields=100)
    for key, value in pairs:
        if key not in allowed and not re.fullmatch(r"(?:feq_|fne_|fpre_|fcontains_)[A-Za-z0-9_.@-]{1,64}", key):
            raise ValueError("This address contains unsupported search settings")
        if len(value) > 4096:
            raise ValueError("A search value is too long")
    return urlencode(pairs)


@bp.get("/api/search-views")
def list_views():
    conn = _svc.get_conn()
    try:
        result = []
        for scope in ("personal", "shared"):
            row = conn.execute("SELECT value FROM app_config WHERE key=?", (_view_key(scope),)).fetchone()
            values = json.loads(row["value"]) if row else {}
            for item in values.values():
                result.append({**item, "scope": scope, "editable": scope == "personal" or auth.current_role() == "admin"})
        return jsonify(result)
    finally:
        conn.close()


@bp.route("/api/search-views", methods=["POST", "DELETE"])
def change_view():
    body = request.get_json(silent=True) or {}
    scope = body.get("scope", "personal")
    if scope not in {"personal", "shared"}:
        return jsonify(error="Choose personal or shared"), 400
    if scope == "shared":
        denied = _svc.require_admin()
        if denied:
            return denied
    try:
        name = str(body.get("name") or "").strip()
        if request.method == "POST" and not 1 <= len(name) <= 80:
            raise ValueError("Name the search using 1–80 characters")
        query = _clean_query(body.get("query", "")) if request.method == "POST" else None
        key = _view_key(scope)
    except ValueError as exc:
        return jsonify(error=str(exc)), 400
    conn = _svc.get_conn()
    try:
        from detection import _locked_json
        values = _locked_json(conn, key, {})
        view_id = str(body.get("id") or uuid.uuid4().hex)
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", view_id):
            conn.rollback()
            return jsonify(error="Saved search identifier is invalid"), 400
        if request.method == "DELETE":
            if view_id not in values:
                conn.rollback()
                return jsonify(error="Saved search not found"), 404
            del values[view_id]
        else:
            if view_id not in values and len(values) >= 50:
                conn.rollback()
                return jsonify(error="Up to 50 searches can be saved in this scope"), 400
            values[view_id] = {"id": view_id, "name": name, "query": query, "updated_by": auth.current_user()}
        conn.execute("UPDATE app_config SET value=? WHERE key=?", (json.dumps(values), key))
        conn.commit()
        _svc.audit("search_view_saved" if query is not None else "search_view_deleted", target=view_id, detail=scope)
        return jsonify(ok=True, id=view_id)
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
