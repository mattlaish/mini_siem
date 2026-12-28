from flask import Blueprint, jsonify, request
import severity as severity_mod
import secretbox
import workers
import auth
import ioc_connector
import ioc_quality
from urllib.parse import urlsplit
bp=Blueprint("ioc_feeds_api",__name__); _svc=None
def configure(services):
    global _svc; _svc=services

def resolve_feed_key(feed_row):
    enc=feed_row.get("key_encrypted") or ""; return secretbox.decrypt(enc,_svc.secretbox_master()) if enc else ""
def _parse_refresh_hours(raw):
    if raw is None or raw == "":
        return 0
    if isinstance(raw, bool):
        raise ValueError("refresh_hours must be a number")
    try:
        value = int(raw)
    except (TypeError, ValueError):
        raise ValueError("refresh_hours must be a number")
    return max(0, min(value, 720))
@bp.get("/api/ioc-feeds")
def list_feeds():
    conn = _svc.get_conn()
    rows=[dict(r) for r in conn.execute("SELECT * FROM ioc_feeds ORDER BY id DESC").fetchall()]
    configured = {row["key"] for row in conn.execute("SELECT key FROM app_config WHERE key>=? AND key<?",
                                                      (ioc_connector.PROFILE, ioc_connector.PROFILE + "~"))}
    for r in rows:
        r["has_key"] = bool(r.pop("key_encrypted", ""))
        r["json_connector"] = ioc_connector.PROFILE + str(r["id"]) in configured
        if r["json_connector"]:
            r["url"] = urlsplit(r["url"])._replace(query="", fragment="").geturl()
    return jsonify(rows)
@bp.post("/api/ioc-feeds")
def create_feed():
    denied=_svc.require_admin()
    if denied is not None:return denied
    body = request.get_json(silent=True)
    if not isinstance(body, dict) or not isinstance(body.get("name"), str) or not isinstance(body.get("url"), str):
        return jsonify(error="Feed name and URL must be text"), 400
    name, url = body["name"].strip(), body["url"].strip()
    if not name or not url:return jsonify({"error":"name and url are required"}),400
    if not url.lower().startswith(("http://","https://")):return jsonify({"error":"url must start with http:// or https://"}),400
    try: refresh=_parse_refresh_hours(body.get("refresh_hours",0))
    except ValueError as exc:return jsonify({"error":str(exc)}),400
    sev=severity_mod.normalize(body.get("severity") or "warning") or "warning"; scheme=(body.get("auth_scheme") or "none").lower(); valid={"none","header","authorization","query_param","basic"}
    if scheme not in valid:return jsonify({"error":f"auth_scheme must be one of {sorted(valid)}"}),400
    config = body.get("json_profile")
    if config is not None:
        try:
            config = ioc_connector.profile(config)
            ioc_connector.outbound.origin(url)
        except (ValueError, RecursionError) as exc:
            return jsonify(error=str(exc)), 400
        if len(name) > 100:
            return jsonify(error="Feed name must be at most 100 characters"), 400
    key = (body.get("key") or "").strip()
    enc = secretbox.encrypt(key, _svc.secretbox_master()) if key else ""
    c = _svc.get_conn()
    new_id = c.insert_returning_id(
        "INSERT INTO ioc_feeds (name,url,severity,threat,default_type,refresh_hours,enabled,auth_scheme,"
        "header_name,header_prefix,query_param,basic_user,key_encrypted) VALUES (?,?,?,?,?,?,1,?,?,?,?,?,?)",
        (name,url,sev,(body.get("threat") or "").strip(),(body.get("default_type") or "").strip().lower(),
         refresh,scheme,(body.get("header_name") or "").strip(),(body.get("header_prefix") or "").strip(),
         (body.get("query_param") or "").strip(),(body.get("basic_user") or "").strip(),enc))
    if config is not None:
        ioc_quality.put(c, ioc_connector.PROFILE + str(new_id), config)
    c.commit()
    _svc.audit("ioc_feed_added", target=name, detail="JSON connector" if config is not None else "Text feed")
    return jsonify(id=new_id, ok=True, json_connector=config is not None)
@bp.post("/api/ioc-feeds/<int:fid>/fetch")
def fetch_feed(fid):
    denied=_svc.require_analyst()
    if denied is not None:return denied
    c=_svc.get_conn(); row=c.execute("SELECT * FROM ioc_feeds WHERE id=?",(fid,)).fetchone()
    if not row:return jsonify({"error":"feed not found"}),404
    if ioc_quality.get(c, ioc_connector.PROFILE + str(fid)):
        try:
            job, created = ioc_connector.enqueue(c, fid, auth.current_user())
            c.commit()
            return _status_response(ioc_connector.public_status(job), 202 if created else 200)
        except ValueError as exc:
            c.rollback()
            return jsonify(error=str(exc)), 409
    result=workers.fetch_feed(c,dict(row),resolve_key_fn=resolve_feed_key); return jsonify(result) if result.get("ok") else (jsonify(result),502)


def _status_response(payload, status=200):
    response = jsonify(payload)
    response.headers["Cache-Control"] = "no-store"
    return response, status


@bp.get("/api/ioc-feeds/<int:fid>/job")
def json_feed_job(fid):
    denied = _svc.require_analyst()
    if denied is not None:
        return denied
    job = ioc_quality.get(_svc.get_conn(), ioc_connector.JOB + str(fid))
    return _status_response(ioc_connector.public_status(job) if job else {"state": "IDLE"})


@bp.route("/api/ioc-feeds/<int:fid>/json-profile", methods=["GET", "PUT"])
def json_feed_profile(fid):
    denied = _svc.require_admin()
    if denied is not None:
        return denied
    conn = _svc.get_conn()
    if request.method == "GET":
        return _status_response(ioc_quality.get(conn, ioc_connector.PROFILE + str(fid)))
    try:
        ioc_connector.save_profile(conn, fid, request.get_json(silent=True))
        conn.commit()
    except LookupError:
        conn.rollback()
        return jsonify(error="Feed not found"), 404
    except (ValueError, RecursionError) as exc:
        conn.rollback()
        return jsonify(error=str(exc)), 400
    _svc.audit("ioc_json_profile_changed", target=str(fid))
    return jsonify(ok=True)


@bp.post("/api/ioc-feeds/<int:fid>/preview")
def json_feed_preview(fid):
    denied = _svc.require_admin()
    if denied is not None:
        return denied
    conn = _svc.get_conn()
    feed = conn.execute("SELECT * FROM ioc_feeds WHERE id=?", (fid,)).fetchone()
    config = ioc_quality.get(conn, ioc_connector.PROFILE + str(fid))
    conn.rollback()
    if not feed or not config:
        return jsonify(error="Configure a JSON feed first"), 404
    try:
        url, headers = workers._feed_auth(dict(feed), resolve_feed_key)
        _, counts = ioc_connector.collect(url, headers, config, preview=True)
    except ioc_connector.CollectionError as exc:
        return _status_response({"error": str(exc), "code": exc.code}, 502)
    except Exception:
        return _status_response({"error": ioc_connector.ERRORS["infrastructure"]}, 503)
    return _status_response(counts)
@bp.put("/api/ioc-feeds/<int:fid>")
def update_feed(fid):
    denied=_svc.require_admin()
    if denied is not None:return denied
    body=request.get_json(force=True,silent=True) or {}; c=_svc.get_conn()
    if not c.execute("SELECT 1 FROM ioc_feeds WHERE id=?",(fid,)).fetchone():
        return jsonify({"error":"feed not found"}),404
    if "refresh_hours" in body:
        try: refresh=_parse_refresh_hours(body["refresh_hours"])
        except ValueError as exc:return jsonify({"error":str(exc)}),400
        c.execute("UPDATE ioc_feeds SET refresh_hours=? WHERE id=?",(refresh,fid))
    if "enabled" in body:c.execute("UPDATE ioc_feeds SET enabled=? WHERE id=?",(1 if body["enabled"] else 0,fid))
    c.commit(); return jsonify({"ok":True})
@bp.delete("/api/ioc-feeds/<int:fid>")
def delete_feed(fid):
    denied=_svc.require_admin()
    if denied is not None:return denied
    c = _svc.get_conn()
    try:
        ioc_connector.remove_profile(c, fid)
    except ValueError as exc:
        c.rollback()
        return jsonify(error=str(exc)), 409
    c.execute("DELETE FROM ioc_feeds WHERE id=?", (fid,))
    c.commit()
    return jsonify(ok=True)
