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


# --- EH-SIEM Threat Intel Overview / Suppressions / Multi-filter Explorer ---
def _load_active_suppressions(conn, at=None):
    """Return active suppression rows joined with indicator metadata."""
    import json
    from sql_helpers import placeholders
    now_dt = at or ioc_quality.now()
    prefix = "ioc_suppression_v1:"
    rows = conn.execute(
        "SELECT key, value FROM app_config WHERE key >= ? AND key < ?",
        (prefix, prefix + "~"),
    ).fetchall()
    active_by_id = {}
    for r in rows:
        key = r["key"] if hasattr(r, "keys") else r[0]
        raw = r["value"] if hasattr(r, "keys") else r[1]
        suffix = key[len(prefix):]
        if not suffix.isdigit():
            continue
        try:
            data = json.loads(raw)
        except ValueError:
            continue
        if isinstance(data, dict) and ioc_quality.suppression_active(data, now_dt):
            active_by_id[int(suffix)] = data
    if not active_by_id:
        return [], set()
    ids = sorted(active_by_id)
    ioc_rows = {}
    for chunk_start in range(0, len(ids), 200):
        chunk = ids[chunk_start:chunk_start + 200]
        for row in conn.execute(
            "SELECT id, ioc_type, value, value_norm, threat, source, severity, enabled "
            "FROM iocs WHERE id IN (" + placeholders(len(chunk)) + ")",
            chunk,
        ).fetchall():
            d = dict(row)
            ioc_rows[d["id"]] = d
    result = []
    for ioc_id in ids:
        sup = active_by_id[ioc_id]
        ind = ioc_rows.get(ioc_id)
        if not ind:
            continue
        result.append({
            "ioc_id": ioc_id,
            "ioc_type": ind["ioc_type"],
            "value": ind["value"],
            "source": ind.get("source") or "",
            "severity": ind.get("severity") or "",
            "enabled": bool(ind.get("enabled")),
            "reason": sup.get("reason") or "",
            "note": sup.get("note") or "",
            "expires_at": sup.get("expires_at"),
            "updated_by": sup.get("updated_by") or sup.get("actor") or "",
        })
    return result, set(active_by_id)


@bp.get("/api/ioc-overview")
def ioc_overview():
    """EH-SIEM-style Threat Intelligence Overview metrics and policy summary."""
    from datetime import timedelta
    conn = _svc.get_conn()
    try:
        now_dt = ioc_quality.now()
        since_7d = (now_dt - timedelta(days=7)).isoformat()
        total = conn.execute("SELECT COUNT(*) AS c FROM iocs").fetchone()
        enabled = conn.execute("SELECT COUNT(*) AS c FROM iocs WHERE enabled=1").fetchone()
        matches_7d = conn.execute("SELECT COUNT(*) AS c FROM ioc_matches WHERE matched_at >= ?", (since_7d,)).fetchone()
        feeds_total = conn.execute("SELECT COUNT(*) AS c FROM ioc_feeds").fetchone()
        feeds_enabled = conn.execute("SELECT COUNT(*) AS c FROM ioc_feeds WHERE enabled=1").fetchone()
        sup_rows, _ = _load_active_suppressions(conn, at=now_dt)
        raw_policy = ioc_quality.get(conn, ioc_quality.POLICY_KEY)
        policy = {**ioc_quality.DEFAULT_POLICY, **(raw_policy if isinstance(raw_policy, dict) else {})}
        def _val(r):
            return int(r["c"] if hasattr(r, "keys") else r[0])
        return jsonify({
            "total": _val(total),
            "enabled": _val(enabled),
            "active_suppressions": len(sup_rows),
            "matches_7d": _val(matches_7d),
            "feed_count": _val(feeds_total),
            "enabled_feed_count": _val(feeds_enabled),
            "policy": policy,
        })
    finally:
        conn.close()


@bp.get("/api/ioc-suppressions")
def ioc_suppressions():
    """List currently active per-indicator alert suppressions."""
    conn = _svc.get_conn()
    try:
        rows, _ = _load_active_suppressions(conn)
        return jsonify({"suppressions": rows, "count": len(rows)})
    finally:
        conn.close()


@bp.get("/api/ioc-search")
def ioc_search():
    """Multi-filter IOC Explorer search with cursor pagination (max 50 per page)."""
    q = (request.args.get("q") or "").strip()[:512]
    ioc_type = (request.args.get("type") or "").strip().lower()
    source = (request.args.get("source") or "").strip()[:120]
    status = (request.args.get("status") or "").strip().lower()
    severity = (request.args.get("severity") or "").strip().lower()
    before_raw = (request.args.get("before") or "").strip()
    before = int(before_raw) if before_raw.isdigit() else None

    conn = _svc.get_conn()
    try:
        _sup_rows, sup_ids = _load_active_suppressions(conn)
        clauses, params = [], []
        if before is not None:
            clauses.append("id < ?")
            params.append(before)
        if q:
            like = f"%{q.lower()}%"
            clauses.append("(LOWER(value) LIKE ? OR LOWER(value_norm) LIKE ? OR LOWER(COALESCE(threat,'')) LIKE ?)")
            params.extend([like, like, like])
        if ioc_type in {"ip", "domain", "url", "hash"}:
            clauses.append("ioc_type = ?")
            params.append(ioc_type)
        if source:
            clauses.append("LOWER(COALESCE(source,'')) = ?")
            params.append(source.lower())
        if severity:
            clauses.append("LOWER(COALESCE(severity,'')) = ?")
            params.append(severity)
        if status == "active":
            clauses.append("enabled = 1")
        elif status == "disabled":
            clauses.append("enabled = 0")
        elif status == "suppressed":
            if not sup_ids:
                return jsonify({"rows": [], "next_before": None})
            from sql_helpers import placeholders
            ids_list = sorted(sup_ids)[:500]
            clauses.append("id IN (" + placeholders(len(ids_list)) + ")")
            params.extend(ids_list)

        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        limit = 50
        sql = (
            "SELECT id, ioc_type, value, value_norm, threat, source, severity, enabled, created_at "
            f"FROM iocs {where} ORDER BY id DESC LIMIT ?"
        )
        rows = [dict(r) for r in conn.execute(sql, tuple(params) + (limit + 1,)).fetchall()]
        has_more = len(rows) > limit
        rows = rows[:limit]
        for r in rows:
            r["suppression_active"] = r["id"] in sup_ids
            r["search_exact"] = bool(q) and (r["value"].lower() == q.lower() or (r.get("value_norm") or "").lower() == q.lower())
        next_before = rows[-1]["id"] if has_more and rows else None
        return jsonify({"rows": rows, "next_before": next_before})
    finally:
        conn.close()


# ── On-demand external reputation lookups (VT / AbuseIPDB / OTX / MISP) ─────

def _rep_read_kv(conn, key):
    row = conn.execute("SELECT value FROM app_config WHERE key=?", (key,)).fetchone()
    return row["value"] if row else None


def _rep_write_kv(conn, key, value):
    conn.execute(
        "INSERT INTO app_config(key,value) VALUES(?,?) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (key, value),
    )


def _rep_delete_kv(conn, key):
    conn.execute("DELETE FROM app_config WHERE key=?", (key,))


def _rep_load_cfg(conn):
    import json
    import ioc_reputation
    raw = _rep_read_kv(conn, ioc_reputation.CFG_KEY)
    parsed = {}
    if raw:
        try:
            obj = json.loads(raw)
            if isinstance(obj, dict):
                parsed = obj
        except ValueError:
            parsed = {}
    out = {}
    for pid in ioc_reputation.PROVIDERS:
        base = ioc_reputation.default_provider_config(pid)
        saved = parsed.get(pid)
        if isinstance(saved, dict):
            base.update({k: saved[k] for k in base if k in saved})
        out[pid] = base
    return out


def _rep_save_cfg(conn, cfg):
    import json
    import ioc_reputation
    _rep_write_kv(conn, ioc_reputation.CFG_KEY, json.dumps(cfg))


def _rep_get_key(conn, provider):
    import ioc_reputation
    enc = _rep_read_kv(conn, ioc_reputation.key_config_name(provider))
    if not enc:
        return ""
    try:
        return secretbox.decrypt(enc, _svc.secretbox_master()) or ""
    except Exception:
        return ""


def _rep_load_history(conn):
    import json
    import ioc_reputation
    raw = _rep_read_kv(conn, ioc_reputation.HISTORY_KEY)
    if not raw:
        return []
    try:
        data = json.loads(raw)
        return data if isinstance(data, list) else []
    except ValueError:
        return []


def _rep_append_history(conn, entry):
    import json
    import ioc_reputation
    hist = _rep_load_history(conn)
    hist.insert(0, entry)
    _rep_write_kv(conn, ioc_reputation.HISTORY_KEY, json.dumps(hist[:ioc_reputation.MAX_HISTORY]))


@bp.get("/api/ioc-reputation/providers")
def list_reputation_providers():
    import ioc_reputation
    conn = _svc.get_conn()
    try:
        cfg = _rep_load_cfg(conn)
        items = []
        for pid in ioc_reputation.PROVIDERS:
            meta = ioc_reputation.PROVIDER_META[pid]
            c = cfg[pid]
            has_key = bool(_rep_read_kv(conn, ioc_reputation.key_config_name(pid)))
            items.append({
                **meta,
                "enabled": bool(c.get("enabled")),
                "origin": c.get("origin", ""),
                "cache_seconds": c.get("cache_seconds", meta["default_cache_seconds"]),
                "max_per_min": c.get("max_per_min", meta["default_max_per_min"]),
                "max_per_day": c.get("max_per_day", meta["default_max_per_day"]),
                "has_key": has_key,
            })
        return jsonify({"providers": items})
    finally:
        conn.close()


@bp.put("/api/ioc-reputation/providers/<provider>")
def update_reputation_provider(provider):
    import ioc_reputation
    denied = _svc.require_admin()
    if denied is not None:
        return denied
    if provider not in ioc_reputation.PROVIDER_META:
        return jsonify({"error": f"Unsupported provider: {provider}"}), 400
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({"error": "JSON object required"}), 400
    conn = _svc.get_conn()
    try:
        cfg = _rep_load_cfg(conn)
        merged = dict(cfg[provider])
        for field in ("enabled", "origin", "cache_seconds", "max_per_min", "max_per_day"):
            if field in body:
                merged[field] = body[field]
        try:
            normalized = ioc_reputation.normalize_provider_config(provider, merged)
        except ioc_reputation.ReputationError as exc:
            return jsonify({"error": str(exc)}), 400

        key_name = ioc_reputation.key_config_name(provider)
        if body.get("clear_key"):
            _rep_delete_kv(conn, key_name)
        elif isinstance(body.get("api_key"), str) and body["api_key"].strip():
            raw_key = body["api_key"].strip()
            if len(raw_key) > 512 or any(ord(ch) < 33 or ord(ch) > 126 for ch in raw_key):
                return jsonify({"error": "API key contains invalid characters"}), 400
            enc = secretbox.encrypt(raw_key, _svc.secretbox_master())
            _rep_write_kv(conn, key_name, enc)

        cfg[provider] = normalized
        _rep_save_cfg(conn, cfg)
        conn.commit()
        has_key = bool(_rep_read_kv(conn, key_name))
        return jsonify({
            "ok": True,
            "provider": provider,
            **normalized,
            "has_key": has_key,
        })
    finally:
        conn.close()


@bp.post("/api/ioc-reputation/lookup")
def lookup_reputation():
    import datetime
    import ioc_reputation
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({"error": "JSON object required"}), 400
    raw_indicator = body.get("indicator")
    req_type = body.get("indicator_type") or "auto"
    public_confirm = bool(body.get("public_confirm"))
    requested_providers = body.get("providers")
    try:
        ind_type, normalized = ioc_reputation.classify_indicator(
            raw_indicator if isinstance(raw_indicator, str) else "",
            req_type if isinstance(req_type, str) else "auto",
        )
    except ioc_reputation.ReputationError as exc:
        return jsonify({"error": str(exc)}), 400

    conn = _svc.get_conn()
    try:
        cfg = _rep_load_cfg(conn)
        if isinstance(requested_providers, list) and requested_providers:
            selected = [p for p in requested_providers if isinstance(p, str) and p in ioc_reputation.PROVIDER_META]
        else:
            selected = [
                pid for pid in ioc_reputation.PROVIDERS
                if cfg[pid].get("enabled")
                and bool(_rep_read_kv(conn, ioc_reputation.key_config_name(pid)))
                and ind_type in ioc_reputation.PROVIDER_META[pid]["supported_types"]
            ]
        if not selected:
            return jsonify({"error": "No enabled, configured provider selected for this indicator type"}), 400

        results = []
        for pid in selected:
            api_key = _rep_get_key(conn, pid)
            try:
                res = ioc_reputation.lookup_one(
                    pid, cfg[pid], api_key, ind_type, normalized,
                    public_confirm=public_confirm,
                )
            except ioc_reputation.ReputationError as exc:
                res = {
                    "provider": pid,
                    "label": ioc_reputation.PROVIDER_META[pid]["label"],
                    "ok": False,
                    "error": str(exc),
                }
            results.append(res)

        import json as _json
        user = auth.current_user() if hasattr(auth, "current_user") else None
        username = (user.get("username") if isinstance(user, dict) else (user if isinstance(user, str) else "")) or "analyst"
        entry = {
            "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
            "user": username,
            "type": ind_type,
            "indicator": normalized,
            "results": [
                {
                    "provider": r["provider"],
                    "label": r.get("label", r["provider"]),
                    "ok": bool(r.get("ok")),
                    "verdict": r.get("verdict", ""),
                    "summary": r.get("summary", r.get("error", "")),
                    "cached": bool(r.get("cached")),
                }
                for r in results
            ],
        }
        # Persist in audit_log (atomic row insert, no lost-entry race on app_config).
        audit_fn = getattr(_svc, "audit", None)
        if callable(audit_fn):
            audit_fn("ioc_reputation_lookup", target=normalized, detail=_json.dumps(entry))
        else:
            conn.execute(
                "INSERT INTO audit_log(at, username, action, target, detail) VALUES(?,?,?,?,?)",
                (entry["ts"], username, "ioc_reputation_lookup", normalized, _json.dumps(entry)),
            )
            conn.commit()
        return jsonify({"type": ind_type, "indicator": normalized, "results": results})
    finally:
        conn.close()


@bp.get("/api/ioc-reputation/history")
def list_reputation_history():
    import json as _json
    conn = _svc.get_conn()
    try:
        rows = conn.execute(
            "SELECT at, username, target, detail FROM audit_log "
            "WHERE action = ? ORDER BY id DESC LIMIT 100",
            ("ioc_reputation_lookup",),
        ).fetchall()
        out = []
        for r in rows:
            detail_raw = r["detail"] or ""
            try:
                parsed = _json.loads(detail_raw)
                if isinstance(parsed, dict) and "results" in parsed:
                    parsed.setdefault("ts", r["at"])
                    parsed.setdefault("user", r["username"] or "")
                    parsed.setdefault("indicator", r["target"] or "")
                    out.append(parsed)
                    continue
            except ValueError:
                pass
            out.append({
                "ts": r["at"],
                "user": r["username"] or "",
                "type": "",
                "indicator": r["target"] or "",
                "results": [],
            })
        return jsonify({"rows": out})
    finally:
        conn.close()


@bp.get("/api/ioc-import-history")
def ioc_import_history():
    """Cross-feed import history summary ordered by most recent fetch."""
    conn = _svc.get_conn()
    try:
        rows = [
            dict(r) for r in conn.execute(
                "SELECT id, name, url, severity, refresh_hours, enabled, "
                "last_fetch_at, last_status, last_added "
                "FROM ioc_feeds ORDER BY CASE WHEN last_fetch_at IS NULL OR last_fetch_at='' THEN 1 ELSE 0 END, "
                "last_fetch_at DESC, id DESC"
            ).fetchall()
        ]
        items = []
        error_count = 0
        never_count = 0
        enabled_count = 0
        total_last_added = 0
        for r in rows:
            status_text = (r.get("last_status") or "").strip()
            last_fetch = (r.get("last_fetch_at") or "").strip()
            added = int(r.get("last_added") or 0)
            enabled = bool(r.get("enabled"))
            if enabled:
                enabled_count += 1
            total_last_added += added

            if not last_fetch:
                category = "never"
                never_count += 1
            elif status_text.lower().startswith(("ok", "success", "200", "imported", "no change", "unchanged")):
                category = "ok"
            elif any(tok in status_text.lower() for tok in ("err", "fail", "timeout", "http 4", "http 5", "invalid", "blocked", "denied")):
                category = "error"
                error_count += 1
            else:
                category = "ok" if status_text else "never"

            sanitized_url = ""
            if r.get("url"):
                sanitized_url = urlsplit(r["url"])._replace(query="", fragment="").geturl()

            items.append({
                "id": r["id"],
                "name": r["name"],
                "enabled": enabled,
                "severity": r.get("severity") or "warning",
                "refresh_hours": int(r.get("refresh_hours") or 0),
                "last_fetch_at": last_fetch,
                "last_status": status_text or "Never fetched",
                "last_added": added,
                "status_category": category,
                "url": sanitized_url,
            })

        return jsonify({
            "summary": {
                "total_feeds": len(items),
                "enabled_feeds": enabled_count,
                "error_feeds": error_count,
                "never_fetched": never_count,
                "total_last_added": total_last_added,
            },
            "rows": items,
        })
    finally:
        conn.close()
