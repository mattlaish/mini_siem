from flask import Blueprint, jsonify, request
import os
import ai_soc
import ai_usage
import json
import auth
from datetime import datetime, timezone

bp = Blueprint("ai_api", __name__)
_svc = None


def configure(services):
    global _svc
    _svc = services



import ai_secret

AI_PROFILE_IDS = ("local", "openai", "gemini", "custom")
AI_PROFILES_KEY = "ai_profiles"
AI_DEFAULT_PROFILE_KEY = "ai_default_profile"
AI_EGRESS_APPROVED_KEY = "ai_egress_approved"
AI_PRESETS = [
    {"id": "ollama", "label": "Ollama (Local)", "profile": "local", "mode": "local", "api_style": "chat_completions", "base_url": "http://localhost:11434/v1", "model": "qwen2.5:7b"},
    {"id": "lmstudio", "label": "LM Studio (Local)", "profile": "local", "mode": "local", "api_style": "chat_completions", "base_url": "http://localhost:1234/v1", "model": ""},
    {"id": "openai", "label": "OpenAI (External)", "profile": "openai", "mode": "external", "api_style": "auto", "base_url": "https://api.openai.com/v1", "model": "gpt-4.1-mini"},
    {"id": "gemini", "label": "Google Gemini (External)", "profile": "gemini", "mode": "external", "api_style": "gemini", "base_url": "https://generativelanguage.googleapis.com/v1beta", "model": "gemini-2.5-flash"},
    {"id": "groq", "label": "Groq (External)", "profile": "custom", "mode": "external", "api_style": "chat_completions", "base_url": "https://api.groq.com/openai/v1", "model": ""},
    {"id": "openrouter", "label": "OpenRouter (External)", "profile": "custom", "mode": "external", "api_style": "chat_completions", "base_url": "https://openrouter.ai/api/v1", "model": ""},
]


def _default_profiles(active_cfg):
    active_mode = active_cfg.get("ai_mode", "local")
    return {
        "local": {
            "mode": "local",
            "base_url": active_cfg.get("ai_base_url", "http://localhost:11434/v1") if active_mode == "local" else "http://localhost:11434/v1",
            "model": active_cfg.get("ai_model", "qwen2.5:7b") if active_mode == "local" else "qwen2.5:7b",
            "api_style": active_cfg.get("ai_api_style", "auto") if active_mode == "local" else "chat_completions",
            "egress_approved": True,
        },
        "openai": {
            "mode": "external",
            "base_url": "https://api.openai.com/v1",
            "model": active_cfg.get("ai_model", "gpt-4.1-mini") if active_mode == "external" and "api.openai.com" in active_cfg.get("ai_base_url", "") else "gpt-4.1-mini",
            "api_style": "auto",
            "egress_approved": False,
        },
        "gemini": {
            "mode": "external",
            "base_url": "https://generativelanguage.googleapis.com/v1beta",
            "model": "gemini-2.5-flash",
            "api_style": "gemini",
            "egress_approved": False,
        },
        "custom": {
            "mode": "external",
            "base_url": active_cfg.get("ai_base_url", "") if active_mode == "external" and "api.openai.com" not in active_cfg.get("ai_base_url", "") and "generativelanguage.googleapis.com" not in active_cfg.get("ai_base_url", "") else "",
            "model": active_cfg.get("ai_model", "") if active_mode == "external" and "api.openai.com" not in active_cfg.get("ai_base_url", "") and "generativelanguage.googleapis.com" not in active_cfg.get("ai_base_url", "") else "",
            "api_style": "chat_completions",
            "egress_approved": False,
        },
    }


def _profile_key_name(profile_id):
    return f"ai_profile_key_{profile_id}"


def _read_app_kv(conn, key, default=""):
    row = conn.execute("SELECT value FROM app_config WHERE key=?", (key,)).fetchone()
    if not row:
        return default
    return row["value"] if hasattr(row, "keys") else row[0]


def _write_app_kv(conn, key, value):
    conn.execute(
        "INSERT INTO app_config(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (key, value),
    )


def _delete_app_kv(conn, key):
    conn.execute("DELETE FROM app_config WHERE key=?", (key,))


def _load_profiles_state(conn, active_cfg):
    base = _default_profiles(active_cfg)
    raw = _read_app_kv(conn, AI_PROFILES_KEY, "")
    if raw:
        try:
            saved = json.loads(raw)
            if isinstance(saved, dict):
                for pid in AI_PROFILE_IDS:
                    if isinstance(saved.get(pid), dict):
                        base[pid].update({k: v for k, v in saved[pid].items() if k in ("mode", "base_url", "model", "api_style", "egress_approved")})
        except ValueError:
            pass
    default_profile = _read_app_kv(conn, AI_DEFAULT_PROFILE_KEY, "")
    if default_profile not in AI_PROFILE_IDS:
        url = (active_cfg.get("ai_base_url") or "").lower()
        if active_cfg.get("ai_mode") != "external":
            default_profile = "local"
        elif "generativelanguage.googleapis.com" in url:
            default_profile = "gemini"
        elif "api.openai.com" in url:
            default_profile = "openai"
        else:
            default_profile = "custom"
    # Reflect saved encrypted key presence without returning secrets.
    key_status = {}
    for pid in AI_PROFILE_IDS:
        enc = _read_app_kv(conn, _profile_key_name(pid), "")
        key_status[pid] = bool(enc) or (pid == default_profile and bool(active_cfg.get("ai_api_key")))
    egress_raw = _read_app_kv(conn, AI_EGRESS_APPROVED_KEY, "")
    if egress_raw in ("true", "false"):
        egress_approved = (egress_raw == "true")
    else:
        egress_approved = bool(base[default_profile].get("egress_approved")) or (active_cfg.get("ai_mode") == "external" and bool(active_cfg.get("ai_api_key")))
    return default_profile, base, key_status, egress_approved


def _get_profile_api_key(conn, profile_id, active_cfg=None, default_profile=None):
    enc = _read_app_kv(conn, _profile_key_name(profile_id), "")
    if enc:
        return ai_secret.decrypt_api_key(enc)
    if active_cfg is not None and profile_id == default_profile:
        return active_cfg.get("ai_api_key", "")
    return ""


def _ai_enabled():
    return _svc.get_ai_config()["ai_enabled"] == "true"


def egress_allowed(conn, cfg=None):
    """Fail-closed check for external AI calls.

    Existing external installs that already have a saved key and no explicit
    ai_egress_approved row are migrated once to ai_egress_approved='true'.
    """
    if cfg is None:
        cfg = _svc.get_ai_config()
    if cfg.get("ai_mode", "local") != "external":
        return True
    raw = _read_app_kv(conn, AI_EGRESS_APPROVED_KEY, "")
    if raw == "true":
        return True
    if raw == "false":
        return False
    # One-time migration for existing installs already sending externally
    if cfg.get("ai_api_key"):
        _write_app_kv(conn, AI_EGRESS_APPROVED_KEY, "true")
        try:
            conn.commit()
        except Exception:
            pass
        return True
    return False


@bp.get("/api/ai/config")
def api_ai_config_get():
    cfg = _svc.get_ai_config()
    conn = _svc.get_conn()
    try:
        default_profile, profiles, key_status, egress_approved = _load_profiles_state(conn, cfg)
    finally:
        conn.close()
    safe_profiles = {
        pid: {**profiles[pid], "api_key_set": bool(key_status.get(pid))}
        for pid in AI_PROFILE_IDS
    }
    return jsonify({
        "ai_enabled": cfg["ai_enabled"] == "true",
        "ai_mode": cfg.get("ai_mode", "local"), "ai_base_url": cfg["ai_base_url"],
        "ai_model": cfg["ai_model"], "ai_api_style": cfg.get("ai_api_style", "auto"),
        "ai_api_key_set": bool(cfg["ai_api_key"]),
        "ai_default_profile": default_profile,
        "ai_egress_approved": egress_approved,
        "ai_profiles": safe_profiles,
        "ai_presets": AI_PRESETS,
        "ai_auto_triage": cfg.get("ai_auto_triage", "true") == "true",
        "ai_auto_triage_min_severity": cfg.get("ai_auto_triage_min_severity", ""),
        "ai_auto_triage_max_age_hours": int(cfg.get("ai_auto_triage_max_age_hours", "0") or 0),
        "ai_system_prompt": cfg.get("ai_system_prompt", ""),
        "ai_user_template": cfg.get("ai_user_template", ""),
        "ai_max_tokens": int(cfg.get("ai_max_tokens", "900") or 900),
        "ai_external_redaction": cfg.get("ai_external_redaction", "strict"),
        "ai_default_system_prompt": ai_soc.TRIAGE_SYSTEM,
    })


@bp.post("/api/ai/config")
def api_ai_config_set():
    denied = _svc.require_admin()
    if denied is not None:
        return denied
    body = request.get_json(force=True, silent=True) or {}
    updates = {}
    if "ai_enabled" in body: updates["ai_enabled"] = "true" if body["ai_enabled"] else "false"
    if "ai_mode" in body: updates["ai_mode"] = "external" if body["ai_mode"] == "external" else "local"
    if "ai_base_url" in body: updates["ai_base_url"] = str(body["ai_base_url"]).strip()
    if "ai_model" in body: updates["ai_model"] = str(body["ai_model"]).strip()
    if "ai_api_style" in body:
        style = str(body["ai_api_style"] or "auto").strip().lower()
        if style in {"auto", "responses", "chat_completions", "gemini"}: updates["ai_api_style"] = style
    if "ai_external_redaction" in body:
        policy = str(body["ai_external_redaction"] or "strict").strip().lower()
        if policy not in ai_soc.REDACTION_POLICIES:
            return jsonify({"ok": False, "error": "ai_external_redaction must be none, identifiers, or strict"}), 400
        updates["ai_external_redaction"] = policy
    if "ai_auto_triage" in body: updates["ai_auto_triage"] = "true" if body["ai_auto_triage"] else "false"
    if "ai_auto_triage_min_severity" in body: updates["ai_auto_triage_min_severity"] = str(body["ai_auto_triage_min_severity"]).strip()
    if "ai_auto_triage_max_age_hours" in body:
        try: updates["ai_auto_triage_max_age_hours"] = str(max(0, min(int(body["ai_auto_triage_max_age_hours"] or 0), 8760)))
        except (TypeError, ValueError): pass
    if "ai_system_prompt" in body: updates["ai_system_prompt"] = str(body["ai_system_prompt"])[:8000]
    if "ai_user_template" in body: updates["ai_user_template"] = str(body["ai_user_template"])[:8000]
    if "ai_max_tokens" in body:
        try: updates["ai_max_tokens"] = str(max(64, min(int(body["ai_max_tokens"] or 900), 8192)))
        except (TypeError, ValueError): pass
    if body.get("ai_api_key"): updates["ai_api_key"] = str(body["ai_api_key"]).strip()

    current = _svc.get_ai_config()
    prospective_mode = updates.get("ai_mode", current.get("ai_mode", "local"))
    prospective_url = updates.get("ai_base_url", current.get("ai_base_url", ""))
    if prospective_mode == "external":
        try:
            ai_soc.validate_external_endpoint(
                prospective_url,
                allow_insecure_loopback=os.environ.get("MINISIEM_AI_ALLOW_INSECURE_LOOPBACK_EXTERNAL") == "1",
            )
        except ValueError as exc:
            return jsonify({"ok": False, "error": str(exc)}), 400

    target_profile = str(body.get("ai_default_profile") or body.get("ai_profile") or "").strip().lower()
    if target_profile and target_profile not in AI_PROFILE_IDS:
        return jsonify({"ok": False, "error": "Invalid AI profile"}), 400
    egress_provided = "ai_egress_approved" in body
    egress_val = bool(body.get("ai_egress_approved")) if egress_provided else None

    if target_profile or egress_provided or any(k in updates for k in ("ai_enabled", "ai_mode", "ai_base_url", "ai_model", "ai_api_style", "ai_api_key")):
        conn = _svc.get_conn()
        try:
            default_profile, profiles, _key_status, cur_egress = _load_profiles_state(conn, current)
            pid = target_profile or default_profile
            prof = dict(profiles[pid])
            for src_k, dst_k in (("ai_mode", "mode"), ("ai_base_url", "base_url"), ("ai_model", "model"), ("ai_api_style", "api_style")):
                if src_k in updates:
                    prof[dst_k] = updates[src_k]
            if egress_provided:
                prof["egress_approved"] = egress_val
            resulting_enabled = updates.get("ai_enabled", current.get("ai_enabled", "false")) == "true"
            resulting_egress = egress_val if egress_provided else bool(prof.get("egress_approved", cur_egress))
            if resulting_enabled and prospective_mode == "external" and not resulting_egress:
                return jsonify({"ok": False, "error": "Approve external data egress before enabling an external AI provider."}), 400
            # Preserve the outgoing profile's active key before switching so legacy installs never lose it.
            if pid != default_profile and current.get("ai_api_key"):
                outgoing_key_slot = _profile_key_name(default_profile)
                if not _read_app_kv(conn, outgoing_key_slot, ""):
                    _write_app_kv(conn, outgoing_key_slot, ai_secret.encrypt_api_key(current["ai_api_key"]))
            profiles[pid] = prof
            _write_app_kv(conn, AI_PROFILES_KEY, json.dumps(profiles))
            _write_app_kv(conn, AI_DEFAULT_PROFILE_KEY, pid)
            _write_app_kv(conn, AI_EGRESS_APPROVED_KEY, "true" if resulting_egress else "false")
            if updates.get("ai_api_key"):
                _write_app_kv(conn, _profile_key_name(pid), ai_secret.encrypt_api_key(updates["ai_api_key"]))
            elif pid != default_profile:
                saved_key = _get_profile_api_key(conn, pid, current, default_profile)
                updates["ai_api_key"] = saved_key or ""
            conn.commit()
        finally:
            conn.close()

    _svc.save_ai_config(updates)
    sensitive, summarize = {"ai_api_key"}, {"ai_system_prompt", "ai_user_template"}
    parts = []
    for k, v in updates.items():
        if k in sensitive: parts.append(f"{k} (updated)")
        elif k in summarize: parts.append(f"{k} ({'set' if str(v).strip() else 'cleared'})")
        else: parts.append(f"{k}={v}")
    _svc.audit("ai_config_changed", detail=", ".join(parts) or "no changes")
    return jsonify({"ok": True})


@bp.post("/api/ai/test")
def api_ai_test():
    denied = _svc.require_admin()
    if denied is not None: return denied
    body = request.get_json(silent=True)
    if body is None: body = {}
    if not isinstance(body, dict): return jsonify(error="Connection settings must be an object"), 400
    current = _svc.get_ai_config()
    cfg = dict(current)
    fields = {"ai_base_url", "ai_model", "ai_mode", "ai_api_style", "ai_api_key", "ai_external_redaction"}
    for key in fields & body.keys():
        if not isinstance(body[key], str): return jsonify(error="Connection values must be text"), 400
        cfg[key] = body[key].strip()
    if cfg.get("ai_mode", "local") not in {"local", "external"}:
        return jsonify(error="Invalid AI mode"), 400
    if cfg.get("ai_api_style", "auto") not in {"auto", "responses", "chat_completions", "gemini"}:
        return jsonify(error="Invalid API style"), 400
    if cfg.get("ai_external_redaction", "strict") not in ai_soc.REDACTION_POLICIES:
        return jsonify(error="Invalid redaction policy"), 400
    profile_key_matched = False
    req_profile = str(body.get("ai_default_profile") or body.get("ai_profile") or "").strip().lower()
    if req_profile in AI_PROFILE_IDS and not body.get("ai_api_key"):
        conn = _svc.get_conn()
        try:
            default_profile, profiles, _ks, _eg = _load_profiles_state(conn, current)
            prof_url = (profiles[req_profile].get("base_url") or "").rstrip("/")
            if prof_url and cfg.get("ai_base_url", "").rstrip("/") == prof_url:
                saved_pk = _get_profile_api_key(conn, req_profile, current, default_profile)
                if saved_pk:
                    cfg["ai_api_key"] = saved_pk
                    profile_key_matched = True
        finally:
            conn.close()
    if (current.get("ai_api_key") and not body.get("ai_api_key") and not profile_key_matched
            and cfg.get("ai_base_url", "").rstrip("/") != current.get("ai_base_url", "").rstrip("/")):
        return jsonify(error="A saved key is not sent to a changed address. Re-enter it to test that destination."), 400
    if not cfg.get("ai_api_key"): cfg["ai_api_key"] = current.get("ai_api_key", "")
    if cfg.get("ai_mode") == "external":
        try:
            ai_soc.validate_external_endpoint(cfg.get("ai_base_url", ""), allow_insecure_loopback=os.environ.get("MINISIEM_AI_ALLOW_INSECURE_LOOPBACK_EXTERNAL") == "1")
        except ValueError as exc: return jsonify(error=str(exc)), 400
    if cfg.get("ai_mode") == "external" and not cfg.get("ai_api_key"):
        return jsonify({"ok": False, "error": "External mode needs an API token — none is set."}), 400
    ok, detail = _svc.llm_from_config(cfg).test()
    return jsonify({"ok": True, "detail": detail}) if ok else (jsonify({"ok": False, "error": detail}), 502)


@bp.get("/api/ai/usage")
def api_ai_usage():
    denied = _svc.require_admin()
    if denied is not None:
        return denied
    try:
        limit = max(1, min(int(request.args.get("limit", "100")), 500))
    except (TypeError, ValueError):
        limit = 100
    conn = _svc.get_conn()
    try:
        rows = conn.execute(
            "SELECT at,provider,api_style,model,endpoint_host,request_id,client_request_id,status,http_status,"
            "input_tokens,output_tokens,total_tokens,cached_tokens,reasoning_tokens,retry_count,"
            "latency_ms,error_code FROM ai_usage_audit ORDER BY at DESC LIMIT ?",
            (limit,),
        ).fetchall()
        total = conn.execute(
            "SELECT COUNT(*) AS calls, COALESCE(SUM(input_tokens),0) AS input_tokens, "
            "COALESCE(SUM(output_tokens),0) AS output_tokens, COALESCE(SUM(total_tokens),0) AS total_tokens, "
            "COALESCE(SUM(CASE WHEN status='error' THEN 1 ELSE 0 END),0) AS errors, "
            "COALESCE(SUM(retry_count),0) AS retries FROM ai_usage_audit"
        ).fetchone()
        def as_dict(row):
            return dict(row) if hasattr(row, "keys") else {}
        groups = [as_dict(r) for r in conn.execute(
            "SELECT provider,model,COUNT(*) AS calls,COALESCE(SUM(input_tokens),0) AS input_tokens,"
            "COALESCE(SUM(output_tokens),0) AS output_tokens,COALESCE(SUM(cached_tokens),0) AS cached_tokens "
            "FROM ai_usage_audit GROUP BY provider,model ORDER BY provider,model").fetchall()]
        rates = ai_usage.load_rates(conn)
        cost = ai_usage.estimate(groups, rates)
        return jsonify({"summary": as_dict(total), "rows": [as_dict(r) for r in rows],
                        "by_model": groups, "rates": rates, "cost": cost})
    finally:
        conn.close()


@bp.put("/api/ai/usage/rates")
def api_ai_usage_rates():
    denied = _svc.require_admin()
    if denied is not None:
        return denied
    if request.content_length and request.content_length > 32000:
        return jsonify(error="Rate catalog too large"), 413
    body = request.get_json(silent=True)
    try:
        rates = ai_usage.validate_rates(body.get("rates") if isinstance(body, dict) else None)
    except ValueError as exc:
        return jsonify(error=str(exc)), 400
    conn = _svc.get_conn()
    try:
        before = ai_usage.load_rates(conn)
        conn.execute("INSERT INTO app_config(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                     (ai_usage.KEY, json.dumps(rates)))
        conn.execute("INSERT INTO audit_log(at,username,source_ip,action,target,detail) VALUES(?,?,?,?,?,?)",
                     (datetime.now(timezone.utc).isoformat(), auth.current_user(), request.remote_addr,
                      "ai_usage_rates_changed", ai_usage.KEY, json.dumps({"before": before, "after": rates})))
        conn.commit()
        return jsonify(ok=True)
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


@bp.get("/api/ai/queue/stats")
def api_ai_queue_stats():
    conn = _svc.get_conn()
    def cnt(clause):
        r = conn.execute("SELECT COUNT(*) AS c FROM alerts WHERE " + clause).fetchone()
        return r["c"] if hasattr(r, "keys") else r[0]
    return jsonify({"queued": cnt("ai_status IS NULL OR ai_status = 'pending'"), "failed": cnt("ai_status = 'error'"), "done": cnt("ai_status = 'done'"), "skipped": cnt("ai_status = 'skipped'")})


@bp.post("/api/ai/queue/retry")
def api_ai_queue_retry():
    denied = _svc.require_admin()
    if denied is not None: return denied
    conn = _svc.get_conn(); cur = conn.execute("UPDATE alerts SET ai_status='pending', ai_attempts=0 WHERE ai_status IS NULL OR ai_status IN ('error','pending','skipped')"); conn.commit()
    n = cur.rowcount if hasattr(cur, "rowcount") else -1; _svc.audit("ai_queue_retry", detail=f"{n} alerts reset for re-triage")
    return jsonify({"ok": True, "reset": n})


@bp.post("/api/ai/queue/clear")
def api_ai_queue_clear():
    denied = _svc.require_admin()
    if denied is not None: return denied
    conn = _svc.get_conn(); cur = conn.execute("UPDATE alerts SET ai_status='skipped' WHERE ai_status IS NULL OR ai_status IN ('pending','error')"); conn.commit()
    n = cur.rowcount if hasattr(cur, "rowcount") else -1; _svc.audit("ai_queue_cleared", detail=f"{n} alerts marked skipped")
    return jsonify({"ok": True, "cleared": n})


@bp.post("/api/ai/triage")
def api_ai_triage():
    denied = _svc.require_analyst()
    if denied is not None: return denied
    if not _ai_enabled(): return jsonify({"error": "AI Analyst is turned off. Enable it on the AI page."}), 400
    body = request.get_json(force=True, silent=True) or {}; alert_id = body.get("alert_id")
    if not alert_id: return jsonify({"error": "alert_id is required"}), 400
    conn = _svc.get_conn()
    alert = conn.execute("SELECT id, source_ip FROM alerts WHERE id=?", (int(alert_id),)).fetchone()
    if not alert: return jsonify({"error": "alert not found"}), 404
    cfg = _svc.get_ai_config()
    if not egress_allowed(conn, cfg):
        return jsonify({"error": "External AI data egress is not approved."}), 400
    try:
        result = ai_soc.run_progressive_triage(
            conn,
            int(alert_id),
            _svc.llm_from_config(),
            max_tokens=int(cfg.get("ai_max_tokens", "900") or 900),
            system_prompt=cfg.get("ai_system_prompt"),
            user_template=cfg.get("ai_user_template"),
        )
    except Exception as exc: return jsonify({"error": f"LLM call failed: {type(exc).__name__}: {exc}"}), 502
    stages = result["stages"]
    final_ctx = result.get("final_context") or {}
    return jsonify({
        "answer": result["analysis"],
        "context_summary": {
            "source": alert["source_ip"],
            "profile": stages[-1].get("profile") if stages else "",
            "final_stage": stages[-1].get("stage") if stages else "",
            "stages_run": [s.get("stage") for s in stages],
            "candidate_events": stages[-1].get("candidate_count", 0) if stages else 0,
            "evidence_events": stages[-1].get("evidence_count", 0) if stages else 0,
            # Backward-compatible keys consumed by the existing AI page.
            "related_events": len(final_ctx.get("related") or []),
            "source_history_events": len(final_ctx.get("src_history") or []),
            "entity_ip": final_ctx.get("entity_ip", ""),
        },
    })


@bp.post("/api/ai/chat")
def api_ai_chat():
    if not _ai_enabled(): return jsonify({"error": "AI Analyst is turned off. Enable it on the AI page."}), 400
    body = request.get_json(force=True, silent=True) or {}; question = (body.get("question") or "").strip(); history = body.get("history") or []
    if not question: return jsonify({"error": "question is required"}), 400
    conn = _svc.get_conn(); cfg = _svc.get_ai_config()
    if not egress_allowed(conn, cfg):
        return jsonify({"error": "External AI data egress is not approved."}), 400
    ctx = ai_soc.gather_chat_context(conn, question); messages = ai_soc.build_chat_messages(ctx, question, history, system_prompt=cfg.get("ai_system_prompt"))
    try: answer = _svc.llm_from_config().chat(messages, max_tokens=int(cfg.get("ai_max_tokens", "900") or 900))
    except Exception as exc: return jsonify({"error": f"LLM call failed: {type(exc).__name__}: {exc}"}), 502
    return jsonify({"answer": answer, "context_summary": {"matched_events": len(ctx["matches"]),
                    "keywords": ctx["keywords"], "window_hours": ctx["window_hours"]}})


@bp.post("/api/ai/config/clear")
def api_ai_config_clear():
    """Clear a saved API key, reset one provider profile, or reset all AI profiles."""
    denied = _svc.require_admin()
    if denied is not None:
        return denied
    body = request.get_json(silent=True) or {}
    scope = str(body.get("scope") or "key").strip().lower()
    if scope not in {"key", "profile", "all"}:
        return jsonify({"ok": False, "error": "scope must be key, profile, or all"}), 400
    current = _svc.get_ai_config()
    conn = _svc.get_conn()
    try:
        default_profile, profiles, _ks, _eg = _load_profiles_state(conn, current)
        pid = str(body.get("profile") or default_profile).strip().lower()
        if pid not in AI_PROFILE_IDS:
            return jsonify({"ok": False, "error": "Invalid AI profile"}), 400
        if scope == "all":
            for p in AI_PROFILE_IDS:
                _delete_app_kv(conn, _profile_key_name(p))
            _delete_app_kv(conn, AI_PROFILES_KEY)
            _delete_app_kv(conn, AI_DEFAULT_PROFILE_KEY)
            _delete_app_kv(conn, AI_EGRESS_APPROVED_KEY)
            _delete_app_kv(conn, "ai_api_key_encrypted")
            _delete_app_kv(conn, "ai_api_key")
            conn.commit()
            _svc.save_ai_config({"ai_enabled": "false"})
            _svc.audit("ai_config_cleared", detail="scope=all")
            return jsonify({"ok": True, "scope": "all"})
        _delete_app_kv(conn, _profile_key_name(pid))
        if pid == default_profile:
            _delete_app_kv(conn, "ai_api_key_encrypted")
            _delete_app_kv(conn, "ai_api_key")
        if scope == "profile":
            fresh = _default_profiles({"ai_mode": "local"})
            profiles[pid] = fresh[pid]
            _write_app_kv(conn, AI_PROFILES_KEY, json.dumps(profiles))
            if pid == default_profile:
                _write_app_kv(conn, AI_EGRESS_APPROVED_KEY, "false")
                conn.commit()
                _svc.save_ai_config({"ai_enabled": "false"})
            else:
                conn.commit()
        else:
            conn.commit()
        _svc.audit("ai_config_cleared", detail=f"scope={scope}, profile={pid}")
        return jsonify({"ok": True, "scope": scope, "profile": pid})
    finally:
        conn.close()
