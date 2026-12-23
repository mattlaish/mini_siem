"""Durable delivery intent and operator recovery using existing alert columns."""
from datetime import datetime, timezone
import hashlib
import json
import re
import time
import uuid

import saac

PREFIX = "ticket_delivery_v1:"
DEFINITE_REJECTIONS = {400, 401, 403, 404, 405, 413, 415, 422, 429}
STALE_SECONDS = 120


def _digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def target(settings):
    return _digest([settings.get("url"), settings.get("method") or "POST",
                    settings.get("headers", {}), settings.get("template") or "",
                    settings.get("min_severity") or "warning", settings.get("transport") or "http",
                    settings.get("smtp") or {}])


def receipt_reference(value):
    return value if isinstance(value, str) and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.:/ -]{0,127}", value) else ""


def _read(conn, alert_id):
    row = conn.execute("SELECT value FROM app_config WHERE key=?", (PREFIX + str(alert_id),)).fetchone()
    return json.loads(row["value"]) if row else {}


def _write(conn, alert_id, intent):
    conn.execute("INSERT INTO app_config(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                 (PREFIX + str(alert_id), json.dumps(intent)))


def _audit(conn, alert_id, action, actor, detail):
    conn.execute("INSERT INTO audit_log(at,username,source_ip,action,target,detail) VALUES(?,?,?,?,?,?)",
                 (datetime.now(timezone.utc).isoformat(), actor, "", action, str(alert_id), json.dumps(detail)))


def _minimal(alert):
    return {"alert_id": alert["id"], "rule": alert["rule_name"], "severity": alert["severity"],
            "created_at": alert["created_at"],
            "evidence_count": len([n for n in (alert["log_ids"] or "").split(",") if n.isdigit()])}


def payload(alert, settings, render, default):
    _, protected_evidence = saac.evidence(alert["description"])
    # Managed protected alerts and correlation incidents send only metadata.
    if (settings.get("transport") == "smtp" or protected_evidence and (protected_evidence.get("execution_mode")
                                or (protected_evidence.get("correlation") or {}).get("new_only"))
            or alert["rule_name"].startswith("correlation:")):
        return json.dumps(_minimal(alert), sort_keys=True)
    return render(settings.get("template") or default, alert)


def start(conn, alert_id, settings, build_payload, eligible, max_attempts):
    row = saac.lock_alert(conn, alert_id)
    if not row or (row["ticket_status"] or "") not in ("", "approved"):
        conn.rollback()
        return None
    row = dict(row)
    if "{{handoff_summary}}" in (settings.get("template") or ""):
        # Built only when the template asks for it; stable across retries.
        import alert_handoff
        row["handoff_summary"] = alert_handoff.ticket_summary(conn, row)
    current = _read(conn, alert_id)
    if current.get("due", 0) > time.time():
        conn.rollback()
        return None
    scope = target(settings)
    message = build_payload(row, settings)
    body_sha = _digest(message)
    if current and (current.get("target") != scope or current.get("body_sha") not in (None, body_sha)):
        conn.execute("UPDATE alerts SET ticket_status='review' WHERE id=?", (alert_id,))
        _audit(conn, alert_id, "ticket_delivery_review", "ticket-worker", {"reason": "destination_or_payload_changed"})
        conn.commit()
        return None
    if not eligible(row) and row["ticket_status"] != "approved":
        conn.execute("UPDATE alerts SET ticket_status='skipped' WHERE id=?", (alert_id,))
        conn.commit()
        return None
    count = (row["ticket_attempts"] or 0) + 1
    if count > max_attempts:
        conn.rollback()
        return None
    intent = {**current, "identity": current.get("identity") or uuid.uuid4().hex,
              "claim": uuid.uuid4().hex, "target": scope, "body_sha": body_sha, "claimed_at": time.time(),
              "attempt": count, "transport": settings.get("transport") or "http",
              "explicit": row["ticket_status"] == "approved" or current.get("explicit", False)}
    _write(conn, alert_id, intent)
    conn.execute("UPDATE alerts SET ticket_status='sending',ticket_attempts=? WHERE id=?", (count, alert_id))
    _audit(conn, alert_id, "ticket_delivery_intent", "ticket-worker",
           {"identity": intent["identity"], "target": scope, "attempt": count})
    conn.commit()
    return intent, message


def finish(conn, alert_id, intent, code, reference, max_attempts):
    row = saac.lock_alert(conn, alert_id)
    current = _read(conn, alert_id)
    if not row or row["ticket_status"] != "sending" or current.get("claim") != intent["claim"]:
        conn.rollback()
        return False
    smtp = intent.get("transport") == "smtp"
    rejected = code in DEFINITE_REJECTIONS if not smtp else code is not None and 400 <= code < 600
    transient = code == 429 if not smtp else code is not None and 400 <= code < 500
    if code is not None and 200 <= code < 300:
        state = "created"
    elif transient and intent["attempt"] < max_attempts:
        state = "approved" if intent.get("explicit") else ""
        current["due"] = time.time() + 30 * intent["attempt"]
    elif rejected:
        state = "error"
    else:
        state = "review"
    ref = receipt_reference(reference) if state == "created" else ""
    current.update(state=state, response_status=code, rejected=rejected, reference=ref, finished_at=time.time())
    _write(conn, alert_id, current)
    conn.execute("UPDATE alerts SET ticket_status=?,ticket_ref=? WHERE id=?", (state, ref, alert_id))
    _audit(conn, alert_id, "ticket_delivery_result", "ticket-worker",
           {"identity": intent["identity"], "status": state or "pending", "response_status": code,
            "transport": intent.get("transport") or "http"})
    conn.commit()
    return state == "created"


def recover_expired(conn):
    items = conn.execute("SELECT id FROM alerts WHERE ticket_status='sending' ORDER BY id LIMIT 32").fetchall()
    conn.rollback()
    for item in items:
        alert_id = item["id"]
        row = saac.lock_alert(conn, alert_id)
        current = _read(conn, alert_id)
        if not row or row["ticket_status"] != "sending" or time.time() - current.get("claimed_at", 0) < STALE_SECONDS:
            conn.rollback()
            continue
        current.update(state="review", finished_at=time.time(), reason="interrupted_dispatch")
        _write(conn, alert_id, current)
        conn.execute("UPDATE alerts SET ticket_status='review' WHERE id=?", (alert_id,))
        _audit(conn, alert_id, "ticket_delivery_review", "ticket-worker", {"reason": "interrupted_dispatch"})
        conn.commit()


def operation(conn, alert_id, actor, action, reference, settings):
    try:
        row = saac.lock_alert(conn, alert_id)
        if not row:
            raise LookupError("Alert unavailable")
        status = row["ticket_status"]
        intent = _read(conn, alert_id)
        reference = receipt_reference(reference)
        if action == "confirm" and status == "review" and reference:
            intent.update(state="created", reference=reference, finished_at=time.time())
            status = "created"
            conn.execute("UPDATE alerts SET ticket_status=?,ticket_ref=? WHERE id=?", (status, reference, alert_id))
        elif action in ("retry", "approve"):
            if not settings.get("enabled") or not settings.get("url"):
                raise ValueError("An enabled ticket destination is required")
            if action == "retry":
                if (status != "error" or not intent.get("rejected", intent.get("http_status") in DEFINITE_REJECTIONS)
                        or intent.get("manual_retries", 0) >= 2):
                    raise ValueError("Only a definitively rejected delivery may be retried twice")
                intent["manual_retries"] = intent.get("manual_retries", 0) + 1
            elif (status != "held" or not row["rule_name"].startswith("correlation:")
                  or row["workflow_status"] not in {"acknowledged", "investigating", "resolved", "closed"}):
                raise ValueError("Review and acknowledge the correlation incident before approving delivery")
            if action == "approve":
                _, evidence = saac.evidence(row["description"])
                if not (evidence and evidence.get("evidence_revision")
                        and evidence.get("reviewed_revision") == evidence["evidence_revision"]):
                    raise ValueError("Review the current correlation evidence before approving delivery")
            intent.update(target=target(settings), body_sha=None, due=0, state="approved", explicit=True)
            status = "approved"
            conn.execute("UPDATE alerts SET ticket_status=?,ticket_attempts=0 WHERE id=?", (status, alert_id))
        else:
            raise ValueError("This delivery state does not allow that action")
        _write(conn, alert_id, intent)
        _audit(conn, alert_id, "ticket_delivery_" + action, actor, {"status": status})
        conn.commit()
        return status
    except BaseException:
        conn.rollback()
        raise
