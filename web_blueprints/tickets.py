import json
import os
from flask import Blueprint, jsonify, render_template, request
import auth
import severity as severity_mod
import workers
import ticket_delivery
import alert_mail
bp=Blueprint("tickets_api",__name__); _svc=None
def configure(services):
    global _svc; _svc=services

def get_ticket_settings():
    try: headers=json.loads(_svc.cfg_get("ticket_headers","{}") or "{}")
    except Exception: headers={}
    state = {"enabled":_svc.cfg_get("ticket_enabled","false")=="true","url":_svc.cfg_get("ticket_url",""),"method":_svc.cfg_get("ticket_method","POST") or "POST","headers":headers,"template":_svc.cfg_get("ticket_template","") or workers.DEFAULT_TICKET_TEMPLATE,"min_severity":_svc.cfg_get("ticket_min_severity","warning")}
    if os.environ.get("MINISIEM_ALERT_DELIVERY_TRANSPORT") == "smtp":
        smtp = alert_mail.settings()
        state.update(transport="smtp", smtp=smtp, url=smtp.get("url", ""), headers={}, template="")
    return state
@bp.get("/api/tickets/config")
def config_get():
    s=get_ticket_settings(); return jsonify({"enabled":s["enabled"],"url":s["url"],"method":s["method"],"header_names":sorted(s["headers"].keys()),"template":s["template"],"min_severity":s["min_severity"],"default_template":workers.DEFAULT_TICKET_TEMPLATE,"transport":s.get("transport","http")})
@bp.post("/api/tickets/config")
def config_set():
    denied=_svc.require_admin()
    if denied is not None:return denied
    body=request.get_json(force=True,silent=True) or {}; updates={}
    if get_ticket_settings().get("transport") == "smtp" and any(k in body for k in ("url", "method", "headers", "template")):
        return jsonify(error="TLS email relay settings are managed by the dashboard service environment"),400
    if "enabled" in body:updates["ticket_enabled"]="true" if body["enabled"] else "false"
    if "url" in body:updates["ticket_url"]=str(body["url"]).strip()
    if "method" in body:updates["ticket_method"]="PUT" if str(body["method"]).upper()=="PUT" else "POST"
    if "headers" in body:
        try: hdrs=body["headers"] if isinstance(body["headers"],dict) else json.loads(body["headers"] or "{}")
        except Exception:return jsonify({"error":"headers must be valid JSON object (e.g. {\"Authorization\": \"Bearer ...\"})"}),400
        if not isinstance(hdrs,dict):return jsonify({"error":"headers must be a JSON object (e.g. {\"Authorization\": \"Bearer ...\"})"}),400
        updates["ticket_headers"]=json.dumps(hdrs)
    if "template" in body:updates["ticket_template"]=str(body["template"]).strip()
    if "min_severity" in body:updates["ticket_min_severity"]=severity_mod.normalize(str(body["min_severity"])) or "warning"
    _svc.cfg_set(**updates); _svc.audit("ticket_config_changed",detail=", ".join("headers (updated)" if k=="ticket_headers" else k for k in updates)); return jsonify({"ok":True})
@bp.post("/api/tickets/test")
def test():
    denied=_svc.require_admin()
    if denied is not None:return denied
    ok,detail=workers.TicketWorker(_svc.get_conn,get_ticket_settings).send_test(); return jsonify({"ok":True,"detail":detail}) if ok else (jsonify({"ok":False,"error":detail}),502)


@bp.get("/alert-delivery")
def deliveries():
    denied = _svc.require_analyst()
    if denied is not None:
        return denied
    conn = _svc.get_conn()
    try:
        rows = conn.execute("SELECT id,rule_name,log_ids,ticket_status,ticket_attempts,ticket_ref FROM alerts "
                            "ORDER BY id DESC LIMIT 100").fetchall()
    finally:
        conn.close()
    labels = {"": "Waiting", "sending": "Sending", "approved": "Approved", "created": "Accepted",
              "held": "Held for approval", "review": "Verify with receiver", "skipped": "Ineligible",
              "disabled": "Disabled at creation", "error": "Rejected"}
    return render_template("ticket_delivery.html", rows=rows, labels=labels, can_edit=auth.is_admin(),
                           transport=get_ticket_settings().get("transport", "http"))


@bp.post("/api/tickets/deliveries/<int:alert_id>")
def delivery_action(alert_id):
    denied = _svc.require_admin()
    if denied is not None:
        return denied
    if request.content_length and request.content_length > 2048:
        return jsonify(error="Delivery action exceeds 2 KB"), 413
    body = request.get_json(silent=True)
    if not isinstance(body, dict) or body.get("action") not in ("approve", "retry", "confirm"):
        return jsonify(error="Choose a supported delivery action"), 400
    settings = get_ticket_settings()
    conn = _svc.get_conn()
    try:
        status = ticket_delivery.operation(conn, alert_id, auth.current_user(), body["action"],
                                           body.get("reference"), settings)
        return jsonify(status=status)
    except LookupError:
        return jsonify(error="Alert unavailable"), 404
    except ValueError as exc:
        return jsonify(error=str(exc)), 409
    finally:
        conn.close()
