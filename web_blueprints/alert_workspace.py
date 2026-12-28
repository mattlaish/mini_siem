"""13.3 alert investigation workspace: one page per alert, built from references.

Nothing here stores evidence: events stay in ``logs``/archive, history in
``alert_workflow_events`` and ``audit_log``. Site viewers never reach these
routes (auth.py denies every endpoint outside their site workspace).
"""
import json
from datetime import datetime, timezone

from flask import Blueprint, jsonify, render_template, request

import ai_soc
import detection
from sql_helpers import placeholders

bp = Blueprint("alert_workspace", __name__)
_svc = None

EVIDENCE_LIMIT = 500
PAGE_SIZE = 50
TIMELINE_LIMIT = 500
# Event receipts shown in the timeline: the first and last few. The linked
# events list pages through all of them; history entries are never dropped.
TIMELINE_EVENT_EDGE = 25
PIVOT_EVENTS = 20
MESSAGE_PREVIEW = 300
SUMMARY_FIELD_LIMIT = 300
# audit_log entries written for one alert (target = alert id).
AUDIT_ACTIONS = ("alert_correlation", "ticket_delivery_intent", "ticket_delivery_result",
                 "ticket_delivery_review", "ticket_delivery_confirm", "ticket_delivery_retry",
                 "ticket_delivery_approve")


def configure(services):
    global _svc
    _svc = services


def _alert(conn, alert_id):
    row = conn.execute("SELECT * FROM alerts WHERE id=?", (alert_id,)).fetchone()
    return detection.describe_alert(dict(row)) if row else None


def _evidence_ids(alert):
    ids = [int(v) for v in str(alert.get("log_ids") or "").split(",") if v.strip().isdigit()]
    return list(dict.fromkeys(ids))[:EVIDENCE_LIMIT]


def _preview(text, limit=MESSAGE_PREVIEW):
    text = str(text or "")
    return text if len(text) <= limit else text[:limit] + "…"


@bp.get("/alerts/<int:alert_id>")
def page(alert_id):
    return render_template("alert_workspace.html", alert_id=alert_id)


@bp.get("/api/alerts/<int:alert_id>/evidence-events")
def evidence_events(alert_id):
    """Linked events, newest first, PAGE_SIZE per page; archived IDs listed."""
    try:
        page_no = max(1, int(request.args.get("page", 1)))
    except ValueError:
        return jsonify(error="page must be a number"), 400
    conn = _svc.get_conn()
    try:
        alert = _alert(conn, alert_id)
        if alert is None:
            return jsonify(error="Alert not found"), 404
        ids = sorted(_evidence_ids(alert), reverse=True)
        pages = max(1, -(-len(ids) // PAGE_SIZE))
        page_no = min(page_no, pages)
        chunk = ids[(page_no - 1) * PAGE_SIZE: page_no * PAGE_SIZE]
        found = {}
        if chunk:
            sql = ("SELECT id,received_at,source_ip,peer_ip,destination,hostname,app_name,severity,message "
                   "FROM logs WHERE id IN (" + placeholders(len(chunk)) + ")")
            found = {r["id"]: dict(r) for r in conn.execute(sql, chunk).fetchall()}
            import source_properties
            names = source_properties.all_properties(conn) if found else {}
            for event in found.values():
                props = source_properties.display(names, event.get("peer_ip") or event.get("source_ip"))
                event["log_source_name"] = (props or {}).get("name", "")
        events = []
        for log_id in chunk:
            if log_id in found:
                event = found[log_id]
                event["message"] = _preview(event["message"], 2000)
                events.append({**event, "available": True})
            else:
                events.append({"id": log_id, "available": False})
        return jsonify(total=len(ids), page=page_no, pages=pages, events=events,
                       note="Events marked not available here were moved to the archive; "
                            "search the archive by ID to see them.")
    finally:
        conn.close()


def _timeline(conn, alert):
    entries = [{"at": alert["created_at"], "kind": "alert", "title": "Alert created",
                "detail": f"{alert['rule_name']} · {alert['severity']}"}]
    ids = _evidence_ids(alert)
    events = []
    if ids:
        sql = "SELECT id,received_at,hostname,source_ip FROM logs WHERE id IN (" + placeholders(len(ids)) + ")"
        for r in conn.execute(sql, ids).fetchall():
            events.append({"at": r["received_at"], "kind": "event", "title": f"Event #{r['id']} received",
                           "detail": " · ".join(v for v in (r["hostname"], r["source_ip"]) if v), "log_id": r["id"]})
    for e in conn.execute("SELECT at,actor,from_status,to_status,assignee,note,outcome FROM alert_workflow_events "
                          "WHERE alert_id=? ORDER BY id LIMIT ?", (alert["id"], TIMELINE_LIMIT)).fetchall():
        moved = e["from_status"] != e["to_status"]
        title = (f"{e['from_status']} → {e['to_status']}" if moved else "Note")
        parts = [f"by {e['actor']}"] + ([f"assignee {e['assignee']}"] if e["assignee"] else []) \
            + ([f"outcome {e['outcome']}"] if e["outcome"] else []) + ([e["note"]] if e["note"] else [])
        entries.append({"at": e["at"], "kind": "workflow", "title": title, "detail": " · ".join(parts),
                        "from": e["from_status"], "to": e["to_status"], "actor": e["actor"],
                        "assignee": e["assignee"] or "", "outcome": e["outcome"] or "", "note": e["note"] or ""})
    sql = ("SELECT at,username,action,detail FROM audit_log WHERE target=? AND action IN ("
           + placeholders(len(AUDIT_ACTIONS)) + ") ORDER BY at LIMIT ?")
    for a in conn.execute(sql, (str(alert["id"]), *AUDIT_ACTIONS, TIMELINE_LIMIT)).fetchall():
        try:
            detail = json.loads(a["detail"] or "{}")
        except ValueError:
            detail = {}
        if a["action"] == "alert_correlation":
            title = "Evidence added (revision %s)" % detail.get("revision", "?")
            text = str(detail.get("decision", "")).replace("_", " ")
        else:
            title = a["action"].replace("ticket_delivery_", "Ticket delivery: ").replace("_", " ")
            text = " · ".join(f"{k} {v}" for k, v in detail.items() if k in ("attempt", "state", "status", "reference", "reason"))
        entries.append({"at": a["at"], "kind": "ticket" if a["action"].startswith("ticket") else "evidence",
                        "title": title, "detail": text})
    if alert.get("ai_triaged_at"):
        entries.append({"at": alert["ai_triaged_at"], "kind": "ai", "title": "AI triage completed", "detail": ""})

    def key(entry):
        try:
            t = datetime.fromisoformat(str(entry["at"]).replace("Z", "+00:00"))
            return (t.replace(tzinfo=timezone.utc) if t.tzinfo is None else t).timestamp()
        except (TypeError, ValueError):
            return float("inf")
    # History first: it is bounded by its own queries and must never be cut by
    # event receipts. Busy alerts show their first and last receipts and a
    # count of the rest.
    capped = len(entries) > TIMELINE_LIMIT
    entries = sorted(entries, key=key)[:TIMELINE_LIMIT]
    events.sort(key=key)
    if len(events) > 2 * TIMELINE_EVENT_EDGE:
        hidden = len(events) - 2 * TIMELINE_EVENT_EDGE
        middle = events[TIMELINE_EVENT_EDGE]
        events = (events[:TIMELINE_EVENT_EDGE]
                  + [{"at": middle["at"], "kind": "event", "title": f"{hidden} more events received",
                      "detail": "See Linked events for every event."}]
                  + events[-TIMELINE_EVENT_EDGE:])
    return sorted(entries + events, key=key), capped


@bp.get("/api/alerts/<int:alert_id>/timeline")
def timeline(alert_id):
    conn = _svc.get_conn()
    try:
        alert = _alert(conn, alert_id)
        if alert is None:
            return jsonify(error="Alert not found"), 404
        entries, capped = _timeline(conn, alert)
        return jsonify(entries=entries, capped=capped)
    finally:
        conn.close()


@bp.get("/api/alerts/<int:alert_id>/pivots")
def pivots(alert_id):
    """Run the existing bounded investigation for one of the alert's entities."""
    from web_blueprints.workflow import alert_context_data
    kind, value = request.args.get("kind", ""), request.args.get("entity", "")
    conn = _svc.get_conn()
    try:
        context = alert_context_data(conn, alert_id)
        if context is None:
            return jsonify(error="Alert not found"), 404
        if not any(e["kind"] == kind and e["value"] == value for e in context["entities"]):
            return jsonify(error="Choose an entity of this alert"), 400
        window = context["window"]
        if kind == "ip":
            result = ai_soc.gather_ip_investigation(conn, value, stage="short", max_depth=0,
                                                    time_from=window["from"], time_to=window["to"])
        else:
            result = ai_soc.gather_named_investigation(conn, value, kind, window["from"], window["to"])
    except ValueError as exc:
        return jsonify(error=str(exc)), 400
    finally:
        conn.close()
    events = [{"id": e.get("id"), "received_at": e.get("received_at"), "source_ip": e.get("source_ip"),
               "destination": e.get("destination"), "hostname": e.get("hostname"),
               "app_name": e.get("app_name"), "severity": e.get("severity"),
               "message": _preview(e.get("message"))} for e in (result.get("events") or [])[:PIVOT_EVENTS]]
    return jsonify(kind=kind, entity=value, window=window, evidence_count=result.get("evidence_count", 0),
                   candidate_count=result.get("candidate_count", 0),
                   capped=bool(result.get("candidate_count_capped")), events=events)


REPORTED_BY_IDS = 2000      # evidence events inspected for their senders
REPORTED_BY_LIMIT = 10


def _reported_by(conn, ids):
    """Devices or connections that sent this alert's evidence, with their Log sources names."""
    import source_properties
    counts = {}
    ids = sorted(ids)[:REPORTED_BY_IDS]
    for offset in range(0, len(ids), 500):
        chunk = ids[offset:offset + 500]
        sql = ("SELECT COALESCE(NULLIF(peer_ip,''),source_ip) AS sender, COUNT(*) AS n FROM logs WHERE id IN ("
               + placeholders(len(chunk)) + ") GROUP BY COALESCE(NULLIF(peer_ip,''),source_ip)")
        for r in conn.execute(sql, chunk).fetchall():
            if r["sender"]:
                counts[r["sender"]] = counts.get(r["sender"], 0) + r["n"]
    found = source_properties.all_properties(conn) if counts else {}
    out = []
    for sender, n in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:REPORTED_BY_LIMIT]:
        props = source_properties.display(found, sender) or {}
        out.append({"source": sender, "name": props.get("name", ""), "tags": props.get("tags", []), "events": n})
    return out


def _summary(conn, alert):
    from web_blueprints.workflow import alert_context_data
    context = alert_context_data(conn, alert["id"]) or {"entities": [], "window": {}}
    evidence = alert.get("detection_evidence") or {}
    fields = {k: _preview(v, SUMMARY_FIELD_LIMIT) for k, v in (evidence.get("fields") or {}).items()}
    notes = [{"at": e["at"], "actor": e["actor"], "note": e["note"]} for e in conn.execute(
        "SELECT at,actor,note FROM alert_workflow_events WHERE alert_id=? AND note<>'' ORDER BY id LIMIT 100",
        (alert["id"],)).fetchall()]
    entries, _ = _timeline(conn, alert)
    return {
        "alert_id": alert["id"], "rule": alert["rule_name"], "severity": alert["severity"],
        "created_at": alert["created_at"], "summary": alert.get("description") or "",
        "status": alert.get("workflow_status") or "new", "assignee": alert.get("workflow_assignee") or "",
        "outcome": alert.get("workflow_outcome") or "", "ticket": alert.get("ticket_ref") or "",
        "reason": evidence.get("reason") or "", "fields": fields,
        "evidence_revision": evidence.get("evidence_revision"),
        "reviewed_revision": evidence.get("reviewed_revision"),
        # Hand-off carries the label and importance, not the owner or note.
        "entities": [{"kind": e["kind"], "value": e["value"],
                      "label": ({"label": e["label"]["label"], "criticality": e["label"]["criticality"]}
                                if e.get("label") else None)} for e in context["entities"]],
        "window": context["window"],
        "timeline": [{"at": e["at"], "title": e["title"], "detail": e["detail"]} for e in entries if e["kind"] != "event"],
        "notes": notes, "ai_analysis": alert.get("ai_analysis") or "",
        "evidence_ids": _evidence_ids(alert),
        "reported_by": _reported_by(conn, _evidence_ids(alert)),
    }


def _markdown(s):
    lines = [f"# Alert #{s['alert_id']}: {s['rule']} ({s['severity']})", "",
             f"- Created: {s['created_at']}", f"- Status: {s['status']}"
             + (f" · outcome {s['outcome']}" if s["outcome"] else "")
             + (f" · assignee {s['assignee']}" if s["assignee"] else ""),
             *( [f"- Ticket: {s['ticket']}"] if s["ticket"] else []), ""]
    if s["summary"]:
        lines += [s["summary"], ""]
    if s["reason"]:
        lines += [f"Why it fired: {s['reason']}", ""]
    if s.get("reported_by"):
        lines += ["Reported by: " + ", ".join((f"{r['name']} ({r['source']})" if r["name"] else r["source"])
                                              for r in s["reported_by"]), ""]
    if s["fields"]:
        lines += ["## Key fields", *(f"- {k}: {v}" for k, v in sorted(s["fields"].items())), ""]
    if s["entities"]:
        lines += ["## Entities", *(f"- {e['kind']}: {e['value']}"
                                   + (f" ({e['label']['label']}, importance {e['label']['criticality']})" if e.get("label") else "")
                                   for e in s["entities"]), ""]
    if s["timeline"]:
        lines += ["## Timeline", *(f"- {e['at']} {e['title']}" + (f" — {e['detail']}" if e["detail"] else "")
                                   for e in s["timeline"]), ""]
    if s["notes"]:
        lines += ["## Notes", *(f"- {n['at']} {n['actor']}: {n['note']}" for n in s["notes"]), ""]
    if s["ai_analysis"]:
        lines += ["## AI analysis", s["ai_analysis"], ""]
    lines += ["## Evidence", f"mini-SIEM event IDs ({len(s['evidence_ids'])}): "
              + (", ".join(map(str, s["evidence_ids"])) or "none")]
    return "\n".join(lines) + "\n"


@bp.get("/api/alerts/<int:alert_id>/summary")
def summary(alert_id):
    """Hand-off text for an external ticket: IDs and matched values, no raw events."""
    fmt = request.args.get("format", "md")
    if fmt not in ("md", "json"):
        return jsonify(error="format must be md or json"), 400
    conn = _svc.get_conn()
    try:
        alert = _alert(conn, alert_id)
        if alert is None:
            return jsonify(error="Alert not found"), 404
        data = _summary(conn, alert)
    finally:
        conn.close()
    if fmt == "json":
        return jsonify(data)
    return jsonify(format="md", text=_markdown(data))
