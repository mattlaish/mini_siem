"""Alert context and the stable hand-off summary, shared by the web views and
the ticket worker (no Flask imports)."""
from datetime import datetime, timedelta, timezone
import ipaddress

TICKET_SUMMARY_LIMIT = 16000
SUMMARY_FIELD_LIMIT = 300


def context(conn, alert_id):
    """Entities, a bounded time window and evidence IDs for one alert, or None."""
    import detection
    from sql_helpers import placeholders
    row = conn.execute("SELECT * FROM alerts WHERE id=?", (alert_id,)).fetchone()
    if row is None:
        return None
    alert = detection.describe_alert(dict(row))
    ids = [int(value.strip()) for value in (row["log_ids"] or "").split(",") if value.strip().isdigit()][:500]
    rows = []
    if ids:
        sql = ("SELECT id,received_at,hostname,source_ip,raw FROM logs WHERE id IN ("
               + placeholders(len(ids)) + ") ORDER BY received_at LIMIT 50")      # placeholders only
        rows = [dict(r) for r in conn.execute(sql, ids)]
    fields = (alert.get("detection_evidence") or {}).get("fields") or {}
    entities = []
    def add(kind, value):
        if value and value != "-" and len(str(value)) <= 256 and {"kind": kind, "value": str(value)} not in entities:
            entities.append({"kind": kind, "value": str(value)})
    for candidate in [fields.get("source.ip"), row["source_ip"], *(r["source_ip"] for r in rows[:3])]:
        try:
            add("ip", str(ipaddress.ip_address(candidate)))
        except (ValueError, TypeError):
            pass
    add("host", fields.get("host.name") or (rows[0]["hostname"] if rows else None))
    add("account", fields.get("user.name"))
    if rows and not fields.get("user.name"):
        import field_rows
        relation = field_rows.relation(conn, ("user.name", "user", "username"))
        sql = ("SELECT value FROM " + relation                 # relation: one of two constants
               + " WHERE log_id=? AND field IN ('user.name','user','username') LIMIT 1")
        account = conn.execute(sql, (rows[0]["id"],)).fetchone()
        if account:
            add("account", account["value"])
    times = []
    for value in [*(r["received_at"] for r in rows), row["created_at"]]:
        try:
            t = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
            times.append((t.replace(tzinfo=timezone.utc) if t.tzinfo is None else t).astimezone(timezone.utc))
        except (ValueError, TypeError):
            pass
    anchor = times[-1] if times else datetime.now(timezone.utc)
    start, end = min(times or [anchor])-timedelta(minutes=15), max(times or [anchor])+timedelta(minutes=15)
    if end-start > timedelta(days=31):
        start, end = anchor-timedelta(minutes=15), anchor+timedelta(minutes=15)
    import entity_labels
    found = entity_labels.lookup(conn, [(e["kind"], e["value"]) for e in entities])
    for entity in entities:
        entity["label"] = entity_labels.label_for(found, entity["kind"], entity["value"])
    sample = rows[0]["raw"] if rows else None
    if sample and len(sample.encode("utf-8")) > 65536:
        sample = None
    return dict(alert_id=alert_id, rule_id=row["rule_name"], entities=entities,
                window={"from": start.isoformat(), "to": end.isoformat()}, sample=sample,
                evidence_ids=ids, note="The preview uses available hot evidence. For events moved out of Log Search, ask an administrator to locate the original IDs in the archive.")


def _preview(text, limit=SUMMARY_FIELD_LIMIT):
    text = str(text or "")
    return text if len(text) <= limit else text[:limit] + "…"


def ticket_summary(conn, alert):
    """Stable hand-off text for ``{{handoff_summary}}`` in ticket templates.

    Only parts fixed when the alert is created: what fired and why, key fields,
    entities with their analyst label, and event IDs. Status, notes, timeline
    and AI analysis change later; leaving them out keeps the payload identical
    across delivery retries (ticket_delivery compares payload hashes).
    """
    import detection
    described = detection.describe_alert(dict(alert))
    evidence = described.get("detection_evidence") or {}
    ctx = context(conn, alert["id"]) or {"entities": [], "evidence_ids": []}
    lines = [f"Alert #{alert['id']}: {alert['rule_name']} ({alert['severity']})", f"Created: {alert['created_at']}", ""]
    if described.get("description"):
        lines += [described["description"], ""]
    if evidence.get("reason"):
        lines += [f"Why it fired: {evidence['reason']}", ""]
    fields = evidence.get("fields") or {}
    if fields:
        lines += ["Key fields:", *(f"- {k}: {_preview(v)}" for k, v in sorted(fields.items())), ""]
    if ctx["entities"]:
        lines += ["Entities:", *(f"- {e['kind']}: {e['value']}"
                                 + (f" ({e['label']['label']}, importance {e['label']['criticality']})" if e.get("label") else "")
                                 for e in ctx["entities"]), ""]
    ids = ctx.get("evidence_ids") or []
    lines.append(f"mini-SIEM event IDs ({len(ids)}): " + (", ".join(map(str, ids)) or "none"))
    text = "\n".join(lines)
    return text if len(text) <= TICKET_SUMMARY_LIMIT else text[:TICKET_SUMMARY_LIMIT - 40] + "\n… (shortened; see mini-SIEM)"
