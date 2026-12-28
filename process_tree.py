"""D5 process tree: parent chain and children of one Windows process event.

Built on request from stored process-creation events (Security 4688,
Sysmon 1) on the same host. Sysmon events link by process GUID, which is
unique. Security 4688 has only process IDs, which Windows reuses: those links
are marked ``match: "pid"`` and limited to the nearest event in time.

Bounded: 10 ancestors, 3 levels of children, 50 children per process, 200
processes in all, events within WINDOW_HOURS of the process they link to.
Lookups are exact field matches on the same host (field rows on SQLite, the
JSONB search index on PostgreSQL), so the optional field-row allow-list does
not affect them, and same-PID processes on other machines never crowd out
this host's events. Nothing is stored.
"""
from datetime import datetime, timedelta, timezone
import json

MAX_ANCESTORS = 10
MAX_DEPTH = 3
MAX_CHILDREN = 50
MAX_NODES = 200
WINDOW_HOURS = 24
FIELDS = ("process.guid", "process.parent.guid", "process.pid", "process.parent.pid", "process.name",
          "process.path", "process.command_line", "user.name", "host.name", "event.kind", "event.id")


def _utc(value):
    try:
        t = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    return (t.replace(tzinfo=timezone.utc) if t.tzinfo is None else t).astimezone(timezone.utc)


def _postgres(conn):
    return getattr(conn, "backend", "sqlite") == "postgres"


def _event(conn, log_id):
    """Fields and time of one process-creation event, or None."""
    import field_rows
    sql = "SELECT field, value FROM " + field_rows.relation(conn) + " WHERE log_id=?"   # relation: constant
    fields = {r["field"]: r["value"] for r in conn.execute(sql, (log_id,)).fetchall() if r["field"] in FIELDS}
    if fields.get("event.kind") != "process_creation":
        return None
    row = conn.execute("SELECT received_at FROM logs WHERE id=?", (log_id,)).fetchone()
    when = _utc(row["received_at"]) if row else None
    return {"log_id": log_id, "time": when, "fields": fields} if when else None


def _norm(field, value):
    """The stored, indexed form of a field value (normalize.normalized_field_rows)."""
    from normalize import normalized_field_rows
    return next(normalized_field_rows({field: value}))[2]


def _candidates(conn, field, value, host, start, end, limit, ascending=False):
    """Log IDs on ``host`` whose ``field`` equals ``value`` (case-insensitive), newest or oldest first.

    The host is part of the query: Windows reuses process IDs on every machine,
    so without it other hosts' events would use up ``limit`` before this
    host's are reached.
    """
    if not host:
        return []                          # never link events without a host (see _same_host)
    direction = "ASC" if ascending else "DESC"
    if _postgres(conn):
        sql = ("SELECT e.legacy_log_id AS log_id FROM security_events e WHERE e.search_fields @> ?::jsonb "
               "AND e.event_time >= ?::timestamptz AND e.event_time <= ?::timestamptz "
               "ORDER BY e.event_time " + direction + " LIMIT ?")
        match = {field: [_norm(field, value)], "host.name": [_norm("host.name", host)]}
        params = (json.dumps(match), start.isoformat(), end.isoformat(), limit)
    else:
        sql = ("SELECT DISTINCT f.log_id AS log_id, l.received_at FROM log_fields f "
               "JOIN log_fields h ON h.log_id=f.log_id AND h.field='host.name' AND h.value_norm=? COLLATE NOCASE "
               "JOIN logs l ON l.id=f.log_id "
               "WHERE f.field=? AND f.value_norm=? COLLATE NOCASE AND l.received_at>=? AND l.received_at<=? "
               "ORDER BY l.received_at " + direction + " LIMIT ?")
        params = (_norm("host.name", host), field, _norm(field, value), start.isoformat(), end.isoformat(), limit)
    return [r["log_id"] for r in conn.execute(sql, params).fetchall()]


def _same_host(a, b):
    host_a = (a["fields"].get("host.name") or "").casefold()
    return bool(host_a) and host_a == (b["fields"].get("host.name") or "").casefold()


def _node(event, match):
    f = event["fields"]
    return {"log_id": event["log_id"], "time": event["time"].isoformat(), "match": match,
            "name": f.get("process.name") or "", "path": f.get("process.path") or "",
            "command_line": (f.get("process.command_line") or "")[:300], "user": f.get("user.name") or "",
            "pid": f.get("process.pid") or "", "guid": f.get("process.guid") or "", "children": []}


def _parent(conn, event, seen):
    f, window = event["fields"], timedelta(hours=WINDOW_HOURS)
    start, end = event["time"] - window, event["time"]
    for field, key, match in (("process.guid", "process.parent.guid", "guid"),
                              ("process.pid", "process.parent.pid", "pid")):
        if not f.get(key):
            continue
        for log_id in _candidates(conn, field, f[key], f.get("host.name"), start, end, 20):
            if log_id in seen:
                continue
            parent = _event(conn, log_id)
            if parent and _same_host(parent, event) and parent["time"] <= event["time"]:
                return parent, match
        if match == "guid":
            return None, None              # a GUID link that is not stored: do not guess by PID
    return None, None


def _children(conn, event, seen):
    f, window = event["fields"], timedelta(hours=WINDOW_HOURS)
    start, end = event["time"], event["time"] + window
    if f.get("process.guid"):
        field, value, match = "process.parent.guid", f["process.guid"], "guid"
    elif f.get("process.pid"):
        field, value, match = "process.parent.pid", f["process.pid"], "pid"
        # The PID belongs to this process only until another process reuses it.
        for log_id in _candidates(conn, "process.pid", value, f.get("host.name"), start, end, 20, ascending=True):
            later = _event(conn, log_id)
            if later and log_id != event["log_id"] and _same_host(later, event) and later["time"] > event["time"]:
                end = later["time"]
                break
    else:
        return [], False
    out = []
    found = _candidates(conn, field, value, f.get("host.name"), start, end, MAX_CHILDREN * 2, ascending=True)
    # A full candidate page may hide more children beyond it: report truncation.
    hit_limit = len(found) >= MAX_CHILDREN * 2
    for log_id in found:
        if log_id in seen:
            continue
        child = _event(conn, log_id)
        if child and _same_host(child, event) and child["time"] >= event["time"]:
            if len(out) >= MAX_CHILDREN:
                hit_limit = True
                break
            out.append((child, match))
    return out, hit_limit


def tree(conn, log_id):
    """{"root": node, "ancestors": [nearest parent first], "truncated": bool} or None."""
    root = _event(conn, log_id)
    if root is None:
        return None
    seen, truncated = {log_id}, False
    ancestors, current = [], root
    while len(ancestors) < MAX_ANCESTORS:
        parent, match = _parent(conn, current, seen)
        if not parent:
            break
        seen.add(parent["log_id"])
        ancestors.append(_node(parent, match))
        current = parent
    else:
        truncated = True
    top = _node(root, "root")

    def grow(node, event, depth):
        nonlocal truncated
        if depth >= MAX_DEPTH:
            kids, _ = _children(conn, event, seen)
            truncated = truncated or bool(kids)
            return
        kids, hit_limit = _children(conn, event, seen)
        if hit_limit:
            truncated = True
        for child, match in kids:
            if len(seen) >= MAX_NODES:
                truncated = True
                return
            seen.add(child["log_id"])
            branch = _node(child, match)
            node["children"].append(branch)
            grow(branch, child, depth + 1)
    grow(top, root, 0)
    return {"root": top, "ancestors": ancestors, "truncated": truncated,
            "host": root["fields"].get("host.name") or "",
            "pid_links": any(n["match"] == "pid" for n in ancestors) or _has_pid(top)}


def _has_pid(node):
    return node["match"] == "pid" or any(_has_pid(c) for c in node["children"])
