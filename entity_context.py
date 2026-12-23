"""13.4 entity context: an on-request profile of one IP, host or account.

Built only from stored events, alerts and threat intelligence; nothing is
persisted and there is no risk score. Every query is time-bounded, indexed and
capped (ENTITY_CONTEXT_MODEL.md):
- at most EVENT_CAP matching events are read (newest first); figures computed
  from them are then "at least" values and the result says ``capped``;
- related alerts are found among at most ALERT_SCAN alerts created in the
  window, by evidence ID or by the alert's source;
- PostgreSQL statements stop after 5 seconds (STATEMENT_TIMEOUT_SQL); a section that fails is
  reported in ``incomplete`` instead of failing the profile.
PostgreSQL reads the typed ``security_events`` projection (event time);
SQLite reads ``logs`` (receipt time) and account names from field rows.
"""
from datetime import datetime, timedelta, timezone
import ipaddress
import logging

KINDS = ("ip", "host", "account")
DEFAULT_DAYS = 7
MAX_DAYS = 31
EVENT_CAP = 50000
ALERT_SCAN = 20000
TOP = 10
BASELINE_DAYS = 30
STATEMENT_TIMEOUT_SQL = "SET LOCAL statement_timeout = '5s'"
ACCOUNT_FIELDS = ("user.name", "user", "username", "usr", "suser")
OPEN = ("new", "acknowledged", "investigating")
SEVERITY_RANK = ("emergency", "alert", "critical", "error", "warning", "notice", "informational", "debug")
log = logging.getLogger(__name__)


def _utc(value):
    if isinstance(value, datetime):
        t = value
    else:
        try:
            t = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        except (TypeError, ValueError):
            return None
    return (t.replace(tzinfo=timezone.utc) if t.tzinfo is None else t).astimezone(timezone.utc)


def normalize(kind, value):
    """Validated (kind, value) or ValueError."""
    if kind not in KINDS:
        raise ValueError("Choose ip, host or account")
    value = str(value or "").strip()
    if not 1 <= len(value) <= 256:
        raise ValueError("Enter a value of 1–256 characters")
    if kind == "ip":
        try:
            return kind, str(ipaddress.ip_address(value))
        except ValueError:
            raise ValueError("Enter a valid IPv4 or IPv6 address") from None
    return kind, value


def window(time_from=None, time_to=None, now=None):
    now = now or datetime.now(timezone.utc)
    end = _utc(time_to) if time_to else now
    start = _utc(time_from) if time_from else (end - timedelta(days=DEFAULT_DAYS) if end else None)
    if start is None or end is None or end <= start:
        raise ValueError("Choose a valid start and end, with the end after the start")
    if end - start > timedelta(days=MAX_DAYS):
        raise ValueError(f"Profiles cover at most {MAX_DAYS} days")
    return start, end


def _postgres(conn):
    return getattr(conn, "backend", "sqlite") == "postgres"


def _events_sql(conn, kind):
    """(sql, value-parameter count) selecting matching events, newest first."""
    if _postgres(conn):
        pred = {"ip": "(e.src_ip = ?::inet OR e.dst_ip = ?::inet)",
                "host": "lower(e.hostname) = ?",
                "account": "lower(e.user_name) = ?"}[kind]
        sql = ("SELECT e.legacy_log_id AS id, e.event_time AS t, host(e.src_ip) AS src, host(e.dst_ip) AS dst, "
               "e.hostname AS host, e.user_name AS usr, host(e.peer_ip) AS peer, e.app_name AS app "
               "FROM security_events e WHERE " + pred
               + " AND e.event_time >= ?::timestamptz AND e.event_time < ?::timestamptz "
               "ORDER BY e.event_time DESC LIMIT ?")
        return sql, 2 if kind == "ip" else 1
    if kind == "account":
        import field_rows
        relation = field_rows.relation(conn, ACCOUNT_FIELDS)
        pred = ("l.id IN (SELECT f.log_id FROM " + relation + " f WHERE f.field IN ("
                + ",".join("?" * len(ACCOUNT_FIELDS)) + ") AND f.value_norm = ? COLLATE NOCASE)")
    else:
        pred = {"ip": "(l.source_ip = ? OR l.destination = ?)",
                "host": "l.hostname = ? COLLATE NOCASE"}[kind]
    sql = ("SELECT l.id AS id, l.received_at AS t, l.source_ip AS src, l.destination AS dst, l.hostname AS host, "
           "l.peer_ip AS peer, l.app_name AS app FROM logs l WHERE " + pred
           + " AND l.received_at >= ? AND l.received_at < ? ORDER BY l.received_at DESC LIMIT ?")
    return sql, 2 if kind == "ip" else 1


def _value_params(conn, kind, value):
    if kind == "ip":
        return [value, value]
    if kind == "account" and not _postgres(conn):
        return list(ACCOUNT_FIELDS) + [value.casefold()]
    return [value.casefold()]


def _guarded(conn, section, incomplete, fn, default):
    """Run one section; a database error (e.g. timeout) marks it incomplete."""
    try:
        if _postgres(conn):
            conn.execute(STATEMENT_TIMEOUT_SQL)
        result = fn()
        conn.commit()
        return result
    except Exception as exc:  # noqa: BLE001 - one slow section must not fail the profile
        conn.rollback()
        log.warning("entity profile section %s incomplete: %s", section, type(exc).__name__)
        incomplete.append(section)
        return default


def _attach_accounts(conn, events):
    """SQLite: account names from field rows for the read events."""
    import field_rows
    relation = field_rows.relation(conn, ACCOUNT_FIELDS)
    ids = [e["id"] for e in events]
    names = {}
    for offset in range(0, len(ids), 500):
        chunk = ids[offset:offset + 500]
        sql = ("SELECT log_id, value FROM " + relation + " WHERE log_id IN (" + ",".join("?" * len(chunk))
               + ") AND field IN (" + ",".join("?" * len(ACCOUNT_FIELDS)) + ")")
        for r in conn.execute(sql, chunk + list(ACCOUNT_FIELDS)).fetchall():
            names.setdefault(r["log_id"], r["value"])
    for e in events:
        e["usr"] = names.get(e["id"])


def _top(counter):
    return [{"value": k, "count": v} for k, v in sorted(counter.items(), key=lambda kv: (-kv[1], kv[0]))[:TOP]]


def _count(counter, key):
    if key not in (None, "", "-"):
        counter[key] = counter.get(key, 0) + 1


def _together(kind, value, events):
    folded = value.casefold()
    groups = {"hosts": {}, "accounts": {}, "source_ips": {}, "destinations": {}}
    for e in events:
        if kind != "host":
            _count(groups["hosts"], e.get("host"))
        if kind != "account":
            _count(groups["accounts"], e.get("usr"))
        if kind == "ip":
            if e.get("src") == value:
                _count(groups["destinations"], e.get("dst"))
            elif e.get("dst") == value:
                _count(groups["source_ips"], e.get("src"))
        else:
            _count(groups["source_ips"], e.get("src"))
            if kind == "host" and str(e.get("dst") or "").casefold() != folded:
                _count(groups["destinations"], e.get("dst"))
    return {name: _top(c) for name, c in groups.items() if c}


SPREAD = {"ip": ("destinations", "dst"), "host": ("accounts", "usr"), "account": ("hosts", "host")}


def _spread_signal(kind, events):
    """Latest day's distinct count of the related value vs the window's median."""
    label, field = SPREAD[kind]
    per_day = {}
    for e in events:
        if e.get(field):
            per_day.setdefault(str(e["t"])[:10], set()).add(str(e[field]).casefold())
    if len(per_day) < 3:
        return None
    days = sorted(per_day)
    latest, earlier = len(per_day[days[-1]]), sorted(len(per_day[d]) for d in days[:-1])
    usual = earlier[len(earlier) // 2]
    if latest >= max(3, 3 * max(usual, 1)):
        return {"kind": "spread", "text": f"{latest} {label} on {days[-1]}, usually {usual} per day in this window"}
    return None


def _alerts(conn, kind, value, event_ids, start, end):
    ids = set(event_ids)
    rows = conn.execute(
        "SELECT id,created_at,rule_name,severity,source_ip,log_ids,workflow_status FROM alerts "
        "WHERE created_at >= ? AND created_at < ? ORDER BY id DESC LIMIT ?",
        (start.isoformat(), end.isoformat(), ALERT_SCAN + 1)).fetchall()
    scanned_capped = len(rows) > ALERT_SCAN
    folded = value.casefold()
    related = []
    for r in rows[:ALERT_SCAN]:
        linked = {int(v) for v in str(r["log_ids"] or "").split(",") if v.strip().isdigit()}
        if (r["source_ip"] or "").casefold() == folded or (ids and linked & ids):
            related.append(r)
    open_rows = [r for r in related if (r["workflow_status"] or "new") in OPEN]
    severities = [str(r["severity"] or "").lower() for r in open_rows]
    highest = min(severities, key=lambda s: SEVERITY_RANK.index(s) if s in SEVERITY_RANK else 99) if severities else None
    return {"total": len(related), "open": len(open_rows), "highest_open_severity": highest,
            "scan_capped": scanned_capped,
            "recent": [{"id": r["id"], "created_at": r["created_at"], "rule": r["rule_name"],
                        "severity": r["severity"], "status": r["workflow_status"] or "new"} for r in related[:10]]}


def _threat_intel(conn, value):
    rows = conn.execute("SELECT id,threat,source,severity,enabled FROM iocs WHERE value_norm = ? LIMIT 10",
                        (value.casefold(),)).fetchall()
    indicators = [dict(r) for r in rows]
    matches = 0
    if indicators:
        marks = ",".join("?" * len(indicators))
        sql = "SELECT COUNT(*) AS n FROM ioc_matches WHERE ioc_id IN (" + marks + ")"   # placeholders only
        matches = conn.execute(sql, [i["id"] for i in indicators]).fetchone()["n"]
    return {"indicators": indicators, "matches": int(matches)}


def _seen_before(conn, kind, value, first_seen):
    """Any matching event in the BASELINE_DAYS before ``first_seen``?"""
    sql, _ = _events_sql(conn, kind)
    t0 = first_seen - timedelta(days=BASELINE_DAYS)
    rows = conn.execute(sql, _value_params(conn, kind, value) + [t0.isoformat(), first_seen.isoformat(), 1]).fetchall()
    return bool(rows)


def profile(conn, kind, value, time_from=None, time_to=None, now=None, event_cap=None):
    kind, value = normalize(kind, value)
    now = now or datetime.now(timezone.utc)
    start, end = window(time_from, time_to, now)
    cap = event_cap or EVENT_CAP
    incomplete = []
    sql, _ = _events_sql(conn, kind)
    params = _value_params(conn, kind, value) + [start.isoformat(), end.isoformat(), cap + 1]
    rows = _guarded(conn, "events", incomplete, lambda: [dict(r) for r in conn.execute(sql, params).fetchall()], [])
    capped = len(rows) > cap
    events = rows[:cap]
    for e in events:
        e["t"] = (_utc(e["t"]) or start).isoformat()
    if events and not _postgres(conn):
        _guarded(conn, "accounts", incomplete, lambda: _attach_accounts(conn, events), None)

    first_day = start.date()
    per_day = {(first_day + timedelta(days=i)).isoformat(): 0 for i in range((end.date() - first_day).days + 1)}
    sources = {}
    for e in events:
        day = e["t"][:10]
        if day in per_day:
            per_day[day] += 1
        key = (e.get("peer") or "", e.get("app") or "")
        sources[key] = sources.get(key, 0) + 1
    first_seen = _utc(events[-1]["t"]) if events else None
    last_seen = _utc(events[0]["t"]) if events else None

    alerts = _guarded(conn, "alerts", incomplete,
                      lambda: _alerts(conn, kind, value, [e["id"] for e in events], start, end),
                      {"total": 0, "open": 0, "highest_open_severity": None, "scan_capped": False, "recent": []})
    intel = (_guarded(conn, "threat_intel", incomplete, lambda: _threat_intel(conn, value),
                      {"indicators": [], "matches": 0}) if kind == "ip" else None)

    signals = []
    if first_seen and not capped and first_seen > start:
        before = _guarded(conn, "baseline", incomplete, lambda: _seen_before(conn, kind, value, first_seen), True)
        if not before:
            signals.append({"kind": "new", "text": f"First seen {first_seen.strftime('%Y-%m-%d %H:%M')} UTC; "
                                                    f"no activity in the {BASELINE_DAYS} days before"})
    if alerts["open"]:
        signals.append({"kind": "alerts", "text": f"{alerts['open']} open alert{'s' if alerts['open'] != 1 else ''}, "
                                                  f"highest {alerts['highest_open_severity']}"})
    if intel and intel["indicators"]:
        threats = ", ".join(sorted({i["threat"] or i["source"] or "indicator" for i in intel["indicators"]}))
        signals.append({"kind": "threat_intel", "text": f"Matches a threat-intelligence indicator ({threats})"})
    spread = _spread_signal(kind, events)
    if spread:
        signals.append(spread)

    return {
        "kind": kind, "value": value, "window": {"from": start.isoformat(), "to": end.isoformat()},
        "events": len(events), "capped": capped, "incomplete": incomplete,
        "first_seen": first_seen.isoformat() if first_seen else None,
        "last_seen": last_seen.isoformat() if last_seen else None,
        "per_day": [{"day": d, "count": n} for d, n in per_day.items()],
        "sources": [{"peer": p, "app": a, "count": n}
                    for (p, a), n in sorted(sources.items(), key=lambda kv: (-kv[1], kv[0]))[:TOP]],
        "together": _together(kind, value, events),
        "alerts": alerts, "threat_intel": intel, "signals": signals,
        "clock": "event time" if _postgres(conn) else "receipt time",
    }


AI_ENTITIES = 3
AI_EVENT_CAP = 5000
AI_DAYS = 7
GROUP_WORDS = {"hosts": "hosts", "accounts": "accounts", "source_ips": "source IPs", "destinations": "destinations"}


def ai_lines(conn, pairs, before):
    """Compact profile lines for AI triage: counts and signals only.

    Each line starts with the entity in a form outbound redaction recognizes
    ("host:", "account:", an IP) and uses "; " so strict redaction keeps it.
    Values seen together are counted, never listed, so no further hosts,
    accounts or addresses leave with the prompt.
    """
    alert_time = _utc(before) or datetime.now(timezone.utc)
    # The window includes the alert itself and its trigger.
    end, start = alert_time + timedelta(minutes=1), alert_time - timedelta(days=AI_DAYS)
    lines, seen = [], set()
    for kind, value in pairs:
        try:
            kind, value = normalize(kind, value)
        except ValueError:
            continue
        if (kind, value.casefold()) in seen or len(seen) >= AI_ENTITIES:
            continue
        seen.add((kind, value.casefold()))
        p = profile(conn, kind, value, start.isoformat(), end.isoformat(), now=end, event_cap=AI_EVENT_CAP)
        together = ", ".join(f"{len(v)}{'+' if len(v) >= TOP else ''} {GROUP_WORDS[k]}"
                             for k, v in sorted(p["together"].items()))
        parts = [f"{kind}: {value}",
                 f"events in {AI_DAYS} days before the alert: {p['events']}{'+' if p['capped'] else ''}",
                 f"open alerts: {p['alerts']['open']}"
                 + (f" (highest {p['alerts']['highest_open_severity']})" if p["alerts"]["highest_open_severity"] else "")]
        if together:
            parts.append("seen with " + together)
        parts += [s["text"] for s in p["signals"] if s["kind"] != "alerts"]
        if p["incomplete"]:
            parts.append("profile incomplete")
        lines.append("; ".join(parts))
    return lines
