"""13.6 SOC metrics, computed on request from alerts and their workflow history.

Definitions (SOC_METRICS_DASHBOARD.md):
- time to acknowledge: first workflow event leaving ``new`` minus created_at;
- time to resolve: first move into ``resolved`` minus created_at;
- outcomes: resolved/closed alerts by ``workflow_outcome`` (empty = not recorded);
- noisy rule: at least ``min_resolved`` resolved alerts with a recorded
  outcome, of which at least ``share`` are false positive or benign
  (administrator setting; defaults NOISY_MIN_RESOLVED and NOISY_SHARE).
Windowed figures cover alerts created in the window; the open backlog is the
current state of every open alert. Times are median and 90th percentile.
"""
from datetime import datetime, timedelta, timezone

WINDOWS = {"7d": 7, "30d": 30, "90d": 90}
OPEN = ("new", "acknowledged", "investigating")
DONE = ("resolved", "closed")
NOISE = ("false_positive", "benign")
NOISY_MIN_RESOLVED = 20
NOISY_SHARE = 0.8
NOISY_KEY = "soc_metrics_noisy_v1"


def default_threshold():
    return {"min_resolved": NOISY_MIN_RESOLVED, "share": NOISY_SHARE}


def validate_threshold(body):
    if not isinstance(body, dict):
        raise ValueError("Send min_resolved and share")
    minimum, share = body.get("min_resolved"), body.get("share")
    if type(minimum) is not int or not 1 <= minimum <= 10000:
        raise ValueError("Minimum resolved alerts must be a whole number from 1 to 10,000")
    if type(share) not in (int, float) or not 0.05 <= share <= 1:
        raise ValueError("Share must be between 5% and 100%")
    return {"min_resolved": minimum, "share": round(float(share), 4)}


def noisy_threshold(conn):
    """Administrator setting (app_config), falling back to the defaults."""
    import json
    row = conn.execute("SELECT value FROM app_config WHERE key=?", (NOISY_KEY,)).fetchone()
    try:
        return validate_threshold(json.loads(row["value"])) if row else default_threshold()
    except (TypeError, ValueError):
        return default_threshold()


def save_threshold(conn, body):
    """Validate and store; caller audits and commits."""
    import json
    value = validate_threshold(body)
    conn.execute("INSERT INTO app_config(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                 (NOISY_KEY, json.dumps(value)))
    return value
TOP_RULES = 50


def _parse(value):
    try:
        t = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    return (t.replace(tzinfo=timezone.utc) if t.tzinfo is None else t).astimezone(timezone.utc)


def _seconds(start, end):
    a, b = _parse(start), _parse(end)
    if a is None or b is None or b < a:
        return None
    return (b - a).total_seconds()


def percentile(values, share):
    """Linear-interpolated percentile of a non-empty sorted list."""
    if not values:
        return None
    position = (len(values) - 1) * share
    low = int(position)
    high = min(low + 1, len(values) - 1)
    return values[low] + (values[high] - values[low]) * (position - low)


def _durations(values):
    values = sorted(v for v in values if v is not None)
    return {"count": len(values), "median_seconds": percentile(values, 0.5),
            "p90_seconds": percentile(values, 0.9)}


def _backlog(conn, now):
    bounds = [(now - delta).isoformat() for delta in (timedelta(hours=1), timedelta(days=1), timedelta(days=7))]
    rows = conn.execute(
        "SELECT COALESCE(workflow_status,'new') AS status, COALESCE(workflow_assignee,'') AS assignee, "
        "COUNT(*) AS n, MIN(created_at) AS oldest, "
        "SUM(CASE WHEN created_at >= ? THEN 1 ELSE 0 END) AS hour, "
        "SUM(CASE WHEN created_at >= ? THEN 1 ELSE 0 END) AS day, "
        "SUM(CASE WHEN created_at >= ? THEN 1 ELSE 0 END) AS week "
        "FROM alerts WHERE COALESCE(workflow_status,'new') IN ('new','acknowledged','investigating') "
        "GROUP BY COALESCE(workflow_status,'new'), COALESCE(workflow_assignee,'')", bounds).fetchall()
    by_status = {s: 0 for s in OPEN}
    by_assignee, ages, oldest, total = {}, {"under_1h": 0, "under_1d": 0, "under_7d": 0, "older": 0}, None, 0
    for r in rows:
        n, hour, day, week = int(r["n"]), int(r["hour"] or 0), int(r["day"] or 0), int(r["week"] or 0)
        total += n
        by_status[r["status"]] = by_status.get(r["status"], 0) + n
        key = r["assignee"] or "unassigned"
        by_assignee[key] = by_assignee.get(key, 0) + n
        ages["under_1h"] += hour
        ages["under_1d"] += day - hour
        ages["under_7d"] += week - day
        ages["older"] += n - week
        if r["oldest"] and (oldest is None or str(r["oldest"]) < oldest):
            oldest = str(r["oldest"])
    return {"open_total": total, "by_status": by_status, "by_age": ages, "oldest_created_at": oldest}, by_assignee


def compute(conn, window="30d", now=None, threshold=None):
    if window not in WINDOWS:
        raise ValueError("window must be 7d, 30d or 90d")
    now = now or datetime.now(timezone.utc)
    threshold = threshold or noisy_threshold(conn)
    days = WINDOWS[window]
    since = (now - timedelta(days=days)).isoformat()
    alerts = [dict(r) for r in conn.execute(
        "SELECT id,created_at,rule_name,severity,workflow_status,workflow_assignee,workflow_outcome,ticket_status "
        "FROM alerts WHERE created_at >= ? ORDER BY id", (since,)).fetchall()]
    marks = {r["alert_id"]: dict(r) for r in conn.execute(
        "SELECT alert_id, "
        "MIN(CASE WHEN from_status='new' AND to_status<>'new' THEN at END) AS acknowledged_at, "
        "MIN(CASE WHEN to_status='resolved' AND from_status<>'resolved' THEN at END) AS resolved_at, "
        "SUM(CASE WHEN actor='saac' AND to_status='new' THEN 1 ELSE 0 END) AS renotified "
        "FROM alert_workflow_events WHERE alert_id IN (SELECT id FROM alerts WHERE created_at >= ?) "
        "GROUP BY alert_id", (since,)).fetchall()}

    first_day = (now - timedelta(days=days - 1)).date()
    per_day = {(first_day + timedelta(days=i)).isoformat(): {"total": 0, "by_severity": {}} for i in range(days)}
    severities, outcomes, rules, resolved_by = {}, {}, {}, {}
    ack_times, resolve_times, renotified = [], [], 0
    for a in alerts:
        status = (a["workflow_status"] or "new").lower()
        severity = (a["severity"] or "informational").lower()
        day = per_day.get(str(a["created_at"])[:10])
        if day is not None:
            day["total"] += 1
            day["by_severity"][severity] = day["by_severity"].get(severity, 0) + 1
        severities[severity] = severities.get(severity, 0) + 1
        mark = marks.get(a["id"], {})
        ack = _seconds(a["created_at"], mark.get("acknowledged_at"))
        resolve = _seconds(a["created_at"], mark.get("resolved_at"))
        ack_times.append(ack)
        resolve_times.append(resolve)
        renotified += int(mark.get("renotified") or 0)
        rule = rules.setdefault(a["rule_name"], {"rule": a["rule_name"], "alerts": 0, "resolved": 0,
                                                  "with_outcome": 0, "noise": 0, "ticketed": 0,
                                                  "last_fired": None, "_times": []})
        rule["alerts"] += 1
        rule["ticketed"] += 1 if (a["ticket_status"] or "") == "created" else 0
        if rule["last_fired"] is None or str(a["created_at"]) > rule["last_fired"]:
            rule["last_fired"] = str(a["created_at"])
        if status in DONE:
            outcome = a["workflow_outcome"] or ""
            outcomes[outcome or "not_recorded"] = outcomes.get(outcome or "not_recorded", 0) + 1
            rule["resolved"] += 1
            rule["_times"].append(resolve)
            if outcome:
                rule["with_outcome"] += 1
                rule["noise"] += 1 if outcome in NOISE else 0
            key = a["workflow_assignee"] or "unassigned"
            resolved_by[key] = resolved_by.get(key, 0) + 1

    rule_rows = []
    for rule in rules.values():
        times = rule.pop("_times")
        noise_share = rule["noise"] / rule["with_outcome"] if rule["with_outcome"] else None
        rule.update(noise_share=noise_share,
                    ticketed_share=rule["ticketed"] / rule["alerts"] if rule["alerts"] else None,
                    median_resolve_seconds=_durations(times)["median_seconds"],
                    noisy=bool(rule["with_outcome"] >= threshold["min_resolved"] and noise_share is not None
                               and noise_share >= threshold["share"]))
        rule_rows.append(rule)
    rule_rows.sort(key=lambda r: (-r["alerts"], r["rule"]))

    backlog, open_by = _backlog(conn, now)
    workload = [{"assignee": name, "open": open_by.get(name, 0), "resolved": resolved_by.get(name, 0)}
                for name in sorted(set(open_by) | set(resolved_by), key=lambda n: (n == "unassigned", n))]
    return {
        "window": window, "days": days, "since": since, "generated_at": now.isoformat(),
        "volume": {"total": len(alerts), "by_severity": severities,
                   "per_day": [{"day": d, **v} for d, v in per_day.items()]},
        "backlog": backlog,
        "time_to_acknowledge": _durations(ack_times),
        "time_to_resolve": _durations(resolve_times),
        "outcomes": outcomes,
        "rules": rule_rows[:TOP_RULES], "rules_total": len(rule_rows),
        "noisy_rules": [r["rule"] for r in rule_rows if r["noisy"]],
        "noisy_threshold": threshold,
        "workload": workload,
        "renotifications": renotified,
    }
