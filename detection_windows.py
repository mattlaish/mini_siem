"""Managed receipt-time windows using the existing detection transaction."""
from datetime import datetime, timezone
import hashlib
import json

from windows_events import timestamp

MAX_GROUPS = 128
MAX_EVENTS = 256
KEY_PREFIX = "detection_window_v1:"
UNKNOWN = {"-", "unknown", "null", "none", "n/a", "0", "0x0"}


def _text(value, limit=128):
    if not isinstance(value, str) or not 1 <= len(value.strip()) <= limit:
        return None
    value = value.strip().casefold()
    return value if value not in UNKNOWN and not any(ord(c) < 32 for c in value) else None


def validate(rule, valid_field, validate_predicate):
    execution = rule.get("execution")
    if execution is None:
        return
    if rule["kind"] != "match" or not isinstance(execution, dict):
        raise ValueError("Execution modes require a custom managed rule")
    mode = execution.get("mode")
    if mode not in ("threshold", "sequence", "absence"):
        raise ValueError("Select threshold, sequence or absence")
    required = {"mode", "seconds"} | ({"targets"} if mode == "absence" else
               {"group_fields", "count"} if mode == "threshold" else {"group_fields", "then"})
    if execution.keys() != required:
        raise ValueError("Execution settings do not match their selected mode")
    if rule.get("correlation") or (mode == "absence" and rule.get("rule_exclusions")):
        raise ValueError("Stateful alerts are independent; absence cannot use event exclusions")
    seconds = execution["seconds"]
    if type(seconds) is not int or not 60 <= seconds <= (604800 if mode == "absence" else 3600):
        raise ValueError("Invalid execution window")
    if mode == "absence":
        targets = execution["targets"]
        if not isinstance(targets, list) or not 1 <= len(targets) <= 32:
            raise ValueError("Configure one to 32 explicit source or host expectations")
        keys = set()
        for target in targets:
            if (not isinstance(target, dict) or not {"source"} <= target.keys() <= {"source", "host"}
                    or not _text(target["source"]) or ("host" in target and not _text(target["host"]))):
                raise ValueError("Absence expects an exact collector source and optional exact hostname")
            key = target_key(target)
            if key in keys:
                raise ValueError("Duplicate absence expectation")
            keys.add(key)
        return
    fields = execution["group_fields"]
    if (not isinstance(fields, list) or not 1 <= len(fields) <= 2
            or not all(isinstance(field, str) and field != "message" and valid_field(field) for field in fields)
            or len(set(fields)) != len(fields)):
        raise ValueError("Choose one or two distinct identity fields for grouping")
    if mode == "threshold":
        if type(execution["count"]) is not int or not 2 <= execution["count"] <= 200:
            raise ValueError("Threshold count must be 2–200")
    else:
        validate_predicate(execution["then"], valid_field)


def target_key(target):
    return json.dumps([_text(target["source"]), _text(target.get("host"))], separators=(",", ":"))


def _state(conn, config, rule):
    import detection
    key = KEY_PREFIX + rule["id"]
    version = hashlib.sha256(json.dumps([config["revision"], rule], sort_keys=True).encode()).hexdigest()
    state = detection._locked_json(conn, key, {})
    if state.get("version") != version:
        state = {"version": version, "groups": {}, "watermark": 0,
                 "since": (timestamp(config.get("updated_at")) or datetime.now(timezone.utc)).timestamp()}
    return key, state


def _write(conn, key, state):
    conn.execute("UPDATE app_config SET value=? WHERE key=?", (json.dumps(state), key))


def _threshold(events, current, seconds, count):
    left = 0
    for right, row in enumerate(events):
        while row[0] - events[left][0] > seconds:
            left += 1
        if right + 1 - left >= count and events[left][0] <= current[0] <= row[0]:
            selected = events[left:right+1]
            if current in selected:
                others = [event for event in selected if event != current][:count-1]
                return sorted([*others, current])
    return []


def _sequence(events, current, seconds):
    for row in events:
        if row[1] == current[1] or abs(row[0] - current[0]) > seconds:
            continue
        first, second = sorted((row, current))
        if 1 in first[2] and 2 in second[2]:
            return [first, second]
    return []


def observe(conn, config, rule, finding, log_id, event):
    """Persist observations before returning completed evidence to the alert path."""
    execution = rule["execution"]
    mode = execution["mode"]
    received = timestamp(event.get("received_at"))
    source = _text(event.get("_receive_source") or event.get("peer_ip"))
    if not received or not source:
        return None
    at = received.timestamp()
    fields = finding["fields"]
    if mode == "absence":
        host = _text(fields.get("host.name"))
        suitable = [target_key(target) for target in execution["targets"]
                    if _text(target["source"]) == source and ("host" not in target or _text(target["host"]) == host)]
        if not suitable:
            return None
        key, state = _state(conn, config, rule)
        if at < state["since"]:
            return None
        for target in suitable:
            previous = state["groups"].get(target, {})
            if at > previous.get("last", 0):
                state["groups"][target] = {"last": at, "log_id": log_id}
        _write(conn, key, state)
        return None
    values = [_text(fields.get(field.casefold() if field.startswith("field.") else field), 256)
              for field in execution["group_fields"]]
    if not all(values):
        return None
    key, state = _state(conn, config, rule)
    window = execution["seconds"]
    if at < state["since"] or at < state["watermark"] - window:
        return None
    state["watermark"] = max(at, state["watermark"])
    keep = state["watermark"] - window
    groups = {}
    for group, rows in state["groups"].items():
        fresh = [row for row in rows if row[0] >= keep]
        if fresh:
            groups[group] = fresh
    state["groups"] = groups
    group = json.dumps([source, *values], separators=(",", ":"))
    if group not in groups and len(groups) >= MAX_GROUPS:
        _write(conn, key, state)
        return None
    rows = groups.setdefault(group, [])
    if any(row[1] == log_id for row in rows):
        return None
    current = [at, log_id, finding.get("matched_steps") or []]
    events = sorted([*rows, current])
    completed = (_threshold(events, current, window, execution["count"]) if mode == "threshold"
                 else _sequence(events, current, window))
    consumed = {row[1] for row in completed}
    groups[group] = [row for row in events if row[1] not in consumed][-MAX_EVENTS:]
    _write(conn, key, state)
    if completed:
        return {**finding, "reason": "Managed threshold completed" if mode == "threshold" else "Managed sequence completed",
                "window_evidence_ids": [row[1] for row in completed], "window_seconds": window}
    return None


def tick_absence(conn, config, now):
    """Fire one outage per expected identity on the existing monitor tick."""
    from detection import emit
    rules = sorted((rule for rule in config["rules"] if rule["enabled"]
                    and (rule.get("execution") or {}).get("mode") == "absence"), key=lambda rule: rule["id"])
    if not rules:
        return
    # Do not mistake stuck rule workers for missing telemetry.
    oldest = conn.execute("SELECT MIN(created_at) AS oldest FROM event_work WHERE rules_done=0").fetchone()["oldest"]
    if oldest is not None and now.timestamp() - oldest > 45:
        return
    for rule in rules:
        key, state = _state(conn, config, rule)
        for target in rule["execution"]["targets"]:
            entry = state["groups"].setdefault(target_key(target), {})
            anchor = entry.get("last", state["since"])
            seconds = rule["execution"]["seconds"]
            if entry.get("alert_id") or now.timestamp() - anchor < seconds:
                continue
            finding = {"rule_id": rule["id"], "severity": rule["severity"], "reason": "Expected telemetry is silent",
                       "execution_mode": "absence", "config_revision": config["revision"],
                       "fields": {"host.name": target.get("host") or target["source"]},
                       "window_evidence_ids": [entry["log_id"]] if "log_id" in entry else [],
                       "expected_source": target["source"], "last_receipt_or_activation": datetime.fromtimestamp(anchor, timezone.utc).isoformat(),
                       "window_seconds": seconds}
            entry["alert_id"] = emit(conn, finding, entry.get("log_id"), target["source"], commit=False)
        _write(conn, key, state)
