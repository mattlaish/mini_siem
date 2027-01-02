#!/usr/bin/env python3
"""Trace one real Windows process-creation event through mini-SIEM.

The ROADMAP P14 acceptance test: a real Security 4688 event goes from the
Windows host through NXLog to the listener, is stored with its indexed
fields, is evaluated by the detection rules, raises an alert and reaches the
configured ticket destination. This tool observes that path for one event
and records hash-chained evidence; it never changes the database.

1. ``marker`` prints a unique marker and the command to run on the Windows
   host (command-line auditing must be on, so the marker lands in the 4688
   ``CommandLine``). It also prints an optional temporary detection rule that
   matches any trace marker, for the alert and ticket stages.
2. Run the command on the Windows host.
3. ``verify --marker M --evidence trace.json`` waits for the event and checks
   each stage: stored once, recognised as Security 4688 with the marker in
   ``process.command_line``, host/process/parent/time fields, which rules the
   event matches, and (with ``--expect-rule`` / ``--expect-ticket``) the alert
   and its ticket delivery.

See INGEST.md, "Tracing a real 4688 event end to end".
"""
import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.two_host_qualification import Host, check  # noqa: E402

TOOL = "ingest_trace_qualification"
SCENARIO = "ingest_trace_4688"
MARKER_PREFIX = "MSIEM-TRACE-"
MARKER_RE = re.compile(r"MSIEM-TRACE-[0-9A-F]{10}")
TRACE_RULE = {"id": "qualification_trace", "name": "Qualification trace marker", "kind": "match",
              "scope": "windows", "enabled": True, "severity": "warning",
              "predicate": {"field": "process.command_line", "op": "contains", "value": MARKER_PREFIX}}


def now():
    return datetime.now(timezone.utc)


def new_marker():
    return MARKER_PREFIX + secrets.token_hex(5).upper()


def _rows(conn, sql, params=()):
    return [dict(r) for r in conn.execute(sql, params).fetchall()]


def _stored_fields(conn, log_id):
    """The fields stored at ingest for one log (raw keys plus canonical names)."""
    import field_rows
    # Fixed fragments only: field_rows names the table or view; the id is bound.
    fields_sql = "SELECT field, value FROM " + field_rows.relation(conn) + " WHERE log_id=?"
    return {r["field"]: r["value"] for r in _rows(conn, fields_sql, (log_id,))}


def _ticket_state(conn, alert_id):
    import ticket_delivery
    row = conn.execute("SELECT value FROM app_config WHERE key=?",
                       (ticket_delivery.PREFIX + str(alert_id),)).fetchone()
    try:
        return json.loads(row["value"]) if row else {}
    except ValueError:
        return {}


def _seconds_between(start, end):
    try:
        a = datetime.fromisoformat(str(start).replace("Z", "+00:00"))
        b = datetime.fromisoformat(str(end).replace("Z", "+00:00"))
        if a.tzinfo is None:
            a = a.replace(tzinfo=timezone.utc)
        if b.tzinfo is None:
            b = b.replace(tzinfo=timezone.utc)
        return round((b - a).total_seconds(), 3)
    except (TypeError, ValueError):
        return None


def trace(conn, marker, since, expect_rule=None, expect_ticket=False):
    """Checks for one marker event; returns (checks, extra). Read-only."""
    import detection
    checks, extra = [], {"marker": marker, "since": since}
    logs = _rows(conn, "SELECT id, received_at, peer_ip, source_ip, hostname, format FROM logs "
                       "WHERE received_at >= ? AND raw LIKE ? ORDER BY id LIMIT 5",
                 (since, "%" + marker + "%"))
    checks.append(check("event with the marker was received and stored", bool(logs),
                        [r["id"] for r in logs] or "not found yet: check NXLog output, the listener port "
                        "and that command-line auditing is on"))
    checks.append(check("event stored exactly once", len(logs) == 1, [r["id"] for r in logs]))
    if not logs:
        return checks, extra
    log = logs[0]
    extra["log"] = log
    fields = _stored_fields(conn, log["id"])
    windows = (fields.get("event.id") == "4688" and fields.get("event.kind") == "process_creation"
               and (fields.get("event.channel") or "").casefold() == "security")
    checks.append(check("recognised as Security 4688 process creation", windows,
                        {k: fields.get(k) for k in ("event.id", "event.kind", "event.channel", "event.provider")}))
    checks.append(check("command line indexed with the marker",
                        marker in (fields.get("process.command_line") or ""), fields.get("process.command_line")))
    checks.append(check("host name indexed", bool(fields.get("host.name")), fields.get("host.name")))
    checks.append(check("process and parent indexed",
                        bool(fields.get("process.name")) and bool(fields.get("process.parent.name")),
                        {"process": fields.get("process.name"), "parent": fields.get("process.parent.name")}))
    checks.append(check("user indexed", bool(fields.get("user.name")), fields.get("user.name"), required=False))
    checks.append(check("event time carries a UTC offset", fields.get("event.time_status") == "offset",
                        {"event.time": fields.get("event.time"), "status": fields.get("event.time_status"),
                         "hint": "send EventTime with an offset, or add a host profile with a timezone"},
                        required=False))
    extra["ingest_delay_seconds"] = fields.get("event.ingest_delay_seconds")

    config = detection.load_config_or_fallback(conn)[0]
    result = detection.evaluate(config, fields)
    matched = [f["rule_id"] for f in result["findings"]]
    suppressed = [s["rule_id"] for s in result["suppressed"]]
    extra["rules"] = {"matched": matched, "suppressed": suppressed, "time_status": result["time_status"],
                      "host_profile": result["host_profile"]}
    if expect_rule:
        checks.append(check(f"detection rule {expect_rule} matches this event", expect_rule in matched,
                            {"matched": matched, "suppressed": suppressed,
                             "configured": [r["id"] for r in config["rules"]]}))

    candidates = _rows(conn, "SELECT id, rule_name, severity, created_at, ticket_status, ticket_ref, log_ids "
                             "FROM alerts WHERE created_at >= ? ORDER BY id DESC LIMIT 500", (since,))
    alerts = [a for a in candidates if str(log["id"]) in (a["log_ids"] or "").split(",")]
    extra["alerts"] = [{k: a[k] for k in ("id", "rule_name", "severity", "ticket_status", "ticket_ref")}
                       for a in alerts]
    if not expect_rule:
        return checks, extra
    alert = next((a for a in alerts if a["rule_name"] == expect_rule), None)
    checks.append(check(f"alert raised by {expect_rule} with this event as evidence", alert is not None,
                        alert and {"alert_id": alert["id"], "severity": alert["severity"]}))
    if alert:
        extra["alert_latency_seconds"] = _seconds_between(log["received_at"], alert["created_at"])
    if expect_ticket:
        state = _ticket_state(conn, alert["id"]) if alert else {}
        status = alert["ticket_status"] if alert else None
        hints = {"skipped": "below the ticket minimum severity", "review": "destination changed or result unknown",
                 "error": "the destination rejected it", "sending": "delivery in progress",
                 "held": "held for review (correlation or protected evidence)"}
        checks.append(check("ticket created at the configured destination", status == "created",
                            {"ticket_status": status, "ticket_ref": alert and alert["ticket_ref"],
                             "response_status": state.get("response_status"),
                             "transport": state.get("transport"), "hint": hints.get(status or "")}))
    return checks, extra


def _load(path):
    path = Path(path)
    if not path.exists():
        return {"tool": TOOL, "version": 1, "steps": []}
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("tool") != TOOL:
        raise SystemExit(f"{path} is not a {TOOL} evidence file")
    return data


def _digest(step):
    return hashlib.sha256(json.dumps(step, sort_keys=True, separators=(",", ":"), default=str).encode()).hexdigest()


def record(evidence, host, checks, extra):
    """Append one verify run to the evidence file, chained to the previous one."""
    data = _load(evidence)
    entry = {"scenario": SCENARIO, "step": "verify", "at": now().isoformat(), "host": host.identity(),
             "checks": checks,
             "status": "PASS" if all(c["ok"] for c in checks if c["required"]) else "FAIL",
             "previous_sha256": _digest(data["steps"][-1]) if data["steps"] else None, **extra}
    data["steps"].append(entry)
    tmp = Path(str(evidence) + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True, default=str) + "\n", encoding="utf-8")
    os.replace(tmp, evidence)
    return entry


def _credentials(config_path, explicit):
    """The dashboard's read credentials when the privilege boundary is on."""
    if explicit:
        return explicit
    try:
        raw = json.loads(Path(config_path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if (raw.get("postgres_privilege_boundary") or {}).get("enabled"):
        candidate = Path(config_path).resolve().parent / "db-dashboard-credentials.json"
        if candidate.exists():
            return str(candidate)
    return None


def marker_instructions(marker):
    return "\n".join([
        f"Marker: {marker}",
        "",
        "On the Windows host (Security auditing of process creation with command lines enabled:",
        "  Audit Process Creation = Success, and",
        "  'Include command line in process creation events' = Enabled), run:",
        f"  cmd.exe /c echo {marker}",
        "",
        "Optional, for the alert and ticket stages: add this temporary rule under",
        "Detection Rules (Advanced condition tree), then pass --expect-rule qualification_trace:",
        json.dumps(TRACE_RULE, indent=2),
        "",
        "Then, on the mini-SIEM host:",
        f"  ./.venv/bin/python3 tools/ingest_trace_qualification.py verify --config db-config.json \\",
        f"      --marker {marker} --evidence trace-4688.json [--expect-rule qualification_trace --expect-ticket]",
    ])


def main(argv=None, host=None, sleep=time.sleep, connect=None):
    host = host or Host()
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="command", required=True)
    sub.add_parser("marker", help="print a new marker and the steps to run")
    v = sub.add_parser("verify", help="wait for the marker event and check each stage")
    v.add_argument("--config", default="db-config.json")
    v.add_argument("--db-credentials")
    v.add_argument("--marker", required=True)
    v.add_argument("--evidence", required=True)
    v.add_argument("--since-minutes", type=int, default=30, help="how far back the event may be (default 30)")
    v.add_argument("--wait", type=int, default=120, help="seconds to wait for every stage (default 120)")
    v.add_argument("--expect-rule", help="rule id that must raise an alert for this event")
    v.add_argument("--expect-ticket", action="store_true", help="the alert's ticket must be created")
    args = ap.parse_args(argv)

    if args.command == "marker":
        print(marker_instructions(new_marker()))
        return 0
    if not MARKER_RE.fullmatch(args.marker):
        ap.error("--marker must be a value printed by the marker command (MSIEM-TRACE- and 10 hex digits)")
    if args.expect_ticket and not args.expect_rule:
        ap.error("--expect-ticket needs --expect-rule")
    if not 1 <= args.since_minutes <= 1440 or not 0 <= args.wait <= 3600:
        ap.error("--since-minutes must be 1-1440 and --wait 0-3600")

    if connect is None:
        import db
        cfg = db.load_config(args.config, credentials_path=_credentials(args.config, args.db_credentials))

        def connect():
            return db.connect(cfg)

    since = (now() - timedelta(minutes=args.since_minutes)).isoformat()
    deadline = time.monotonic() + args.wait
    while True:
        conn = connect()
        try:
            checks, extra = trace(conn, args.marker, since, args.expect_rule, args.expect_ticket)
        finally:
            conn.close()
        done = all(c["ok"] for c in checks if c["required"])
        if done or time.monotonic() >= deadline:
            break
        sleep(5)
    entry = record(args.evidence, host, checks, extra)
    for c in checks:
        mark = "PASS" if c["ok"] else ("FAIL" if c["required"] else "WARN")
        print(f"{mark}  {c['name']}" + ("" if c["ok"] else f"  [{json.dumps(c['detail'], default=str)}]"))
    if extra.get("rules"):
        print(f"      rules matching the event: {extra['rules']['matched'] or 'none'}")
    if extra.get("alert_latency_seconds") is not None:
        print(f"      received -> alert: {extra['alert_latency_seconds']} s")
    print(f"{entry['status']}: evidence appended to {args.evidence}")
    return 0 if entry["status"] == "PASS" else 2


if __name__ == "__main__":
    sys.exit(main())
