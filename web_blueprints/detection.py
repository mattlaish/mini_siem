"""Detection management, simulation and read-only evidence surfaces."""
import csv
import io
import json
from datetime import datetime, timezone
from flask import Blueprint, Response, jsonify, render_template, request
import attack_coverage
import attack_inventory
import auth
import detection
import detection_correlation
from detection_runtime import TELEMETRY_KEY, UNPROFILED_KEY
from windows_events import resolve_host_time

bp = Blueprint("detection_api", __name__)
_svc = None


def configure(services):
    global _svc
    _svc = services


@bp.get("/detection-rules")
@bp.get("/execution-windows")
def page():
    return render_template("detection.html", mode=request.path.strip("/"), can_edit=auth.is_admin())


@bp.get("/detection-correlations")
def correlation_page():
    conn = _svc.get_conn()
    try:
        policies = list(detection_correlation.policies(conn).values())
        rules = [rule for rule in detection.load_config_or_fallback(conn)[0]["rules"]
                 if rule["kind"] == "match" and rule["enabled"]
                 and (rule.get("execution") or {}).get("mode") in (None, "threshold")]
        incidents = []
        for row in conn.execute("SELECT id,description,severity,created_at,log_ids FROM alerts "
                                "WHERE rule_name LIKE 'correlation:%' ORDER BY id DESC LIMIT 100"):
            name, mark, data = (row["description"] or "").rpartition(detection_correlation.MARKER)
            if mark:
                try:
                    incidents.append({**dict(row), "name": name, "detail": json.loads(data)})
                except ValueError:
                    continue
    finally:
        conn.close()
    return render_template("detection_correlations.html", policies=policies, rules=rules,
                           incidents=incidents, scopes=sorted(detection_correlation.SCOPES),
                           severities=sorted(detection.SEVERITIES), can_edit=auth.is_admin())


@bp.post("/api/detection/correlation-policies")
@bp.put("/api/detection/correlation-policies/<policy_id>")
def correlation_policy(policy_id=None):
    denied = _svc.require_admin()
    if denied is not None:
        return denied
    if request.content_length and request.content_length > 8192:
        return jsonify(error="Correlation policy exceeds 8 KB"), 413
    conn = _svc.get_conn()
    try:
        return jsonify(detection_correlation.save(conn, request.get_json(silent=True),
                                                 auth.current_user(), policy_id))
    except LookupError:
        return jsonify(error="Correlation policy unavailable"), 404
    except (ValueError, TypeError) as exc:
        return jsonify(error=str(exc)), 400
    finally:
        conn.close()


@bp.get("/attack-coverage")
@bp.get("/api/detection/attack-coverage.csv")
def coverage():
    try:
        pinned = attack_coverage.catalog()
    except (OSError, ValueError, TypeError, AttributeError, RecursionError):
        error = "ATT&CK catalog unavailable. Check the configured Enterprise STIX version and SHA-256."
        if request.path.endswith(".csv"):
            return jsonify(error=error), 503
        return render_template("attack_coverage.html", error=error), 503
    conn = _svc.get_conn()
    try:
        result = attack_coverage.projection(conn, pinned)
        can_analyze = auth.current_role() in ("admin", "analyst")
        analyses = (attack_inventory.read(conn, auth.current_user(), auth.is_admin(), _svc.db_config())
                    if can_analyze and not request.path.endswith(".csv") else [])
        for analysis in analyses:
            analysis["gaps"] = attack_inventory.gaps(analysis, result)
            for part in analysis.get("source_results", []):
                part["gaps"] = attack_inventory.gaps(part, result) if analysis["status"] in ("COMPLETE", "PENDING", "LIMITED") else []
    finally:
        conn.close()
    if request.path.endswith(".csv"):
        output = io.StringIO(newline="")
        writer = csv.writer(output)
        writer.writerow(("technique", "name", "status", "catalog_sha256", "rule_id", "revision",
                         "rule_sha256", "origin", "reason", "mapping_active"))
        for item in result["techniques"]:
            for mapping in item["mappings"]:
                values = (item["technique"], item["name"], item["status"], result["catalog_sha256"],
                          *(mapping[key] for key in ("rule_id", "revision", "rule_sha256", "origin", "reason", "active")))
                writer.writerow(map(attack_coverage.csv_cell, values))
        return Response(output.getvalue(), mimetype="text/csv",
                        headers={"Content-Disposition": "attachment; filename=attack-coverage.csv",
                                 "Cache-Control": "no-store"})
    mapped = [item for item in result["techniques"] if item["status"] == "MAPPED_UNVERIFIED"]
    view = request.args.get("view", "mapped")
    visible = (result["techniques"] if view == "all" else
               [item for item in result["techniques"] if item["status"] != "MAPPED_UNVERIFIED"]
               if view == "gaps" else [item for item in result["techniques"] if item["mappings"]])
    rule_ids = {link["rule_id"] for item in mapped for link in item["mappings"] if link["active"]}
    return render_template("attack_coverage.html", coverage=result, visible=visible,
                           mapped=len(mapped), mapped_rules=len(rule_ids), can_edit=auth.is_admin(),
                           can_analyze=can_analyze, analyses=analyses)


@bp.post("/api/detection/attack-coverage/analyses")
@bp.post("/api/detection/attack-coverage/analyses/<job_id>/resume")
def coverage_analysis(job_id=None):
    denied = _svc.require_analyst()
    if denied is not None:
        return denied
    if request.content_length and request.content_length > 4096:
        return jsonify(error="Analysis request exceeds 4 KB"), 413
    try:
        pinned = attack_coverage.catalog()
    except (OSError, ValueError, TypeError, AttributeError, RecursionError):
        return jsonify(error="ATT&CK catalog unavailable"), 503
    conn = _svc.get_conn()
    try:
        cfg, actor = _svc.db_config(), auth.current_user()
        result = (attack_inventory.resume(conn, job_id, pinned, actor, auth.is_admin(), cfg) if job_id else
                  attack_inventory.start(conn, request.get_json(silent=True), pinned, actor, cfg))
        return jsonify(result)
    except LookupError:
        return jsonify(error="Analysis unavailable"), 404
    except detection.ConfigConflict as exc:
        return jsonify(error=str(exc)), 409
    except ValueError as exc:
        return jsonify(error=str(exc)), 400
    finally:
        conn.close()


@bp.post("/api/detection/attack-coverage/mappings")
def coverage_mapping():
    denied = _svc.require_admin()
    if denied is not None:
        return denied
    if request.content_length and request.content_length > 4096:
        return jsonify(error="Mapping exceeds 4 KB"), 413
    try:
        pinned = attack_coverage.catalog()
    except (OSError, ValueError, TypeError, AttributeError, RecursionError):
        return jsonify(error="ATT&CK catalog unavailable"), 503
    conn = _svc.get_conn()
    try:
        return jsonify(attack_coverage.save_mapping(conn, pinned, request.get_json(silent=True),
                                                   auth.current_user(), request.remote_addr or ""))
    except detection.ConfigConflict as exc:
        return jsonify(error=str(exc)), 409
    except ValueError as exc:
        return jsonify(error=str(exc)), 400
    finally:
        conn.close()


@bp.get("/security-alerts")
def alert_queue():
    """Unified alert queue: every alert, not only detection-engine ones."""
    return render_template("alerts.html", can_triage=auth.current_role() in ("admin", "analyst"))


@bp.get("/api/detection/config")
def config_get():
    conn = _svc.get_conn()
    try:
        config, warning = detection.load_config_or_fallback(conn)
        if warning:
            # Shown by the UI; stripped again by validation when saved.
            config["load_warning"] = warning
        return jsonify(config)
    finally:
        conn.close()


@bp.put("/api/detection/config")
def config_put():
    denied = _svc.require_admin()
    if denied is not None:
        return denied
    if request.content_length and request.content_length > 256000:
        return jsonify(error="Configuration exceeds 256 KB"), 413
    conn = _svc.get_conn()
    try:
        result = detection.save_config(conn, request.get_json(silent=True), auth.current_user(), request.remote_addr or "")
        return jsonify(result)
    except detection.ConfigConflict as exc:
        return jsonify(error=str(exc)), 409
    except (ValueError, TypeError, KeyError) as exc:
        return jsonify(error=str(exc)), 400
    finally:
        conn.close()


@bp.post("/api/detection/simulate")
def simulate():
    """Run one synthetic event through the same parse -> normalize -> extract
    -> evaluate path as live ingest. Writes nothing.

    Body: {"event": {...JSON log object...}} or {"raw": "<syslog line>"},
    plus an optional draft "config".
    """
    if request.content_length and request.content_length > 256000:
        return jsonify(error="Simulation exceeds 256 KB"), 413
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify(error="Supply a JSON event object or a raw log line under 64 KB"), 400
    if isinstance(body.get("raw"), str) and body["raw"].strip() and len(body["raw"]) <= 65536:
        line = body["raw"].strip()
    elif isinstance(body.get("event"), dict) and len(json.dumps(body["event"])) <= 65536:
        line = json.dumps(body["event"])
    else:
        return jsonify(error="Supply a JSON event object or a raw log line under 64 KB"), 400
    conn = _svc.get_conn()
    try:
        if "config" in body:
            config = detection.validate_config(body["config"])
        else:
            config = detection.load_config_or_fallback(conn)[0]
        import normalize
        from listener import parse_syslog
        event = parse_syslog(line, "simulation")
        event["received_at"] = datetime.now(timezone.utc).isoformat()
        windows = resolve_host_time(event, config)
        extracted = normalize.extract_fields(event.get("message"), normalize.load_patterns_from_conn(conn),
                                             json_obj=event.get("_json"))
        fields = {**detection.generic_fields(event, extracted), **(windows or {})}
        result = detection.evaluate(config, fields)
        note = ("Windows process/script event: all rules apply." if windows else
                "Not a Security 4688, Sysmon 1 or PowerShell 4104 event: only all-events field-match rules apply. "
                "A single sample shows matching conditions only. It cannot complete a threshold, sequence, or absence window.")
        return jsonify(normalized=fields, windows_event=bool(windows), note=note, **result)
    except (ValueError, TypeError, KeyError) as exc:
        return jsonify(error=str(exc)), 400
    finally:
        conn.close()


@bp.get("/api/detection/telemetry")
def telemetry():
    conn = _svc.get_conn()
    try:
        row = conn.execute("SELECT value FROM app_config WHERE key=?", (TELEMETRY_KEY,)).fetchone()
        states = json.loads(row["value"]) if row else {}
        now = datetime.now(timezone.utc)
        for entry in states.values():
            checked = detection.timestamp(entry.get("checked_at"))
            if not checked or (now - checked).total_seconds() > 60:
                entry["status"] = "unknown: monitor heartbeat stale"
        return jsonify(states)
    finally:
        conn.close()


_NEAR_MISS_MAX_EVENTS = 20000


@bp.get("/api/detection/near-misses")
def near_misses():
    """"Why didn't this fire?" for repeated-activity (threshold) rules.

    Replays the live rule logic over recently stored events with the saved
    thresholds; read-only. Reports, per rule, each source's peak count inside
    the rule window against its threshold, including disabled rules.
    """
    from datetime import timedelta
    import rules as rules_mod
    try:
        minutes = max(5, min(1440, int(request.args.get("minutes", 60))))
    except ValueError:
        return jsonify(error="minutes must be a number from 5 to 1440"), 400
    since = (datetime.now(timezone.utc) - timedelta(minutes=minutes)).isoformat()
    conn = _svc.get_conn()
    try:
        config = detection.load_config_or_fallback(conn)[0]
        # Newest events win when the window holds more than we replay.
        rows = [dict(r) for r in conn.execute(
            "SELECT id, received_at, source_ip, message FROM logs WHERE received_at >= ? ORDER BY id DESC LIMIT ?",
            (since, _NEAR_MISS_MAX_EVENTS + 1)).fetchall()]
    finally:
        conn.close()
    truncated = len(rows) > _NEAR_MISS_MAX_EVENTS
    rows = rows[:_NEAR_MISS_MAX_EVENTS]
    rows.sort(key=lambda r: (r["received_at"] or "", r["id"]))
    return jsonify(window_minutes=minutes, scanned=len(rows), truncated=truncated,
                   oldest_scanned=rows[0]["received_at"] if rows else None,
                   rules=rules_mod.replay_threshold_rules(rows, config["rules"]))


_FIELD_SAMPLE_ROWS = 50000
_FIELD_LIST_MAX = 100


@bp.get("/api/detection/fields")
def extracted_fields():
    """Extracted field names seen in recent logs, most common first, for the
    rule editor's field picker (usable in rules as field.<name>)."""
    import field_rows
    conn = _svc.get_conn()
    try:
        if field_rows.relation(conn) != "log_fields":
            # Rows exist only for allow-listed fields; read names from the
            # JSONB copy of the newest events instead.
            rows = [{"field": f["name"], "n": f["count"]} for f in field_rows.usage(conn)["fields"]]
        else:
            top = conn.execute("SELECT MAX(id) AS m FROM log_fields").fetchone()["m"] or 0
            rows = conn.execute(
                "SELECT field, COUNT(*) AS n FROM log_fields WHERE id > ? "
                "GROUP BY field ORDER BY n DESC, field LIMIT ?",
                (top - _FIELD_SAMPLE_ROWS, _FIELD_LIST_MAX * 2)).fetchall()
    finally:
        conn.close()
    fields = [{"name": "field." + r["field"], "count": r["n"]} for r in rows
              if detection.EXTRACTED_FIELD.match("field." + str(r["field"]))]
    return jsonify({"fields": fields[:_FIELD_LIST_MAX]})


@bp.get("/api/detection/unprofiled-hosts")
def unprofiled_hosts():
    """Windows hosts recently sending process/script events with no host
    profile (by exact name or short-name/FQDN). Profiles still matching one
    of them are dropped here so the list reflects the current configuration."""
    conn = _svc.get_conn()
    try:
        row = conn.execute("SELECT value FROM app_config WHERE key=?", (UNPROFILED_KEY,)).fetchone()
        try:
            seen = json.loads(row["value"]) if row else {}
        except ValueError:
            seen = {}
        config = detection.load_config_or_fallback(conn)[0]
        from windows_events import find_host_profile
        rows = [{"hostname": h, **v} for h, v in (seen if isinstance(seen, dict) else {}).items()
                if isinstance(v, dict) and not find_host_profile(config["hosts"], h)]
        return jsonify(sorted(rows, key=lambda r: r.get("last_seen", ""), reverse=True))
    finally:
        conn.close()


@bp.get("/api/detection/alerts")
def alerts():
    conn = _svc.get_conn()
    try:
        # Bounded recent view. Full historical evidence remains in log search.
        rows = conn.execute("SELECT * FROM alerts ORDER BY id DESC LIMIT 1000").fetchall()
        return jsonify([detection.describe_alert(dict(r)) for r in rows if
                        detection.EVIDENCE_MARKER in (r["description"] or "") or r["rule_name"] == "telemetry_silence"])
    finally:
        conn.close()


@bp.get("/api/detection/alerts/<int:alert_id>/evidence")
def evidence(alert_id):
    conn = _svc.get_conn()
    try:
        row = conn.execute("SELECT * FROM alerts WHERE id=?", (alert_id,)).fetchone()
        if not row:
            return jsonify(error="Alert not found"), 404
        alert = detection.describe_alert(dict(row))
        ids = [int(i) for i in (row["log_ids"] or "").split(",") if i.isdigit()][:500]
        raw = []
        if ids:
            from sql_helpers import placeholders
            raw = [dict(r) for r in conn.execute("SELECT id,received_at,device_timestamp,hostname,raw FROM logs WHERE id IN (" + placeholders(len(ids)) + ") ORDER BY id", ids).fetchall()]
        return jsonify(alert=alert, events=raw, note="Archived evidence is available through archive-aware log search; this preview shows available hot rows.")
    finally:
        conn.close()


# --- Feature B: One-click Rule Exclusion from Alert + bounded Impact Preview ---
_SUGGEST_FIELDS = (
    "host.name",
    "source.ip",
    "user.name",
    "process.name",
    "process.path",
    "process.parent.name",
    "app.name",
    "event.id",
)
_EXCLUSION_PREVIEW_MAX_ROWS = 200


def _valid_exclusion_field(name):
    return isinstance(name, str) and (
        name in detection.CONDITION_FIELDS
        or name in detection.GENERIC_FIELDS
        or bool(detection.EXTRACTED_FIELD.fullmatch(name))
    )


# One fixed column list for both the draft and the preview: the event columns
# detection.generic_fields reads, plus raw for the re-parse fallback.
_HOT_LOG_COLUMNS = ("id, received_at, source_ip, hostname, destination, app_name, proc_id, msg_id, "
                    "facility, severity, format, message, raw")


def _stored_fields_by_log(conn, log_ids):
    """Fields extracted and stored at ingest, as {log_id: {field: value}}.

    ``field_rows.relation`` names the source for this backend: ``log_fields``
    on SQLite, and on PostgreSQL either ``log_fields`` or the view over the
    complete JSONB copy when the field-row allow-list means rows may be missing.
    """
    import field_rows
    from sql_helpers import placeholders
    ids = sorted({int(i) for i in log_ids})
    if not ids:
        return {}
    # Fixed fragments only: the relation name comes from field_rows, ids are bound.
    fields_sql = ("SELECT log_id, field, value FROM " + field_rows.relation(conn)
                  + " WHERE log_id IN (" + placeholders(len(ids)) + ")")
    out = {}
    for row in conn.execute(fields_sql, ids).fetchall():
        out.setdefault(int(row["log_id"]), {})[row["field"]] = row["value"]
    return out


def _hot_event_fields(conn, log_row, *, det_config=None, patterns=None, stored_fields=None):
    """Normalize one hot `logs` row into detection predicate fields.

    Uses the fields stored at ingest (``stored_fields``, from
    ``_stored_fields_by_log``) when there are any, so JSON and poller sources
    are judged on the same fields detection saw; re-parses `raw` only when none
    are stored. Accepts preloaded `det_config` and `patterns` so preview loops
    do not re-query per row.
    """
    import normalize
    from listener import parse_syslog
    if det_config is None:
        det_config = detection.load_config_or_fallback(conn)[0]
    if patterns is None:
        patterns = normalize.load_patterns_from_conn(conn)
    if not stored_fields:
        stored_fields = None

    if stored_fields is not None:
        event = {
            "received_at": log_row.get("received_at") or datetime.now(timezone.utc).isoformat(),
            "source_ip": log_row.get("source_ip") or "",
            "hostname": log_row.get("hostname") or "",
            "destination": log_row.get("destination") or "",
            "app_name": log_row.get("app_name") or "",
            "proc_id": log_row.get("proc_id") or "",
            "msg_id": log_row.get("msg_id") or "",
            "facility": log_row.get("facility") or "",
            "severity": log_row.get("severity") or "",
            "format": log_row.get("format") or "",
            "message": log_row.get("message") or "",
            "raw": log_row.get("raw") or "",
        }
        extracted = stored_fields
    else:
        raw_line = (log_row.get("raw") or log_row.get("message") or "").strip()
        if not raw_line:
            return {}
        event = parse_syslog(raw_line, log_row.get("source_ip") or "preview")
        event["received_at"] = log_row.get("received_at") or datetime.now(timezone.utc).isoformat()
        extracted = normalize.extract_fields(
            event.get("message"),
            patterns,
            json_obj=event.get("_json"),
        )
    windows = resolve_host_time(event, det_config)
    return {**detection.generic_fields(event, extracted), **(windows or {})}


def _suggest_exclusion_conditions(fields):
    out = []
    for key in _SUGGEST_FIELDS:
        val = fields.get(key)
        if val is None or val == "":
            continue
        if not _valid_exclusion_field(key):
            continue
        if isinstance(val, (str, int, float, bool)):
            out.append({"field": key, "op": "eq", "value": str(val)[:256]})
    return out


def _find_alert_and_rule(conn, alert_id):
    row = conn.execute("SELECT * FROM alerts WHERE id=?", (alert_id,)).fetchone()
    if not row:
        return None, None, None
    config = detection.load_config_or_fallback(conn)[0]
    rule_id = row["rule_name"]
    rule = next((r for r in config.get("rules", []) if r.get("id") == rule_id), None)
    return dict(row), config, rule


@bp.get("/api/detection/alerts/<int:alert_id>/exclusion-draft")
def exclusion_draft(alert_id):
    denied = _svc.require_admin()
    if denied is not None:
        return denied
    from datetime import timedelta
    conn = _svc.get_conn()
    try:
        alert_row, config, rule = _find_alert_and_rule(conn, alert_id)
        if not alert_row:
            return jsonify(error="Alert not found"), 404
        if not rule or rule.get("kind") != "match":
            return jsonify(eligible=False, reason="Only custom match rules support rule exclusions."), 200
        ids = [int(i) for i in (alert_row.get("log_ids") or "").split(",") if i.isdigit()][:5]
        fields = {}
        if ids:
            from sql_helpers import placeholders
            # Fixed fragments only: a constant column list and bound ids.
            draft_sql = ("SELECT " + _HOT_LOG_COLUMNS + " FROM logs WHERE id IN ("
                         + placeholders(len(ids)) + ") ORDER BY id DESC LIMIT 1")
            raw_rows = [dict(r) for r in conn.execute(draft_sql, ids).fetchall()]
            if raw_rows:
                stored = _stored_fields_by_log(conn, [raw_rows[0]["id"]])
                fields = _hot_event_fields(conn, raw_rows[0], stored_fields=stored.get(int(raw_rows[0]["id"])))
        if not fields and alert_row.get("source_ip"):
            fields = {"source.ip": alert_row["source_ip"]}
        suggested = _suggest_exclusion_conditions(fields)
        default_expiry = (datetime.now(timezone.utc) + timedelta(days=30)).replace(microsecond=0).isoformat()
        return jsonify(
            eligible=True,
            alert_id=alert_id,
            rule_id=rule["id"],
            rule_name=rule.get("name") or rule["id"],
            config_revision=config.get("revision"),
            default_id=f"excl_a{alert_id}_{int(datetime.now(timezone.utc).timestamp())}",
            default_expires_at=default_expiry,
            existing_count=len(rule.get("rule_exclusions") or []),
            suggested_conditions=suggested,
        )
    finally:
        conn.close()


@bp.post("/api/detection/alerts/<int:alert_id>/exclusion/preview")
def exclusion_preview(alert_id):
    denied = _svc.require_admin()
    if denied is not None:
        return denied
    import detection_predicate
    from datetime import timedelta
    body = request.get_json(silent=True)
    if not isinstance(body, dict) or "predicate" not in body:
        return jsonify(error="Provide a predicate JSON object to preview"), 400
    try:
        detection_predicate.validate(body["predicate"], _valid_exclusion_field)
    except ValueError as exc:
        return jsonify(error=str(exc)), 400
    try:
        hours = max(1, min(24, int(body.get("hours", 6))))
    except (TypeError, ValueError):
        return jsonify(error="hours must be between 1 and 24"), 400
    since = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()
    conn = _svc.get_conn()
    try:
        alert_row, _config, rule = _find_alert_and_rule(conn, alert_id)
        if not alert_row:
            return jsonify(error="Alert not found"), 404
        if not rule or rule.get("kind") != "match":
            return jsonify(error="Only custom match rules support rule exclusions"), 400
        # Load detection config and field patterns once per request.
        import normalize
        det_config = _config if isinstance(_config, dict) else detection.load_config_or_fallback(conn)[0]
        patterns = normalize.load_patterns_from_conn(conn)
        # Bounded check: alert evidence + at most 200 recent hot log rows in [since, now]
        ev_ids = [int(i) for i in (alert_row.get("log_ids") or "").split(",") if i.isdigit()][:50]
        evidence_matched = 0
        evidence_checked = 0
        if ev_ids:
            from sql_helpers import placeholders
            # Fixed fragments only: a constant column list and bound ids.
            evidence_sql = ("SELECT " + _HOT_LOG_COLUMNS + " FROM logs WHERE id IN ("
                            + placeholders(len(ev_ids)) + ") ORDER BY id DESC LIMIT 50")
            ev_rows = [dict(r) for r in conn.execute(evidence_sql, ev_ids).fetchall()]
            ev_stored = _stored_fields_by_log(conn, [r["id"] for r in ev_rows])
            for r in ev_rows:
                evidence_checked += 1
                f = _hot_event_fields(conn, r, det_config=det_config, patterns=patterns,
                                      stored_fields=ev_stored.get(int(r["id"])))
                if detection_predicate.evaluate(body["predicate"], f) is True:
                    evidence_matched += 1
        recent_sql = "SELECT " + _HOT_LOG_COLUMNS + " FROM logs WHERE received_at >= ? ORDER BY id DESC LIMIT ?"
        recent_rows = [dict(r) for r in conn.execute(recent_sql, (since, _EXCLUSION_PREVIEW_MAX_ROWS)).fetchall()]
        recent_stored = _stored_fields_by_log(conn, [r["id"] for r in recent_rows])
        recent_matched = 0
        samples = []
        for r in recent_rows:
            f = _hot_event_fields(conn, r, det_config=det_config, patterns=patterns,
                                  stored_fields=recent_stored.get(int(r["id"])))
            if detection_predicate.evaluate(body["predicate"], f) is True:
                recent_matched += 1
                if len(samples) < 5:
                    samples.append({
                        "id": r["id"],
                        "received_at": r["received_at"],
                        "host": f.get("host.name") or r.get("hostname") or r.get("source_ip") or "",
                        "summary": str(f.get("message") or r.get("message") or "")[:160],
                    })
        return jsonify(
            hours=hours,
            evidence_checked=evidence_checked,
            evidence_matched=evidence_matched,
            recent_scanned=len(recent_rows),
            recent_matched=recent_matched,
            capped=len(recent_rows) >= _EXCLUSION_PREVIEW_MAX_ROWS,
            samples=samples,
        )
    finally:
        conn.close()


@bp.post("/api/detection/alerts/<int:alert_id>/exclusion")
def exclusion_create(alert_id):
    denied = _svc.require_admin()
    if denied is not None:
        return denied
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify(error="Invalid JSON payload"), 400
    conn = _svc.get_conn()
    try:
        alert_row, config, rule = _find_alert_and_rule(conn, alert_id)
        if not alert_row:
            return jsonify(error="Alert not found"), 404
        if not rule or rule.get("kind") != "match":
            return jsonify(error="Only custom match rules support rule exclusions"), 400
        expected_rev = body.get("config_revision")
        if expected_rev is not None and expected_rev != config.get("revision"):
            return jsonify(error="Detection configuration changed since you opened this alert. Reload and try again."), 409
        item = {
            "id": str(body.get("id") or f"excl_a{alert_id}_{int(datetime.now(timezone.utc).timestamp())}").strip(),
            "enabled": bool(body.get("enabled", True)),
            "reason": str(body.get("reason") or "").strip(),
            "expires_at": str(body.get("expires_at") or "").strip(),
            "predicate": body.get("predicate"),
        }
        ticket = str(body.get("ticket") or "").strip()
        if ticket:
            item["ticket"] = ticket
        detection._validate_rule_exclusion(item)
        exclusions = list(rule.get("rule_exclusions") or [])
        if len(exclusions) >= 10:
            return jsonify(error="This rule already has the maximum of 10 exclusions."), 400
        if any(e.get("id") == item["id"] for e in exclusions):
            return jsonify(error=f"Exclusion ID {item['id']} already exists on this rule."), 409
        exclusions.append(item)
        rule["rule_exclusions"] = exclusions
        saved = detection.save_config(conn, config, auth.current_user(), request.remote_addr or "")
        return jsonify(ok=True, rule_id=rule["id"], exclusion=item, config_revision=saved.get("revision")), 201
    except detection.ConfigConflict as exc:
        return jsonify(error=str(exc)), 409
    except (ValueError, TypeError, KeyError) as exc:
        return jsonify(error=str(exc)), 400
    finally:
        conn.close()


# --- Telemetry Health Diagnostics (EH-SIEM /telemetry-diagnostics/) ---
def _build_telemetry_diagnostics(conn, source_filter="", hours=24):
    """Build a bounded, read-only Telemetry Health summary from existing tables."""
    now = datetime.now(timezone.utc)
    try:
        tel_row = conn.execute("SELECT value FROM app_config WHERE key=?", (TELEMETRY_KEY,)).fetchone()
        tel_states = json.loads(tel_row["value"]) if tel_row and tel_row["value"] else {}
        if not isinstance(tel_states, dict):
            tel_states = {}
    except (ValueError, TypeError):
        tel_states = {}

    try:
        unp_row = conn.execute("SELECT value FROM app_config WHERE key=?", (UNPROFILED_KEY,)).fetchone()
        unp_seen = json.loads(unp_row["value"]) if unp_row and unp_row["value"] else {}
        if not isinstance(unp_seen, dict):
            unp_seen = {}
    except (ValueError, TypeError):
        unp_seen = {}

    config = detection.load_config_or_fallback(conn)[0]
    from windows_events import find_host_profile
    unprofiled = [
        {"hostname": h, **(v if isinstance(v, dict) else {})}
        for h, v in unp_seen.items()
        if not find_host_profile(config.get("hosts") or [], h)
    ]

    profiles = []
    try:
        for row in conn.execute(
            "SELECT id, name, match_type, match_value, map_host, map_message, map_app, "
            "map_msgid, map_severity, map_timestamp, priority, enabled "
            "FROM source_profiles ORDER BY priority ASC, id ASC LIMIT 200"
        ).fetchall():
            d = dict(row)
            mapped = [k for k in ("map_host", "map_message", "map_app", "map_msgid", "map_severity", "map_timestamp") if (d.get(k) or "").strip()]
            d["mapped_fields"] = mapped
            d["enabled"] = bool(d.get("enabled"))
            profiles.append(d)
    except Exception:
        profiles = []

    needs_attention = []
    stale_hosts = []
    for key, entry in tel_states.items():
        if not isinstance(entry, dict):
            continue
        checked = detection.timestamp(entry.get("checked_at"))
        status = str(entry.get("status") or "unknown")
        if not checked or (now - checked).total_seconds() > 60:
            status = "unknown: monitor heartbeat stale"
        if status.lower() not in ("ok", "healthy", "active"):
            stale_hosts.append({
                "key": key,
                "label": " · ".join(key.split("|")),
                "status": status,
                "last_received_at": entry.get("last_received_at"),
                "checked_at": entry.get("checked_at"),
            })
    if stale_hosts:
        needs_attention.append({
            "stage": "Transport / Silence",
            "severity": "warning",
            "count": len(stale_hosts),
            "title": "Hosts with silent or stale expected telemetry",
            "evidence": ", ".join(h["label"] for h in stale_hosts[:5]) + ("…" if len(stale_hosts) > 5 else ""),
            "action": "Check collector service (NXLog/rsyslog), firewall/network path, and Approved Hours host heartbeat settings.",
        })
    if unprofiled:
        needs_attention.append({
            "stage": "Configuration",
            "severity": "notice",
            "count": len(unprofiled),
            "title": "Windows hosts sending events without a host profile",
            "evidence": ", ".join(h["hostname"] for h in unprofiled[:5]) + ("…" if len(unprofiled) > 5 else ""),
            "action": "Add a host profile in Approved Hours (/execution-windows) so timezone, roles, schedules, and exceptions apply.",
        })
    unmapped_profiles = [p for p in profiles if p["enabled"] and not p["mapped_fields"]]
    if unmapped_profiles:
        needs_attention.append({
            "stage": "Parser",
            "severity": "notice",
            "count": len(unmapped_profiles),
            "title": "Enabled source profiles without explicit field mappings",
            "evidence": ", ".join(p["name"] for p in unmapped_profiles[:5]) + ("…" if len(unmapped_profiles) > 5 else ""),
            "action": "Review Log sources (/sources) if custom fields (host, message, severity, timestamp) are not normalizing as expected.",
        })

    selected = None
    if source_filter:
        selected = next((p for p in profiles if str(p["id"]) == str(source_filter) or p["name"] == source_filter), None)

    return {
        "generated_at": now.isoformat(),
        "hours": hours,
        "summary": {
            "telemetry_checks": len(tel_states),
            "stale_or_silent": len(stale_hosts),
            "unprofiled_hosts": len(unprofiled),
            "source_profiles": len(profiles),
            "enabled_profiles": sum(1 for p in profiles if p["enabled"]),
            "needs_attention": len(needs_attention),
        },
        "needs_attention": needs_attention,
        "stale_hosts": stale_hosts,
        "unprofiled_hosts": unprofiled,
        "profiles": profiles,
        "selected_source": selected,
    }


@bp.get("/telemetry-diagnostics")
def telemetry_diagnostics_page():
    try:
        hours = max(1, min(168, int(request.args.get("hours", "24"))))
    except ValueError:
        hours = 24
    source_filter = (request.args.get("source") or "").strip()
    conn = _svc.get_conn()
    try:
        data = _build_telemetry_diagnostics(conn, source_filter=source_filter, hours=hours)
    finally:
        conn.close()
    return render_template("telemetry_diagnostics.html", diag=data, hours=hours, source_filter=source_filter)


@bp.get("/api/detection/telemetry-diagnostics")
def telemetry_diagnostics_api():
    try:
        hours = max(1, min(168, int(request.args.get("hours", "24"))))
    except ValueError:
        hours = 24
    source_filter = (request.args.get("source") or "").strip()
    conn = _svc.get_conn()
    try:
        return jsonify(_build_telemetry_diagnostics(conn, source_filter=source_filter, hours=hours))
    finally:
        conn.close()


# ── Detection Queue Issues & Worker Capacity ────────────────────────────────

def _current_db_config():
    """The live database configuration: services expose it as a function."""
    raw = getattr(_svc, "db_config", None)
    cfg = raw() if callable(raw) else raw
    return cfg if isinstance(cfg, dict) else {}


def _build_detection_queue_issues(conn):
    """Return bounded queue / worker health & retry diagnostics."""
    import json
    issues = []
    snapshot = {}
    try:
        import collection_status
        snapshot = collection_status.local_snapshot(_current_db_config(), include_sources=False) or {}
    except Exception as exc:
        issues.append({"severity": "info", "title": "Live listener snapshot unavailable", "detail": str(exc)})

    app_cfg = {}
    try:
        rows = conn.execute(
            "SELECT key, value FROM app_config WHERE key IN (?, ?, ?, ?)",
            ("listener_status", "detection_queue_state", "detection_last_error", "ingest_health"),
        ).fetchall()
        for r in rows:
            app_cfg[r["key"]] = r["value"]
    except Exception:
        pass

    listener = {}
    if app_cfg.get("listener_status"):
        try:
            obj = json.loads(app_cfg["listener_status"])
            if isinstance(obj, dict):
                listener = obj
        except ValueError:
            listener = {}

    merged = dict(listener)
    if isinstance(snapshot, dict):
        merged.update({k: v for k, v in snapshot.items() if v is not None})

    event_work = merged.get("event_work") if isinstance(merged.get("event_work"), dict) else {}
    journal = merged.get("journal") if isinstance(merged.get("journal"), dict) else {}
    det_workers = merged.get("detection_workers")
    det_alive = merged.get("detection_workers_alive")
    retrying = event_work.get("retrying") or 0
    pending = event_work.get("pending") or event_work.get("queued") or 0
    blocked_sources = journal.get("blocked_sources") or 0
    worker_errors = merged.get("worker_errors") or 0
    dropped = merged.get("dropped_events") or 0
    failed = merged.get("failed_events") or 0

    if isinstance(det_workers, int) and isinstance(det_alive, int) and det_alive < det_workers:
        issues.append({
            "severity": "critical",
            "title": "Detection worker(s) down",
            "detail": f"{det_alive} of {det_workers} detection workers alive.",
        })
    if retrying:
        issues.append({
            "severity": "warning",
            "title": "Retrying detection event batches",
            "detail": f"{retrying} item(s) currently in retry state.",
        })
    if blocked_sources:
        issues.append({
            "severity": "warning",
            "title": "Blocked journal source(s)",
            "detail": f"{blocked_sources} source(s) blocked in ingest journal.",
        })
    if worker_errors or failed:
        issues.append({
            "severity": "warning",
            "title": "Worker/processing errors recorded",
            "detail": f"worker_errors={worker_errors}, failed_events={failed}.",
        })
    if dropped:
        issues.append({
            "severity": "warning",
            "title": "Dropped ingest events detected",
            "detail": f"{dropped} event(s) dropped due to queue pressure.",
        })
    if app_cfg.get("detection_last_error"):
        issues.append({
            "severity": "warning",
            "title": "Last detection error",
            "detail": str(app_cfg["detection_last_error"])[:240],
        })

    # Recent AI triage queue counts from alerts.ai_status (matching web_blueprints/ai.py)
    ai_queue = {"pending": 0, "failed": 0, "processing": 0}
    try:
        def _ai_cnt(clause):
            row = conn.execute("SELECT COUNT(*) AS c FROM alerts WHERE " + clause).fetchone()
            return int((row["c"] if hasattr(row, "keys") else row[0]) or 0)
        ai_queue["pending"] = _ai_cnt("ai_status IS NULL OR ai_status = 'pending'")
        ai_queue["failed"] = _ai_cnt("ai_status = 'error'")
    except Exception:
        pass
    if ai_queue["failed"] > 0:
        issues.append({
            "severity": "info",
            "title": "Failed AI triage queue items",
            "detail": f"{ai_queue['failed']} alert(s) failed AI triage (review on /ai).",
        })

    state = "degraded" if any(i["severity"] in ("critical", "warning") for i in issues) else "healthy"
    return {
        "state": state,
        "issue_count": len(issues),
        "issues": issues,
        "detection_workers": det_workers,
        "detection_workers_alive": det_alive,
        "queue_depth": merged.get("queue_depth", 0),
        "queue_capacity": merged.get("queue_capacity"),
        "pending_work": pending,
        "retrying_work": retrying,
        "blocked_sources": blocked_sources,
        "dropped_events": dropped,
        "failed_events": failed,
        "worker_errors": worker_errors,
        "ai_queue": ai_queue,
    }


@bp.get("/detection-queue")
def detection_queue_page():
    conn = _svc.get_conn()
    try:
        data = _build_detection_queue_issues(conn)
    finally:
        conn.close()
    return render_template("detection_queue.html", q=data)


@bp.get("/api/detection/queue-issues")
def detection_queue_issues_api():
    conn = _svc.get_conn()
    try:
        return jsonify(_build_detection_queue_issues(conn))
    finally:
        conn.close()


def _build_worker_capacity():
    """Return host capacity scan, recommended worker sizing, and configured settings."""
    import capacity
    scan = {}
    rec = {}
    configured = {}
    error = None
    try:
        db_cfg = _current_db_config()
    except Exception as exc:
        db_cfg = {}
        error = str(exc)
    if error is None:
        try:
            scan = capacity.scan(db_config=db_cfg) or {}
            rec = capacity.recommend(scan) or {}
        except Exception as exc:
            error = str(exc)

    if error is None:
        try:
            raw_ing = capacity.ingest_settings(db_cfg, scan_result=scan or None) if hasattr(capacity, "ingest_settings") else {}
            configured = {
                k: raw_ing[k]
                for k in ("processes", "threads", "queue_size", "udp_buffer_kb", "mode")
                if k in raw_ing
            }
        except Exception as exc:
            configured = {}
            error = error or str(exc)

    cfg_proc = configured.get("processes")
    rec_proc = rec.get("processes")
    if error:
        status = "unknown"
        advice = f"Capacity scan failed: {error}"
    else:
        status = "ok"
        advice = "Current worker configuration is within host headroom."
        if isinstance(cfg_proc, int) and isinstance(rec_proc, int):
            if cfg_proc > rec_proc:
                status = "watch"
                advice = f"Configured ingest processes ({cfg_proc}) exceed recommended ({rec_proc}); watch RAM/CPU headroom."
            elif cfg_proc < rec_proc and rec_proc > 1:
                status = "scale_up"
                advice = f"Host has headroom to scale ingest processes from {cfg_proc} up to {rec_proc} (edit in /setup and restart mini-siem-listener)."

    return {
        "status": status,
        "advice": advice,
        "error": error,
        "scan": scan,
        "recommended": rec,
        "configured": configured,
    }


@bp.get("/worker-capacity")
def worker_capacity_page():
    return render_template("worker_capacity.html", cap=_build_worker_capacity())


@bp.get("/api/detection/worker-capacity")
def worker_capacity_api():
    return jsonify(_build_worker_capacity())
