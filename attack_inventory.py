"""Explicit, bounded ATT&CK evidence inventory over the hot log and field tables."""
from datetime import datetime, timedelta, timezone
import hashlib
import json
import time
import uuid

import archive
import attack_coverage
import detection
from sql_helpers import placeholders

KEY = "attack_telemetry_v1"
WINDOW_HOURS = (24, 168, 336)
PAGE = 64
MAX_FIELD_ROWS = 8192
MAX_FIELD_CHARS = 4096
MAX_PAGES = 50
MAX_HISTORY = 24
MAX_ACTIVE = 12
MAX_NAMES = 256
MAX_SOURCES = 4


def _cutoff(cfg, now):
    settings = archive._cfg(cfg)
    if settings["enabled"] and settings["mode"] == "move":
        days = archive._bounded_int(settings["hot_days"], 30, 1, 3650)
        return now - timedelta(days=days)
    return None


def _config(conn):
    config, warning = detection.load_config_or_fallback(conn)
    if warning:
        raise ValueError("Review the saved detection settings before analyzing telemetry")
    return config


def _visible(state, actor, admin, cfg, now):
    row = dict(state)
    if row["owner"] != actor and not admin:
        return None
    cutoff = _cutoff(cfg, now)
    if cutoff and datetime.fromisoformat(row["since"]) < cutoff:
        row["status"] = "HISTORICAL_COMPLETE" if row["status"] == "COMPLETE" else "HISTORICAL_PARTIAL"
    return row


def read(conn, actor, admin, cfg):
    value = conn.execute("SELECT value FROM app_config WHERE key=?", (KEY,)).fetchone()
    jobs = json.loads(value["value"]) if value else {}
    now = datetime.now(timezone.utc)
    rows = [row for job in reversed(list(jobs.values())) if (row := _visible(job, actor, admin, cfg, now))]
    complete = {"COMPLETE", "HISTORICAL_COMPLETE"}
    for index, row in enumerate(rows):
        if row["status"] not in complete or row["labels_limited"]:
            continue
        earlier = next((prior for prior in rows[index+1:] if prior["status"] in complete
                        and not prior["labels_limited"] and same_plan(prior, row)), None)
        if earlier:
            row["comparison"] = {
                "prior_until": earlier["until"],
                "added_fields": sorted(row["fields"].keys() - earlier["fields"].keys()),
                "removed_fields": sorted(earlier["fields"].keys() - row["fields"].keys()),
                "added_types": sorted(row["types"].keys() - earlier["types"].keys()),
                "removed_types": sorted(earlier["types"].keys() - row["types"].keys()),
            }
    return rows


def same_plan(first, second):
    keys = ("source", "sources", "catalog_sha256", "plan_sha256", "hours")
    if any(first.get(key) != second.get(key) for key in keys):
        return False
    durations = [datetime.fromisoformat(job["until"]) - datetime.fromisoformat(job["since"]) for job in (first, second)]
    return durations[0] == durations[1]


def gaps(job, coverage):
    if (job["catalog_sha256"] != coverage["catalog_sha256"]
            or job["revision"] != coverage["revision"]):
        return []
    rows = []
    for technique in coverage["techniques"]:
        counts = [job["rules"][m["rule_id"]] for m in technique["mappings"]
                  if m["active"] and m["rule_id"] in job["rules"]]
        if not counts:
            continue
        status = "NOT_EVALUATED"
        if job["status"] == "COMPLETE" and not job.get("witness_skipped"):
            if any(count["all_required_fields"] or count["matched"] for count in counts):
                status = "DETECTION_CANDIDATE"
            elif all(count["applicable"] and count.get("requires_fields") for count in counts):
                status = "TELEMETRY_GAP"
        rows.append({"technique": technique["technique"], "status": status,
                     "predicate_witness": any(count["matched"] for count in counts)})
    return rows


def _sources(body):
    if not isinstance(body, dict):
        raise ValueError("Supply log sources and a supported time window")
    sources = body.get("sources")
    if sources is None:
        sources = [body.get("source")]
    if (not isinstance(sources, list) or not 1 <= len(sources) <= MAX_SOURCES
            or any(not isinstance(s, str) or not 1 <= len(s.strip()) <= 128
                   or any(ord(c) < 32 for c in s) for s in sources)):
        raise ValueError("Enter one to four exact log source names")
    clean = sorted(set(s.strip() for s in sources))
    if len(clean) != len(sources):
        raise ValueError("Log source names must be unique")
    return clean


def _audit(conn, actor, job, action):
    detail = {key: job[key] for key in ("source", "since", "until", "status", "scanned")}
    detail["sources"] = job.get("sources", [job["source"]])
    conn.execute("INSERT INTO audit_log(at,username,source_ip,action,target,detail) VALUES(?,?,?,?,?,?)",
                 (datetime.now(timezone.utc).isoformat(), actor, "", action, job["id"], json.dumps(detail)))


def _persist(conn, jobs):
    conn.execute("UPDATE app_config SET value=? WHERE key=?", (json.dumps(jobs), KEY))


def start(conn, body, pinned, actor, cfg):
    sources = _sources(body)
    hours = body.get("hours")
    if type(hours) is not int or hours not in WINDOW_HOURS:
        raise ValueError("Select a supported time window")
    now = datetime.now(timezone.utc)
    since = now - timedelta(hours=hours)
    cutoff = _cutoff(cfg, now)
    if cutoff:
        since = max(since, cutoff)
    try:
        jobs = detection._locked_json(conn, KEY, {})
        config = _config(conn)
        active = [job for job in jobs.values()
                  if job["status"] == "PENDING" and now - datetime.fromisoformat(job["until"]) < timedelta(days=1)]
        if len(active) >= MAX_ACTIVE:
            raise ValueError("Resume or wait for an existing analysis before starting a new one")
        upper = conn.execute("SELECT MAX(id) AS top FROM logs").fetchone()["top"] or 0
        job = {"id": uuid.uuid4().hex, "owner": actor, "source": sources[0] if len(sources) == 1 else "Multiple sources",
               "hours": hours,
               "since": since.isoformat(), "until": now.isoformat(), "upper": upper, "cursor": None,
               "catalog_sha256": pinned[1], "plan_sha256": attack_coverage.rule_digest(config),
               "revision": config["revision"], "pages": 0, "scanned": 0, "fields": {}, "types": {},
               "rules": {}, "labels_limited": False, "witness_skipped": 0,
               "status": "PENDING", "hot_cutoff": cutoff.isoformat() if cutoff else None}
        if len(sources) > 1:
            job["sources"] = sources
            job["source_results"] = [{**job, "source": source, "fields": {}, "types": {}, "rules": {}}
                                     for source in sources]
        jobs[job["id"]] = job
        # Keep completed history while bounding abandoned or limited jobs as well.
        while len(jobs) > MAX_HISTORY + MAX_ACTIVE:
            victim = next(key for key in jobs if jobs[key] not in active and key != job["id"])
            del jobs[victim]
        _persist(conn, jobs)
        _audit(conn, actor, job, "attack_analysis_started")
        conn.commit()
        return job
    except BaseException:
        conn.rollback()
        raise


def _rules_for_analysis(config):
    return {**config, "rules": [rule for rule in config["rules"]
                              if rule["kind"] == "match" and rule["enabled"] and not rule.get("execution")]}


def _count(job, category, name):
    name = name[:128]
    section = job[category]
    if name not in section and len(section) >= MAX_NAMES:
        job["labels_limited"] = True
        return
    section[name] = section.get(name, 0) + 1


def _required(node):
    if "field" in node:
        return {node["field"]} if node["op"] != "exists" else set()
    if "all" in node:
        return set().union(*map(_required, node["all"]))
    # OR and NOT do not establish one mandatory field set.
    return set()


def _advance(conn, job, config):
    children = job.get("source_results")
    if not children:
        _page(conn, job, config)
        return
    pending = [part for part in children if part["status"] == "PENDING"]
    part = min(pending, key=lambda child: child["pages"])
    _page(conn, part, config)
    job["pages"] = sum(child["pages"] for child in children)
    job["scanned"] = sum(child["scanned"] for child in children)
    job["witness_skipped"] = sum(child["witness_skipped"] for child in children)
    job["labels_limited"] = any(child["labels_limited"] for child in children)
    for category in ("fields", "types"):
        joined = {}
        for child in children:
            for key, count in child[category].items():
                joined[key] = joined.get(key, 0) + count
        if len(joined) > MAX_NAMES:
            job["labels_limited"] = True
        job[category] = dict(sorted(joined.items(), key=lambda pair: (-pair[1], pair[0]))[:MAX_NAMES])
    if any(child["status"] == "PENDING" for child in children):
        return
    job["status"] = "COMPLETE" if all(child["status"] == "COMPLETE" for child in children) else "LIMITED"
    if job["status"] == "COMPLETE":
        hashes = [(child["source"], child["content_sha256"]) for child in children]
        job["content_sha256"] = hashlib.sha256(json.dumps(hashes, separators=(",", ":")).encode()).hexdigest()


def _page(conn, job, config):
    params = [job["source"], job["since"], job["until"], job["upper"]]
    boundary = ""
    if job["cursor"]:
        stamp, log_id = job["cursor"]
        boundary = " AND (received_at>? OR (received_at=? AND id>?))"
        params.extend([stamp, stamp, log_id])
    page_sql = ("SELECT id,received_at,source_ip,hostname,app_name,format,severity,"
                "substr(message,1,65536) AS message FROM logs "
                "WHERE peer_ip=? AND received_at>=? AND received_at<? AND id<=?" + boundary
                + " ORDER BY received_at,id LIMIT ?")       # fixed fragments; values bound
    rows = conn.execute(page_sql, (*params, PAGE + 1)).fetchall()
    batch = rows[:PAGE]
    ids = [row["id"] for row in batch]
    by_event = {}
    truncated = set()
    if ids:
        import field_rows
        relation = field_rows.relation(conn)
        order = "log_id,id" if relation == "log_fields" else "log_id,field"
        fields_sql = ("SELECT log_id,field,substr(value,1,?) AS value FROM " + relation + " WHERE log_id IN ("
                      + placeholders(len(ids)) + ") ORDER BY " + order + " LIMIT ?")
        entries = conn.execute(fields_sql, (MAX_FIELD_CHARS + 1, *ids, MAX_FIELD_ROWS + 1)).fetchall()
        if len(entries) > MAX_FIELD_ROWS:
            job["status"] = "LIMITED"
            return
        for entry in entries:
            fields = by_event.setdefault(entry["log_id"], {})
            fields.setdefault(entry["field"], entry["value"])
            if len(entry["value"] or "") > MAX_FIELD_CHARS:
                truncated.add(entry["log_id"])
    active = _rules_for_analysis(config)
    for row in batch:
        raw = by_event.get(row["id"], {})
        fields = detection.generic_fields(dict(row), raw)
        fields.update({key: value for key, value in raw.items() if key in detection.CONDITION_FIELDS})
        if raw.get("event.kind"):
            fields["event.kind"] = raw["event.kind"]
        if raw.get("event.time") and fields.get("event.kind") in detection.WINDOWS_KINDS:
            fields["event.time"] = raw["event.time"]
        _count(job, "types", raw.get("event.kind") or row["app_name"] or row["format"] or "unclassified")
        for key, value in fields.items():
            if value:
                _count(job, "fields", key)
        if row["id"] in truncated:
            job["witness_skipped"] = job.get("witness_skipped", 0) + 1
            continue
        result = detection.evaluate(active, fields, now=detection.timestamp(row["received_at"]))
        matched = {item["rule_id"] for item in result["findings"]}
        suppressed = {item["rule_id"] for item in result["suppressed"]}
        for rule in active["rules"]:
            if rule.get("scope", "windows") == "windows" and fields.get("event.kind") not in detection.WINDOWS_KINDS:
                continue
            needed = (_required(rule["predicate"]) if "predicate" in rule else
                      {condition["field"] for condition in rule["conditions"]})
            counts = job["rules"].setdefault(rule["id"], {"applicable": 0, "all_required_fields": 0,
                                                        "matched": 0, "excluded": 0, "requires_fields": bool(needed)})
            counts["applicable"] += 1
            if needed and all(fields.get(key) for key in needed):
                counts["all_required_fields"] += 1
            counts["matched"] += rule["id"] in matched
            counts["excluded"] += rule["id"] in suppressed
    if batch:
        job["cursor"] = [batch[-1]["received_at"], batch[-1]["id"]]
    job["scanned"] += len(batch)
    job["pages"] += 1
    if len(rows) <= PAGE:
        job["status"] = "COMPLETE"
        body = {key: job[key] for key in ("source", "since", "until", "catalog_sha256", "plan_sha256",
                                         "scanned", "fields", "types", "rules", "labels_limited", "witness_skipped")}
        job["content_sha256"] = hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()
    elif job["pages"] >= MAX_PAGES:
        job["status"] = "LIMITED"


def resume(conn, job_id, pinned, actor, admin, cfg):
    timed_sqlite = False
    try:
        if conn.backend == "postgres":
            conn.execute("SET LOCAL statement_timeout='3s'")
            conn.execute("SET LOCAL lock_timeout='2s'")
        else:
            deadline = time.monotonic() + 3
            conn.raw.set_progress_handler(lambda: int(time.monotonic() >= deadline), 1000)
            timed_sqlite = True
        jobs = detection._locked_json(conn, KEY, {})
        job = jobs.get(job_id)
        now = datetime.now(timezone.utc)
        visible = _visible(job, actor, admin, cfg, now) if job else None
        if visible is None:
            raise LookupError("Analysis unavailable")
        if visible["status"] != "PENDING":
            conn.rollback()
            return visible
        config = _config(conn)
        if pinned[1] != job["catalog_sha256"] or attack_coverage.rule_digest(config) != job["plan_sha256"]:
            raise detection.ConfigConflict("Rule configuration or catalog changed. Start a new analysis.")
        _advance(conn, job, config)
        _persist(conn, jobs)
        if job["status"] != "PENDING":
            _audit(conn, actor, job, "attack_analysis_finished")
        conn.commit()
        return job
    except BaseException:
        conn.rollback()
        raise
    finally:
        if timed_sqlite:
            conn.raw.set_progress_handler(None, 0)
