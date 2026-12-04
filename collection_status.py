"""Read-only operator observations; queued work is never repaired by a view."""
from datetime import datetime, timezone
import json
import ipaddress
import sqlite3
import time

from ingest_journal import bucket, directory, source_key, target_identity
from event_work import STAGES


def effective_settings(config, processes=None, threads=None):
    import capacity
    resolved = capacity.ingest_settings(config)
    saved = config.get("ingest") or {}
    processes = int(processes if processes is not None else resolved["processes"])
    threads = int(threads if threads is not None else resolved["threads"])
    return {"mode": "processes" if processes > 1 else "threads", "processes": processes,
            "threads": 1 if processes > 1 else threads, "detection_workers": int(saved.get("detection_workers", 1)),
            "spool_max_bytes": int(saved.get("spool_max_bytes", 4 * 1024**3)),
            "spool_directory": str(directory(config)), "batch_size": int(saved.get("batch_size", 64)),
            "udp_buffer_kb": resolved["udp_buffer_kb"],
            "source_assignments": {source_key(k): v for k, v in saved.get("source_assignments", {}).items()}}


def local_snapshot(config, include_sources=True):
    path = directory(config) / "receive.sqlite3"
    out = {"available": False, "sources": [], "workers": [], "runtime": {}, "partial": False}
    if not path.is_file() or path.is_symlink():
        return out
    conn = None
    try:
        conn = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=1)
        conn.row_factory = sqlite3.Row
        identity = conn.execute("SELECT target FROM journal_identity WHERE id=1").fetchone()
        if not identity or identity[0] != target_identity(config):
            out["error"] = "The receive buffer belongs to another database; check the collection settings."
            return out
        out["journal"] = dict(conn.execute("SELECT * FROM journal_stats WHERE id=1").fetchone())
        source_sql = """SELECT p.*,r.attempts,r.retry_at,r.error,
            COALESCE(q.accepted_at,0) AS waiting_since FROM source_progress p
            LEFT JOIN source_retries r ON r.source=p.source
            LEFT JOIN journal_sources s ON s.source=p.source LEFT JOIN receive_queue q ON q.seq=s.first_seq
            ORDER BY p.last_received_at DESC LIMIT 501"""
        out["sources"] = [dict(row) for row in conn.execute(source_sql)] if include_sources else []
        out["partial"] = len(out["sources"]) > 500
        out["sources"] = out["sources"][:500]
        runtime = conn.execute("SELECT settings FROM journal_runtime WHERE id=1").fetchone()
        out["runtime"] = json.loads(runtime[0]) if runtime else {}
        prefix = out["runtime"].get("generation", "") + ":%"
        out["workers"] = [dict(row) for row in conn.execute(
            "SELECT name,heartbeat,error,telemetry FROM receive_workers WHERE name LIKE ?", (prefix,))]
        out["available"] = True
    except (OSError, ValueError, sqlite3.Error):
        out["error"] = "Local collection observations unavailable; check the listener and shared buffer access."
    finally:
        if conn:
            conn.close()
    return out


def sample_rates(observation, previous, now=None):
    now = time.time() if now is None else now
    if not observation.get("available"):
        return {"available": False}, None
    counts = {k: int(observation["journal"][k]) for k in ("accepted", "stored", "queued")}
    counts.update({stage: 0 for stage in STAGES})
    delays = {}
    for worker in observation["workers"]:
        data = json.loads(worker["telemetry"] or "{}")
        for stage in STAGES:
            counts[stage] += int(data.get("completed", {}).get(stage, 0))
            if now - worker["heartbeat"] < 10 and stage in data.get("delay_seconds", {}):
                delays[stage] = max(delays.get(stage, 0), data["delay_seconds"][stage])
    current = {"at": now, "generation": observation["runtime"].get("generation"), "counts": counts}
    result = {"available": False, "sampled_at": datetime.fromtimestamp(now, timezone.utc).isoformat(),
              "last_completion_delay_seconds": delays, "basis": "observed_runtime_counters"}
    if previous and previous["generation"] == current["generation"] and now - previous["at"] >= 1:
        elapsed = now - previous["at"]
        result.update(available=True, interval_seconds=round(elapsed, 2),
                      per_second={k: round((counts[k] - previous["counts"][k]) / elapsed, 2)
                                  if counts[k] >= previous["counts"][k] else None
                                  for k in ("accepted", "stored", *STAGES)},
                      receive_backlog_change=counts["queued"] - previous["counts"]["queued"])
    return result, current


def _source_expr(conn):
    if conn.backend == "postgres":
        return "LOWER(COALESCE(event_json::jsonb->>'_receive_source',event_json::jsonb->>'peer_ip',event_json::jsonb->>'source_ip','unknown'))"
    return "LOWER(COALESCE(json_extract(event_json,'$._receive_source'),json_extract(event_json,'$.peer_ip'),json_extract(event_json,'$.source_ip'),'unknown'))"


def work_snapshot(conn):
    columns = []
    for stage in STAGES:
        columns += [f"SUM(CASE WHEN {stage}_done=0 THEN 1 ELSE 0 END) AS {stage}_pending",
                    f"SUM(CASE WHEN {stage}_done=0 AND {stage}_error<>'' THEN 1 ELSE 0 END) AS {stage}_retrying",
                    f"MIN(CASE WHEN {stage}_done=0 THEN created_at END) AS {stage}_oldest"]
    sql = "SELECT " + _source_expr(conn) + " AS source," + ",".join(columns) + " FROM event_work GROUP BY 1 ORDER BY COUNT(*) DESC LIMIT 501"
    rows = [dict(row) for row in conn.execute(sql)]
    errors_sql = "SELECT log_id," + _source_expr(conn) + " AS source," + ",".join(
        f"{s}_done,{s}_error,{s}_attempts,{s}_retry" for s in STAGES) + " FROM event_work WHERE " + " OR ".join(
        f"({s}_done=0 AND {s}_error<>'')" for s in STAGES) + " ORDER BY log_id LIMIT 50"
    failures = []
    for row in conn.execute(errors_sql):
        for stage in STAGES:
            if not row[f"{stage}_done"] and row[f"{stage}_error"]:
                failures.append({"source": row["source"], "stage": stage, "log_id": row["log_id"],
                                 "attempts": row[f"{stage}_attempts"], "retry_at": row[f"{stage}_retry"],
                                 "reason": error_label(row[f"{stage}_error"])})
    return rows[:500], len(rows) > 500, failures


def error_label(code):
    return {"OperationalError": "Database unavailable, busy, or access refused. Check database health.",
            "InterfaceError": "Database connection interrupted. Check database health.",
            "PermissionError": "Access refused. Check service permissions.",
            "OSError": "Connection or disk operation failed. Check connected services and local disk.",
            "ValueError": "Input or configuration could not be validated. Check the source and settings.",
            "RuntimeError": "Processing did not complete. Check detection settings and service diagnostics."}.get(
                code, "Processing failed. Check service diagnostics; input remains queued.")


def describe(conn, config, listener, saved=None, work_observation=None):
    local = local_snapshot(config)
    if work_observation is None:
        sample, work_sampled_at, sampled_stored = work_snapshot(conn), datetime.now(timezone.utc).isoformat(), None
    else:
        observation, work_sampled_at = work_observation
        sample, sampled_stored = observation if observation is not None else (None, {})
    work, partial, failures = sample if sample is not None else ([], True, [])
    now = time.time()
    live = str(listener.get("listener", "UNKNOWN")).upper() in {"READY", "DEGRADED"}
    stage_view = {}
    work_time = datetime.fromisoformat(work_sampled_at).timestamp() if work_sampled_at else now
    for stage in STAGES:
        pending = sum(int(row[stage + "_pending"] or 0) for row in work)
        retrying = sum(int(row[stage + "_retrying"] or 0) for row in work)
        oldest = min((row[stage + "_oldest"] for row in work if row[stage + "_oldest"] is not None), default=None)
        age = round(max(0, work_time - oldest), 1) if oldest else 0
        state = ("unknown" if partial or not live or listener.get("detection_workers_alive") is None else "blocked" if listener["detection_workers_alive"] == 0
                 else "retrying" if retrying else "delayed" if age > 30 else "processing" if pending else "ready")
        stage_view[stage] = {"state": state, "pending": pending if sample is not None else None,
                             "retrying": retrying if sample is not None else None, "oldest_seconds": age}
    journal = local.get("journal") or {}
    queued = int(journal.get("queued", 0))
    receive_errors = [row for row in local["sources"] if row.get("error")]
    stage_view["reception"] = {"state": "ready" if live and local["available"] else "unknown"}
    stage_view["storage"] = {"state": ("unknown" if not local["available"] or not live else
        "retrying" if receive_errors else "unknown" if listener.get("ingest_workers_alive") is None else "blocked" if listener["ingest_workers_alive"] == 0 else
        "buffering" if queued else "ready"), "pending": queued}
    running = listener.get("effective_settings")
    wanted = effective_settings({**config, "ingest": saved}) if saved is not None else effective_settings(config)
    confirmed = bool(live and running and listener.get("generation") == local["runtime"].get("generation"))
    changes = [key for key, value in wanted.items() if running.get(key) != value] if confirmed else []
    assignments = (running or {}).get("source_assignments", {})
    count = int((running or {}).get("processes", 1))
    if count == 1:
        count = int((running or {}).get("threads", 1))
    by_source = {source_key(row["source"]): row for row in work}
    sources = {}
    for row in local["sources"]:
        key = row["source"]
        checks = by_source.pop(key, {})
        awaiting = {stage: int(checks.get(stage + "_pending") or 0) for stage in STAGES}
        waiting = max(0, row["accepted"] - row["stored"])
        checks_current = not partial and (sampled_stored is None or sampled_stored.get(key) == row["stored"])
        sources[key] = {"source": key, "accepted": row["accepted"], "stored": row["stored"],
            "last_received_at": row["last_received_at"], "queued": waiting, "checks": awaiting,
            "oldest_seconds": round(max(0, now - row["waiting_since"]), 1) if waiting and row["waiting_since"] else 0,
            "worker": assignments.get(key, bucket(key) % count) + 1 if confirmed else None,
            "assignment": "explicit" if key in assignments else "automatic",
            "state": "retrying" if row.get("error") else "buffering" if waiting else "checking" if any(awaiting.values())
                     else "complete" if row["stored"] and checks_current else "unknown" if not checks_current else "waiting",
            "reason": error_label(row["error"]) if row.get("error") else "",
            "retry_at": row.get("retry_at"), "attempts": row.get("attempts", 0)}
    for key, row in by_source.items():
        sources[key] = {"source": key, "state": "checking", "checks": {s: int(row[s + "_pending"] or 0) for s in STAGES},
                        "queued": None, "stored": None, "worker": None, "assignment": "unknown"}
    for failure in failures:
        if failure["source"] in sources:
            sources[failure["source"]]["state"] = "retrying"
    for row in conn.execute("SELECT id,name,enabled,last_poll_at,last_error,pulled_count FROM api_pollers ORDER BY id"):
        key = source_key(row["name"])
        source = sources.setdefault(key, {"source": key, "state": "waiting", "queued": 0, "checks": {s: 0 for s in STAGES}, "stored": 0})
        connection = {"id": row["id"], "enabled": bool(row["enabled"]), "last_poll_at": row["last_poll_at"],
                      "pulled_count": row["pulled_count"], "failed": bool(row["last_error"])}
        source.setdefault("connections", []).append(connection)
        source.setdefault("connection", connection)
        if row["last_error"]:
            source.update(state="connection_failed", reason="Cloud collection failed. Check this connection in Settings.")
    for source in sources.values():
        try:
            ipaddress.ip_address(source["source"])
            source["source_type"] = "network"
        except ValueError:
            source["source_type"] = "cloud" if source.get("connection") else "named"
    return {"observed_at": datetime.now(timezone.utc).isoformat(), "work_sampled_at": work_sampled_at,
            "work_available": sample is not None, "stages": stage_view,
            "observation_warning": local.get("error", ""),
            "sources": list(sources.values()), "partial": partial or local["partial"], "failures": failures,
            "settings": {"state": "unknown" if not confirmed else "restart_required" if changes else "applied",
                         "saved": wanted, "saved_input": saved if saved is not None else config.get("ingest", {}),
                         "running": running, "pending_changes": changes},
            "rates": (listener.get("rates") or {"available": False}) if live and local["available"] else {"available": False, "reason": "Listener observations are not current or accessible"}, "workers": [
                {"name": w["name"].split(":", 1)[-1], "alive": now - w["heartbeat"] < 10,
                 "reason": error_label(w["error"]) if w["error"] else ""} for w in local["workers"]]}
