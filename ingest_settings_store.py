"""Dashboard-staged listener settings, shared through the active SIEM database."""

import json

import capacity


KEY = "listener_ingest_staged_v1"
# Filesystem paths remain installer/operator settings.
EDITABLE = {"processes", "threads", "queue_size", "udp_buffer_kb", "detection_workers",
            "batch_size", "spool_max_bytes", "source_assignments"}


def saved_settings(conn, config, *, lock=False):
    """Merge staged values over the startup file. A missing row uses legacy settings."""
    if lock:
        # Establish a writer transaction on SQLite and a lockable row on PostgreSQL.
        conn.execute("INSERT INTO app_config(key,value) VALUES(?,?) ON CONFLICT(key) DO NOTHING",
                     (KEY, "{}"))
    sql = "SELECT value FROM app_config WHERE key=?"
    if lock and conn.backend == "postgres":
        sql += " FOR UPDATE"
    row = conn.execute(sql, (KEY,)).fetchone()
    staged = json.loads(row["value"]) if row else {}
    if not isinstance(staged, dict) or staged.keys() - EDITABLE:
        raise ValueError("Staged collection settings are invalid")
    _, error = capacity.validate(staged)
    if error:
        raise ValueError(error)
    return {**(config.get("ingest") or {}), **staged}


def stage(conn, config, body):
    if not isinstance(body, dict) or body.keys() - (EDITABLE | {"assignment_changes", "expected_source_assignments"}):
        raise ValueError("Only editable collection settings can be staged")
    changes = body.get("assignment_changes")
    if "assignment_changes" in body:
        if set(body) != {"assignment_changes"} or not isinstance(changes, dict) or not changes:
            raise ValueError("Send a nonempty source assignment change set on its own")
    clean, error = capacity.validate(body)
    if error:
        raise ValueError(error)
    if changes is None and "processes" not in clean:
        raise ValueError("processes is required (a number or auto)")

    saved = saved_settings(conn, config, lock=True)
    if "expected_source_assignments" in body:
        expected, error = capacity.validate({"source_assignments": body["expected_source_assignments"]})
        current, current_error = capacity.validate({"source_assignments": saved.get("source_assignments", {})})
        if error or current_error:
            raise ValueError(error or current_error)
        if expected != current:
            raise ValueError("Source assignments changed after this form loaded. Reload the saved settings and try again.")
    merged = {**saved, **clean}
    if changes is not None:
        from ingest_journal import source_key

        normalized, error = capacity.validate({
            "source_assignments": {source: 0 if index is None else index
                                   for source, index in changes.items()},
        })
        if error:
            raise ValueError(error)
        assignments, error = capacity.validate({"source_assignments": saved.get("source_assignments", {})})
        if error:
            raise ValueError(error)
        assignments = assignments["source_assignments"]
        for source, index in changes.items():
            key = source_key(source)
            if index is None:
                assignments.pop(key, None)
            else:
                assignments[key] = normalized["source_assignments"][key]
        merged["source_assignments"] = assignments

    validated, error = capacity.validate(merged)
    if error:
        raise ValueError(error)
    resolved = capacity.ingest_settings({**config, "ingest": validated})
    count = resolved["processes"] if resolved["processes"] > 1 else resolved["threads"]
    if any(index >= count for index in validated.get("source_assignments", {}).values()):
        raise ValueError(f"Source assignments must use receive workers 1 through {count}")
    editable = {key: value for key, value in validated.items() if key in EDITABLE}
    conn.execute("UPDATE app_config SET value=? WHERE key=?",
                 (json.dumps(editable, sort_keys=True), KEY))
    return editable


def for_listener(config):
    """Load once, before choosing a worker topology or opening the receive journal."""
    import db

    db.ensure_runtime_ready(config)
    conn = db.connect(config)
    try:
        return {**config, "ingest": saved_settings(conn, config)}
    finally:
        conn.close()
