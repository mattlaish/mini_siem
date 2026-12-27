"""
mini-SIEM field normalization
=============================
Shared message-field extraction, plus the ingest-time indexer that
materializes extracted fields into the `log_fields` table so searching,
filtering, and sorting by extracted fields uses indexed lookups instead
of re-running regex over message text at query time.

log_fields rows: (log_id, field, value) — indexed on (field, value)
and on log_id. One row per extracted field per log. Same database as
everything else (SQLite or PostgreSQL) — no second DB required.

Extraction sources (same as the on-demand normalizer):
  * automatic key=value / key: value pairs in the message
  * user-defined regex patterns with named groups, stored in
    app_config key 'norm_patterns' (JSON list) and hot-reloaded every
    few seconds, so newly saved patterns apply to new logs without a
    restart. Pattern changes do NOT rewrite already-indexed logs —
    use the re-index (backfill) action for that.
"""

import json
import re
import threading
import time

_KV_RE = re.compile(r"\b([A-Za-z][A-Za-z0-9_.\-]{0,40})\s*[=:]\s*(\"[^\"]*\"|[^\s,;]+)")


def extract_fields(msg: str, patterns, json_obj=None) -> dict:
    """Extract fields from one message: auto kv pairs + named groups
    from the given regex pattern strings. If json_obj (a pre-parsed dict,
    e.g. from an NXLog to_json() event) is provided, its keys are used
    directly as fields instead of regex-splitting the serialized text —
    this avoids mangling JSON payloads into whitespace fragments.

    Note: cross-source identity resolution (treating Fortigate's src= and
    Sophos's endpoint_ip as "the same kind of thing" for search) is handled
    at QUERY TIME in dashboard.py's search-alias config (Setup -> Search
    field aliases), not here at ingest time — so it applies to historical
    data immediately and is admin-editable without a reindex."""
    fields = {}
    if isinstance(json_obj, dict):
        # flatten one level; stringify scalars, json-encode nested values
        for k, v in json_obj.items():
            if v is None:
                continue
            key = str(k).lower()
            if isinstance(v, (dict, list)):
                fields[key] = json.dumps(v, ensure_ascii=False)
            else:
                fields[key] = str(v)
        return fields
    msg = str(msg or "")
    for m in _KV_RE.finditer(msg):
        k, v = m.group(1), m.group(2).strip('"')
        if k.lower() not in fields:
            fields[k.lower()] = v
    for p in patterns or []:
        try:
            m = re.search(p, msg)
            if m:
                for k, v in (m.groupdict() or {}).items():
                    if v is not None:
                        fields[k] = v
        except re.error:
            continue
    return fields


def load_patterns_from_conn(conn) -> list:
    """Read the saved custom patterns from app_config via any db
    Connection (works under Storage.lock or a dashboard conn)."""
    try:
        row = conn.execute(
            "SELECT value FROM app_config WHERE key='norm_patterns'").fetchone()
        if row and row["value"]:
            pats = json.loads(row["value"])
            return pats if isinstance(pats, list) else []
    except Exception:
        pass
    return []


LONG_TEXT_FIELDS = frozenset({
    "process.command_line", "process.parent.command_line", "script.text",
    "commandline", "command_line", "parentcommandline", "scriptblocktext",
})
LONG_TEXT_LIMIT = 16384


def normalized_field_rows(fields):
    for key, value in fields.items():
        name = str(key)[:60]
        limit = LONG_TEXT_LIMIT if name.casefold() in LONG_TEXT_FIELDS else 300
        text = str(value)[:limit]
        yield name, text, text.casefold()


def write_fields(conn, log_id: int, fields: dict, event_time=None):
    """Insert extracted fields for one log (caller holds any needed lock).

    ``value_norm`` is the case-folded indexed representation used by exact and
    prefix query semantics; ``value`` preserves the display/evidence value.
    """
    if getattr(conn, "backend", "sqlite") == "postgres":
        from field_rows import row_fields
        fields = row_fields(conn, fields)
    rows = list(normalized_field_rows(fields))
    if getattr(conn, "backend", "sqlite") == "postgres":
        # Bound parameters and statement size; commit remains with the caller.
        for offset in range(0, len(rows), 128):
            batch = rows[offset:offset + 128]
            values = ",".join(["(?,?,?,?,?::timestamptz)"] * len(batch))
            args = [v for k, text, norm in batch
                    for v in (log_id, k, text, norm, event_time or "-infinity")]
            sql = "INSERT INTO log_fields (log_id, field, value, value_norm, event_time) VALUES " + values
            conn.execute(sql, args)
        return len(rows)
    # One prepared statement for all fields of the event (SQLite).
    if rows:
        conn.executemany("INSERT INTO log_fields (log_id, field, value, value_norm) VALUES (?,?,?,?)",
                         [(log_id, key, text, norm) for key, text, norm in rows])
    return len(rows)


class FieldIndexer:
    """Ingest-pipeline component: extracts fields from each event and
    materializes them into log_fields. Patterns hot-reload every
    reload_interval seconds (same pattern as the IOC matcher)."""

    def __init__(self, storage, reload_interval: int = 5, background=True):
        self.storage = storage
        self.reload_interval = reload_interval
        self._patterns = []
        import detection
        self._detection_config = detection.defaults()
        self._stop = threading.Event()
        self._reload()
        if background:
            t = threading.Thread(target=self._loop, daemon=True)
            t.start()

    def close(self):
        self._stop.set()

    def _loop(self):
        while not self._stop.wait(self.reload_interval):
            try:
                self._reload()
            except Exception as exc:
                print(f"[fields] pattern reload failed: {exc}")

    def _reload(self):
        with self.storage.lock:
            self._patterns = load_patterns_from_conn(self.storage.conn)
            import detection
            self._detection_config = detection.load_config(self.storage.conn)
            # Refresh source profiles and hand them to the listener's parser
            # so JSON field mapping picks up UI edits without a restart.
            try:
                import profiles as _profiles_mod
                import listener as _listener_mod
                profs = _profiles_mod.load_profiles(self.storage.conn)
                _listener_mod.set_profiles(profs)
            except Exception as exc:
                print(f"[profiles] reload failed: {exc}")

    def extract(self, event: dict) -> dict:
        """Return the current ingest-time normalized field map without I/O."""
        structured = event.get("_json") if isinstance(event.get("_json"), dict) else event.get("_cef")
        from windows_events import normalize_windows, resolve_host_time
        normalize_windows(event)
        normalized = resolve_host_time(event, self._detection_config)
        fields = extract_fields(event.get("message"), self._patterns,
                                json_obj=structured if isinstance(structured, dict) else None)
        fields.update(normalized)
        return fields

    def process(self, log_id: int, event: dict) -> int:
        """Extract and store fields for one event. Returns field count.

        New primary ingest paths pass the fields into ``Storage.insert_log`` so
        raw evidence and Event Storage v2 are atomic.  This method remains for
        compatibility/reindex callers and refreshes the typed projection too.
        """
        fields = self.extract(event)
        # Capture "unidentified" JSON events — ones that matched no source
        # profile or mapped poorly (blank host/message) — so the UI can show
        # the operator a raw sample that needs a mapping profile.
        try:
            self._maybe_capture_unidentified(log_id, event, len(fields))
        except Exception:
            pass
        if not fields:
            return 0
        with self.storage.lock:
            write_fields(self.storage.conn, log_id, fields)
            try:
                from event_storage_v2 import update_projection_fields
                update_projection_fields(self.storage.conn, log_id, event, fields)
            except Exception:
                self.storage.conn.rollback()
                raise
            self.storage.conn.commit()
        return len(fields)

    def _maybe_capture_unidentified(self, log_id, event, field_count, commit=True):
        """Record the most recent poorly-mapped JSON event in app_config under
        'last_unidentified_log'. Only JSON events qualify (syslog parses fine
        via RFC rules). A JSON event is 'unidentified' when it matched no
        profile, or a key field came out blank, or nothing was extracted."""
        if event.get("format") != "json":
            return
        host = (event.get("hostname") or "").strip()
        msg = (event.get("message") or "").strip()
        matched = event.get("_profile")
        reasons = []
        if not matched:
            reasons.append("no source profile matched")
        if not host:
            reasons.append("host is blank")
        if not msg or msg.startswith("EventID=") and msg.strip() == "EventID=":
            reasons.append("message is blank")
        if field_count == 0:
            reasons.append("no fields extracted")
        if not reasons:
            return  # mapped fine — not unidentified
        import json as _json
        payload = {
            "log_id": log_id,
            "at": event.get("received_at", ""),
            "source": event.get("source_ip", ""),
            "raw": event.get("raw", ""),
            "reasons": reasons,
            "matched_profile": matched,
            "keys": sorted(list(event.get("_json", {}).keys()))
                    if isinstance(event.get("_json"), dict) else [],
        }
        with self.storage.lock:
            self.storage.conn.execute(
                "INSERT INTO app_config(key,value) VALUES('last_unidentified_log',?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (_json.dumps(payload, ensure_ascii=False),))
            if commit:
                self.storage.conn.commit()


def reindex(conn, batch_size: int = 500, progress=None):
    """Backfill/refresh log_fields for ALL logs using the currently
    saved patterns. Replaces each log's rows. Returns (logs, fields)."""
    patterns = load_patterns_from_conn(conn)
    import detection
    import field_rows
    from windows_events import resolve_host_time
    config = detection.load_config(conn)
    # Rows written while the allow-list was enabled are incomplete; a pass
    # that runs entirely with it disabled and unchanged restores every row.
    import time as _time
    started_at = _time.time()
    start_policy = field_rows.load(conn, fresh=True)
    row = conn.execute("SELECT MAX(id) AS m FROM logs").fetchone()
    max_id = (row["m"] if row else None) or 0
    done_logs, done_fields = 0, 0
    last_id = 0
    from archive import lock_field_mutation
    while last_id < max_id:
        lock_field_mutation(conn)
        rows = conn.execute(
            "SELECT id, message, raw, source_ip, received_at FROM logs WHERE id > ? ORDER BY id ASC LIMIT ?",
            (last_id, batch_size)).fetchall()
        if not rows:
            conn.commit()
            break
        pg = getattr(conn, "backend", "sqlite") == "postgres"
        # One batched DELETE per batch; on SQLite also one batched INSERT.
        # PostgreSQL keeps per-log inserts because each carries its event time
        # and refreshes the typed projection.
        conn.executemany("DELETE FROM log_fields WHERE log_id=?", [(r["id"],) for r in rows])
        inserts = []
        for r in rows:
            last_id = r["id"]
            from listener import parse_syslog
            event = parse_syslog(r["raw"] or r["message"], r["source_ip"])
            event["received_at"] = r["received_at"]
            normalized = resolve_host_time(event, config)
            fields = extract_fields(r["message"], patterns, json_obj=event.get("_json") or event.get("_cef"))
            fields.update(normalized)
            if fields:
                if pg:
                    row = conn.execute("SELECT event_time FROM security_events WHERE legacy_log_id=? LIMIT 1",
                                       (r["id"],)).fetchone()
                    write_fields(conn, r["id"], fields, row["event_time"] if row else None)
                else:
                    inserts.extend((r["id"], key, text, norm) for key, text, norm in normalized_field_rows(fields))
                done_fields += len(fields)
            if pg:
                from event_storage_v2 import update_projection_fields
                update_projection_fields(conn, r["id"], event, fields, search_ready=True)
            done_logs += 1
        if inserts:
            conn.executemany("INSERT INTO log_fields (log_id, field, value, value_norm) VALUES (?,?,?,?)", inserts)
        conn.commit()
        if progress:
            progress(done_logs, last_id, max_id)
    if (not start_policy["enabled"] and start_policy["reliable"] is not None
            and field_rows.load(conn, fresh=True) == start_policy):
        field_rows.after_full_reindex(conn, started_at)
        conn.commit()
    return done_logs, done_fields
