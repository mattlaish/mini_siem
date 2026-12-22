"""Which extracted fields are also stored as per-field rows (PostgreSQL).

Every PostgreSQL event already keeps all of its fields in
``security_events.fields`` (original values) and ``search_fields`` (normalized
values, GIN-indexed for exact matches). ``log_fields`` repeats each field as
its own indexed row, which serves starts-with/contains search and by-name
lookups. Measured on PostgreSQL 16 with 40 fields per event, those rows are
about 8.6 KB per event, roughly two thirds of all event storage.

The optional allow-list (off by default, PostgreSQL only) stores rows only for
CORE_FIELDS plus the administrator's list. Readers never assume a row exists:
``relation()`` returns ``log_fields`` only for fields that have had a row for
every event since the list was first enabled, and otherwise the
``event_field_values`` view, which presents the same columns from the JSONB
copy. Search results stay the same; unlisted fields are slower to search.

``reliable`` records which fields have always had rows: the intersection of
every kept set used while enabled. Disabling keeps it, because events stored
meanwhile still lack rows. A full reindex with the list disabled rewrites
every row and clears it.
"""
import json
import threading
import time

KEY = "field_row_policy_v1"
FIELD_VIEW = "event_field_values"
MAX_FIELDS = 200
CACHE_SECONDS = 5

# Looked up by name in SQL (AI entity pivots, investigation accounts, event
# summaries, related-IP evidence); kept as rows so those stay index lookups.
CORE_FIELDS = frozenset({
    "host.name", "event.kind", "event.id", "user.name", "user", "username", "usr", "suser",
    "process.name", "process.parent.name", "process.command_line", "script.text", "script.id",
    "endpoint_ip", "src", "srcip", "src_ip", "source_ip", "source", "client_ip", "ip",
    "dst", "dstip", "dst_ip", "dest", "dest_ip", "destination", "destination_ip", "target", "dhost",
})

_cache = {"at": 0.0, "policy": None}
_lock = threading.Lock()


def default_policy():
    return {"enabled": False, "fields": [], "reliable": None, "saved_at": None}


def _clean_names(values):
    if not isinstance(values, list) or len(values) > MAX_FIELDS:
        raise ValueError(f"Choose at most {MAX_FIELDS} field names")
    names = []
    for value in values:
        if not isinstance(value, str) or not 1 <= len(value.strip()) <= 60:
            raise ValueError("Each field name must be 1–60 characters")
        if value.strip() not in names:
            names.append(value.strip())
    return names


def _parse(text):
    try:
        data = json.loads(text) if text else {}
        policy = default_policy()
        policy["enabled"] = data.get("enabled") is True
        policy["fields"] = _clean_names(data.get("fields", []))
        reliable = data.get("reliable")
        policy["reliable"] = None if reliable is None else _clean_names(list(reliable))
        saved_at = data.get("saved_at")
        policy["saved_at"] = saved_at if isinstance(saved_at, (int, float)) else None
        return policy
    except (TypeError, ValueError, AttributeError):
        # A damaged policy must not lose search results: treat every field as
        # possibly missing a row, and keep writing every row.
        return {"enabled": False, "fields": [], "reliable": [], "saved_at": None}


def load(conn, *, fresh=False):
    """Current policy, cached per process for CACHE_SECONDS."""
    now = time.monotonic()
    with _lock:
        if not fresh and _cache["policy"] is not None and now - _cache["at"] < CACHE_SECONDS:
            return _cache["policy"]
    row = conn.execute("SELECT value FROM app_config WHERE key=?", (KEY,)).fetchone()
    policy = _parse(row["value"] if row else "")
    with _lock:
        _cache.update(at=now, policy=policy)
    return policy


def forget_cache():
    with _lock:
        _cache.update(at=0.0, policy=None)


def _key(name):
    # Readers match some names case-insensitively (LOWER(field) IN ...), so
    # keep and completeness decisions ignore case and the 60-character cut.
    return str(name)[:60].casefold()


def kept(policy):
    return set(CORE_FIELDS) | set(policy["fields"])


def _postgres(conn):
    return getattr(conn, "backend", "sqlite") == "postgres"


def row_fields(conn, fields):
    """The subset of ``fields`` written as rows for this event."""
    if not _postgres(conn):
        return fields
    policy = load(conn)
    if not policy["enabled"]:
        return fields
    keep = {_key(name) for name in kept(policy)}
    return {k: v for k, v in fields.items() if _key(k) in keep}


def relation_for(policy, names=None):
    """``log_fields`` when rows are complete for ``names``, else the JSONB view.

    ``names=None`` means any field may be read (for example every field of
    an event), so rows must be complete for all of them.
    """
    reliable = policy["reliable"]
    if reliable is None:
        return "log_fields"
    if names is None:
        return FIELD_VIEW
    have = {_key(name) for name in reliable}
    return "log_fields" if all(_key(name) in have for name in names) else FIELD_VIEW


def relation(conn, names=None):
    if not _postgres(conn):
        return "log_fields"
    return relation_for(load(conn), names)


def cached_relation(open_conn, names=None):
    """relation() for callers without a connection; opens one only when stale."""
    with _lock:
        policy = _cache["policy"] if time.monotonic() - _cache["at"] < CACHE_SECONDS else None
    if policy is None:
        conn = open_conn()
        try:
            policy = load(conn)
        finally:
            conn.close()
    return relation_for(policy, names)


def save(conn, enabled, fields):
    """Validate and store a new policy; caller audits and commits."""
    if enabled and not _postgres(conn):
        raise ValueError("The field row allow-list applies to PostgreSQL only")
    names = _clean_names(fields)
    current = load(conn, fresh=True)
    reliable = current["reliable"]
    if enabled:
        new_kept = sorted(kept({"fields": names}))
        reliable = new_kept if reliable is None else sorted(set(reliable) & set(new_kept))
    # saved_at (wall clock) lets a later full reindex tell whether every
    # process's cached copy of the previous policy had expired when it began.
    policy = {"enabled": bool(enabled), "fields": names, "reliable": reliable, "saved_at": time.time()}
    text = json.dumps(policy, sort_keys=True)
    conn.execute("INSERT INTO app_config(key,value) VALUES(?,?) "
                 "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (KEY, text))
    forget_cache()
    return policy


def after_full_reindex(conn, started_at):
    """A complete reindex with the list disabled restored every row; caller commits.

    ``started_at`` (time.time() when the pass began) must be later than the
    last policy change plus the cache lifetime: until then a listener could
    still store restricted rows for events newer than the pass's last ID.
    """
    policy = load(conn, fresh=True)
    if policy["enabled"] or policy["reliable"] is None:
        return policy
    if policy["saved_at"] is not None and started_at < policy["saved_at"] + CACHE_SECONDS + 1:
        return policy
    text = json.dumps({**policy, "reliable": None}, sort_keys=True)
    conn.execute("UPDATE app_config SET value=? WHERE key=?", (text, KEY))
    forget_cache()
    return {**policy, "reliable": None}


def usage(conn, sample=2000):
    """Field names in the newest stored events, most frequent first."""
    if _postgres(conn):
        rows = conn.execute(
            "SELECT k AS field, COUNT(*) AS n FROM (SELECT fields FROM security_events "
            "ORDER BY event_time DESC LIMIT ?) s CROSS JOIN LATERAL jsonb_object_keys(s.fields) k "
            "GROUP BY k ORDER BY n DESC, k LIMIT ?", (sample, MAX_FIELDS * 2)).fetchall()
        events = conn.execute("SELECT COUNT(*) AS n FROM (SELECT 1 FROM security_events "
                              "ORDER BY event_time DESC LIMIT ?) s", (sample,)).fetchone()["n"]
    else:
        top = conn.execute("SELECT MAX(id) AS m FROM log_fields").fetchone()["m"] or 0
        rows = conn.execute("SELECT field, COUNT(*) AS n FROM log_fields WHERE id > ? "
                            "GROUP BY field ORDER BY n DESC, field LIMIT ?",
                            (top - sample * 20, MAX_FIELDS * 2)).fetchall()
        events = None
    return {"events_sampled": events, "fields": [{"name": r["field"], "count": r["n"]} for r in rows]}


VIEW_SQL = f"""CREATE OR REPLACE VIEW {FIELD_VIEW} AS
    SELECT NULL::bigint AS id,
           e.legacy_log_id AS log_id,
           left(f.key, 60) AS field,
           left(f.value, 16384) AS value,
           COALESCE(e.search_fields -> left(f.key, 60) ->> 0, lower(left(f.value, 16384))) AS value_norm,
           e.event_time
      FROM security_events e
      CROSS JOIN LATERAL jsonb_each_text(e.fields) f"""
