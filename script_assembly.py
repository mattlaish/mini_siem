"""Reassemble PowerShell 4104 script blocks that Windows split across events.

PowerShell logs a long script block as several 4104 events that share one
ScriptBlockId and carry MessageNumber/MessageTotal. A pattern that crosses a
fragment boundary is invisible to every per-event rule. The rules stage keeps
each fragment here, inside the same transaction as its own rule evaluation,
and when the last missing part arrives returns the whole text once so the
managed rules can run on it.

Ordering: the rules stage processes one source route in log order, and on
PostgreSQL a transaction-scoped advisory lock serializes fragments of one
block that arrive through different routes. Each rules transaction handles a
single event, so it holds at most one such lock and cannot deadlock.

Bounds: at most MAX_PARTS parts, PART_LIMIT characters stored per part and
TOTAL_LIMIT for the joined text. Incomplete blocks expire after
RETENTION_SECONDS; the original fragments always remain in logs/archive.
"""
from datetime import datetime, timedelta, timezone

MAX_PARTS = 64
PART_LIMIT = 65536
TOTAL_LIMIT = 1048576
RETENTION_SECONDS = 3600
TABLE = "script_fragments"


def schema_statements():
    return [
        """CREATE TABLE IF NOT EXISTS script_fragments (
            host_key TEXT NOT NULL, script_id TEXT NOT NULL,
            part INTEGER NOT NULL, parts INTEGER NOT NULL,
            log_id BIGINT NOT NULL, received_at TEXT NOT NULL,
            text TEXT NOT NULL, matched_rules TEXT NOT NULL DEFAULT '',
            PRIMARY KEY (host_key, script_id, part))""",
        "CREATE INDEX IF NOT EXISTS idx_script_fragments_received ON script_fragments(received_at)",
    ]


def fragment_key(fields):
    """(host, script id, part, parts) for one fragment of a split block, else None."""
    if fields.get("event.kind") != "script_execution":
        return None
    try:
        part, parts = int(fields.get("script.part", "")), int(fields.get("script.parts", ""))
    except ValueError:
        return None
    script_id = str(fields.get("script.id", "")).strip().strip("{}").casefold()
    host = str(fields.get("host.name", "")).strip().rstrip(".").casefold()
    if not (2 <= parts <= MAX_PARTS and 1 <= part <= parts) or not script_id or not host:
        return None
    if len(script_id) > 100 or len(host) > 255:
        return None
    return host, script_id, part, parts


def observe(conn, fields, log_id, matched_rules=(), now=None):
    """Store one fragment; return the assembled block when it is complete.

    The caller owns the transaction. Returns None, or a dict with the
    assembled ``fields``, every fragment ``log_ids`` in part order and the
    rule ids that already ``matched`` an individual fragment.
    """
    key = fragment_key(fields)
    if key is None:
        return None
    host, script_id, part, parts = key
    now = now or datetime.now(timezone.utc)
    if getattr(conn, "backend", "sqlite") == "postgres":
        conn.execute("SELECT pg_advisory_xact_lock(hashtextextended(?, 1297302616))",
                     (host + "|" + script_id,))
    cutoff = (now - timedelta(seconds=RETENTION_SECONDS)).isoformat()
    conn.execute("DELETE FROM script_fragments WHERE received_at < ?", (cutoff,))
    conn.execute(
        "INSERT INTO script_fragments(host_key,script_id,part,parts,log_id,received_at,text,matched_rules) "
        "VALUES (?,?,?,?,?,?,?,?) ON CONFLICT (host_key,script_id,part) DO NOTHING",
        (host, script_id, part, parts, int(log_id), now.isoformat(),
         str(fields.get("script.text", ""))[:PART_LIMIT], ",".join(sorted(set(matched_rules)))))
    rows = conn.execute(
        "SELECT part,parts,log_id,text,matched_rules FROM script_fragments "
        "WHERE host_key=? AND script_id=? ORDER BY part", (host, script_id)).fetchall()
    if ([row["part"] for row in rows] != list(range(1, parts + 1))
            or any(row["parts"] != parts for row in rows)):
        return None
    conn.execute("DELETE FROM script_fragments WHERE host_key=? AND script_id=?", (host, script_id))
    text = "".join(row["text"] for row in rows)
    assembled = {k: v for k, v in fields.items() if k not in {"script.part", "script.parts"}}
    assembled.update({
        "script.text": text[:TOTAL_LIMIT],
        "script.reassembled": "true",
        "script.fragments": str(parts),
    })
    if len(text) > TOTAL_LIMIT:
        assembled["script.truncated"] = "true"
    matched = set()
    for row in rows:
        matched.update(rule for rule in (row["matched_rules"] or "").split(",") if rule)
    return {"fields": assembled, "log_ids": [int(row["log_id"]) for row in rows], "matched": matched}
