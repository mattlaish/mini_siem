"""Analyst labels for IPs, hosts and accounts (13.4).

One label per entity, shared by everyone: a short label ("Domain controller"),
an importance, an owner and a note. Labels are display-only context; they never
change alert severity or detection rules. Only the label and importance are
given to the AI; owner and note stay inside mini-SIEM.
"""
from datetime import datetime, timezone

import entity_context

CRITICALITY = ("low", "medium", "high", "critical")
LIMITS = {"label": 60, "owner": 120, "note": 500}


def key(kind, value):
    """(kind, value_key, display value) or ValueError."""
    kind, value = entity_context.normalize(kind, value)
    return kind, (value if kind == "ip" else value.casefold()), value


def _row(r):
    return {k: r[k] for k in ("kind", "value", "label", "criticality", "owner", "note", "updated_by", "updated_at")}


def get(conn, kind, value):
    kind, value_key, _ = key(kind, value)
    r = conn.execute("SELECT * FROM entity_labels WHERE kind=? AND value_key=?", (kind, value_key)).fetchone()
    return _row(r) if r else None


def lookup(conn, pairs):
    """Labels for many (kind, value) pairs: {(kind, value_key): label}. Invalid pairs are skipped."""
    wanted = {}
    for kind, value in pairs:
        try:
            k, value_key, _ = key(kind, value)
        except ValueError:
            continue
        wanted.setdefault(k, set()).add(value_key)
    found = {}
    for kind, keys in wanted.items():
        keys = sorted(keys)
        for offset in range(0, len(keys), 500):
            chunk = keys[offset:offset + 500]
            sql = ("SELECT * FROM entity_labels WHERE kind=? AND value_key IN ("
                   + ",".join("?" * len(chunk)) + ")")          # placeholders only
            for r in conn.execute(sql, [kind] + chunk).fetchall():
                found[(r["kind"], r["value_key"])] = _row(r)
    return found


def label_for(found, kind, value):
    try:
        k, value_key, _ = key(kind, value)
    except ValueError:
        return None
    return found.get((k, value_key))


def save(conn, kind, value, body, actor):
    """Validate and upsert; caller audits and commits. Returns (before, after)."""
    kind, value_key, display = key(kind, value)
    if not isinstance(body, dict):
        raise ValueError("Send label, importance, owner and note")
    clean = {}
    for field, limit in LIMITS.items():
        text = body.get(field, "")
        if not isinstance(text, str) or len(text.strip()) > limit:
            raise ValueError(f"{field.capitalize()} must be text of at most {limit} characters")
        clean[field] = text.strip()
    if not clean["label"]:
        raise ValueError("Enter a label")
    criticality = str(body.get("criticality") or "medium").strip().lower()
    if criticality not in CRITICALITY:
        raise ValueError("Importance must be low, medium, high or critical")
    before = get(conn, kind, value)
    now = datetime.now(timezone.utc).isoformat()
    conn.execute(
        "INSERT INTO entity_labels(kind,value_key,value,label,criticality,owner,note,updated_by,updated_at) "
        "VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(kind,value_key) DO UPDATE SET value=excluded.value, "
        "label=excluded.label, criticality=excluded.criticality, owner=excluded.owner, note=excluded.note, "
        "updated_by=excluded.updated_by, updated_at=excluded.updated_at",
        (kind, value_key, display, clean["label"], criticality, clean["owner"], clean["note"], actor, now))
    return before, get(conn, kind, value)


def delete(conn, kind, value):
    kind, value_key, _ = key(kind, value)
    before = get(conn, kind, value)
    conn.execute("DELETE FROM entity_labels WHERE kind=? AND value_key=?", (kind, value_key))
    return before


def ai_lines(found_labels):
    """Lines for the AI triage prompt: the entity in a form redaction recognizes
    (``host:``/``account:`` prefixes, IP patterns), then label and importance
    only, never owner or note. "; " keeps the line intact under strict
    redaction, which cuts " | " lines as raw log text."""
    word = {"ip": "ip", "host": "host", "account": "account"}
    return [f"{word[l['kind']]}: {l['value']}; label: {l['label']}; importance: {l['criticality']}"
            for l in found_labels]
