"""Names, aliases and tags for log sources (Sources page).

A source is keyed exactly as collection status keys it
(ingest_journal.source_key): the sender IP address, or the case-folded cloud
connection name. Each source's properties are one app_config row
(``source_properties_v1:<key>``), so saving one source never rewrites another.

Properties are descriptive inventory only: they never change how events are
received, stored, owned or detected. A name or alias identifies one source:
two sources cannot share a name or alias (case-insensitive), so a name or
alias can later be resolved to one source.
"""
from datetime import datetime, timezone
import ipaddress
import json
import re

from ingest_journal import source_key

PREFIX = "source_properties_v1:"
MAX_NAME = 80
MAX_ALIASES = 10
MAX_TAGS = 10
MAX_TAG = 32
TAG_PATTERN = re.compile(r"^[a-z0-9][a-z0-9 ._:/-]*$")
CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def _text(value, label, limit):
    if not isinstance(value, str):
        raise ValueError(f"{label} must be text")
    value = " ".join(value.split())
    if CONTROL.search(value):
        raise ValueError(f"{label} contains control characters")
    if len(value) > limit:
        raise ValueError(f"{label} is longer than {limit} characters")
    return value


def _list(value, label):
    if value is None:
        return []
    if isinstance(value, str):
        value = value.split(",")
    if not isinstance(value, list):
        raise ValueError(f"{label} must be a list")
    return value


def validate(body):
    """{"name", "aliases", "tags"} cleaned, or ValueError."""
    if not isinstance(body, dict):
        raise ValueError("Expected a JSON object")
    unknown = set(body) - {"source", "name", "aliases", "tags"}
    if unknown:
        raise ValueError("Unknown field: " + ", ".join(sorted(unknown)))
    name = _text(body.get("name") or "", "Name", MAX_NAME)
    aliases, seen = [], {name.casefold()} if name else set()
    for raw in _list(body.get("aliases"), "Aliases"):
        alias = _text(raw, "Alias", MAX_NAME)
        if alias and alias.casefold() not in seen:
            seen.add(alias.casefold())
            aliases.append(alias)
    if len(aliases) > MAX_ALIASES:
        raise ValueError(f"At most {MAX_ALIASES} aliases")
    tags = []
    for raw in _list(body.get("tags"), "Tags"):
        tag = _text(raw, "Tag", MAX_TAG).lower()
        if not tag:
            continue
        if not TAG_PATTERN.match(tag):
            raise ValueError(f"Tag {tag!r}: use letters, digits, spaces and . _ : / -")
        if tag not in tags:
            tags.append(tag)
    if len(tags) > MAX_TAGS:
        raise ValueError(f"At most {MAX_TAGS} tags")
    return {"name": name, "aliases": aliases, "tags": sorted(tags)}


def key_for(source):
    if not isinstance(source, str) or not source.strip() or len(source) > 255:
        raise ValueError("Choose a source")
    return source_key(source)


def all_properties(conn):
    """{source key: {"source", "name", "aliases", "tags", "updated_by", "updated_at"}}."""
    rows = conn.execute("SELECT key, value FROM app_config WHERE key LIKE ?", (PREFIX + "%",)).fetchall()
    out = {}
    for r in rows:
        try:
            value = json.loads(r["value"])
        except (TypeError, ValueError):
            continue
        if isinstance(value, dict):
            out[r["key"][len(PREFIX):]] = value
    return out


def save(conn, body, username):
    """Store (or clear, when everything is empty) one source's properties.

    Returns (source key, stored value or None). Caller audits and commits.
    """
    if not isinstance(body, dict):
        raise ValueError("Expected a JSON object")
    key = key_for(body.get("source"))
    value = validate(body)
    wanted = {value["name"].casefold()} - {""} | {a.casefold() for a in value["aliases"]}
    for other, props in all_properties(conn).items():
        if other == key:
            continue
        taken = {props.get("name", "").casefold()} - {""} | {a.casefold() for a in props.get("aliases", [])}
        clash = sorted(wanted & taken)
        if clash:
            raise ValueError(f"{clash[0]!r} is already the name or an alias of source {props.get('source') or other}")
    if not (value["name"] or value["aliases"] or value["tags"]):
        conn.execute("DELETE FROM app_config WHERE key=?", (PREFIX + key,))
        return key, None
    stored = {"source": key, **value, "updated_by": username,
              "updated_at": datetime.now(timezone.utc).isoformat()}
    conn.execute("INSERT INTO app_config(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                 (PREFIX + key, json.dumps(stored, sort_keys=True)))
    return key, stored


def sender_key(value):
    """source_key for a stored sender. PostgreSQL inet text carries a host
    prefix ("192.0.2.10/32", "2001:db8::1/128"), which names the same address."""
    text = str(value or "").strip()
    try:
        iface = ipaddress.ip_interface(text)
    except ValueError:
        return source_key(text)
    if iface.network.prefixlen == iface.max_prefixlen:
        return str(iface.ip)
    return source_key(text)


def display(found, value):
    """{"name", "aliases", "tags"} for a stored log's sender (peer_ip, else source_ip), or None."""
    if not found or not value:
        return None
    props = found.get(sender_key(value))
    if not props:
        return None
    return {"name": props.get("name", ""), "aliases": props.get("aliases", []), "tags": props.get("tags", [])}


def resolve(found, text):
    """The source key whose name or alias is ``text`` (case-insensitive), or None."""
    wanted = " ".join(str(text or "").split()).casefold()
    if not wanted:
        return None
    for key, props in found.items():
        if wanted == props.get("name", "").casefold() or wanted in {a.casefold() for a in props.get("aliases", [])}:
            return key
    return None
