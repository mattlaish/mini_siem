"""R49 Intelligent Probe metadata admission, isolated from raw ingest."""
from datetime import timezone
import json
import uuid

from probe_registry import Reject, check, now, state
from sensor_probe import b2_contract as b2, transport_contract as wire

CAPABILITY = "/api/v1/intelligent-probes/metadata/capability"
METADATA = "/api/v1/intelligent-probes/metadata"
MAX_ENTRIES = 5000
MAX_RECEIPTS = 1500
MAX_POLICY = 64 * 1024


def mode(probe):
    return probe.get("mode", "collector")


def activate_policy(registry, probe_id, body):
    fields = {"version", "policy_revision", "policy"}
    version = body.get("version")
    if type(version) is not int or version != 2:
        raise Reject("INVALID_METADATA_VERSION")
    fields.update(b2.GENERATION_KEYS)
    if not fields <= body.keys() <= fields | {"parser_profile"}:
        raise Reject("INVALID_METADATA_POLICY")
    check(b2.policy, body["policy"])
    revision = check(lambda n: b2.integer(n, 1, 2**31 - 1), body["policy_revision"])
    if len(check(wire.canonical, body)) > MAX_POLICY:
        raise Reject("METADATA_POLICY_TOO_LARGE", 413)
    grant = {"policy": body["policy"], "policy_revision": revision, **check(b2.generation_scope, body)}
    if "parser_profile" in body:
        grant.update(check(b2.parser_scope, body))
    with registry.change() as data:
        probe = registry.find(data, "probes", probe_id)
        if mode(probe) != "intelligent" or probe["status"] == "REVOKED":
            raise Reject("INTELLIGENT_PROBE_REQUIRED", 403)
        key = prefix(probe_id) + "grant"
        existing = load(registry.conn, key)
        if existing is not None and existing != grant:
            raise Reject("METADATA_POLICY_ALREADY_PINNED", 409)
        if existing is None:
            insert(registry.conn, key, grant)
            registry.audit("metadata_policy_pinned", probe_id)
        return b2.capability(probe["site_id"], probe_id, grant)


def authenticate(registry, secret, locked=False):
    probe, _ = registry.authenticate(state(registry.conn, locked=locked), secret)
    if mode(probe) != "intelligent":
        raise Reject("INTELLIGENT_PROBE_REQUIRED", 403)
    if probe.get("intelligent_hold") is not None:
        raise Reject("INTELLIGENT_PROBE_HELD", 403)
    grant = load(registry.conn, prefix(probe["probe_id"]) + "grant")
    if grant is None:
        raise Reject("METADATA_POLICY_REQUIRED", 403)
    return probe, grant


def capability(registry, secret):
    probe, grant = authenticate(registry, secret)
    return b2.capability(probe["site_id"], probe["probe_id"], grant)


def prefix(probe_id):
    return "probe_metadata_v1:" + probe_id + ":"


def prefix_clause(conn, key_prefix):
    """Index-friendly SQL predicate matching ``app_config.key`` starting with ``key_prefix``."""
    if conn.backend == "postgres":
        escaped = key_prefix.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        return "key LIKE ? ESCAPE '\\'", (escaped + "%",)
    return "key>=? AND key<?", (key_prefix, key_prefix[:-1] + chr(ord(key_prefix[-1]) + 1))


def load(conn, key):
    row = conn.execute("SELECT value FROM app_config WHERE key=?", (key,)).fetchone()
    return json.loads(row["value"]) if row else None


def insert(conn, key, value):
    conn.execute("INSERT INTO app_config(key,value) VALUES(?,?)",
                 (key, wire.canonical(value).decode("utf-8")))


def entry_keys(namespace, entry):
    event_id = entry["event_id"]
    return namespace + "identity:" + event_id, namespace + "entry:" + event_id + ":" + entry["projection_revision"]


def accept(registry, secret, batch):
    check(b2.batch, batch)
    conn = registry.conn
    try:
        if conn.backend == "postgres":
            conn.execute("SET LOCAL synchronous_commit=on")
        else:
            conn.execute("PRAGMA synchronous=FULL")
        probe, grant = authenticate(registry, secret, locked=True)
        if batch["probe_id"] != probe["probe_id"]:
            raise Reject("PROBE_ID_MISMATCH", 403)
        cap = b2.capability(probe["site_id"], probe["probe_id"], grant)
        if (batch["policy_revision"] != cap["policy_revision"] or batch["version"] != cap["version"]
                or b2.generation_scope(batch) != b2.generation_scope(grant)):
            raise Reject("METADATA_SCOPE_MISMATCH", 409)
        namespace = prefix(probe["probe_id"])
        batch_key = namespace + "batch:" + batch["batch_id"]
        digest = wire.sha(batch)
        old = load(conn, batch_key)
        if old is not None:
            if old["payload_sha256"] != digest:
                raise Reject("METADATA_BATCH_CONFLICT", 409)
            for entry in batch["entries"]:
                ikey, ekey = entry_keys(namespace, entry)
                if load(conn, ikey) != wire.sha(b2.identity(entry)) or load(conn, ekey) != entry:
                    raise Reject("METADATA_RECEIPT_INCOMPLETE", 503)
            b2.ack(batch, old)
            conn.commit()
            return old
        identities, entries = {}, {}
        for entry in batch["entries"]:
            try:
                b2.permitted(entry, grant["policy"])
                b2.check_parser(entry, cap)
            except (ValueError, TypeError, KeyError):
                raise Reject("METADATA_FIELD_OR_SOURCE_DENIED", 403) from None
            ikey, ekey = entry_keys(namespace, entry)
            identity = wire.sha(b2.identity(entry))
            stored = identities.get(ikey) or load(conn, ikey)
            if stored is None:
                identities[ikey] = identity
            elif stored != identity:
                raise Reject("METADATA_EVENT_ID_CONFLICT", 409)
            stored = load(conn, ekey)
            if stored is None:
                entries[ekey] = entry
            elif stored != entry:
                raise Reject("METADATA_PROJECTION_CONFLICT", 409)
        usage_key = namespace + "usage"
        used = load(conn, usage_key) or {"receipts": 0, "entries": 0}
        new_count = len(entries)
        size = len(batch["entries"])
        if used["receipts"] >= MAX_RECEIPTS or used["entries"] + new_count > MAX_ENTRIES:
            raise Reject("METADATA_CAPACITY", 503)
        for key, item in (*identities.items(), *entries.items()):
            insert(conn, key, item)
        stamp = now().astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")
        ack = {
            "kind": b2.ACK_V2, "version": 2,
            "probe_id": probe["probe_id"], "batch_id": batch["batch_id"], "payload_sha256": digest,
            "event_count": size, "new_events": new_count, "duplicate_events": size - new_count,
            "metadata_receipt": str(uuid.uuid4()), "accepted_at": stamp,
        }
        b2.ack(batch, ack)
        insert(conn, batch_key, ack)
        used = {"entries": used["entries"] + new_count, "receipts": used["receipts"] + 1}
        conn.execute("INSERT INTO app_config(key,value) VALUES(?,?) "
                     "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                     (usage_key, json.dumps(used)))
        conn.commit()
        return ack
    except BaseException:
        conn.rollback()
        raise


def status(registry, probe_id):
    conn = registry.conn
    probe = registry.find(state(conn), "probes", probe_id)
    if mode(probe) != "intelligent":
        raise Reject("INTELLIGENT_PROBE_REQUIRED", 403)
    grant = load(conn, prefix(probe_id) + "grant")
    used = load(conn, prefix(probe_id) + "usage") or {"entries": 0, "receipts": 0}
    return {"probe_id": probe_id, "site_id": probe["site_id"], "status": probe["status"],
            "lifecycle_revision": probe.get("intelligent_lifecycle_revision", 0),
            "held": probe.get("intelligent_hold") is not None,
            "capability": b2.capability(probe["site_id"], probe_id, grant) if grant else None,
            "usage": used, "limits": {"entries": MAX_ENTRIES, "receipts": MAX_RECEIPTS}}


def entries(registry, probe_id, after=None):
    conn = registry.conn
    probe = registry.find(state(conn), "probes", probe_id)
    if mode(probe) != "intelligent":
        raise Reject("INTELLIGENT_PROBE_REQUIRED", 403)
    base = prefix(probe_id) + "entry:"
    cursor = base
    if after is not None:
        event_id, delim, revision = after.partition(":")
        if len(after) > 150 or not delim:
            raise Reject("INVALID_METADATA_CURSOR")
        check(wire.uid, event_id)
        check(b2.revision, revision)
        cursor += after
    clause, params = prefix_clause(conn, base)
    query_sql = "SELECT key,value FROM app_config WHERE " + clause + " AND key>? ORDER BY key LIMIT ?"
    rows = conn.execute(query_sql, (*params, cursor, 101)).fetchall()
    return {"probe_id": probe_id, "entries": [json.loads(row["value"]) for row in rows[:100]],
            "next_after": rows[99]["key"][len(base):] if len(rows) > 100 else None}
