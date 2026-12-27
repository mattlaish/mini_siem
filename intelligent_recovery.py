"""Sealed, additive recovery of held Intelligent Probe Central state."""
import hashlib
import hmac
import json
import re

import intelligent_probe as metadata
import intelligent_search as lifecycle
from probe_registry import Reject, check
from sensor_probe import b2_contract as b2, transport_contract as wire
import secretbox

KEY = "intelligent_probe_recovery_key_v1"
KIND = "intelligent_central_recovery_v1"
MAX_BYTES = 16 * 1024 * 1024
MAX_REQUEST = ((MAX_BYTES + 67) // 3 + 1) * 4 + 4096
MAX_ROWS = 15000
NAME = re.compile(
    r"^(grant|usage|identity:[0-9a-f-]{36}|entry:[0-9a-f-]{36}:[a-z0-9-]+:[0-9]+"
    r"|batch:[0-9a-f-]{36}|rules:(head|[1-9][0-9]*)"
    r"|findings:(usage|item:[0-9a-f]{64}|batch:[0-9a-f-]{36})"
    r"|lifecycle:(jobs|job:[0-9a-f-]{36}))$"
)


def digest(token):
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def key(conn, create=False):
    value = metadata.load(conn, KEY)
    if not value and create:
        value = secretbox.generate_master()
        metadata.insert(conn, KEY, value)
    if not value:
        raise Reject("RECOVERY_KEY_UNAVAILABLE", 409)
    return value


def identity(registry, probe_id, data):
    probe, grant = lifecycle.access(registry, probe_id, data)
    if probe.get("intelligent_hold") is None or probe["status"] != "ACTIVE" or not registry.site_active(data, probe):
        raise Reject("ACTIVE_HOLD_REQUIRED_FOR_RECOVERY", 409)
    return {"probe_id": probe_id, "site_id": probe["site_id"], **b2.generation_scope(grant),
            "grant_sha256": wire.sha(grant), "lifecycle_revision": probe["intelligent_lifecycle_revision"],
            "held_at": probe["intelligent_hold"]}


def rows(conn, namespace):
    result = {}
    used = 0
    clause, params = metadata.prefix_clause(conn, namespace)
    query_sql = "SELECT key,value FROM app_config WHERE " + clause + " ORDER BY key LIMIT ?"
    cursor = conn.execute(query_sql, (*params, MAX_ROWS + 1))
    while chunk := cursor.fetchmany(64):
        for row in chunk:
            suffix = row["key"][len(namespace):]
            used += len(row["value"].encode("utf-8")) + len(suffix) + 16
            if used > MAX_BYTES or len(result) >= MAX_ROWS:
                raise Reject("RECOVERY_BACKUP_LIMIT", 413)
            result[suffix] = json.loads(row["value"])
    return result


def validate_items(items):
    if not isinstance(items, dict) or not 1 <= len(items) <= MAX_ROWS or "grant" not in items:
        raise Reject("INVALID_RECOVERY_INVENTORY")
    for suffix, item in items.items():
        if not NAME.fullmatch(suffix):
            raise Reject("RECOVERY_KEY_OUTSIDE_SCOPE", 409)
        if suffix.startswith("lifecycle:job:") and (not isinstance(item, dict)
                or item.get("status") in lifecycle.OPEN or item.get("lease") is not None):
            raise Reject("RECOVERY_BACKUP_CONTAINS_LIVE_SEARCH", 409)


def seal(registry, probe_id):
    conn = registry.conn
    lifecycle.require_durable_write(conn)
    with registry.change() as data:
        binding = identity(registry, probe_id, data)
        items = rows(conn, metadata.prefix(probe_id))
        validate_items(items)
        plain = wire.canonical({"kind": KIND, "version": 1, "binding": binding,
                                "execution_authorized": False, "items": items})
        if len(plain) > MAX_BYTES:
            raise Reject("RECOVERY_BACKUP_LIMIT", 413)
        token = secretbox.encrypt(plain.decode("utf-8"), key(conn, create=True))
        registry.audit("intelligent_recovery_sealed", probe_id)
        return {"backup": token, "sha256": digest(token), "entries": len(items),
                "lifecycle_revision": binding["lifecycle_revision"], "execution_authorized": False}


def unseal(conn, backup, sha256):
    check(b2.hexhash, sha256)
    if (not isinstance(backup, str) or not backup.isascii()
            or not 1 <= len(backup) <= MAX_REQUEST - 4096
            or not hmac.compare_digest(digest(backup), sha256)):
        raise Reject("RECOVERY_BACKUP_PIN_MISMATCH", 409)
    # A missing key never creates a new key or alters active state.
    master = key(conn)
    try:
        raw = secretbox.decrypt(backup, master).encode("utf-8")
        document = b2.decode(raw, lambda value: wire.fields(
            value, ("kind", "version", "binding", "execution_authorized", "items")), MAX_BYTES)
    except (ValueError, TypeError, KeyError, RecursionError):
        raise Reject("INVALID_RECOVERY_BACKUP", 409) from None
    if (document["kind"] != KIND or type(document["version"]) is not int or document["version"] != 1
            or document["execution_authorized"] is not False):
        raise Reject("INVALID_RECOVERY_BACKUP", 409)
    validate_items(document["items"])
    return document


def restore(registry, probe_id, backup, sha256, expected_revision):
    check(lambda rev: b2.integer(rev, 1, 2**31 - 1), expected_revision)
    conn = registry.conn
    document = unseal(conn, backup, sha256)
    lifecycle.require_durable_write(conn)
    with registry.change() as data:
        current = identity(registry, probe_id, data)
        if expected_revision != current["lifecycle_revision"] or document["binding"] != current:
            raise Reject("RECOVERY_BINDING_MISMATCH", 409)
        namespace = metadata.prefix(probe_id)
        existing = rows(conn, namespace)
        saved = document["items"]
        if existing.keys() - saved.keys() or any(wire.sha(item) != wire.sha(saved[k]) for k, item in existing.items()):
            raise Reject("RECOVERY_TARGET_DIVERGED", 409)
        restored = saved.keys() - existing.keys()
        for suffix in sorted(restored):
            metadata.insert(conn, namespace + suffix, saved[suffix])
        registry.audit("intelligent_recovery_restored", probe_id)
        return {"status": "RESTORED_HELD", "restored": len(restored), "already_present": len(existing),
                "lifecycle_revision": current["lifecycle_revision"], "execution_authorized": False}
