"""Scope-checked B3 threshold findings, retained separately from Central alerts."""
import json
import uuid

import intelligent_probe as metadata
import probe_rule_packages as packages
from probe_registry import Reject, check, now
from sensor_probe import b2_contract as b2, transport_contract as wire

PATH = "/api/v1/intelligent-probes/alerts/summary"
BATCH = "intelligent_alert_summary_v1"
ACK = "intelligent_alert_summary_ack_v1"
IDENTITY = ("installation_id", "site_id", "probe_id", "generation", "policy_revision")
REF_KEYS = (*IDENTITY, "event_id", "content_sha256", "raw_sha256", "origin", "received_at", "coverage")
SUMMARY_KEYS = ("finding_id", "package_revision", "package_sha256", "profile_sha256", "rule_revision",
                "kind", "rule", "severity", "decision", "evidence_count", "evidence_sha256",
                "origins", "coverage", "first_received_at", "last_received_at", "evidence_references")
MAX_FINDINGS = 1000
MAX_BATCHES = 500


def validate(batch):
    wire.fields(batch, ("kind", "version", "probe_id", "authority_sha256", "batch_id", "created_at", "entries"))
    if batch["kind"] != BATCH or type(batch["version"]) is not int or batch["version"] != 1:
        raise ValueError("Invalid B3 version")
    wire.uid(batch["probe_id"])
    wire.uid(batch["batch_id"])
    wire.timestamp(batch["created_at"])
    b2.hexhash(batch["authority_sha256"])
    entries = batch["entries"]
    if not isinstance(entries, list) or not 1 <= len(entries) <= 64:
        raise ValueError("Invalid B3 batch size")
    ids = set()
    for entry in entries:
        wire.fields(entry, SUMMARY_KEYS)
        for k in ("finding_id", "package_sha256", "profile_sha256", "evidence_sha256"):
            b2.hexhash(entry[k])
        if entry["finding_id"] in ids:
            raise ValueError("Duplicate finding")
        ids.add(entry["finding_id"])
        b2.integer(entry["package_revision"], 1, packages.MAX_VERSIONS)
        b2.integer(entry["rule_revision"], 0, 2**31 - 1)
        if entry["kind"] != "builtin" or entry["decision"] != "PROMOTED":
            raise ValueError("Evidence-bound built-in findings required")
        refs = entry["evidence_references"]
        if not isinstance(refs, list) or len(refs) != b2.integer(entry["evidence_count"], 1, 4096):
            raise ValueError("B3 evidence count")
        for ref in refs:
            wire.fields(ref, REF_KEYS)
            for field in (*IDENTITY[:-1], "event_id"):
                wire.uid(ref[field])
            b2.integer(ref["policy_revision"], 1, 2**31 - 1)
            for field in ("raw_sha256", "content_sha256"):
                b2.hexhash(ref[field])
            wire.ip(ref["origin"])
            wire.timestamp(ref["received_at"])
            if ref["coverage"] not in ("OBSERVED", "PARTIAL"):
                raise ValueError("B3 reference coverage")
        cover = "PARTIAL" if any(ref["coverage"] == "PARTIAL" for ref in refs) else "OBSERVED"
        clocks = [ref["received_at"] for ref in refs]
        if (len({ref["event_id"] for ref in refs}) != len(refs) or wire.sha(refs) != entry["evidence_sha256"]
                or entry["origins"] != sorted({ref["origin"] for ref in refs}) or entry["coverage"] != cover
                or entry["first_received_at"] != min(clocks) or entry["last_received_at"] != max(clocks)):
            raise ValueError("B3 summary evidence drift")
    return batch


def evidence(registry, namespace, reference):
    base = namespace + "entry:" + reference["event_id"] + ":"
    conn = registry.conn
    query = conn.execute("SELECT value FROM app_config WHERE SUBSTR(key,1,?)=?",
                         (len(base), base))
    identity = metadata.load(conn, namespace + "identity:" + reference["event_id"])
    for row in query.fetchall():
        item = json.loads(row["value"])
        if (wire.sha(b2.identity(item)) == identity
                and all(item[key] == reference[key] for key in ("received_at", "raw_sha256", "content_sha256"))
                and item["origin_ip"] == reference["origin"]):
            return
    raise Reject("FINDING_METADATA_EVIDENCE_REQUIRED", 409)


def accept(registry, secret, batch):
    from intelligent_search import require_durable_write, save, stamp

    conn = registry.conn
    require_durable_write(conn)
    with registry.change():
        probe, grant = metadata.authenticate(registry, secret)
        probe_id = probe["probe_id"]
        if batch["probe_id"] != probe_id:
            raise Reject("FINDING_PROBE_MISMATCH", 403)
        namespace = metadata.prefix(probe_id)
        batch_key = namespace + "findings:batch:" + batch["batch_id"]
        old = metadata.load(conn, batch_key)
        digest = wire.sha(batch)
        if old and old["payload_sha256"] != digest:
            raise Reject("FINDING_BATCH_CONFLICT", 409)
        pending = []
        for entry in batch["entries"]:
            package = packages.fetch(registry, secret, {"authority_sha256": batch["authority_sha256"],
                                                       "revision": entry["package_revision"]})
            profile = package["profile"]
            active_rule = next((rule for rule in profile["detection"]["rules"] if rule["id"] == entry["rule"]), None)
            if (wire.sha(package) != entry["package_sha256"] or wire.sha(profile) != entry["profile_sha256"]
                    or profile["detection"]["revision"] != entry["rule_revision"] or not active_rule
                    or not active_rule["enabled"] or active_rule["kind"] != "builtin" or "threshold" not in active_rule
                    or entry["severity"] != active_rule["severity"] or entry["evidence_count"] < active_rule["threshold"]):
                raise Reject("FINDING_RULE_PACKAGE_MISMATCH", 409)
            for ref in entry["evidence_references"]:
                if (ref["probe_id"] != probe_id or ref["site_id"] != probe["site_id"]
                        or any(ref[k] != grant[k] for k in ("installation_id", "generation", "policy_revision"))
                        or ref["origin"] not in profile["sources"]):
                    raise Reject("FINDING_SCOPE_DENIED", 403)
                evidence(registry, namespace, ref)
            key = namespace + "findings:item:" + entry["finding_id"]
            prior = metadata.load(conn, key)
            if prior is not None and prior != entry:
                raise Reject("FINDING_ID_CONFLICT", 409)
            if prior is None:
                pending.append((key, entry))
        if old:
            if pending:
                raise Reject("FINDING_RECEIPT_INCOMPLETE", 503)
            return old
        usage_key = namespace + "findings:usage"
        usage = metadata.load(conn, usage_key) or {"findings": 0, "batches": 0}
        if usage["findings"] + len(pending) > MAX_FINDINGS or usage["batches"] >= MAX_BATCHES:
            raise Reject("FINDING_CAPACITY", 503)
        for key, entry in pending:
            metadata.insert(conn, key, entry)
        size = len(batch["entries"])
        receipt = {"kind": ACK, "version": 1, "probe_id": probe_id, "authority_sha256": batch["authority_sha256"],
                   "batch_id": batch["batch_id"], "payload_sha256": digest, "finding_count": size,
                   "new_findings": len(pending), "duplicate_findings": size - len(pending),
                   "alert_receipt": str(uuid.uuid4()), "accepted_at": stamp(now())}
        metadata.insert(conn, batch_key, receipt)
        save(conn, usage_key, {"findings": usage["findings"] + len(pending), "batches": usage["batches"] + 1})
        registry.audit("intelligent_findings_committed", probe_id)
        return receipt


def inspect(registry, probe_id, after=None):
    from probe_registry import state

    probe = registry.find(state(registry.conn), "probes", probe_id)
    if metadata.mode(probe) != "intelligent":
        raise Reject("INTELLIGENT_PROBE_REQUIRED", 403)
    base = metadata.prefix(probe_id) + "findings:item:"
    cursor = base + (check(b2.hexhash, after) if after is not None else "")
    rows = registry.conn.execute(
        "SELECT key,value FROM app_config WHERE SUBSTR(key,1,?)=? AND key>? ORDER BY key LIMIT ?",
        (len(base), base, cursor, 51),
    ).fetchall()
    return {"probe_id": probe_id,
            "entries": [{k: v for k, v in json.loads(row["value"]).items() if k != "evidence_references"}
                        for row in rows[:50]],
            "next_after": rows[49]["key"][len(base):] if len(rows) > 50 else None}
