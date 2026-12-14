"""Explicit two-controller handover of Central admission, with receiver held."""
from datetime import timedelta
import hashlib
import hmac
import json
import os
from pathlib import Path
import stat
import uuid

import intelligent_probe as metadata
import intelligent_search as lifecycle
from probe_registry import Reject, check, now
from sensor_probe import b2_contract as b2, transport_contract as wire

KEYFILE_ENV = "MINISIEM_PROBE_HANDOVER_KEYS_FILE"
KIND = "intelligent_central_handover_v1"


def read_keys():
    filename = os.environ.get(KEYFILE_ENV)
    if not filename:
        raise Reject("HANDOVER_TRUST_UNAVAILABLE", 503)
    path = Path(filename)
    if not path.is_absolute() or path.is_symlink() or path.resolve() != path:
        raise Reject("HANDOVER_TRUST_UNAVAILABLE", 503)
    info = path.stat()
    if not stat.S_ISREG(info.st_mode) or (os.name == "posix" and info.st_mode & 0o027):
        raise Reject("HANDOVER_TRUST_UNAVAILABLE", 503)
    with path.open("rb") as reader:
        body = reader.read(65537)
    if len(body) > 65536:
        raise Reject("HANDOVER_TRUST_UNAVAILABLE", 503)
    keys = json.loads(body)
    if not isinstance(keys, dict):
        raise Reject("HANDOVER_TRUST_UNAVAILABLE", 503)
    return keys


def record_key(source_id):
    return "intelligent_handover_v1:" + source_id


def pair(registry, data, source_id, receiver_id):
    if source_id == receiver_id:
        raise Reject("DISTINCT_SUCCESSOR_REQUIRED")
    source, source_grant = lifecycle.access(registry, source_id, data)
    receiver, receiver_grant = lifecycle.access(registry, receiver_id, data)
    if (source["site_id"] != receiver["site_id"] or not registry.site_active(data, source)
            or source["status"] != "ACTIVE" or receiver["status"] != "ACTIVE"
            or source_grant["generation"] == receiver_grant["generation"]
            or source_grant["installation_id"] == receiver_grant["installation_id"]
            or source_grant["policy"] != receiver_grant["policy"]
            or source_grant.get("parser_profile") != receiver_grant.get("parser_profile")):
        raise Reject("HANDOVER_SCOPE_MISMATCH", 409)
    return (source, source_grant), (receiver, receiver_grant)


def participant(registry, group):
    probe, grant = group
    evidence = lifecycle.checkpoint_data(registry, probe, grant)
    return {"probe_id": probe["probe_id"], **b2.generation_scope(grant),
            "held_at": probe["intelligent_hold"], "checkpoint_sha256": wire.sha(evidence)}


def prepare(registry, source_id, receiver_id, transfer_local_work=False):
    check(wire.uid, receiver_id)
    if type(transfer_local_work) is not bool:
        raise Reject("INVALID_HANDOVER_MODE")
    conn = registry.conn
    lifecycle.require_durable_write(conn)
    with registry.change() as data:
        source, receiver = pair(registry, data, source_id, receiver_id)
        previous = metadata.load(conn, record_key(source_id))
        current = lifecycle.stamp(now())
        if previous and (previous["status"] == "RECEIVER_HELD"
                         or previous["plan"]["expires_at"] > current and previous["status"] == "PREPARED"):
            raise Reject("HANDOVER_ALREADY_PREPARED", 409)
        plan = {"kind": KIND, "version": 1, "handover_id": str(uuid.uuid4()),
                "site_id": source[0]["site_id"], "source": participant(registry, source),
                "receiver": participant(registry, receiver),
                "expires_at": lifecycle.stamp(now() + timedelta(minutes=10))}
        if transfer_local_work:
            plan["local_work"] = True
        for side in ("source", "receiver"):
            lock = "intelligent_handover_lock_v1:" + plan[side]["probe_id"]
            existing = metadata.load(conn, lock)
            if existing and existing["expires_at"] > current:
                raise Reject("PROBE_ALREADY_IN_HANDOVER", 409)
            lifecycle.save(conn, lock, {"handover_id": plan["handover_id"], "expires_at": plan["expires_at"]})
        lifecycle.save(conn, record_key(source_id), {"status": "PREPARED", "plan": plan})
        registry.audit("intelligent_handover_prepared", plan["handover_id"])
    return {"plan": plan, "sha256": wire.sha(plan), "execution_authorized": False}


def verify_attestation(report, plan, side, keys):
    require = ("controller_id", "handover_sha256", "side", "probe_id", "installation_id", "generation",
               "checkpoint_sha256", "capture_state", "signature")
    if plan.get("local_work"):
        require += ("work_sha256", "work_count", "fence_sha256")
    check(lambda doc: wire.fields(doc, require), report)
    controller = check(wire.uid, report["controller_id"])
    if plan.get("local_work"):
        status = "STOPPED_AND_PENDING_EXPORTED" if side == "source" else "STOPPED_AND_PENDING_IMPORTED"
    else:
        status = "STOPPED_AND_DRAINED" if side == "source" else "STOPPED_AND_READY"
    expected = {"handover_sha256": wire.sha(plan), "side": side, "capture_state": status,
                **{k: v for k, v in plan[side].items() if k != "held_at"}}
    if any(report[k] != v for k, v in expected.items()):
        raise Reject("HANDOVER_ATTESTATION_MISMATCH", 409)
    if plan.get("local_work"):
        for field in ("work_sha256", "fence_sha256"):
            check(b2.hexhash, report[field])
        check(lambda count: b2.integer(count, 0, 256), report["work_count"])
    trusted = keys.get(controller)
    if not isinstance(trusted, dict) or any(trusted.get(k) != report[k] for k in ("probe_id", "installation_id")):
        raise Reject("HANDOVER_CONTROLLER_DENIED", 403)
    secret = bytes.fromhex(check(b2.hexhash, trusted.get("key")))
    actual = check(b2.hexhash, report["signature"])
    expected_mac = hmac.new(secret, wire.canonical({k: v for k, v in report.items() if k != "signature"}),
                            hashlib.sha256).hexdigest()
    if not hmac.compare_digest(actual, expected_mac):
        raise Reject("HANDOVER_SIGNATURE_INVALID", 403)
    return controller, hashlib.sha256(secret).digest(), secret


def result(row):
    receipt = {"status": row["status"], "receiver_id": row["plan"]["receiver"]["probe_id"],
               "execution_authorized": False}
    if row.get("activation_permit"):
        receipt["host_release_permit"] = row["activation_permit"]
    if "lifecycle_revision" in row:
        receipt["lifecycle_revision"] = row["lifecycle_revision"]
    return receipt


def commit(registry, source_id, handover_sha256, source_report, receiver_report):
    check(b2.hexhash, handover_sha256)
    keys = read_keys()
    conn = registry.conn
    lifecycle.require_durable_write(conn)
    with registry.change() as data:
        row = metadata.load(conn, record_key(source_id))
        if not row or wire.sha(row["plan"]) != handover_sha256:
            raise Reject("HANDOVER_PIN_MISMATCH", 409)
        plan = row["plan"]
        if row["status"] == "RECEIVER_HELD":
            if row["report_hashes"] != [wire.sha(source_report), wire.sha(receiver_report)]:
                raise Reject("HANDOVER_COMMIT_CONFLICT", 409)
            return result(row)
        if row["status"] != "PREPARED" or plan["expires_at"] <= lifecycle.stamp(now()):
            raise Reject("HANDOVER_EXPIRED_OR_INVALID", 409)
        locks = ["intelligent_handover_lock_v1:" + plan[side]["probe_id"] for side in ("source", "receiver")]
        if any((metadata.load(conn, name) or {}).get("handover_id") != plan["handover_id"] for name in locks):
            raise Reject("HANDOVER_LOCK_MISMATCH", 409)
        source, receiver = pair(registry, data, source_id, plan["receiver"]["probe_id"])
        if any(participant(registry, group) != plan[side]
               for side, group in (("source", source), ("receiver", receiver))):
            raise Reject("HANDOVER_CHECKPOINT_DRIFT", 409)
        left = verify_attestation(source_report, plan, "source", keys)
        right = verify_attestation(receiver_report, plan, "receiver", keys)
        if left[0] == right[0] or left[1] == right[1]:
            raise Reject("INDEPENDENT_HANDOVER_CONTROLLERS_REQUIRED", 403)
        if plan.get("local_work") and any(source_report[field] != receiver_report[field]
                                          for field in ("work_sha256", "work_count")):
            raise Reject("HANDOVER_WORK_INVENTORY_MISMATCH", 409)
        donor, target = source[0], receiver[0]
        registry.clear_online(data, donor)
        registry.retire(registry.credentials(data, donor), "current")
        donor["status"] = "REVOKED"
        donor["intelligent_lifecycle_revision"] += 1
        target["intelligent_lifecycle_revision"] += 1
        row.update(status="RECEIVER_HELD", report_hashes=[wire.sha(source_report), wire.sha(receiver_report)],
                   lifecycle_revision=target["intelligent_lifecycle_revision"])
        if plan.get("local_work"):
            permit = {"kind": "intelligent_receiver_host_release_v1", "handover_sha256": wire.sha(plan),
                      "receiver_id": target["probe_id"], "installation_id": plan["receiver"]["installation_id"],
                      "generation": plan["receiver"]["generation"], "controller_id": right[0],
                      "fence_sha256": receiver_report["fence_sha256"], "work_sha256": receiver_report["work_sha256"],
                      "work_count": receiver_report["work_count"], "execution_authorized": False}
            permit["signature"] = hmac.new(right[2], wire.canonical(permit), hashlib.sha256).hexdigest()
            row["activation_permit"] = permit
        lifecycle.save(conn, record_key(source_id), row)
        for name in locks:
            conn.execute("DELETE FROM app_config WHERE key=?", (name,))
        registry.audit("intelligent_handover_committed", plan["handover_id"])
        return result(row)
