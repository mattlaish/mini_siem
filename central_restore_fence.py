"""Fence Track B in a newly restored Central database before exposing it."""
import uuid

import intelligent_probe as metadata
import intelligent_search as lifecycle
from probe_registry import KEY, Registry, now
from sensor_probe import b2_contract as b2

RESTORE_RECORD = "intelligent_central_restore_v1"


def fence_restored_central(conn, archive_sha256):
    """Use only on a separately restored target, before any runtime starts."""
    b2.hexhash(archive_sha256)
    row = conn.execute("SELECT MAX(version) AS n FROM schema_migrations").fetchone()
    if int(row["n"] or 0) != 45:
        raise ValueError("Central restore fence requires schema 45")
    if metadata.load(conn, KEY) is None:
        return {"intelligent_held": 0, "cancelled_searches": 0, "execution_authorized": False}
    registry = Registry(conn, "restore-owner", "offline")
    lifecycle.require_durable_write(conn)
    with registry.change() as data:
        held, cancelled = 0, 0
        started = lifecycle.stamp(now())
        for probe_id, probe in data["probes"].items():
            if metadata.mode(probe) != "intelligent":
                continue
            probe["intelligent_hold"] = started
            probe["intelligent_lifecycle_revision"] = probe.get("intelligent_lifecycle_revision", 0) + 1
            probe.pop("rotation_until", None)
            registry.retire(registry.credentials(data, probe), "replacement")
            held += 1
            for job_id in metadata.load(conn, lifecycle.key(probe_id, "jobs")) or []:
                record = lifecycle.job_record(registry, probe_id, job_id)
                if record["status"] in lifecycle.OPEN:
                    record.update(status="CANCELLED", lease=None)
                    lifecycle.save(conn, lifecycle.key(probe_id, "job:" + job_id), record)
                    cancelled += 1
            handover_key = "intelligent_handover_v1:" + probe_id
            record = metadata.load(conn, handover_key)
            if record and record["status"] == "PREPARED":
                record["status"] = "CANCELLED_BY_RESTORE"
                lifecycle.save(conn, handover_key, record)
            conn.execute("DELETE FROM app_config WHERE key=?", ("intelligent_handover_lock_v1:" + probe_id,))
        receipt = {"restore_id": str(uuid.uuid4()), "backup_sha256": archive_sha256,
                   "intelligent_held": held, "cancelled_searches": cancelled, "execution_authorized": False}
        lifecycle.save(conn, RESTORE_RECORD, receipt)
        registry.audit("intelligent_full_restore_held", receipt["restore_id"])
        return receipt
