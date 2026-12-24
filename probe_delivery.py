"""Commit-aware standard Probe delivery through the existing receive journal."""
import json
import uuid
from datetime import datetime, timezone

from probe_registry import Reject
from sensor_probe import transport_contract as wire

TRANSPORT = "probe-v1"
MAX_ENVELOPE = wire.MAX_BATCH + 4096


def receipt_key(probe, batch):
    return "probe_batch_v1:" + probe + ":" + batch


def existing(conn, probe, batch):
    row = conn.execute("SELECT value FROM app_config WHERE key=?", (receipt_key(probe, batch),)).fetchone()
    return json.loads(row["value"]) if row else None


def submit(registry, config, secret, batch):
    from durable_ingest import publish
    from probe_registry import check, state

    p, _ = registry.authenticate(state(registry.conn), secret)
    if p.get("mode", "collector") != "collector":
        raise Reject("COLLECTOR_PROBE_REQUIRED", 403)
    batch = batch()
    try:
        check(wire.batch, batch)
    except Reject:
        raise Reject("INVALID_BATCH") from None
    if any("\x00" in event["raw"] for event in batch["events"]):
        raise Reject("UNREPRESENTABLE_RAW_TEXT")
    probe, batch_id = p["probe_id"], batch["batch_id"]
    if probe != batch["probe_id"]:
        raise Reject("PROBE_ID_MISMATCH", 403)
    sha = wire.sha(batch)
    old = existing(registry.conn, probe, batch_id)
    if old:
        if old["payload_sha256"] != sha:
            raise Reject("BATCH_ID_REUSED_WITH_DIFFERENT_PAYLOAD", 409)
        if old.get("conflict"):
            raise Reject("EVENT_ID_REUSED_WITH_DIFFERENT_PAYLOAD", 409)
        return 200, old
    envelope = {"batch": batch, "site_id": p["site_id"], "peer_ip": registry.peer}
    queue_id = str(uuid.uuid5(uuid.NAMESPACE_URL, "mini-siem:probe-v1:" + probe + ":" + batch_id + ":" + sha))
    publish(config, wire.canonical(envelope).decode("utf-8"), "probe:" + probe, TRANSPORT, receipt_id=queue_id)
    raise Reject("STORE_PENDING", 503)


def commit_batch(storage, record, row, extract, diagnostic):
    from event_work import enqueue
    from listener import parse_syslog

    conn = storage.conn
    payload = json.loads(record["raw"])
    batch = wire.batch(payload["batch"])
    site, probe = wire.uid(payload["site_id"]), batch["probe_id"]
    peer = wire.ip(payload["peer_ip"])
    sha = wire.sha(batch)
    if record["source"] != "probe:" + probe:
        raise ValueError("Probe journal identity mismatch")
    batch_id = batch["batch_id"]
    if existing(conn, probe, batch_id):
        return
    accepted = datetime.fromisoformat(record["received_at"]).astimezone(timezone.utc)
    accepted_at = accepted.isoformat(timespec="microseconds").replace("+00:00", "Z")
    pending = []
    for item in batch["events"]:
        key = wire.receipt(probe, item["event_id"])
        source = item["source"]
        route = wire.routing(site, source["sender_ip"])
        digest = wire.content_hash(site, probe, item)
        old = conn.execute("SELECT payload_sha256,source_key FROM ingest_receipts WHERE receipt_id=?",
                           (key,)).fetchone()
        if old and (old["payload_sha256"] != digest or old["source_key"] != route):
            _save(conn, probe, batch_id, {"payload_sha256": sha, "conflict": True})
            return
        if not old:
            pending.append((item, key, route, digest))

    for item, key, route, digest in pending:
        source = item["source"]
        event = parse_syslog(item["raw"], source["sender_ip"])
        event["raw"] = item["raw"]
        event["received_at"] = record["received_at"]
        event["_receive_source"] = route
        event["_probe_provenance"] = {
            "site_id": site, "probe_id": probe, "peer_ip": peer, "event_id": item["event_id"],
            "sender_ip": source["sender_ip"], "sender_port": source["sender_port"],
            "transport": source["transport"], "probe_received_at": item["received_at"],
            "central_accepted_at": accepted_at,
        }
        fields = extract(event)
        fields.update({"probe." + name: str(value) for name, value in event["_probe_provenance"].items()})
        log_id = storage._append_log(event, fields)
        if diagnostic:
            diagnostic(log_id, event, len(fields))
        enqueue(conn, log_id, event, fields)
        committed_at = datetime.now(timezone.utc).isoformat()
        conn.execute(
            "INSERT INTO ingest_receipts(receipt_id,payload_sha256,source_key,log_id,committed_at) VALUES(?,?,?,?,?)",
            (key, digest, route, log_id, committed_at),
        )
        # Site ownership lives with the evidence, not in the (pruned) receipt.
        conn.execute("INSERT INTO log_sites(log_id,site_id,received_at,committed_at,receipt_id,payload_sha256) "
                     "VALUES(?,?,?,?,?,?)", (log_id, site, record["received_at"], committed_at, key, digest))
    count = len(batch["events"])
    _save(conn, probe, batch_id, {
        "status": "DUPLICATE_ACCEPTED" if pending else "DUPLICATE_EVENTS",
        "probe_id": probe, "batch_id": batch_id, "payload_sha256": sha,
        "event_count": count, "new_events": len(pending), "duplicate_events": count - len(pending),
        "journal_receipt": row["receipt_id"], "accepted_at": accepted_at, "stored": True,
    })


def _save(conn, probe, batch, data):
    conn.execute("INSERT INTO app_config(key,value) VALUES(?,?)",
                 (receipt_key(probe, batch), wire.canonical(data).decode("utf-8")))
