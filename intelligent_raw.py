"""Explicit raw evidence retrieval. Raw bytes stay in a bounded volatile buffer."""
from collections import OrderedDict
import hashlib
import threading
import uuid

import intelligent_probe as metadata
import intelligent_search as search
from probe_registry import Reject, check, now
from sensor_probe import b2_contract as b2, b4_contract as b4, transport_contract as wire

POLL = "/api/v1/intelligent-probes/search/raw/poll"
RESULT = "/api/v1/intelligent-probes/search/raw/result"
MAX_BUFFERED = 8
_buffer = OrderedDict()
_lock = threading.Lock()


def start(registry, probe_id, event_id, projection_revision):
    check(wire.uid, event_id)
    check(b2.revision, projection_revision)
    prefix = metadata.prefix(probe_id)
    entry = metadata.load(registry.conn, prefix + "entry:" + event_id + ":" + projection_revision)
    identity = metadata.load(registry.conn, prefix + "identity:" + event_id)
    if not entry or not identity or wire.sha(b2.identity(entry)) != identity:
        raise Reject("RAW_METADATA_REFERENCE_REQUIRED", 409)
    query = {k: entry[k] for k in ("event_id", "raw_length", "raw_sha256", "content_sha256")}
    query["finding_id"] = None
    return search.start_search(registry, probe_id, entry["origin_ip"], query, action="raw.fetch")


def expire_buffer(current):
    for job_id, (deadline, _) in list(_buffer.items()):
        if deadline <= current:
            _buffer.pop(job_id)


def verify_raw(job, result):
    rows = result["rows"]
    if len(rows) != 1 or result["raw_b64"] is None or result["next"] is not None:
        raise Reject("RAW_RESULT_SHAPE_INVALID", 409)
    row, query = rows[0], job["query"]
    if (row["origin_ip"] != job["origin_ip"] or any(v is not None for v in row["projection"].values())
            or any(row[k] != query[k] for k in ("event_id", "raw_sha256", "content_sha256", "raw_length"))):
        raise Reject("RAW_REFERENCE_MISMATCH", 409)
    raw = b4.raw_bytes(result["raw_b64"])
    event = {"event_id": row["event_id"], "received_at": row["received_at"], "raw": raw.decode("utf-8"),
             "source": {"sender_ip": row["origin_ip"], "sender_port": row["origin_port"],
                        "transport": row["origin_transport"]}}
    if (len(raw) != query["raw_length"] or hashlib.sha256(raw).hexdigest() != query["raw_sha256"]
            or wire.content_hash(job["site_id"], job["probe_id"], event) != query["content_sha256"]):
        raise Reject("RAW_CONTENT_PIN_MISMATCH", 409)
    return raw


def accept(registry, secret, result):
    conn = registry.conn
    search.require_durable_write(conn)
    raw = None
    with registry.change():
        probe, grant = metadata.authenticate(registry, secret)
        probe_id = probe["probe_id"]
        job_id = result["job_id"]
        record = search.job_record(registry, probe_id, job_id)
        search.ensure_requester(registry, record)
        job = record["job"]
        if job["action"] != "raw.fetch" or result["ordinal"] != 0:
            raise Reject("RAW_RESULT_LANE_MISMATCH", 403)
        if (job["authority_sha256"] != wire.sha(search.scope(registry, probe, grant))
                or job["deadline_at"] <= search.stamp(now())
                or record["status"] in ("CANCELLED", "UNAUTHORIZED")):
            raise Reject("RAW_JOB_TERMINAL", 409)
        if record["pages"]:
            previous = record["pages"][0]["receipt"]
            if previous["result_sha256"] != wire.sha(result):
                raise Reject("RAW_RESULT_CONFLICT", 409)
            return b4.ack(previous, result)
        lease = record["lease"]
        if (record["status"] != "LEASED" or not lease
                or (result["request_sha256"], result["lease_sha256"]) != (job["request_sha256"], lease["lease_sha256"])):
            raise Reject("RAW_LEASE_REQUIRED", 409)
        if result["status"] == "OK":
            raw = verify_raw(job, result)
        receipt = {"kind": "intelligent_search_receipt_v1", "version": 1, "job_id": job_id,
                   "ordinal": 0, "result_sha256": wire.sha(result), "receipt_id": str(uuid.uuid4())}
        record.update(status="COMPLETE" if raw is not None else result["status"], lease=None,
                      pages=[{"result": {**result, "raw_b64": None}, "receipt": receipt}])
        search.save(conn, search.key(probe_id, "job:" + job_id), record)
        registry.audit("probe_raw_receipt_committed", job_id)
    if raw is not None:
        with _lock:
            expire_buffer(search.stamp(now()))
            if len(_buffer) >= MAX_BUFFERED:
                _buffer.popitem(last=False)
            _buffer[job_id] = (job["deadline_at"], raw)
    return receipt


def download(registry, probe_id, job_id):
    with registry.change() as data:
        probe, grant = search.access(registry, probe_id, data)
        if (probe["status"] != "ACTIVE" or probe.get("intelligent_hold") is not None
                or not registry.site_active(data, probe)):
            raise Reject("PROBE_UNAVAILABLE", 409)
        record = search.job_record(registry, probe_id, job_id)
        search.ensure_requester(registry, record)
        job = record["job"]
        if (registry.actor != record["username"] or job["action"] != "raw.fetch"
                or job["authority_sha256"] != wire.sha(search.scope(registry, probe, grant))):
            raise Reject("RAW_REQUEST_OWNER_REQUIRED", 403)
        if job["deadline_at"] <= search.stamp(now()):
            raise Reject("RAW_DOWNLOAD_EXPIRED", 410)
        with _lock:
            expire_buffer(search.stamp(now()))
            item = _buffer.pop(job_id, None)
        if item is None:
            raise Reject("RAW_RESULT_NOT_IN_MEMORY", 404)
        registry.audit("probe_raw_downloaded", job_id)
        return item[1]
