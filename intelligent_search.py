"""Schema 45 adapter for ordinary Intelligent Probe search and lifecycle gates."""
from datetime import timedelta, timezone
import json
import uuid

import intelligent_probe as metadata
import probe_rule_packages as rules
from probe_registry import Reject, check, now, state
from sensor_probe import b4_contract as b4, b2_contract as b2, transport_contract as wire

POLL = "/api/v1/intelligent-probes/search/poll"
RESULT = "/api/v1/intelligent-probes/search/result"
MAX_JOBS = 32
OPEN = {"QUEUED", "LEASED"}
MAX_CHECKPOINT = 8 * 1024 * 1024


def stamp(value):
    return value.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def save(conn, key, obj):
    conn.execute("INSERT INTO app_config(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                 (key, wire.canonical(obj).decode("utf-8")))


def require_durable_write(conn):
    if conn.backend == "postgres":
        conn.execute("SET LOCAL synchronous_commit=on")
    else:
        conn.execute("PRAGMA synchronous=FULL")


def key(probe, name):
    return metadata.prefix(probe) + "lifecycle:" + name


def access(registry, probe_id, data=None):
    data = state(registry.conn) if data is None else data
    probe = registry.find(data, "probes", probe_id)
    grant = metadata.load(registry.conn, metadata.prefix(probe_id) + "grant")
    if metadata.mode(probe) != "intelligent" or not grant:
        raise Reject("INTELLIGENT_POLICY_REQUIRED", 403)
    return probe, grant


def scope(registry, probe, grant):
    head = metadata.load(registry.conn, metadata.prefix(probe["probe_id"]) + "rules:head")
    if not head:
        raise Reject("RULE_AUTHORITY_REQUIRED", 409)
    return rules.authority(probe, grant, head["central"])


def actor(conn, username):
    row = conn.execute("SELECT username,role,created_at,auth_source,password_hash FROM users WHERE username=?",
                       (username,)).fetchone()
    if row and row["role"] == "admin":
        return wire.sha([username, row["created_at"], row["auth_source"], row["password_hash"]])
    return None


def job_record(registry, probe, job_id):
    record = metadata.load(registry.conn, key(probe, "job:" + job_id))
    if not record:
        raise Reject("SEARCH_NOT_FOUND", 404)
    return record


def ensure_requester(registry, record):
    if not record["requester"] or actor(registry.conn, record["username"]) != record["requester"]:
        raise Reject("SEARCH_REQUESTER_REVOKED", 403)


def status_at(record, now_text):
    if record["status"] in OPEN and now_text >= record["job"]["deadline_at"]:
        return "EXPIRED"
    return record["status"]


def start_search(registry, probe_id, origin, query, *, action="remote.search"):
    with registry.change() as data:
        probe, grant = access(registry, probe_id, data)
        if (probe["status"] != "ACTIVE" or not registry.site_active(data, probe)
                or probe.get("intelligent_hold") is not None):
            raise Reject("PROBE_UNAVAILABLE", 409)
        authority = scope(registry, probe, grant)
        check(wire.ip, origin)
        if origin not in grant["policy"]:
            raise Reject("SEARCH_SOURCE_DENIED", 403)
        check(lambda q: b4.query(q, action, grant["policy"][origin]), query)
        principal = actor(registry.conn, registry.actor)
        if not principal:
            raise Reject("SEARCH_ADMIN_REQUIRED", 403)
        conn = registry.conn
        index_key = key(probe_id, "jobs")
        ids = metadata.load(conn, index_key) or []
        current = now()
        if len(ids) >= MAX_JOBS:
            # Keep the receipt window immutable. Expired job history can be
            # pruned by the separate administrator retention operation.
            raise Reject("SEARCH_HISTORY_CAPACITY", 409)
        ident = str(uuid.uuid4())
        # Admin-only short-lived, single-source grant, bound to this request.
        grant_pin = {"principal": registry.actor, "site_id": probe["site_id"], "probe_id": probe_id,
                     "source_scope": [origin], "action": action,
                     "expires_at": stamp(current + timedelta(seconds=30)), "revision": 1}
        b4.grant(grant_pin)
        job = {"kind": "intelligent_search_job_v1", "version": 1, "job_id": ident, "action": action,
               **{name: authority[name] for name in b4.IDENTITY}, "authority_sha256": wire.sha(authority),
               "origin_ip": origin, "grant_revision": 1, "grant_sha256": wire.sha(grant_pin),
               "created_at": stamp(current), "deadline_at": grant_pin["expires_at"], "query": query}
        job["request_sha256"] = wire.sha(job)
        b4.job(job, authority)
        metadata.insert(conn, key(probe_id, "job:" + ident),
                        {"job": job, "lease": None, "status": "QUEUED", "pages": [],
                         "username": registry.actor, "requester": principal})
        save(conn, index_key, ids + [ident])
        registry.audit("search_queued", ident)
        return {"job_id": ident, "status": "QUEUED", "deadline_at": job["deadline_at"]}


def poll(registry, secret, request, *, action="remote.search"):
    with registry.change() as data:
        probe, grant = metadata.authenticate(registry, secret)
        authority = scope(registry, probe, grant)
        if request["authority_sha256"] != wire.sha(authority):
            raise Reject("SEARCH_AUTHORITY_MISMATCH", 403)
        probe_id = probe["probe_id"]
        conn = registry.conn
        for ident in metadata.load(conn, key(probe_id, "jobs")) or []:
            record = job_record(registry, probe_id, ident)
            if record["job"]["action"] != action or status_at(record, stamp(now())) not in OPEN:
                continue
            try:
                ensure_requester(registry, record)
            except Reject:
                record.update(status="UNAUTHORIZED", lease=None)
                save(conn, key(probe_id, "job:" + ident), record)
                continue
            if record["lease"]:
                return {"lease": b4.lease(record["lease"], authority)}
            pages = record["pages"]
            lease = {"job": record["job"], "ordinal": len(pages),
                     "cursor": pages[-1]["result"]["next"] if pages else None}
            lease["lease_sha256"] = wire.sha(lease)
            b4.lease(lease, authority)
            record.update(status="LEASED", lease=lease)
            save(conn, key(probe_id, "job:" + ident), record)
            return {"lease": lease}
        return {"lease": None}


def check_page(job, lease, result, pages, policy):
    if (result["request_sha256"], result["lease_sha256"], result["ordinal"]) != (
            job["request_sha256"], lease["lease_sha256"], lease["ordinal"]):
        raise Reject("SEARCH_LEASE_MISMATCH", 409)
    if result["raw_b64"] is not None:
        raise Reject("RAW_SEARCH_RESULT_DENIED", 403)
    if result["status"] != "OK":
        return
    rows, cursor, query = result["rows"], lease["cursor"], job["query"]
    snapshot = result["snapshot"]
    if (snapshot is None or result["coverage"] == "NOT_AVAILABLE"
            or cursor and snapshot != cursor["change_seq"]):
        raise Reject("SEARCH_SNAPSHOT_MISMATCH", 409)
    seq = [row["sequence"] for row in rows]
    ids = {row["event_id"] for row in rows}
    seen = {row["event_id"] for page in pages for row in page["result"]["rows"]}
    if seq != sorted(set(seq)) or (cursor and seq and seq[0] <= cursor["after"]) or len(ids) != len(rows) or ids & seen:
        raise Reject("SEARCH_PAGE_ORDER_OR_DUPLICATE", 409)
    for row in rows:
        check(lambda item: b2.permitted(item, policy), row)
        if (row["origin_ip"] != job["origin_ip"] or not query["start"] <= row["received_at"] < query["end"]
                or query["event_id"] is not None and row["event_id"] != query["event_id"]
                or any(row["projection"][name] != value for name, value in query["predicates"].items())
                or (row["status"] != "READY" or row["partial"]) and result["coverage"] != "INCOMPLETE_PROJECTION"):
            raise Reject("SEARCH_RESULT_SCOPE_DENIED", 403)
    next_page = result["next"]
    if next_page and (len(rows) != 100 or next_page["after"] != seq[-1]
                      or next_page["generation"] != job["generation"] or next_page["change_seq"] != snapshot
                      or cursor and next_page["query"] != cursor["query"]):
        raise Reject("SEARCH_CURSOR_MISMATCH", 409)


def accept(registry, secret, result):
    require_durable_write(registry.conn)
    with registry.change():
        probe, grant = metadata.authenticate(registry, secret)
        probe_id = probe["probe_id"]
        record = job_record(registry, probe_id, result["job_id"])
        ensure_requester(registry, record)
        job, pages = record["job"], record["pages"]
        if job["action"] != "remote.search":
            raise Reject("SEARCH_RESULT_LANE_MISMATCH", 403)
        position = result["ordinal"]
        if job["authority_sha256"] != wire.sha(scope(registry, probe, grant)):
            raise Reject("SEARCH_AUTHORITY_MISMATCH", 403)
        if record["status"] in ("CANCELLED", "UNAUTHORIZED") or stamp(now()) >= job["deadline_at"]:
            raise Reject("SEARCH_TERMINAL", 409)
        if position < len(pages):
            previous = pages[position]
            if previous["result"] != result:
                raise Reject("SEARCH_RESULT_CONFLICT", 409)
            return b4.ack(previous["receipt"], result)
        lease = record["lease"]
        if record["status"] != "LEASED" or not lease or position != len(pages):
            raise Reject("SEARCH_LEASE_REQUIRED", 409)
        check_page(job, lease, result, pages, grant["policy"])
        receipt = {"kind": "intelligent_search_receipt_v1", "version": 1, "job_id": job["job_id"],
                   "ordinal": position, "result_sha256": wire.sha(result), "receipt_id": str(uuid.uuid4())}
        b4.ack(receipt, result)
        pages.append({"result": result, "receipt": receipt})
        status = result["status"]
        if status == "OK":
            if result["next"] and len(pages) < b4.MAX_PAGES:
                status = "QUEUED"
            elif result["next"] or any(p["result"]["coverage"] != "OBSERVED_SNAPSHOT" for p in pages):
                status = "PARTIAL"
            else:
                status = "COMPLETE"
        if stamp(now()) >= job["deadline_at"]:
            raise Reject("SEARCH_TERMINAL", 409)
        record.update(status=status, lease=None)
        save(registry.conn, key(probe_id, "job:" + job["job_id"]), record)
        registry.audit("search_result_committed", job["job_id"])
        return receipt


def view(registry, probe, job_id, position):
    check(lambda n: b2.integer(n, 0, b4.MAX_PAGES - 1), position)
    record = job_record(registry, probe, job_id)
    if record["job"]["action"] != "remote.search":
        raise Reject("SEARCH_VIEW_LANE_MISMATCH", 403)
    pages = record["pages"]
    return {"job_id": job_id, "status": status_at(record, stamp(now())), "page_count": len(pages),
            "page": pages[position] if position < len(pages) else None}


def transition(registry, probe_id, action, expected_revision):
    check(lambda rev: b2.integer(rev, 0, 2**31 - 1), expected_revision)
    require_durable_write(registry.conn)
    with registry.change() as data:
        probe, grant = access(registry, probe_id, data)
        previous = probe.get("intelligent_lifecycle_revision", 0)
        if previous != expected_revision:
            raise Reject("STALE_LIFECYCLE_REVISION", 409)
        if probe["status"] != "ACTIVE" or not registry.site_active(data, probe):
            raise Reject("ACTIVE_PROBE_REQUIRED", 409)
        held = probe.get("intelligent_hold")
        if action == "hold" and held is None:
            probe["intelligent_hold"] = stamp(now())
            for ident in metadata.load(registry.conn, key(probe_id, "jobs")) or []:
                record = job_record(registry, probe_id, ident)
                if record["status"] in OPEN:
                    record.update(status="CANCELLED", lease=None)
                    save(registry.conn, key(probe_id, "job:" + ident), record)
        elif action == "resume" and held is not None:
            handover = metadata.load(registry.conn, "intelligent_handover_lock_v1:" + probe_id)
            if handover and handover["expires_at"] > stamp(now()):
                raise Reject("PROBE_HANDOVER_PENDING", 409)
            probe.pop("intelligent_hold")
        else:
            raise Reject("INVALID_LIFECYCLE_ACTION", 409)
        probe["intelligent_lifecycle_revision"] = previous + 1
        registry.audit("intelligent_" + action, probe_id)
        return {"revision": previous + 1, "state": "HELD" if action == "hold" else "ACTIVE",
                "generation": grant["generation"]}


def checkpoint_data(registry, probe, grant):
    if probe.get("intelligent_hold") is None:
        raise Reject("HOLD_REQUIRED_FOR_CHECKPOINT", 409)
    probe_id = probe["probe_id"]
    namespace = metadata.prefix(probe_id)
    clause, params = metadata.prefix_clause(registry.conn, namespace)
    query_sql = "SELECT key,value FROM app_config WHERE " + clause + " ORDER BY key"
    rows = registry.conn.execute(query_sql, params).fetchall()
    items = [{"key": row["key"][len(namespace):], "sha256": wire.sha(json.loads(row["value"]))}
             for row in rows]
    evidence = {"kind": "intelligent_central_checkpoint_v1", "version": 1,
                "probe_id": probe_id, "site_id": probe["site_id"], **b2.generation_scope(grant),
                "lifecycle_revision": probe["intelligent_lifecycle_revision"], "items": items}
    if len(wire.canonical(evidence)) > MAX_CHECKPOINT:
        raise Reject("CHECKPOINT_LIMIT", 409)
    return evidence


def checkpoint(registry, probe_id, expected_sha256=None):
    """Evidence-only manifest. Nothing here reauthorizes capture or execution."""
    with registry.change() as data:
        evidence = checkpoint_data(registry, *access(registry, probe_id, data))
        digest = wire.sha(evidence)
        if expected_sha256 is not None and check(b2.hexhash, expected_sha256) != digest:
            raise Reject("CHECKPOINT_MISMATCH", 409)
        result = {"checkpoint": evidence, "sha256": digest, "execution_authorized": False}
        registry.audit("intelligent_checkpoint", probe_id)
        return result


def compare_successor(registry, probe_id, successor_id, source_sha256, successor_sha256):
    check(wire.uid, successor_id)
    check(b2.hexhash, source_sha256)
    check(b2.hexhash, successor_sha256)
    if probe_id == successor_id:
        raise Reject("DISTINCT_SUCCESSOR_REQUIRED")
    with registry.change() as data:
        source, old = access(registry, probe_id, data)
        successor, new = access(registry, successor_id, data)
        if (source["site_id"] != successor["site_id"] or old["generation"] == new["generation"]
                or old["policy"] != new["policy"] or old.get("parser_profile") != new.get("parser_profile")
                or source["status"] != "ACTIVE" or successor["status"] != "ACTIVE"
                or not registry.site_active(data, source)):
            raise Reject("SUCCESSOR_SCOPE_MISMATCH", 409)
        if (wire.sha(checkpoint_data(registry, source, old)) != source_sha256
                or wire.sha(checkpoint_data(registry, successor, new)) != successor_sha256):
            raise Reject("CHECKPOINT_MISMATCH", 409)
        # This attests Central configuration only. It is never a commit,
        # local-state custody proof, source takeover, or authority grant.
        registry.audit("intelligent_successor_compared", probe_id)
        return {"state": "CENTRAL_SCOPE_MATCHED", "probe_id": probe_id, "successor_id": successor_id,
                "execution_authorized": False}


def prune(registry, probe_id):
    require_durable_write(registry.conn)
    with registry.change() as data:
        probe, _ = access(registry, probe_id, data)
        if probe.get("intelligent_hold") is None:
            raise Reject("HOLD_REQUIRED_FOR_PRUNE", 409)
        conn = registry.conn
        index_key = key(probe_id, "jobs")
        ids = metadata.load(conn, index_key) or []
        cutoff = stamp(now() - timedelta(days=7))
        retained = []
        for ident in ids:
            record = job_record(registry, probe_id, ident)
            if record["job"]["deadline_at"] >= cutoff:
                retained.append(ident)
                continue
            conn.execute("DELETE FROM app_config WHERE key=?", (key(probe_id, "job:" + ident),))
        pruned = len(ids) - len(retained)
        if pruned:
            save(conn, index_key, retained)
            probe["intelligent_lifecycle_revision"] += 1
        registry.audit("intelligent_search_history_pruned", probe_id)
        return {"pruned": pruned, "retained": len(retained),
                "lifecycle_revision": probe["intelligent_lifecycle_revision"]}
