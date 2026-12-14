"""Bounded transfer of never-processed R49 B1 work between fenced hosts."""
import hashlib
import json

from . import b2_contract as metadata, transport_contract as wire
from .b1_parser import REVISION, source_revision

KIND = "intelligent_b1_pending_transfer_v1"
MAX_EVENTS = 256
MAX_BYTES = 32 * 1024 * 1024
STATE_FIELDS = ("installation_id", "site_id", "probe_id", "generation")


def instance(conn, plan, side):
    if (conn.execute("PRAGMA application_id").fetchone()[0] != 0x53494231
            or conn.execute("PRAGMA user_version").fetchone()[0] != 1
            or conn.execute("PRAGMA quick_check").fetchone()[0] != "ok"
            or conn.execute("PRAGMA foreign_key_check").fetchone() is not None):
        raise ValueError("Expected an intact R49 B1 default-profile store")
    row = conn.execute("SELECT * FROM instance WHERE id=1").fetchone()
    if (not row or row["restored_from"] is not None or row["site_id"] != plan["site_id"]
            or any(row[k] != plan[side][k] for k in STATE_FIELDS if k != "site_id")):
        raise ValueError("Local Probe store does not match the handover")
    return dict(row)


def export_pending(conn, plan):
    state = instance(conn, plan, "source")
    rows = conn.execute(
        "SELECT r.* FROM raw_event r JOIN work w USING(sequence) "
        "WHERE w.status='PENDING' AND w.attempts=0 "
        "AND NOT EXISTS (SELECT 1 FROM hold h WHERE h.sequence=r.sequence) "
        "ORDER BY r.sequence LIMIT ?", (MAX_EVENTS + 1,),
    ).fetchall()
    if len(rows) > MAX_EVENTS:
        raise ValueError("Pending transfer exceeds record limit; finish earlier work first")
    total = 0
    events = []
    for row in rows:
        blob = row["raw"]
        total += len(blob)
        if total > MAX_BYTES:
            raise ValueError("Pending transfer exceeds byte limit")
        event = {"event_id": row["event_id"], "received_at": row["received_at"], "raw": blob.decode("utf-8"),
                 "source": {"sender_ip": row["sender_ip"], "sender_port": row["sender_port"], "transport": row["transport"]}}
        if (row["policy_revision"] != state["policy_revision"] or row["byte_length"] != len(blob)
                or hashlib.sha256(blob).hexdigest() != row["raw_sha256"]
                or wire.content_hash(state["site_id"], state["probe_id"], event) != row["content_sha256"]):
            raise ValueError("Donor pending event integrity mismatch")
        events.append({"event": event, "source_content_sha256": row["content_sha256"]})
    # Already processed work remains with the donor. Reject held or previously
    # attempted PENDING rows rather than representing them as transferable.
    remaining = conn.execute("SELECT COUNT(*) FROM work WHERE status='PENDING'").fetchone()[0]
    if remaining != len(events):
        raise ValueError("Donor has non-transferable pending work")
    capsule = {"kind": KIND, "version": 1, "handover_sha256": wire.sha(plan),
               "source": {k: state[k] for k in STATE_FIELDS}, "entries": events}
    if len(wire.canonical(capsule)) > MAX_BYTES:
        raise ValueError("Pending transfer exceeds wire limit")
    return capsule


def check_capsule(capsule, plan, expected_sha):
    metadata.hexhash(expected_sha)
    wire.fields(capsule, ("kind", "version", "handover_sha256", "source", "entries"))
    source = {**{key: plan["source"][key] for key in STATE_FIELDS if key != "site_id"}, "site_id": plan["site_id"]}
    entries = capsule["entries"]
    if (capsule["kind"] != KIND or type(capsule["version"]) is not int or capsule["version"] != 1
            or capsule["handover_sha256"] != wire.sha(plan) or capsule["source"] != source
            or wire.sha(capsule) != expected_sha or not isinstance(entries, list) or len(entries) > MAX_EVENTS):
        raise ValueError("Pending work capsule does not match the handover")
    seen = set()
    for row in entries:
        wire.fields(row, ("event", "source_content_sha256"))
        event = wire.event(row["event"])
        if (event["event_id"] in seen or wire.content_hash(source["site_id"], source["probe_id"], event)
                != row["source_content_sha256"]):
            raise ValueError("Pending work identity mismatch")
        seen.add(event["event_id"])


def install_pending(conn, plan, capsule, expected_sha):
    """Atomically preserve event IDs while rebinding eligible work to the receiver."""
    check_capsule(capsule, plan, expected_sha)
    conn.execute("PRAGMA synchronous=FULL")
    conn.execute("BEGIN IMMEDIATE")
    try:
        state = instance(conn, plan, "receiver")
        sources = set(json.loads(state["sources"]))
        inserted = 0
        inserted_bytes = 0
        for row in capsule["entries"]:
            event = row["event"]
            source = event["source"]
            origin = source["sender_ip"]
            if origin not in sources:
                raise ValueError("Transferred event is outside the receiver source list")
            body = event["raw"].encode("utf-8")
            content = wire.content_hash(state["site_id"], state["probe_id"], event)
            old = conn.execute(
                "SELECT r.content_sha256,w.status,w.attempts FROM raw_event r JOIN work w USING(sequence) "
                "WHERE r.event_id=?", (event["event_id"],),
            ).fetchone()
            if old:
                if tuple(old) != (content, "PENDING", 0):
                    raise ValueError("Transferred event conflicts with existing receiver work")
                continue
            if state["accepted"] + inserted >= 100000 or state["raw_bytes"] + inserted_bytes + len(body) > 256 * 1024**2:
                raise ValueError("Receiver B1 capacity exceeded")
            received = event["received_at"]
            seq = state["accepted"] + inserted + 1
            conn.execute("INSERT INTO raw_event VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                         (seq, event["event_id"], received, origin, source["sender_port"], source["transport"],
                          body, len(body), hashlib.sha256(body).hexdigest(), content, state["policy_revision"]))
            conn.execute("INSERT INTO work(sequence,revision,status) VALUES(?,?,'PENDING')",
                         (seq, source_revision(REVISION, origin)))
            conn.execute("UPDATE instance SET accepted=accepted+1,raw_bytes=raw_bytes+?,change_seq=change_seq+1,"
                         "clock_uncertain=MAX(clock_uncertain,?),clock_highwater=MAX(clock_highwater,?)",
                         (len(body), int(received < state["clock_highwater"]), received))
            state["clock_highwater"] = max(state["clock_highwater"], received)
            inserted += 1
            inserted_bytes += len(body)
        conn.commit()
        return inserted
    except BaseException:
        conn.rollback()
        raise
