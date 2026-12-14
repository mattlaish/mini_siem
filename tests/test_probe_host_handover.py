"""Offline B1 pending work portability and idempotent receiver publication."""
import copy
import hashlib
import sqlite3
import uuid

import pytest

from sensor_probe import handover_work as work, transport_contract as wire

STAMP = "2026-12-14T00:00:00.000000Z"


def uid():
    return str(uuid.uuid4())


def test_pending_capsule_is_rebound_atomic_and_idempotent():
    plan = {"site_id": uid(), "source": {k: uid() for k in ("installation_id", "probe_id", "generation")},
            "receiver": {k: uid() for k in ("installation_id", "probe_id", "generation")}}

    def database(side):
        c = sqlite3.connect(":memory:")
        c.row_factory = sqlite3.Row
        c.executescript("""
        PRAGMA application_id=1397310001;
        PRAGMA user_version=1;
        CREATE TABLE instance(id,installation_id,site_id,probe_id,generation,policy_revision,sources,
                              restored_from,accepted,raw_bytes,change_seq,clock_highwater,clock_uncertain);
        CREATE TABLE raw_event(sequence INTEGER PRIMARY KEY,event_id TEXT UNIQUE,received_at,sender_ip,
                               sender_port,transport,raw,byte_length,raw_sha256,content_sha256,policy_revision);
        CREATE TABLE work(sequence INTEGER PRIMARY KEY,revision,status,attempts DEFAULT 0);
        CREATE TABLE hold(sequence);
        """)
        ids = plan[side]
        c.execute("INSERT INTO instance VALUES(1,?,?,?,?,1,?,NULL,0,0,0,?,0)",
                  (ids["installation_id"], plan["site_id"], ids["probe_id"], ids["generation"],
                   '["192.0.2.24"]', STAMP))
        c.commit()
        return c

    donor, receiver = database("source"), database("receiver")
    try:
        event = {"event_id": uid(), "received_at": STAMP, "raw": "pending fixture",
                 "source": {"sender_ip": "192.0.2.24", "sender_port": 514, "transport": "udp"}}
        body = event["raw"].encode()
        original = wire.content_hash(plan["site_id"], plan["source"]["probe_id"], event)
        donor.execute("INSERT INTO raw_event VALUES(1,?,?,?,?,?,?,?,?,?,1)",
                      (event["event_id"], STAMP, "192.0.2.24", 514, "udp", body,
                       len(body), hashlib.sha256(body).hexdigest(), original))
        donor.execute("INSERT INTO work VALUES(1,'b1-builtins-1','PENDING',0)")
        donor.commit()
        capsule = work.export_pending(donor, plan)
        assert capsule["entries"][0]["source_content_sha256"] == original
        bad = copy.deepcopy(capsule)
        second = {**event, "event_id": uid(), "source": {**event["source"], "sender_ip": "192.0.2.77"}}
        bad["entries"].append({"event": second,
                               "source_content_sha256": wire.content_hash(plan["site_id"], plan["source"]["probe_id"], second)})
        with pytest.raises(ValueError, match="outside the receiver source"):
            work.install_pending(receiver, plan, bad, wire.sha(bad))
        assert receiver.execute("SELECT COUNT(*) FROM raw_event").fetchone()[0] == 0
        assert work.install_pending(receiver, plan, capsule, wire.sha(capsule)) == 1
        assert work.install_pending(receiver, plan, capsule, wire.sha(capsule)) == 0
        row = receiver.execute("SELECT * FROM raw_event").fetchone()
        assert row["event_id"] == event["event_id"] and row["raw"] == body
        assert row["content_sha256"] == wire.content_hash(plan["site_id"], plan["receiver"]["probe_id"], event)
        assert row["content_sha256"] != original
        assert receiver.execute("SELECT accepted FROM instance").fetchone()[0] == 1
        donor.execute("UPDATE work SET attempts=1")
        donor.commit()
        with pytest.raises(ValueError, match="non-transferable"):
            work.export_pending(donor, plan)
    finally:
        donor.close()
        receiver.close()
