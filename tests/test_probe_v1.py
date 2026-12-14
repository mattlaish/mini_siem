"""Destination acceptance for ordinary Probe v1 on the existing schema."""
import json
import uuid

from event_work import store_batch
from ingest_journal import Journal
from listener import Storage
from probe_registry import digest
from sensor_probe import transport_contract as wire
from test_operator_workflows import H, config, web
import pytest

ADMIN = "/api/sensor-probes"
API = "/api/v1/sensor-probes"
TLS = "https://localhost"
AT = "2026-12-14T00:00:00.000000Z"
SECRET = "pr_" + "1" * 64
NEXT = "pr_" + "2" * 64


def bearer(token=SECRET):
    return {"Authorization": "Bearer " + token, "X-Protocol-Version": "1"}


def onboard(client):
    def post(path, body):
        response = client.post(ADMIN + path, headers=H, base_url=TLS, json=body)
        assert response.status_code == 200, response.json
        return response.json
    site = post("/sites", {"name": "Taipei"})["site_id"]
    probe = post("/probes", {"site_id": site, "name": "Taipei edge"})["probe_id"]
    admin = "/probes/" + probe
    token = post(admin + "/issue", {})["enrollment_token"]
    start = {"protocol_version": 1, "candidate_verifier": digest(SECRET), "probe_version": "5.12"}
    url = API + "/enroll"
    assert client.post(url, base_url=TLS, headers=bearer(token), json=start).json["status"] == "PENDING_APPROVAL"
    assert client.post(url, base_url=TLS, headers=bearer(token), json=start).status_code == 401
    pending = client.get(API + "/enroll/status", base_url=TLS, headers=bearer()).json
    assert pending["status"] == "PENDING_APPROVAL" and pending["site_id"] == site
    assert client.get(API + "/config", base_url=TLS, headers=bearer()).status_code == 401
    post(admin + "/approve", {})
    return site, probe, ADMIN + admin


def test_control_identity_and_sessions(config, web, monkeypatch):
    monkeypatch.setenv("MINISIEM_PROBE_V1_ENABLED", "1")
    _, client = web
    assert client.post(ADMIN + "/sites", base_url=TLS, json={"name": "forbidden"}).status_code == 403
    assert client.get(API + "/enroll/status", base_url=TLS).status_code == 401
    assert client.get(API + "/enroll/status", headers={**bearer(), "X-Forwarded-Proto": "https",
                         "X-Mini-SIEM-Probe-Peer": "192.0.2.10"}).status_code == 403
    site, probe, admin = onboard(client)
    desired = {"listeners": [{"protocol": "udp", "bind_address": "0.0.0.0", "port": 514}],
               "max_events": 4096, "max_queue_bytes": 1048576}
    body = {"expected_revision": 0, "config": desired}
    result = client.post(admin + "/config", base_url=TLS, headers=H, json=body)
    assert result.status_code == 200, result.json
    assert client.post(admin + "/config", base_url=TLS, headers=H, json=body).status_code == 409
    remote = client.get(API + "/config", base_url=TLS, headers=bearer()).json
    assert remote["site_id"] == site and remote["probe_id"] == probe and remote["config"] == desired
    assert client.get(API + "/config", base_url=TLS, headers={
        **bearer(), "X-Applied-Revision": "1", "X-Applied-Hash": result.json["config_sha256"]}).status_code == 304
    heartbeat = {"protocol_version": 1, "probe_version": "5.12", "sequence": 1, "uptime_seconds": 15,
                 "applied_config_revision": 1, "applied_config_sha256": remote["config_sha256"],
                 "queue": {"events": 0, "bytes": 0, "oldest_age_seconds": 0, "last_ack_at": None},
                 "collection": {"udp_received": 0, "tcp_received": 0, "refused": 0, "kernel_drop_count": 0},
                 "health": {"state": "HEALTHY", "last_error_code": None}}
    reported = client.post(API + "/heartbeat", base_url=TLS, headers=bearer(), json=heartbeat)
    assert reported.status_code == 200 and reported.json["transport_ready"]
    assert client.post(API + "/heartbeat", base_url=TLS, headers=bearer(), json=heartbeat).status_code == 409
    assert client.post(admin + "/authorize-rotation", base_url=TLS, headers=H, json={}).status_code == 200
    assert client.post(API + "/rotation/register", base_url=TLS, headers=bearer(), json={
        "protocol_version": 1, "candidate_verifier": digest(NEXT)}).status_code == 200
    assert client.get(API + "/config", base_url=TLS, headers=bearer(NEXT)).status_code == 401
    confirm = API + "/rotation/confirm"
    for _ in range(2):
        assert client.post(confirm, base_url=TLS, headers=bearer(NEXT), json={"protocol_version": 1}).status_code == 200
    assert client.get(API + "/config", base_url=TLS, headers=bearer()).status_code == 401
    inventory = client.get(ADMIN, base_url=TLS)
    assert inventory.json["probes"][0]["online"] and digest(NEXT) not in inventory.get_data(as_text=True)
    assert client.post(admin + "/disable", base_url=TLS, headers=H, json={}).status_code == 200
    assert client.get(API + "/config", base_url=TLS, headers=bearer(NEXT)).status_code == 403
    assert client.post(admin + "/revoke", base_url=TLS, headers=H, json={}).status_code == 200
    assert client.get(API + "/enroll/status", base_url=TLS, headers=bearer(NEXT)).status_code == 401


def test_atomic_store_replay_and_origin(config, web, monkeypatch):
    monkeypatch.setenv("MINISIEM_PROBE_V1_ENABLED", "1")
    _, client = web
    site, probe, _ = onboard(client)
    journal = Journal(config)
    storage = Storage(db_config=config)
    item = {"event_id": str(uuid.uuid4()), "received_at": AT,
            "source": {"sender_ip": "192.0.2.11", "sender_port": 514, "transport": "udp"},
            "raw": '<13>Dec 14 00:00:00 node sample: line one'}
    batch = {"protocol_version": 1, "probe_id": probe, "batch_id": str(uuid.uuid4()),
             "created_at": AT, "events": [item]}

    def send(b):
        return client.post(API + "/batches", base_url=TLS, headers={**bearer(),
                           "X-Mini-SIEM-Probe-Peer": "203.0.113.1"}, json=b)

    def consume():
        rows = journal.next_batch(0, 1)
        assert len(rows) == 1
        store_batch(storage, rows, lambda _: {"action": "deny"})
        store_batch(storage, rows, lambda _: {})
        journal.acknowledge(rows)

    try:
        assert send({**batch, "probe_id": str(uuid.uuid4())}).status_code == 403
        for _ in range(2):
            assert send(batch).status_code == 503
        rows = journal.next_batch(0, 1)
        assert len(rows) == 1
        with pytest.raises(RuntimeError):
            def fail(_):
                raise RuntimeError("extract failure")
            store_batch(storage, rows, fail)
        assert send(batch).status_code == 503
        consume()
        ack = send(batch)
        assert wire.ack(batch, ack.json, ack.status_code)["stored"]
        assert send(batch).json == ack.json
        assert send({**batch, "created_at": "2026-12-14T00:00:01.000000Z"}).json["error"] == "BATCH_ID_REUSED_WITH_DIFFERENT_PAYLOAD"
        duplicate = {**batch, "batch_id": str(uuid.uuid4())}
        assert send(duplicate).status_code == 503
        consume()
        ack = send(duplicate)
        assert wire.ack(duplicate, ack.json, ack.status_code)["new_events"] == 0
        conflict = {**batch, "batch_id": str(uuid.uuid4()), "events": [
            {**item, "event_id": str(uuid.uuid4())}, {**item, "raw": "changed"}]}
        assert send(conflict).status_code == 503
        consume()
        assert send(conflict).json["error"] == "EVENT_ID_REUSED_WITH_DIFFERENT_PAYLOAD"
        row = storage.conn.execute("SELECT event_json,fields_json FROM event_work").fetchall()
        assert len(row) == 1
        fields = json.loads(row[0]["fields_json"])
        assert fields["probe.site_id"] == site and fields["probe.peer_ip"] == "127.0.0.1"
        assert fields["probe.sender_ip"] == "192.0.2.11"
        assert json.loads(row[0]["event_json"])["_receive_source"] == wire.routing(site, "192.0.2.11")
        assert storage.conn.execute("SELECT MAX(version) AS n FROM schema_migrations").fetchone()["n"] == 45
    finally:
        storage.close()
