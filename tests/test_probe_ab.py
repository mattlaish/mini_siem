"""Mini-SIEM destination acceptance for the portable A client and B2 admission."""
from datetime import datetime, timezone
import hashlib
import json
import uuid

import pytest

import intelligent_probe as b
from listener import Storage
from probe_registry import Registry, Reject, digest
from sensor_probe import b2_contract as wire_b, transport_contract as wire
from sensor_probe.b1_parser import REVISION
from test_operator_workflows import H, config, web
from test_probe_v1 import ADMIN, API, TLS, bearer
from test_site_access import register


def identifier():
    return str(uuid.uuid4())


def policy():
    return {"version": 2, "installation_id": identifier(), "generation": identifier(), "policy_revision": 1,
            "policy": {"192.0.2.24": {"fields": ["format", "severity"], "event_codes": []}}}


def envelope(probe_id, grant, **overrides):
    at = datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")
    item = {"event_id": identifier(), "received_at": at, "origin_ip": "192.0.2.24", "origin_port": 1514,
            "origin_transport": "udp", "raw_length": 44, "raw_sha256": "1" * 64, "content_sha256": "2" * 64,
            "storage_ref": identifier(), "projection_revision": REVISION + ":1", "projection_status": "READY",
            "projection": {**dict.fromkeys(wire_b.FIELDS), "format": "json", "severity": 3}}
    item.update(overrides)
    return {"kind": wire_b.KIND_V2, "version": 2, "probe_id": probe_id, "batch_id": identifier(),
            "created_at": at, "policy_revision": 1, "entries": [item], **wire_b.generation_scope(grant)}


def register_intelligent(reg):
    site = reg.create_site("Metadata site")["site_id"]
    probe = reg.create_probe(site, "Intelligent", mode="intelligent")["probe_id"]
    token = "pr_" + hashlib.sha256(uuid.uuid4().bytes).hexdigest()
    registration = reg.issue(probe)["enrollment_token"]
    reg.enroll(registration, digest(token), "5.12", 1)
    reg.transition(probe, "approve")
    return site, probe, token


def native_persistence(configuration):
    storage = Storage(db_config=configuration)
    try:
        registry = Registry(storage.conn, "fixture", "127.0.0.1")
        _, probe, token = register_intelligent(registry)
        grant = policy()
        b.activate_policy(registry, probe, grant)
        batch = envelope(probe, grant)
        receipt = b.accept(registry, token, batch)
        assert wire_b.ack(batch, receipt)["new_events"] == 1
        assert b.accept(registry, token, batch) == receipt
        assert b.entries(registry, probe)["entries"] == batch["entries"]
        assert storage.conn.execute("SELECT COUNT(*) AS n FROM logs").fetchone()["n"] == 0
        assert storage.conn.execute("SELECT COUNT(*) AS n FROM event_work").fetchone()["n"] == 0
        assert storage.conn.execute("SELECT MAX(version) AS n FROM schema_migrations").fetchone()["n"] == 45
    finally:
        storage.close()


def test_b2_uses_explicit_mode_capability_canonical_receipt_and_no_raw(config, web, monkeypatch):
    monkeypatch.setenv("MINISIEM_PROBE_V1_ENABLED", "1")
    _, client = web
    store = Storage(db_config=config)
    try:
        reg = Registry(store.conn, "fixture", "127.0.0.1")
        site, probe, token = register_intelligent(reg)
        _, _, a_token = register(reg, "Collector site")
        assert client.get(b.CAPABILITY, base_url=TLS, headers=bearer(token)).status_code == 503
        monkeypatch.setenv("MINISIEM_PROBE_B_METADATA_ENABLED", "1")
        assert client.get(b.CAPABILITY, base_url=TLS, headers=bearer(a_token)).status_code == 403
        assert client.get(b.CAPABILITY, base_url=TLS, headers=bearer(token)).status_code == 403
        path = ADMIN + "/probes/" + probe
        grant = policy()
        assert client.put(path + "/metadata-policy", base_url=TLS, json=grant).status_code == 403
        assert client.put(path + "/metadata-policy", headers=H, base_url=TLS, json=grant).status_code == 200
        assert client.put(path + "/metadata-policy", headers=H, base_url=TLS,
                          json={**grant, "generation": identifier()}).status_code == 409
        cap = client.get(b.CAPABILITY, base_url=TLS, headers=bearer(token))
        assert cap.status_code == 200 and cap.content_type == "application/json"
        assert wire_b.decode(cap.data, wire_b.capability_check) == wire_b.capability(
            site, probe, {key: value for key, value in grant.items() if key != "version"})
        assert client.post(API + "/batches", base_url=TLS, headers=bearer(token), json={}).json["error"] == "COLLECTOR_PROBE_REQUIRED"
        batch = envelope(probe, grant)

        def send(value):
            return client.post(b.METADATA, base_url=TLS, headers=bearer(token),
                               content_type="application/json", data=wire.canonical(value))

        assert send({**batch, "generation": identifier()}).status_code == 409
        assert send({**batch, "probe_id": identifier()}).status_code == 403
        noncanonical = client.post(b.METADATA, base_url=TLS, headers=bearer(token), json=batch)
        assert noncanonical.status_code == 400
        untrusted = envelope(probe, grant, origin_ip="192.0.2.25")
        assert send({**batch, "entries": batch["entries"] + untrusted["entries"]}).status_code == 403
        forbidden = {**batch["entries"][0], "projection": {**batch["entries"][0]["projection"], "event_code": "forbidden"}}
        assert send({**batch, "entries": [forbidden]}).status_code == 403
        result = send(batch)
        assert result.status_code == 200, result.json
        receipt = wire_b.decode(result.data, lambda a: wire_b.ack(batch, a))
        assert receipt["new_events"] == 1
        assert send(batch).data == result.data
        assert send({**batch, "created_at": "2026-12-14T00:00:00.000000Z"}).status_code == 409
        replay = send({**batch, "batch_id": identifier()})
        assert replay.json["duplicate_events"] == 1
        changed = {**batch["entries"][0], "raw_sha256": "3" * 64, "projection_revision": REVISION + ":2"}
        assert send({**batch, "batch_id": identifier(), "entries": [changed]}).status_code == 409
        assert client.get(path + "/metadata/entries", base_url=TLS).json["entries"] == batch["entries"]
        assert store.conn.execute("SELECT COUNT(*) AS n FROM ingest_receipts").fetchone()["n"] == 0
        assert store.conn.execute("SELECT COUNT(*) AS n FROM logs").fetchone()["n"] == 0
        _, ekey = b.entry_keys(b.prefix(probe), batch["entries"][0])
        store.conn.execute("DELETE FROM app_config WHERE key=?", (ekey,))
        store.conn.commit()
        assert send(batch).json["error"] == "METADATA_RECEIPT_INCOMPLETE"
        assert client.post(path + "/disable", base_url=TLS, headers=H, json={}).status_code == 200
        assert send(batch).status_code == 403
    finally:
        store.close()


def test_a_and_b_client_wire_helpers_are_compatible(tmp_path):
    from pathlib import Path
    from sensor_probe.config import Config
    from sensor_probe.framing import Framer

    root = Path(__file__).resolve().parents[1]
    options = json.loads((root / "sensor_probe/config.example.json").read_text(encoding="utf-8"))
    cfg = Config.parse({**options, "queue_dir": str(tmp_path / "queue")})
    assert len(cfg.listeners) == 2
    framer = Framer(1024, "octet")
    assert list(framer.feed(b"5 ")) == []
    assert list(framer.feed(b"hello")) == [b"hello"]
    with pytest.raises(ValueError):
        wire_b.policy({"192.0.2.18": {"fields": ["message"], "event_codes": []}})


def test_b3_admin_publish_and_machine_fetch_are_bound_to_authority(config, web, monkeypatch):
    import detection
    import ioc_quality
    import probe_rule_packages as b3

    monkeypatch.setenv("MINISIEM_PROBE_V1_ENABLED", "1")
    monkeypatch.setenv("MINISIEM_PROBE_B_METADATA_ENABLED", "1")
    _, client = web
    store = Storage(db_config=config)
    try:
        registry = Registry(store.conn, "fixture", "127.0.0.1")
        site, probe, token = register_intelligent(registry)
        b.activate_policy(registry, probe, policy())
        central = "https://central.example.test"
        ruleset = detection.defaults()
        for rule in ruleset["rules"]:
            rule["enabled"] = rule["kind"] == "builtin"
        profile = {"version": 1, "domain": "LOCAL_B", "site_id": site, "probe_id": probe,
                   "sources": ["192.0.2.24"], "policy_revision": 1, "detection": ruleset,
                   "iocs": [], "ioc_policy": ioc_quality.DEFAULT_POLICY, "playbooks": []}
        path = ADMIN + "/probes/" + probe + "/rule-packages"

        def publish(expected=0, value=profile, origin=central):
            return client.put(path, base_url=TLS, headers=H,
                              json={"expected_revision": expected, "profile": value, "central": origin})

        assert client.put(path, base_url=TLS, json={}).status_code == 403
        assert publish(value={**profile, "sources": ["192.0.2.99"]}).status_code == 400
        assert publish(origin="https://user@central.example.test").status_code == 400
        first = publish()
        assert first.status_code == 200, first.json
        assert publish().status_code == 409
        assert publish(expected=1).status_code == 409
        changed = {**profile, "detection": {**ruleset, "revision": 1}}

        def fetch(revision, pin=first.json["authority_sha256"]):
            payload = {"kind": b3.FETCH_KIND, "version": 1, "revision": revision, "authority_sha256": pin}
            return client.post(b3.FETCH, base_url=TLS, headers=bearer(token),
                               content_type="application/json", data=wire.canonical(payload))

        current = wire_b.decode(fetch(1).data, lambda obj: None)
        assert wire.sha(current) == first.json["package_sha256"]
        assert fetch(1, "0" * 64).status_code == 403
        second = publish(expected=1, value=changed)
        assert second.status_code == 200
        assert fetch(2).json["parent_sha256"] == first.json["package_sha256"]
        assert fetch(1).json == current
        assert fetch(3).status_code == 404
        assert client.post(ADMIN + "/probes/" + probe + "/disable", base_url=TLS, headers=H, json={}).status_code == 200
        assert fetch(1).status_code == 403
    finally:
        store.close()
