"""Destination acceptance for raw fetch, two-controller handover and full restore."""
import base64
import hashlib
import hmac
import json
from pathlib import Path

import detection
import intelligent_handover as handover
import intelligent_probe as metadata
import intelligent_raw as raw_lane
import intelligent_search as search
import ioc_quality
from backup_restore import create_sqlite_backup
from listener import Storage
from probe_registry import Registry, digest
import probe_rule_packages as rules
from sensor_probe import b2_contract as b2, b4_contract as b4, transport_contract as wire
from test_operator_workflows import H, config, web
from test_probe_ab import envelope, identifier, policy, register_intelligent
from test_probe_v1 import ADMIN, TLS, bearer
from tools.restore_sqlite_central import restore


def publish(reg, site, probe):
    detection_config = detection.defaults()
    for rule in detection_config["rules"]:
        rule["enabled"] = False
    profile = {"version": 1, "domain": "LOCAL_B", "site_id": site, "probe_id": probe,
               "policy_revision": 1, "sources": ["192.0.2.24"], "detection": detection_config,
               "iocs": [], "ioc_policy": ioc_quality.DEFAULT_POLICY, "playbooks": []}
    return rules.publish(reg, probe, 0, "https://central.example.test", profile)


def test_raw_fetch_is_separate_b2_bound_one_time_and_not_persisted(config, web, monkeypatch):
    for name in ("MINISIEM_PROBE_V1_ENABLED", "MINISIEM_PROBE_B_METADATA_ENABLED", "MINISIEM_PROBE_B_RAW_ENABLED"):
        monkeypatch.setenv(name, "1")
    _, client = web
    store = Storage(db_config=config)
    try:
        reg = Registry(store.conn, "fixture", "127.0.0.1")
        site, probe, secret = register_intelligent(reg)
        grant = policy()
        metadata.activate_policy(reg, probe, grant)
        pkg = publish(reg, site, probe)
        batch = envelope(probe, grant)
        entry = batch["entries"][0]
        text = "fixture raw log"
        wire_event = {"event_id": entry["event_id"], "received_at": entry["received_at"], "raw": text,
                      "source": {"sender_ip": entry["origin_ip"], "sender_port": entry["origin_port"],
                                 "transport": entry["origin_transport"]}}
        entry.update(raw_sha256=hashlib.sha256(text.encode()).hexdigest(), raw_length=len(text),
                     content_sha256=wire.content_hash(site, probe, wire_event))
        metadata.accept(reg, secret, batch)
        url = ADMIN + "/probes/" + probe + "/raw-fetch"
        requested = client.post(url, base_url=TLS, headers=H, json={
            "event_id": entry["event_id"], "projection_revision": entry["projection_revision"]})
        assert requested.status_code == 200, requested.json
        spec = {"kind": "intelligent_search_poll_v1", "version": 1, "authority_sha256": pkg["authority_sha256"]}

        def machine(path, obj):
            return client.post(path, base_url=TLS, headers=bearer(secret), content_type="application/json",
                               data=wire.canonical(obj))

        assert machine(search.POLL, spec).json == {"lease": None}
        lease = machine(raw_lane.POLL, spec).json["lease"]
        job = lease["job"]
        assert job["action"] == "raw.fetch"
        row = {k: entry[k] for k in ("event_id", "origin_ip", "origin_port", "origin_transport", "raw_length",
                                      "received_at", "raw_sha256", "content_sha256")}
        row.update(sequence=1, status="READY", partial=False, projection=dict.fromkeys(b2.FIELDS))
        result = {"kind": "intelligent_search_result_v1", "version": 1, "job_id": job["job_id"],
                  "request_sha256": job["request_sha256"], "lease_sha256": lease["lease_sha256"],
                  "ordinal": 0, "status": "OK", "rows": [row], "next": None, "snapshot": 1,
                  "coverage": "OBSERVED_SNAPSHOT", "raw_b64": base64.b64encode(text.encode()).decode()}
        assert machine(search.RESULT, result).status_code == 403
        assert machine(raw_lane.RESULT, {**result, "raw_b64": "ZmFrZQ=="}).status_code == 409
        receipt = machine(raw_lane.RESULT, result)
        assert receipt.status_code == 200, receipt.json
        b4.ack(receipt.json, result)
        persisted = search.job_record(reg, probe, job["job_id"])
        assert persisted["pages"][0]["result"]["raw_b64"] is None
        link = url + "/" + job["job_id"] + "/download"
        assert client.post(link, base_url=TLS).status_code == 403
        fetched = client.post(link, base_url=TLS, headers=H)
        assert fetched.data == text.encode() and fetched.headers["Cache-Control"] == "no-store"
        assert machine(raw_lane.RESULT, result).data == receipt.data
        assert client.post(link, base_url=TLS, headers=H).status_code == 404
    finally:
        store.close()


def test_signed_handover_and_new_database_restore_preserve_holds(config, web, monkeypatch, tmp_path):
    _, client = web
    store = Storage(db_config=config)
    try:
        reg = Registry(store.conn, "fixture", "127.0.0.1")
        site, donor, old_token = register_intelligent(reg)
        grant = policy()
        metadata.activate_policy(reg, donor, grant)
        target = reg.create_probe(site, "Replacement", mode="intelligent")["probe_id"]
        en = reg.issue(target)["enrollment_token"]
        new_token = "pr_" + "3" * 64
        reg.enroll(en, digest(new_token), "5.12", 1)
        reg.transition(target, "approve")
        metadata.activate_policy(reg, target, {**grant, "installation_id": identifier(), "generation": identifier()})
        for probe in (donor, target):
            search.transition(reg, probe, "hold", 0)
        base = ADMIN + "/probes/" + donor + "/intelligent-handover"

        def post(url, doc):
            return client.post(url, base_url=TLS, headers=H, json=doc)

        staged = post(base + "/prepare", {"receiver_id": target, "transfer_local_work": True})
        assert staged.status_code == 200, staged.json
        plan = staged.json["plan"]
        assert post(ADMIN + "/probes/" + target + "/intelligent-lifecycle",
                    {"action": "resume", "expected_revision": 1}).json["error"] == "PROBE_HANDOVER_PENDING"
        keys, proofs = {}, {}
        for i, side in enumerate(("source", "receiver"), 1):
            controller, key = identifier(), bytes([i]) * 32
            participant = plan[side]
            keys[controller] = {"key": key.hex(), **{k: participant[k] for k in ("probe_id", "installation_id")}}
            proof = {"controller_id": controller, "handover_sha256": staged.json["sha256"], "side": side,
                     "capture_state": "STOPPED_AND_PENDING_EXPORTED" if side == "source" else "STOPPED_AND_PENDING_IMPORTED",
                     "work_sha256": "a" * 64, "work_count": 1, "fence_sha256": str(i) * 64,
                     **{k: v for k, v in participant.items() if k != "held_at"}}
            proof["signature"] = hmac.new(key, wire.canonical(proof), hashlib.sha256).hexdigest()
            proofs[side + "_report"] = proof
        trusted = tmp_path / "controllers.json"
        trusted.write_text(json.dumps(keys), encoding="utf-8")
        trusted.chmod(0o600)
        monkeypatch.setenv(handover.KEYFILE_ENV, str(trusted))
        body = {"handover_sha256": staged.json["sha256"], **proofs}
        bad = {**body, "source_report": {**body["source_report"], "signature": "0" * 64}}
        assert post(base + "/commit", bad).status_code == 403
        committed = post(base + "/commit", body)
        assert committed.status_code == 200, committed.json
        assert committed.json["status"] == "RECEIVER_HELD" and not committed.json["execution_authorized"]
        permit = committed.json["host_release_permit"]
        unsigned = {name: value for name, value in permit.items() if name != "signature"}
        assert permit["signature"] == hmac.new(bytes([2]) * 32, wire.canonical(unsigned), hashlib.sha256).hexdigest()
        assert not permit["execution_authorized"] and permit["work_sha256"] == "a" * 64
        assert post(base + "/commit", body).json["status"] == "RECEIVER_HELD"
        flags = {row["probe_id"]: row["status"] for row in reg.inventory()["probes"]}
        assert flags[donor] == "REVOKED" and flags[target] == "ACTIVE"
        search.transition(reg, target, "resume", 2)
        backup = create_sqlite_backup(config["sqlite"]["path"], tmp_path / "backup")
        dest = tmp_path / "restored-central.db"
        info = restore(Path(backup["path"]), dest, backup["sha256"])
        assert info["status"] == "RESTORED_OFFLINE"
        assert info["intelligent_recovery"]["intelligent_held"] == 2
        import db
        copy = db.connect(db.config_from_path(str(dest)))
        try:
            data = __import__("probe_registry").state(copy)
            assert data["probes"][target]["intelligent_hold"] is not None
            assert data["probes"][donor]["status"] == "REVOKED"
            assert copy.execute("SELECT MAX(version) AS n FROM schema_migrations").fetchone()["n"] == 45
        finally:
            copy.close()
    finally:
        store.close()
