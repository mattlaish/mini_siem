"""B4 wire, B5 Central hold and B6 checkpoint destination acceptance."""
from datetime import timedelta

import detection
import intelligent_probe as metadata
import intelligent_search as search
import ioc_quality
from listener import Storage
from probe_registry import Registry, digest, now
from sensor_probe import b4_contract as b4, transport_contract as wire

from test_operator_workflows import H, config, web
from test_probe_ab import identifier, policy, register_intelligent
from test_probe_v1 import ADMIN, TLS, bearer


def test_search_hold_successor_and_checkpoint(config, web, monkeypatch):
    monkeypatch.setenv("MINISIEM_PROBE_V1_ENABLED", "1")
    monkeypatch.setenv("MINISIEM_PROBE_B_METADATA_ENABLED", "1")
    _, client = web
    storage = Storage(db_config=config)
    try:
        reg = Registry(storage.conn, "fixture", "127.0.0.1")
        site, probe, secret = register_intelligent(reg)
        grant = policy()
        metadata.activate_policy(reg, probe, grant)
        successor = reg.create_probe(site, "Successor", mode="intelligent")["probe_id"]
        pending = reg.issue(successor)["enrollment_token"]
        reg.enroll(pending, digest("pr_" + "5" * 64), "5.12", 1)
        reg.transition(successor, "approve")
        metadata.activate_policy(reg, successor, {**grant, "generation": identifier()})

        path = ADMIN + "/probes/" + probe
        second_path = ADMIN + "/probes/" + successor
        config_data = detection.defaults()
        for rule in config_data["rules"]:
            rule["enabled"] = rule["kind"] == "builtin"
        profile = {"version": 1, "domain": "LOCAL_B", "site_id": site, "probe_id": probe,
                   "policy_revision": 1, "sources": ["192.0.2.24"], "detection": config_data,
                   "iocs": [], "ioc_policy": ioc_quality.DEFAULT_POLICY, "playbooks": []}

        def admin_post(url, doc=None):
            return client.post(url, base_url=TLS, headers=H, json=doc)

        pack = client.put(path + "/rule-packages", base_url=TLS, headers=H, json={
            "expected_revision": 0, "central": "https://central.example.test", "profile": profile})
        assert pack.status_code == 200
        poll_request = {"kind": "intelligent_search_poll_v1", "version": 1,
                        "authority_sha256": pack.json["authority_sha256"]}

        def machine(url, doc):
            return client.post(url, base_url=TLS, headers=bearer(secret), content_type="application/json",
                               data=wire.canonical(doc))

        current = now()
        query = {"start": search.stamp(current - timedelta(minutes=1)),
                 "end": search.stamp(current + timedelta(minutes=1)), "event_id": None, "predicates": {}}
        inputs = {"origin": "192.0.2.24", "query": query}
        assert client.post(path + "/search", base_url=TLS, json=inputs).status_code == 403
        assert admin_post(path + "/search", {**inputs, "origin": "192.0.2.25"}).status_code == 403
        assert admin_post(path + "/search", {**inputs, "action": "raw.fetch"}).status_code == 400
        assert machine(search.POLL, poll_request).json == {"lease": None}
        queued = admin_post(path + "/search", inputs)
        assert queued.status_code == 200, queued.json
        lease = machine(search.POLL, poll_request).json["lease"]
        b4.lease(lease)
        assert machine(search.POLL, poll_request).json == {"lease": lease}
        job = lease["job"]
        from sensor_probe import b2_contract as b2

        row = {"sequence": 1, "event_id": identifier(), "received_at": search.stamp(current),
               "origin_ip": inputs["origin"], "origin_port": 514, "origin_transport": "udp",
               "raw_length": 12, "raw_sha256": "1" * 64, "content_sha256": "2" * 64,
               "status": "READY", "partial": False, "projection": dict.fromkeys(b2.FIELDS)}
        result = {"kind": "intelligent_search_result_v1", "version": 1, "job_id": job["job_id"],
                  "request_sha256": job["request_sha256"], "lease_sha256": lease["lease_sha256"],
                  "ordinal": 0, "status": "OK", "rows": [row], "next": None, "raw_b64": None,
                  "snapshot": 1, "coverage": "OBSERVED_SNAPSHOT"}
        assert machine(search.RESULT, {**result, "lease_sha256": "0" * 64}).status_code == 409
        assert machine(search.RESULT, {**result, "raw_b64": "Zml4dHVyZQ=="}).status_code == 403
        receipt = machine(search.RESULT, result)
        assert receipt.status_code == 200, receipt.json
        b4.ack(receipt.json, result)
        assert machine(search.RESULT, result).data == receipt.data
        assert machine(search.RESULT, {**result, "snapshot": 2}).status_code == 409
        assert client.get(path + "/search/" + job["job_id"], base_url=TLS).json["status"] == "COMPLETE"
        assert admin_post(path + "/intelligent-checkpoint").status_code == 409
        pending = admin_post(path + "/search", inputs).json["job_id"]
        assert admin_post(path + "/intelligent-lifecycle", {"action": "hold", "expected_revision": 0}).status_code == 200
        observed = client.get(path + "/metadata", base_url=TLS).json
        assert observed["held"] and observed["lifecycle_revision"] == 1
        assert client.get(path + "/search/" + pending, base_url=TLS).json["status"] == "CANCELLED"
        assert machine(search.POLL, poll_request).status_code == 403
        assert machine(search.RESULT, result).status_code == 403
        snapshot = admin_post(path + "/intelligent-checkpoint").json
        assert wire.sha(snapshot["checkpoint"]) == snapshot["sha256"] and not snapshot["execution_authorized"]
        assert admin_post(path + "/intelligent-checkpoint?sha256=" + "1" * 64).status_code == 409
        assert admin_post(path + "/intelligent-checkpoint?sha256=" + snapshot["sha256"]).status_code == 200
        assert admin_post(second_path + "/intelligent-lifecycle", {"action": "hold", "expected_revision": 0}).status_code == 200
        target = admin_post(second_path + "/intelligent-checkpoint").json
        verdict = admin_post(path + "/intelligent-successor/check", {"successor_id": successor,
                             "source_sha256": snapshot["sha256"], "successor_sha256": target["sha256"]})
        assert verdict.json["state"] == "CENTRAL_SCOPE_MATCHED" and not verdict.json["execution_authorized"]
        assert admin_post(path + "/intelligent-lifecycle", {"action": "resume", "expected_revision": 0}).status_code == 409
        assert admin_post(path + "/intelligent-lifecycle", {"action": "resume", "expected_revision": 1}).status_code == 200
        assert machine(search.POLL, poll_request).json == {"lease": None}
        assert storage.conn.execute("SELECT COUNT(*) AS n FROM logs").fetchone()["n"] == 0
        assert storage.conn.execute("SELECT MAX(version) AS n FROM schema_migrations").fetchone()["n"] == 45
    finally:
        storage.close()


def test_rule_rollback_stages_new_revision_and_refuses_stateful_tip(config, web):
    _, client = web
    storage = Storage(db_config=config)
    try:
        registry = Registry(storage.conn, "fixture", "127.0.0.1")
        site, probe, _ = register_intelligent(registry)
        metadata.activate_policy(registry, probe, policy())
        path = ADMIN + "/probes/" + probe + "/rule-packages"
        detection_config = detection.defaults()
        for rule in detection_config["rules"]:
            rule["enabled"] = False
        profile = {"version": 1, "domain": "LOCAL_B", "site_id": site, "probe_id": probe,
                   "policy_revision": 1, "sources": ["192.0.2.24"], "detection": detection_config,
                   "iocs": [], "ioc_policy": ioc_quality.DEFAULT_POLICY, "playbooks": []}

        def publish(rev):
            detection_config["revision"] = rev
            return client.put(path, base_url=TLS, headers=H, json={"expected_revision": rev,
                              "central": "https://central.example.test", "profile": profile}).json["package_sha256"]

        original = publish(0)
        current = publish(1)
        doc = {"target_revision": 1, "target_sha256": original, "current_sha256": current}
        assert client.post(path + "/rollback", base_url=TLS, headers=H,
                           json={**doc, "current_sha256": "0" * 64}).status_code == 409
        staged = client.post(path + "/rollback", base_url=TLS, headers=H, json=doc)
        assert staged.json["revision"] == 3 and not staged.json["execution_authorized"]
        detection_config["rules"][0]["enabled"] = True
        tip = publish(3)
        refused = client.post(path + "/rollback", base_url=TLS, headers=H,
                              json={**doc, "current_sha256": tip})
        assert refused.json["error"] == "STATEFUL_RULE_ROLLBACK_UNSUPPORTED"
    finally:
        storage.close()


def test_b6_offline_copy_checks_bytes_and_identity(tmp_path):
    import hashlib
    import sqlite3
    import pytest
    from sensor_probe import b6_verify

    tmp_path.chmod(0o700)
    identity = {"installation_id": identifier(), "site_id": identifier(), "probe_id": identifier(),
                "generation": identifier(), "policy_revision": 1}
    authority = {**identity, "central": "https://central.example.test", "policy": policy()["policy"]}
    inventory = []
    for name, app_id in b6_verify.APPLICATION.items():
        path = tmp_path / name
        conn = sqlite3.connect(path)
        try:
            conn.execute(f"PRAGMA application_id={app_id}")
            conn.execute("PRAGMA user_version=1")
            if name == "raw.sqlite3":
                conn.execute("CREATE TABLE instance(id,installation_id,site_id,probe_id,generation,policy_revision,restored_from)")
                conn.execute("INSERT INTO instance VALUES(1,?,?,?,?,?,NULL)", tuple(identity.values()))
            else:
                conn.execute("CREATE TABLE binding(id,body,digest)")
                conn.execute("INSERT INTO binding VALUES(1,?,?)", (wire.canonical(authority), wire.sha(authority)))
            conn.commit()
        finally:
            conn.close()
        path.chmod(0o600)
        inventory.append({"name": name, "bytes": path.stat().st_size, "sha256": b6_verify.sha_file(path)})
    doc = {"kind": "B6_OFFLINE_COPY_V1", "activation": "NOT_AUTHORIZED", "identity": identity,
           "authority_sha256": wire.sha(authority), "epochs": [], "files": inventory}
    contents = wire.canonical(doc)
    manifest = tmp_path / b6_verify.MANIFEST
    manifest.write_bytes(contents)
    manifest.chmod(0o600)
    pin = hashlib.sha256(contents).hexdigest()
    assert b6_verify.verify(tmp_path, pin) == {"status": "COPY_PREFLIGHT_PASSED", "members": 3,
                                                "execution_authorized": False}
    with (tmp_path / "raw.sqlite3").open("ab") as output:
        output.write(b"unexpected bytes")
    with pytest.raises(ValueError, match="member pin mismatch"):
        b6_verify.verify(tmp_path, pin)
