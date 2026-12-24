"""Build the Collector artifact and verify the B3 evidence-gated finding wire."""
import hashlib
import io
from pathlib import Path
import zipfile

import detection
import intelligent_probe
import ioc_quality
from listener import Storage
import probe_findings as findings
import probe_rule_packages as rules
from probe_registry import Registry, now
from sensor_probe import transport_contract as wire
from intelligent_search import stamp
from test_operator_workflows import H, config, web
from test_probe_ab import envelope, identifier, policy, register_intelligent
from test_probe_v1 import ADMIN, TLS, bearer
from tools.build_probe_package import build


def test_track_a_package_has_exact_launcher_and_checkout_digests():
    root = Path(__file__).resolve().parents[1]
    payload = build(root)
    assert payload == build(root)
    with zipfile.ZipFile(io.BytesIO(payload)) as bundle:
        assert bundle.testzip() is None
        expected = dict(line.split("  ", 1)[::-1]
                        for line in bundle.read("SHA256SUMS.txt").decode("ascii").splitlines())
        assert set(expected) == set(bundle.namelist()) - {"SHA256SUMS.txt"}
        for name, digest in expected.items():
            assert hashlib.sha256(bundle.read(name)).hexdigest() == digest
        with zipfile.ZipFile(io.BytesIO(bundle.read("mini-siem-probe.pyz"))) as app:
            assert app.read("__main__.py") == (root / "deployment/sensor_probe/probe_entry.py").read_bytes()
            assert app.read("sensor_probe/control.py") == (root / "sensor_probe/control.py").read_bytes()


def test_intelligent_builder_uses_literal_inventory_and_rejects_unpinned_input(tmp_path):
    import pytest
    from tools import build_intelligent_probe as builder

    payload = b"MODULES = tuple('collector framing'.split())\nROOT_MODULES = tuple('listener rules'.split())"
    assert builder.modules(payload) == {"MODULES": ["collector", "framing"], "ROOT_MODULES": ["listener", "rules"]}
    with pytest.raises(ValueError):
        builder.modules(b"MODULES = tuple(input().split())")
    path = tmp_path / "untrusted.zip"
    path.write_bytes(b"not the approved archive")
    with pytest.raises(ValueError, match="SHA-256"):
        builder.build(path)


def test_b3_requires_committed_b2_evidence_and_replays_receipt(config, web, monkeypatch):
    monkeypatch.setenv("MINISIEM_PROBE_V1_ENABLED", "1")
    monkeypatch.setenv("MINISIEM_PROBE_B_METADATA_ENABLED", "1")
    _, client = web
    store = Storage(db_config=config)
    try:
        reg = Registry(store.conn, "fixture", "127.0.0.1")
        site, probe, secret = register_intelligent(reg)
        grant = policy()
        intelligent_probe.activate_policy(reg, probe, grant)
        config_data = detection.defaults()
        for rule in config_data["rules"]:
            rule["enabled"] = rule["id"] == "firewall_deny_burst"
            if rule["enabled"]:
                rule["threshold"] = 1
        profile = {"version": 1, "domain": "LOCAL_B", "site_id": site, "probe_id": probe, "policy_revision": 1,
                   "sources": ["192.0.2.24"], "detection": config_data,
                   "iocs": [], "ioc_policy": ioc_quality.DEFAULT_POLICY, "playbooks": []}
        pack = rules.publish(reg, probe, 0, "https://central.example.test", profile)
        path = ADMIN + "/probes/" + probe
        binding = client.get(path + "/runtime-binding", base_url=TLS).json
        assert wire.sha(binding["authority"]) == pack["authority_sha256"]
        assert binding["rule_package_sha256"] == pack["package_sha256"]
        assert binding["central_admission_ready"] and binding["summary_only_rules"] == []
        item_batch = envelope(probe, grant)
        event = item_batch["entries"][0]
        ref = {"installation_id": grant["installation_id"], "generation": grant["generation"], "site_id": site,
               "probe_id": probe, "policy_revision": 1, "event_id": event["event_id"],
               "content_sha256": event["content_sha256"], "raw_sha256": event["raw_sha256"],
               "origin": event["origin_ip"], "received_at": event["received_at"], "coverage": "OBSERVED"}
        entry = {"finding_id": "f" * 64, "kind": "builtin", "decision": "PROMOTED",
                 "rule": "firewall_deny_burst", "severity": "warning", "package_revision": 1,
                 "package_sha256": pack["package_sha256"], "profile_sha256": wire.sha(profile),
                 "rule_revision": 0, "evidence_count": 1, "evidence_sha256": wire.sha([ref]),
                 "origins": [ref["origin"]], "coverage": "OBSERVED", "first_received_at": ref["received_at"],
                 "last_received_at": ref["received_at"], "evidence_references": [ref]}
        batch = {"kind": findings.BATCH, "version": 1, "probe_id": probe, "batch_id": identifier(),
                 "created_at": stamp(now()), "authority_sha256": pack["authority_sha256"], "entries": [entry]}

        def send(payload):
            return client.post(findings.PATH, base_url=TLS, headers=bearer(secret),
                               content_type="application/json", data=wire.canonical(payload))

        assert send(batch).json["error"] == "FINDING_METADATA_EVIDENCE_REQUIRED"
        intelligent_probe.accept(reg, secret, item_batch)
        first = send(batch)
        assert first.status_code == 200, first.json
        assert first.json["new_findings"] == 1 and first.json["payload_sha256"] == wire.sha(batch)
        assert send(batch).data == first.data
        assert send({**batch, "batch_id": identifier()}).json["duplicate_findings"] == 1
        assert send({**batch, "created_at": "2026-12-14T00:00:00.000000Z"}).status_code == 409
        rows = client.get(path + "/findings", base_url=TLS).json["entries"]
        assert len(rows) == 1 and "evidence_references" not in rows[0] and rows[0]["verified"] is True
        assert client.post(path + "/intelligent-lifecycle", base_url=TLS, headers=H,
                           json={"action": "hold", "expected_revision": 0}).status_code == 200
        assert send(batch).status_code == 403
        held = client.get(path + "/runtime-binding", base_url=TLS).json
        assert held["held"] and not held["central_admission_ready"]
        assert store.conn.execute("SELECT COUNT(*) AS n FROM alerts").fetchone()["n"] == 0
        assert store.conn.execute("SELECT MAX(version) AS n FROM schema_migrations").fetchone()["n"] == 45
    finally:
        store.close()


def test_b3_summary_only_builtin_findings_are_kept_as_not_verified(config, web, monkeypatch):
    """Built-in rules without a threshold send no per-event references (R49 B3)."""
    monkeypatch.setenv("MINISIEM_PROBE_V1_ENABLED", "1")
    monkeypatch.setenv("MINISIEM_PROBE_B_METADATA_ENABLED", "1")
    _, client = web
    store = Storage(db_config=config)
    try:
        reg = Registry(store.conn, "fixture", "127.0.0.1")
        site, probe, secret = register_intelligent(reg)
        intelligent_probe.activate_policy(reg, probe, policy())
        config_data = detection.defaults()
        for rule in config_data["rules"]:
            rule["enabled"] = rule["id"] in ("high_severity_event", "firewall_deny_burst")
        burst = next(r for r in config_data["rules"] if r["id"] == "firewall_deny_burst")
        profile = {"version": 1, "domain": "LOCAL_B", "site_id": site, "probe_id": probe, "policy_revision": 1,
                   "sources": ["192.0.2.24"], "detection": config_data,
                   "iocs": [], "ioc_policy": ioc_quality.DEFAULT_POLICY, "playbooks": []}
        pack = rules.publish(reg, probe, 0, "https://central.example.test", profile)
        path = ADMIN + "/probes/" + probe
        assert client.get(path + "/runtime-binding", base_url=TLS).json["summary_only_rules"] == ["high_severity_event"]
        severity = next(r for r in config_data["rules"] if r["id"] == "high_severity_event")["severity"]

        def entry(**over):
            base = {"finding_id": "a" * 64, "kind": "builtin", "decision": "PROMOTED", "rule": "high_severity_event",
                    "severity": severity, "package_revision": 1, "package_sha256": pack["package_sha256"],
                    "profile_sha256": wire.sha(profile), "rule_revision": 0, "evidence_count": 2,
                    "evidence_sha256": "b" * 64, "origins": ["192.0.2.24"], "coverage": "OBSERVED",
                    "first_received_at": "2026-12-12T01:00:00.000000Z", "last_received_at": "2026-12-12T01:05:00.000000Z"}
            base.update(over)
            return base

        def send(*entries):
            payload = {"kind": findings.BATCH, "version": 1, "probe_id": probe, "batch_id": identifier(),
                       "created_at": stamp(now()), "authority_sha256": pack["authority_sha256"], "entries": list(entries)}
            return client.post(findings.PATH, base_url=TLS, headers=bearer(secret),
                               content_type="application/json", data=wire.canonical(payload))

        accepted = send(entry())
        assert accepted.status_code == 200, accepted.json
        assert accepted.json["new_findings"] == 1
        # A threshold rule may also arrive without references, but only at or above its threshold.
        assert send(entry(finding_id="c" * 64, rule="firewall_deny_burst", severity=burst["severity"],
                          evidence_count=burst["threshold"] - 1)).status_code == 409
        assert send(entry(finding_id="c" * 64, rule="firewall_deny_burst", severity=burst["severity"],
                          evidence_count=burst["threshold"])).status_code == 200
        rows = {r["finding_id"]: r for r in client.get(path + "/findings", base_url=TLS).json["entries"]}
        assert rows["a" * 64]["verified"] is False and rows["c" * 64]["verified"] is False
        # Refused: outside the issued package, other kinds, and the publication payload.
        for bad, code in ((entry(finding_id="d" * 64, origins=["192.0.2.99"]), 409),
                          (entry(finding_id="d" * 64, severity="debug"), 409),
                          (entry(finding_id="d" * 64, rule="ssh_bruteforce"), 409),
                          (entry(finding_id="d" * 64, kind="ioc"), 409),          # not an IOC in this package
                          (entry(finding_id="d" * 64, kind="correlation"), 400),
                          (entry(finding_id="d" * 64, decision="SUPPRESSED"), 400),
                          (entry(finding_id="d" * 64, origins=["192.0.2.24", "192.0.2.24"]), 400),
                          ({**entry(finding_id="d" * 64), "correlation_publication": {}}, 400)):
            assert send(bad).status_code == code, (bad, send(bad).json)
        assert store.conn.execute("SELECT COUNT(*) AS n FROM alerts").fetchone()["n"] == 0
    finally:
        store.close()


def test_b3_packages_carry_iocs_and_playbooks_and_their_findings(config, web, monkeypatch):
    """IOCs and playbooks follow the R49 Probe package contract; matching findings are kept as not verified."""
    from datetime import datetime, timezone
    import json
    monkeypatch.setenv("MINISIEM_PROBE_V1_ENABLED", "1")
    monkeypatch.setenv("MINISIEM_PROBE_B_METADATA_ENABLED", "1")
    _, client = web
    store = Storage(db_config=config)
    try:
        conn = store.conn
        made = datetime.now(timezone.utc).isoformat()
        for kind, value, sev in (("ip", "203.0.113.77", "critical"), ("domain", "bad.example", "warning"),
                                 ("ip", "198.51.100.200", "error")):
            conn.execute("INSERT INTO iocs(ioc_type,value,value_norm,threat,source,severity,enabled,created_at) "
                         "VALUES(?,?,?,?,?,?,1,?)", (kind, value, value, "fixture", "manual", sev, made))
        ioc_quality.put(conn, ioc_quality.quality_key(1), {"confidence": 90, "provenance": "MANUAL",
                                                           "expires_at": "2027-01-01T00:00:00+00:00"})
        ioc_quality.put(conn, ioc_quality.suppression_key(3), {"expires_at": None})
        conn.commit()
        reg = Registry(conn, "fixture", "127.0.0.1")
        site, probe, secret = register_intelligent(reg)
        intelligent_probe.activate_policy(reg, probe, policy())
        path = ADMIN + "/probes/" + probe
        exported = client.get(path + "/rule-packages/ioc-entries?ids=1,2,3,99", base_url=TLS).json
        assert [i["value"] for i in exported["iocs"]] == ["203.0.113.77", "bad.example"]
        first = exported["iocs"][0]
        assert first["confidence"] == 90 and first["expires_at"] == "2027-01-01T00:00:00.000000Z"
        assert {s["id"]: s["reason"] for s in exported["skipped"]} == {3: "suppressed with no end date", 99: "missing or disabled"}
        again = client.get(path + "/rule-packages/ioc-entries?ids=1", base_url=TLS).json["iocs"][0]
        assert again["id"] == first["id"]                                   # stable identity
        assert client.get(path + "/rule-packages/ioc-entries?ids=x", base_url=TLS).status_code == 400

        config_data = detection.defaults()
        for rule in config_data["rules"]:
            rule["enabled"] = False
        profile = {"version": 1, "domain": "LOCAL_B", "site_id": site, "probe_id": probe, "policy_revision": 1,
                   "sources": ["192.0.2.24"], "detection": config_data, "iocs": exported["iocs"],
                   "ioc_policy": ioc_quality.DEFAULT_POLICY, "playbooks": ["new_source_ips", "scan_fanout"]}
        for bad in ({"playbooks": ["scan_fanout", "new_source_ips"]}, {"playbooks": ["no_such_playbook"]},
                    {"iocs": [{**first, "kind": "email"}]}, {"iocs": [{**first, "value": "203.0.113.077"}]},
                    {"iocs": [first, first]}, {"iocs": [{**first, "confidence": 101}]},
                    {"iocs": [{**first, "expires_at": "2027-01-01T00:00:00+00:00"}]}):
            response = client.put(path + "/rule-packages", base_url=TLS, headers=H,
                                  json={"expected_revision": 0, "central": "https://central.example.test",
                                        "profile": {**profile, **bad}})
            assert response.status_code == 400, (bad, response.json)
        pack = rules.publish(reg, probe, 0, "https://central.example.test", profile)

        def entry(**over):
            base = {"finding_id": "e" * 64, "kind": "ioc", "decision": "PROMOTED", "rule": first["id"],
                    "severity": "critical", "package_revision": 1, "package_sha256": pack["package_sha256"],
                    "profile_sha256": wire.sha(profile), "rule_revision": 0, "evidence_count": 1,
                    "evidence_sha256": "b" * 64, "origins": ["192.0.2.24"], "coverage": "OBSERVED",
                    "first_received_at": "2026-12-12T01:00:00.000000Z", "last_received_at": "2026-12-12T01:00:00.000000Z"}
            base.update(over)
            return base

        def send(*entries):
            payload = {"kind": findings.BATCH, "version": 1, "probe_id": probe, "batch_id": identifier(),
                       "created_at": stamp(now()), "authority_sha256": pack["authority_sha256"], "entries": list(entries)}
            return client.post(findings.PATH, base_url=TLS, headers=bearer(secret),
                               content_type="application/json", data=wire.canonical(payload))

        snapshot = "OBSERVED_SNAPSHOT_NOT_COMPLETE_HISTORY"
        ok = send(entry(), entry(finding_id="f" * 64, decision="SUPPRESSED"),
                  entry(finding_id="1" * 64, kind="correlation", rule="scan_fanout", severity="warning", coverage=snapshot),
                  entry(finding_id="2" * 64, kind="correlation", rule="new_source_ips", severity="informational",
                        decision="HISTORY_UNVERIFIED", coverage=snapshot))
        assert ok.status_code == 200, ok.json
        assert ok.json["new_findings"] == 4
        rows = client.get(path + "/findings", base_url=TLS).json["entries"]
        assert len(rows) == 4 and not any(r["verified"] for r in rows)
        for bad, code in ((entry(finding_id="3" * 64, severity="warning"), 409),
                          (entry(finding_id="3" * 64, rule="0" * 8 + "-0000-4000-8000-" + "0" * 12), 409),
                          (entry(finding_id="3" * 64, kind="correlation", rule="error_burst", severity="warning",
                                 coverage=snapshot), 409),
                          (entry(finding_id="3" * 64, kind="correlation", rule="new_source_ips",
                                 severity="informational", coverage=snapshot), 400),
                          (entry(finding_id="3" * 64, kind="correlation", rule="scan_fanout", severity="warning"), 400),
                          (entry(finding_id="3" * 64, kind="detection", rule="custom_rule"), 400),
                          ({**entry(finding_id="3" * 64), "evidence_references": []}, 400)):
            assert send(bad).status_code == code, (bad, send(bad).json)
        assert conn.execute("SELECT COUNT(*) AS n FROM alerts").fetchone()["n"] == 0
    finally:
        store.close()
