"""Two-host qualification runner: evidence recording, checks and summary."""
import json
import sqlite3
from datetime import datetime, timedelta, timezone

import pytest

import db
from listener import Storage, parse_syslog
from tools import two_host_qualification as q


class FakeHost(q.Host):
    def __init__(self, machine, boot="boot-1"):
        self.machine, self.boot = machine, boot
        self.units = {}
        self.writable = False
        self.refuse = True

    def identity(self):
        return {"hostname": self.machine, "machine_id": self.machine, "boot_id": self.boot}

    def unit(self, name):
        return dict(self.units.get(name, {"enabled": "enabled", "active": "active", "mask_to_dev_null": False}))

    def start_refused(self, name):
        return self.refuse, "Unit is masked."

    def user_can_write(self, user, path):
        return self.writable

    def stat(self, path):
        return {"mode": "0o700", "uid": 991, "gid": 991}


MASKED = {"enabled": "masked", "active": "inactive", "mask_to_dev_null": True}
RUNNING = {"enabled": "enabled", "active": "active", "mask_to_dev_null": False}


def capsule(tmp_path, ids):
    path = tmp_path / "capsule.json"
    path.write_text(json.dumps({"kind": "intelligent_b1_pending_transfer_v1", "version": 1, "handover_sha256": "0" * 64,
                                "source": {}, "entries": [{"event": {"event_id": i}, "source_content_sha256": "1" * 64}
                                                          for i in ids]}))
    return path


def receiver_store(tmp_path, ids):
    state = tmp_path / "receiver-state"
    state.mkdir()
    raw = sqlite3.connect(state / "intelligent.sqlite3")
    raw.execute("CREATE TABLE raw_event(sequence INTEGER, event_id TEXT)")
    raw.executemany("INSERT INTO raw_event VALUES(?,?)", list(enumerate(ids)))
    raw.commit()
    raw.close()
    return state


def central(tmp_path, ids, source="src", receiver="rcv", doubled=()):
    cfg = db.config_from_path(str(tmp_path / "central.db"))
    db.initialize(cfg)
    conn = db.connect(cfg)
    try:
        conn.execute("INSERT INTO app_config(key,value) VALUES(?,?)", ("sensor_probe_registry_v1", json.dumps(
            {"sites": {}, "credentials": {}, "probes": {source: {"probe_id": source, "status": "REVOKED"},
                                                         receiver: {"probe_id": receiver, "status": "ACTIVE"}}})))
        for i in ids:
            conn.execute("INSERT INTO app_config(key,value) VALUES(?,?)", (f"probe_metadata_v1:{receiver}:identity:{i}", "x"))
        for i in doubled:
            conn.execute("INSERT INTO app_config(key,value) VALUES(?,?)", (f"probe_metadata_v1:{source}:identity:{i}", "x"))
        conn.commit()
    finally:
        conn.close()
    return cfg


def test_b5_flow_records_evidence_and_summarizes_pass(tmp_path):
    ids = ["e1", "e2", "e3"]
    src, rcv, cen = FakeHost("machine-s"), FakeHost("machine-r"), FakeHost("machine-c")
    se, re_, ce = tmp_path / "source.json", tmp_path / "receiver.json", tmp_path / "central.json"
    state = receiver_store(tmp_path, ids)
    cap = capsule(tmp_path, ids)
    cfg = central(tmp_path, ids)
    for host, ev, role in ((src, se, "source"), (rcv, re_, "receiver")):
        checks, extra = q.host_snapshot(host, q.UNIT, state)
        assert q.record(ev, "b5", role, "host-snapshot", host, checks, extra)["status"] == "PASS"
        host.units[q.UNIT] = MASKED
        checks, extra = q.verify_fence(host, q.UNIT, state, "minisiem-probe")
        assert q.record(ev, "b5", role, "b5-verify-fence", host, checks, extra)["status"] == "PASS"
    src.boot = "boot-2"
    checks, _ = q.verify_reboot(src, q.UNIT, se)
    assert q.record(se, "b5", "source", "b5-verify-reboot", src, checks)["status"] == "PASS"
    for name in ("b5-verify-import", "b5-verify-import-replay"):
        checks, extra = q.verify_import(state, cap)
        assert q.record(re_, "b5", "receiver", name, rcv, checks, extra)["status"] == "PASS"
    checks, extra = q.verify_central(cfg, cap, "src", "rcv")
    assert q.record(ce, "b5", "central", "b5-verify-central", cen, checks, extra)["status"] == "PASS"
    rcv.units[q.UNIT] = RUNNING
    checks, _ = q.verify_release(rcv, q.UNIT)
    assert q.record(re_, "b5", "receiver", "b5-verify-release", rcv, checks)["status"] == "PASS"
    result = q.summarize([se, re_, ce])
    assert result["scenarios"]["b5"]["status"] == "PASS" and result["scenarios"]["b5"]["distinct_hosts"]
    assert result["scenarios"]["restore"]["status"] == "NOT_RUN"
    assert result["qualification_domains"]["backup_restore"]["status"] == "NOT_RUN"


def test_b5_checks_fail_when_the_host_is_not_fenced(tmp_path):
    host = FakeHost("m1")
    host.writable, host.refuse = True, False
    checks, _ = q.verify_fence(host, q.UNIT, tmp_path, "minisiem-probe")
    assert [c["ok"] for c in checks] == [False, False, False, False]
    q.record(tmp_path / "e.json", "b5", "source", "b5-verify-fence", host, checks)
    host.units[q.UNIT] = MASKED
    checks, _ = q.verify_reboot(host, q.UNIT, tmp_path / "e.json")         # boot ID unchanged
    assert not next(c for c in checks if "rebooted" in c["name"])["ok"]


def test_duplicates_and_missing_events_are_caught(tmp_path):
    state = receiver_store(tmp_path, ["e1", "e1"])
    checks, _ = q.verify_import(state, capsule(tmp_path, ["e1", "e2"]))
    failing = {c["name"] for c in checks if not c["ok"]}
    assert failing == {"every transferred event is in the receiver store", "no transferred event is stored twice"}
    cfg = central(tmp_path, ["e1", "e2"], doubled=["e2"])
    checks, _ = q.verify_central(cfg, capsule(tmp_path, ["e1", "e2"]), "src", "rcv")
    assert {c["name"] for c in checks if not c["ok"]} == {"each transferred event reached Central exactly once"}


def test_summary_rejects_one_machine_playing_both_roles_and_edited_evidence(tmp_path):
    host = FakeHost("same-machine")
    ev = tmp_path / "e.json"
    for role, name in q.REQUIRED["restore"]:
        q.record(ev, "restore", role, name, host, [q.check("ok", True)])
    result = q.summarize([ev])
    assert result["scenarios"]["restore"]["status"] == "FAIL" and not result["scenarios"]["restore"]["distinct_hosts"]
    data = json.loads(ev.read_text())
    data["steps"][0]["status"] = "PASS "                                     # any later edit
    ev.write_text(json.dumps(data))
    assert q.summarize([ev])["problems"]


def test_restore_scenario_measures_rto_and_rpo(tmp_path):
    cfg = db.config_from_path(str(tmp_path / "c.db"))
    cfg["ingest"] = {"spool_directory": str(tmp_path / "spool")}
    db.initialize(cfg)
    store = Storage(db_config=cfg)
    try:
        store.insert_log(parse_syslog("<134>Dec 22 10:00:00 web01 app: event", "192.0.2.1"))
        store.conn.commit()
    finally:
        store.close()
    a, b = FakeHost("central-a"), FakeHost("central-b")
    ea, eb = tmp_path / "a.json", tmp_path / "b.json"
    checks, extra = q.restore_snapshot(cfg)
    q.record(ea, "restore", "central-a", "restore-snapshot", a, checks, extra)
    started = (datetime.now(timezone.utc) - timedelta(minutes=10)).isoformat()
    checks, extra = q.restore_verify(b, cfg, started)
    entry = q.record(eb, "restore", "central-b", "restore-verify", b, checks, extra)
    assert entry["status"] == "PASS" and 590 <= entry["rto_seconds"] <= 700
    result = q.summarize([ea, eb])
    restore = result["scenarios"]["restore"]
    assert restore["status"] == "PASS" and restore["rpo_events_lost"] is False
    assert result["qualification_domains"]["backup_restore"]["status"] == "PASS"
    b.units["mini-siem-listener.service"] = {"enabled": "enabled", "active": "failed", "mask_to_dev_null": False}
    checks, _ = q.restore_verify(b, cfg, started)
    assert not next(c for c in checks if c["name"] == "services are running")["ok"]
    with pytest.raises(SystemExit, match="time zone"):
        q.restore_verify(b, cfg, "2026-12-23T10:00:00")


def test_command_line_records_and_summarizes(tmp_path, monkeypatch):
    host = FakeHost("m-cli")
    host.units[q.UNIT] = RUNNING
    ev = tmp_path / "cli.json"
    assert q.main(["b5-verify-release", "--evidence", str(ev)], host=host) == 0
    out = tmp_path / "summary.json"
    assert q.main(["summarize", "--evidence", str(ev), "--output", str(out)], host=host) == 2   # b5 incomplete
    assert "receiver:b5-verify-release" not in json.loads(out.read_text())["scenarios"]["b5"]["missing_steps"]
