"""Regression tests for 2026-12-24 bug fixes (Flask-free)."""
import json
import sqlite3
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

import alert_handoff
import db
import process_tree
from ingest_journal import Journal
from listener import Storage, parse_syslog
from tools import recovery_check

ROOT = Path(__file__).resolve().parents[1]
T0 = datetime(2026, 12, 24, 10, 0, tzinfo=timezone.utc)


@pytest.fixture
def store(tmp_path):
    cfg = db.config_from_path(str(tmp_path / "reg.db"))
    db.initialize(cfg)
    s = Storage(db_config=cfg)
    s.cfg = cfg
    yield s
    s.close()


def _insert_win(store, raw, minute):
    event = parse_syslog(json.dumps(raw), "192.0.2.5")
    event["received_at"] = (T0 + timedelta(minutes=minute)).isoformat()
    log_id = store.insert_log(event, fields=event.get("_normalized", {}))
    store.conn.commit()
    return log_id


def _security_4688(store, minute, image, pid, ppid, host="SRV01"):
    raw = {
        "EventID": 4688, "Channel": "Security",
        "SourceName": "Microsoft-Windows-Security-Auditing",
        "Hostname": host,
        "NewProcessName": "C:\\\\Windows\\\\" + image,
        "ParentProcessName": "C:\\\\Windows\\\\parent.exe",
        "NewProcessId": hex(pid), "ProcessId": hex(ppid),
        "SubjectUserName": "alice",
        "EventTime": (T0 + timedelta(minutes=minute)).isoformat(),
    }
    return _insert_win(store, raw, minute)


def _sysmon_1(store, minute, image, guid, parent_guid, host="WS01"):
    raw = {
        "EventID": 1, "Channel": "Microsoft-Windows-Sysmon/Operational",
        "SourceName": "Microsoft-Windows-Sysmon",
        "Hostname": host,
        "Image": "C:\\\\Windows\\\\" + image,
        "ParentImage": "C:\\\\Windows\\\\parent.exe",
        "ProcessGuid": guid, "ParentProcessGuid": parent_guid,
        "ProcessId": 100, "ParentProcessId": 50,
        "CommandLine": image,
        "UtcTime": (T0 + timedelta(minutes=minute)).strftime("%Y-%m-%d %H:%M:%S.000"),
    }
    return _insert_win(store, raw, minute)


def test_process_tree_does_not_link_events_with_missing_host():
    a = {"fields": {"host.name": ""}}
    b = {"fields": {}}
    assert process_tree._same_host(a, b) is False
    assert process_tree._same_host({"fields": {"host.name": "SRV01"}}, {"fields": {"host.name": "srv01"}}) is True


def test_process_tree_pid_reuse_finds_earliest_reuse_beyond_20_events(store):
    root = _security_4688(store, 0, "cmd.exe", 0x200, 0x100)
    _security_4688(store, 1, "legit_child.exe", 0x300, 0x200)
    # Earliest reuse at minute 2, followed by 25 more reuses of the same PID.
    _security_4688(store, 2, "reuse_first.exe", 0x200, 0x100)
    _security_4688(store, 3, "after_first_reuse.exe", 0x400, 0x200)
    for i in range(25):
        _security_4688(store, 10 + i, f"reuse_{i}.exe", 0x200, 0x100)
    t = process_tree.tree(store.conn, root)
    child_names = [c["name"] for c in t["root"]["children"]]
    assert child_names == ["legit_child.exe"]


def test_process_tree_sets_truncated_when_max_children_exceeded(store, monkeypatch):
    monkeypatch.setattr(process_tree, "MAX_CHILDREN", 2)
    root = _sysmon_1(store, 0, "cmd.exe", "{root}", "{none}")
    for i in range(4):
        _sysmon_1(store, 1 + i, f"child{i}.exe", f"{{c{i}}}", "{root}")
    t = process_tree.tree(store.conn, root)
    assert [c["name"] for c in t["root"]["children"]] == ["child0.exe", "child1.exe"]
    assert t["truncated"] is True


def test_alert_handoff_parses_whitespace_in_log_ids(store):
    id1 = _sysmon_1(store, 0, "a.exe", "{a}", "{0}")
    id2 = _sysmon_1(store, 1, "b.exe", "{b}", "{0}")
    cur = store.conn.execute(
        "INSERT INTO alerts(created_at,rule_name,severity,source_ip,description,log_ids) VALUES(?,?,?,?,?,?)",
        (T0.isoformat(), "test_rule", "high", "192.0.2.5", "desc", f" {id1}, {id2} "),
    )
    store.conn.commit()
    ctx = alert_handoff.context(store.conn, cur.lastrowid)
    assert ctx["evidence_ids"] == [id1, id2]


def test_recovery_check_rebinds_when_journal_identity_row_missing(tmp_path):
    cfg = db.config_from_path(str(tmp_path / "central.db"))
    cfg["ingest"] = {"spool_directory": str(tmp_path / "spool")}
    db.initialize(cfg)
    journal = Journal(cfg)
    raw = sqlite3.connect(journal.path)
    raw.execute("DELETE FROM journal_identity")
    raw.commit()
    raw.close()

    report = recovery_check.run(cfg)
    assert report["verdict"] == "READY_AFTER_REBIND"
    assert report["journal"]["identity"]["stored"] is None

    done = recovery_check.run(cfg, rebind=True)
    assert done["verdict"] == "READY"
    assert done["rebind"]["previous"] == ""
    assert done["rebind"]["current"] == report["journal"]["identity"]["expected"]
    assert recovery_check.run(cfg)["verdict"] == "READY"


def test_field_reference_js_escape_checks_focus_before_close():
    script = (ROOT / "static" / "field_reference.js").read_text(encoding="utf-8")
    idx_had_focus = script.index("const hadFocus = panel.contains(document.activeElement);")
    idx_close = script.index("close();", idx_had_focus)
    assert idx_had_focus < idx_close
    res = subprocess.run(["node", "--check", str(ROOT / "static" / "field_reference.js")],
                         capture_output=True, text=True, check=False)
    assert res.returncode == 0, res.stderr


def test_process_tree_pid_reuse_is_not_crowded_out_by_other_hosts(store):
    """Windows reuses the same PIDs on every machine: other hosts' events must
    not fill the lookup limit before this host's reuse is seen."""
    root = _security_4688(store, 0, "cmd.exe", 0x200, 0x100, host="SRV01")
    for i in range(25):
        _security_4688(store, 1, f"other_{i}.exe", 0x200, 0x100, host=f"SRV{i + 10:02d}")
    _security_4688(store, 2, "reuse_on_srv01.exe", 0x200, 0x100, host="SRV01")
    _security_4688(store, 3, "child_of_the_reuser.exe", 0x400, 0x200, host="SRV01")
    t = process_tree.tree(store.conn, root)
    assert [c["name"] for c in t["root"]["children"]] == []


def test_process_tree_children_ignore_other_hosts_same_pid(store, monkeypatch):
    monkeypatch.setattr(process_tree, "MAX_CHILDREN", 2)   # candidate page = 4 rows
    root = _security_4688(store, 0, "cmd.exe", 0x200, 0x100, host="SRV01")
    for i in range(6):
        _security_4688(store, 1, f"elsewhere_{i}.exe", 0x500 + i, 0x200, host=f"SRV{i + 10:02d}")
    _security_4688(store, 2, "real_child.exe", 0x300, 0x200, host="SRV01")
    t = process_tree.tree(store.conn, root)
    assert [c["name"] for c in t["root"]["children"]] == ["real_child.exe"]
    assert t["truncated"] is False


def test_api_logs_releases_request_connection_when_field_lookup_fails(tmp_path, monkeypatch):
    """Route code's close() is a no-op on the request proxy; Flask teardown must
    close the real connection even when the field lookup raises."""
    import dashboard
    from session_helpers import sign_in
    cfg = db.config_from_path(str(tmp_path / "leak.db"))
    monkeypatch.setattr(dashboard, "DB_CONFIG", cfg)
    dashboard.init_auth(None)
    db.initialize(cfg)
    s = Storage(db_config=cfg)
    s.insert_log(parse_syslog("<134>Oct 15 14:00:00 web01 sshd: failed login", "198.51.100.7"))
    s.conn.commit()
    s.close()
    client = dashboard.app.test_client()
    sign_in(dashboard, client, "alice", "analyst")

    opened, real_connect = [], db.connect_dashboard

    def tracking_connect(config):
        conn = real_connect(config)
        opened.append(conn)
        return conn

    def failing_relation(_wanted):
        raise RuntimeError("simulated statement timeout")

    monkeypatch.setattr(dashboard.dbmod, "connect_dashboard", tracking_connect)
    monkeypatch.setattr(dashboard, "_field_relation", failing_relation)
    dashboard.app.config["PROPAGATE_EXCEPTIONS"] = False
    try:
        response = client.get("/api/logs?scope=all")
    finally:
        dashboard.app.config["PROPAGATE_EXCEPTIONS"] = None
    assert response.status_code == 500
    assert opened, "the route did not open a request connection"
    for conn in opened:
        with pytest.raises(Exception):
            conn.execute("SELECT 1")          # closed by teardown


def test_recovery_rebind_releases_first_lock_when_second_is_busy(tmp_path):
    import ingest_journal
    cfg = db.config_from_path(str(tmp_path / "central.db"))
    cfg["ingest"] = {"spool_directory": str(tmp_path / "spool")}
    db.initialize(cfg)
    journal = Journal(cfg)
    raw = sqlite3.connect(journal.path)
    raw.execute("UPDATE journal_identity SET target='old-target'")
    raw.commit()
    raw.close()
    root = ingest_journal.directory(cfg)
    report = recovery_check.run(cfg)
    assert report["verdict"] == "READY_AFTER_REBIND"
    busy = ingest_journal.FileLock(root / "generation.lock")       # e.g. a running listener
    try:
        with pytest.raises(BlockingIOError):
            recovery_check.rebind_journal(cfg, root, report)
        ingest_journal.FileLock(root / "supervisor.lock").close()    # was released, not leaked
    finally:
        busy.close()
