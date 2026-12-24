"""D5 process tree from Sysmon (GUID links) and Security 4688 (PID links)."""
import json
from datetime import datetime, timedelta, timezone

import pytest

import db
import process_tree
from listener import Storage, parse_syslog
from session_helpers import sign_in

T0 = datetime(2026, 12, 20, 10, 0, tzinfo=timezone.utc)


@pytest.fixture
def store(tmp_path):
    cfg = db.config_from_path(str(tmp_path / "pt.db"))
    db.initialize(cfg)
    s = Storage(db_config=cfg)
    s.cfg = cfg
    yield s
    s.close()


def sysmon(store, minute, image, guid, parent_guid, host="WS01", pid=100, ppid=50):
    raw = {"EventID": 1, "Channel": "Microsoft-Windows-Sysmon/Operational", "SourceName": "Microsoft-Windows-Sysmon",
           "Hostname": host, "Image": "C:\\\\Windows\\\\" + image, "ParentImage": "C:\\\\Windows\\\\parent.exe",
           "ProcessGuid": guid, "ParentProcessGuid": parent_guid, "ProcessId": pid, "ParentProcessId": ppid,
           "CommandLine": image + " /c something", "UtcTime": (T0 + timedelta(minutes=minute)).strftime("%Y-%m-%d %H:%M:%S.000")}
    return insert(store, raw, minute)


def security(store, minute, image, pid, ppid, host="SRV01"):
    raw = {"EventID": 4688, "Channel": "Security", "SourceName": "Microsoft-Windows-Security-Auditing",
           "Hostname": host, "NewProcessName": "C:\\\\Windows\\\\" + image, "ParentProcessName": "C:\\\\x.exe",
           "NewProcessId": hex(pid), "ProcessId": hex(ppid), "SubjectUserName": "alice",
           "EventTime": (T0 + timedelta(minutes=minute)).isoformat()}
    return insert(store, raw, minute)


def insert(store, raw, minute):
    event = parse_syslog(json.dumps(raw), "192.0.2.5")
    event["received_at"] = (T0 + timedelta(minutes=minute)).isoformat()
    log_id = store.insert_log(event, fields=event.get("_normalized", {}))
    store.conn.commit()
    return log_id


def names(node):
    return [node["name"], [names(c) for c in node["children"]]]


def test_sysmon_tree_follows_guids_up_and_down(store):
    sysmon(store, 0, "explorer.exe", "{g1}", "{g0}")
    root = sysmon(store, 1, "cmd.exe", "{g2}", "{g1}")
    sysmon(store, 2, "powershell.exe", "{g3}", "{g2}")
    sysmon(store, 3, "whoami.exe", "{g4}", "{g3}")
    sysmon(store, 4, "notepad.exe", "{g5}", "{g2}")
    sysmon(store, 5, "cmd.exe", "{g9}", "{g2}", host="WS02")         # another host: never linked
    t = process_tree.tree(store.conn, root)
    assert [a["name"] for a in t["ancestors"]] == ["explorer.exe"]
    assert names(t["root"]) == ["cmd.exe", [["powershell.exe", [["whoami.exe", []]]], ["notepad.exe", []]]]
    assert t["pid_links"] is False and t["root"]["match"] == "root"


def test_security_4688_links_by_pid_and_respects_reuse(store):
    security(store, 0, "services.exe", 0x100, 0x4)
    root = security(store, 1, "cmd.exe", 0x200, 0x100)
    security(store, 2, "whoami.exe", 0x300, 0x200)
    security(store, 3, "reused.exe", 0x200, 0x100)                  # PID 0x200 reused
    security(store, 4, "after_reuse.exe", 0x400, 0x200)             # child of the reused PID
    security(store, 2, "cmd.exe", 0x200, 0x100, host="SRV02")       # same PIDs on another host
    t = process_tree.tree(store.conn, root)
    assert [a["name"] for a in t["ancestors"]] == ["services.exe"] and t["ancestors"][0]["match"] == "pid"
    assert names(t["root"]) == ["cmd.exe", [["whoami.exe", []]]]
    assert t["pid_links"] is True


def test_bounds_and_non_process_events(store, monkeypatch):
    monkeypatch.setattr(process_tree, "MAX_CHILDREN", 2)
    root = sysmon(store, 0, "cmd.exe", "{p}", "{none}")
    for i in range(4):
        sysmon(store, 1 + i, f"c{i}.exe", "{c%d}" % i, "{p}")
    t = process_tree.tree(store.conn, root)
    assert len(t["root"]["children"]) == 2 and t["ancestors"] == []
    plain = insert(store, {"msg": "not a process event"}, 9)
    assert process_tree.tree(store.conn, plain) is None


def test_api(store, monkeypatch):
    import dashboard
    root = sysmon(store, 1, "cmd.exe", "{g2}", "{g1}")
    monkeypatch.setattr(dashboard, "DB_CONFIG", store.cfg)
    dashboard.init_auth(None)
    viewer = dashboard.app.test_client()
    sign_in(dashboard, viewer, "victor", "viewer")
    assert viewer.get(f"/api/process-tree/{root}").get_json()["root"]["name"] == "cmd.exe"
    assert viewer.get("/api/process-tree/999999").status_code == 404
    site = dashboard.app.test_client()
    sign_in(dashboard, site, "sam", "site_viewer")
    assert site.get(f"/api/process-tree/{root}").status_code == 403
