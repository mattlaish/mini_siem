"""tools/ingest_trace_qualification.py: trace one 4688 event through the pipeline.

Events are stored through the same path as the ingest worker
(FieldIndexer.extract, then Storage.insert_log with those fields). The alert
and ticket rows stand in for the rules stage and ticket worker, which the
local end-to-end rehearsal recorded in AI_HANDOFF.md exercised for real.
"""
import json
import os
import sys
from datetime import datetime, timezone

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import db  # noqa: E402
import detection  # noqa: E402
import ticket_delivery  # noqa: E402
from listener import Storage, parse_syslog  # noqa: E402
from normalize import FieldIndexer  # noqa: E402
from tools import ingest_trace_qualification as tq  # noqa: E402

MARKER = "MSIEM-TRACE-ABCDEF0123"


class FakeHost:
    def identity(self):
        return {"hostname": "siem01", "machine_id": "m1", "boot_id": "b1"}


def nxlog_event(marker=MARKER, event_id=4688, channel="Security"):
    return {"EventTime": "2027-01-01 10:00:00", "Hostname": "WS-LAB01.corp.example", "EventID": event_id,
            "SourceName": "Microsoft-Windows-Security-Auditing", "Channel": channel, "SubjectUserName": "alice",
            "SubjectDomainName": "CORP", "NewProcessName": "C:\\Windows\\System32\\cmd.exe",
            "ParentProcessName": "C:\\Windows\\explorer.exe", "CommandLine": f"cmd.exe /c echo {marker}",
            "NewProcessId": "0x1a2c", "ProcessId": "0x2f10", "SourceModuleType": "im_msvistalog"}


@pytest.fixture()
def cfg(tmp_path):
    config = db.config_from_path(str(tmp_path / "trace.db"))
    db.initialize(config)
    return config


def store(cfg, event):
    storage = Storage(db_config=cfg)
    try:
        parsed = parse_syslog(json.dumps(event), "192.0.2.10")
        log_id = storage.insert_log(parsed, fields=FieldIndexer(storage).extract(parsed))
        storage.conn.commit()
        return log_id
    finally:
        storage.close()


def add_trace_rule(cfg):
    conn = db.connect(cfg)
    try:
        current = detection.load_config_or_fallback(conn)[0]
        current["rules"] = list(current["rules"]) + [dict(tq.TRACE_RULE)]
        detection.save_config(conn, current, "test", "127.0.0.1")
        conn.commit()
    finally:
        conn.close()


def add_alert(cfg, log_id, ticket_status="created", response_status=201, rule="qualification_trace"):
    conn = db.connect(cfg)
    try:
        alert_id = conn.insert_returning_id(
            "INSERT INTO alerts(created_at,rule_name,severity,source_ip,description,log_ids,ticket_status,ticket_ref)"
            " VALUES(?,?,?,?,?,?,?,?)",
            (datetime.now(timezone.utc).isoformat(), rule, "warning", "192.0.2.10", "trace", str(log_id),
             ticket_status, "TCK-1" if ticket_status == "created" else ""))
        conn.execute("INSERT INTO app_config(key,value) VALUES(?,?)",
                     (ticket_delivery.PREFIX + str(alert_id),
                      json.dumps({"state": ticket_status, "response_status": response_status, "transport": "http"})))
        conn.commit()
        return alert_id
    finally:
        conn.close()


def run(cfg, tmp_path, *extra, sleeps=None):
    evidence = tmp_path / "trace.json"
    code = tq.main(["verify", "--marker", MARKER, "--evidence", str(evidence), "--wait", "0", *extra],
                   host=FakeHost(), sleep=(sleeps.append if sleeps is not None else lambda s: None),
                   connect=lambda: db.connect(cfg))
    data = json.loads(evidence.read_text())
    step = data["steps"][-1]
    return code, step, {c["name"]: c for c in step["checks"]}


def test_full_chain_passes_and_records_evidence(cfg, tmp_path):
    add_trace_rule(cfg)
    log_id = store(cfg, nxlog_event())
    alert_id = add_alert(cfg, log_id)
    code, step, checks = run(cfg, tmp_path, "--expect-rule", "qualification_trace", "--expect-ticket")
    assert code == 0 and step["status"] == "PASS", checks
    assert step["log"]["id"] == log_id
    assert step["rules"]["matched"] == ["qualification_trace"]
    assert [a["id"] for a in step["alerts"]] == [alert_id]
    assert checks["command line indexed with the marker"]["ok"]
    # NXLog's default EventTime has no offset: reported, but not a failure.
    assert checks["event time carries a UTC offset"]["ok"] is False
    assert checks["event time carries a UTC offset"]["required"] is False


def test_missing_event_fails_after_waiting(cfg, tmp_path):
    sleeps = []
    evidence = tmp_path / "trace.json"
    clock = iter([0.0, 0.0, 6.0, 12.0])
    original = tq.time.monotonic
    tq.time.monotonic = lambda: next(clock)
    try:
        code = tq.main(["verify", "--marker", MARKER, "--evidence", str(evidence), "--wait", "10"],
                       host=FakeHost(), sleep=sleeps.append, connect=lambda: db.connect(cfg))
    finally:
        tq.time.monotonic = original
    step = json.loads(evidence.read_text())["steps"][-1]
    assert code == 2 and step["status"] == "FAIL"
    assert sleeps == [5, 5]                      # polled until the deadline
    assert not {c["name"]: c for c in step["checks"]}["event with the marker was received and stored"]["ok"]


def test_duplicate_delivery_is_reported(cfg, tmp_path):
    store(cfg, nxlog_event())
    store(cfg, nxlog_event())
    code, _step, checks = run(cfg, tmp_path)
    assert code == 2
    assert not checks["event stored exactly once"]["ok"]


def test_other_event_id_is_not_accepted_as_4688(cfg, tmp_path):
    store(cfg, nxlog_event(event_id=4624))
    code, _step, checks = run(cfg, tmp_path)
    assert code == 2
    assert not checks["recognised as Security 4688 process creation"]["ok"]


def test_rule_that_does_not_match_fails(cfg, tmp_path):
    store(cfg, nxlog_event())                    # the trace rule was never added
    code, _step, checks = run(cfg, tmp_path, "--expect-rule", "qualification_trace")
    assert code == 2
    assert not checks["detection rule qualification_trace matches this event"]["ok"]
    assert not checks["alert raised by qualification_trace with this event as evidence"]["ok"]


def test_skipped_ticket_explains_why(cfg, tmp_path):
    add_trace_rule(cfg)
    log_id = store(cfg, nxlog_event())
    add_alert(cfg, log_id, ticket_status="skipped", response_status=None)
    code, _step, checks = run(cfg, tmp_path, "--expect-rule", "qualification_trace", "--expect-ticket")
    assert code == 2
    ticket = checks["ticket created at the configured destination"]
    assert not ticket["ok"] and "minimum severity" in ticket["detail"]["hint"]


def test_verify_is_read_only(cfg, tmp_path):
    add_trace_rule(cfg)
    log_id = store(cfg, nxlog_event())
    add_alert(cfg, log_id)

    def counts():
        conn = db.connect(cfg)
        try:
            return {t: conn.execute(f"SELECT COUNT(*) AS n FROM {t}").fetchone()["n"]
                    for t in ("logs", "log_fields", "alerts", "app_config", "audit_log")}
        finally:
            conn.close()

    before = counts()
    run(cfg, tmp_path, "--expect-rule", "qualification_trace", "--expect-ticket")
    assert counts() == before


def test_evidence_is_hash_chained(cfg, tmp_path):
    store(cfg, nxlog_event())
    run(cfg, tmp_path)
    run(cfg, tmp_path)
    steps = json.loads((tmp_path / "trace.json").read_text())["steps"]
    assert steps[0]["previous_sha256"] is None
    assert steps[1]["previous_sha256"] == tq._digest(steps[0])


def test_argument_validation(cfg, tmp_path):
    for argv in (["verify", "--marker", "nope", "--evidence", str(tmp_path / "e.json")],
                 ["verify", "--marker", MARKER, "--evidence", str(tmp_path / "e.json"), "--expect-ticket"]):
        with pytest.raises(SystemExit) as exc:
            tq.main(argv, host=FakeHost(), connect=lambda: db.connect(cfg))
        assert exc.value.code == 2
    other = tmp_path / "other.json"
    other.write_text(json.dumps({"tool": "two_host_qualification", "steps": []}))
    with pytest.raises(SystemExit):
        tq.record(other, FakeHost(), [], {})


def test_marker_command_prints_a_valid_marker_and_rule(capsys):
    assert tq.main(["marker"]) == 0
    out = capsys.readouterr().out
    marker = out.split("Marker: ", 1)[1].split()[0]
    assert tq.MARKER_RE.fullmatch(marker)
    assert f"cmd.exe /c echo {marker}" in out
    assert '"id": "qualification_trace"' in out


def test_privilege_boundary_uses_dashboard_read_credentials(tmp_path):
    config = tmp_path / "db-config.json"
    config.write_text(json.dumps({"backend": "postgres", "postgres_privilege_boundary": {"enabled": True}}))
    assert tq._credentials(str(config), None) is None        # no credentials file yet
    (tmp_path / "db-dashboard-credentials.json").write_text("{}")
    assert tq._credentials(str(config), None) == str(tmp_path / "db-dashboard-credentials.json")
    assert tq._credentials(str(config), "/explicit.json") == "/explicit.json"
