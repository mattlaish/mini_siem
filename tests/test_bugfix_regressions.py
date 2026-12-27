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

def test_process_ingest_supervise_swaps_queue_before_close_and_joins_dead_proc(tmp_path, monkeypatch):
    import ingest_workers

    cfg = db.config_from_path(str(tmp_path / "pi.db"))
    pi = ingest_workers.ProcessIngest(cfg, processes=2, queue_size=4, start=False)
    try:
        events = []

        class DeadProc:
            exitcode = -9

            def is_alive(self):
                return False

            def join(self, timeout=None):
                events.append(("join", timeout))

        class OldQueue:
            def qsize(self):
                return 2

            def cancel_join_thread(self):
                events.append(("cancel", pi.queues[0] is not self))

            def close(self):
                events.append(("close", pi.queues[0] is not self))

        old_q = OldQueue()
        pi.queues[0] = old_q
        pi.procs[0] = DeadProc()
        monkeypatch.setattr(pi, "_start", lambda idx: events.append(("start", idx)))

        restarted = pi.supervise()
        assert restarted == 1
        assert ("join", 0.1) in events
        assert ("cancel", True) in events
        assert ("close", True) in events
        assert ("start", 0) in events
        assert pi.queues[0] is not old_q
    finally:
        for q in pi.queues:
            if hasattr(q, "cancel_join_thread"):
                try:
                    q.cancel_join_thread()
                    q.close()
                except Exception:
                    pass


def test_process_ingest_submit_recovers_from_closed_queue_swap(tmp_path):
    import queue as pyqueue
    import ingest_workers

    cfg = db.config_from_path(str(tmp_path / "pi_submit.db"))
    pi = ingest_workers.ProcessIngest(cfg, processes=2, queue_size=4, start=False)
    try:
        fresh = pyqueue.Queue(maxsize=4)

        class ClosingQueue:
            def __init__(self, idx):
                self.idx = idx

            def put_nowait(self, item):
                pi.queues[self.idx] = fresh
                raise ValueError("Queue is closed")

        for i in range(pi.count):
            pi.queues[i].cancel_join_thread()
            pi.queues[i].close()
            pi.queues[i] = ClosingQueue(i)

        ok = pi.submit("<14>1 2026-12-24T10:00:00Z host app - - - hello", "192.0.2.10", transport="udp")
        assert ok is True
        assert fresh.qsize() == 1

        # When stopping and queue is closed, submit returns False and counts as dropped rather than raising.
        class AlwaysClosed:
            def put_nowait(self, item):
                raise ValueError("Queue is closed")

            def qsize(self):
                raise ValueError("Queue is closed")

        pi._stopping = True
        for i in range(pi.count):
            pi.queues[i] = AlwaysClosed()
        ok2 = pi.submit("<14>1 2026-12-24T10:00:00Z host app - - - hello", "192.0.2.10", transport="udp")
        assert ok2 is False
        assert pi.stats()["dropped_udp"] == 1
    finally:
        pass


def test_process_ingest_child_rolls_back_and_closes_on_exit(monkeypatch):
    import queue as pyqueue
    import signal
    import ingest_workers
    import listener
    import forwarder
    import normalize
    import rules
    import threatintel

    calls = {"rollback": 0, "commit": 0, "close": 0, "stop_monitor": 0}

    class FakeConn:
        def rollback(self):
            calls["rollback"] += 1

        def commit(self):
            calls["commit"] += 1

    class FakeStorage:
        def __init__(self, db_config=None):
            self.conn = FakeConn()

        def insert_log(self, event, fields=None):
            raise RuntimeError("simulated SQL failure")

        def close(self):
            calls["close"] += 1

    class FakeEngine:
        def __init__(self, storage):
            pass

        def start_monitor(self):
            pass

        def stop_monitor(self):
            calls["stop_monitor"] += 1

        def process(self, *args, **kwargs):
            pass

    class FakeNoop:
        def __init__(self, *args, **kwargs):
            pass

        def extract(self, event):
            return {}

        def _maybe_capture_unidentified(self, *args, **kwargs):
            pass

        def process(self, *args, **kwargs):
            pass

        def forward(self, *args, **kwargs):
            pass

    class FakeArray:
        def __init__(self):
            self.data = [0, 0]

        class _Lock:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        def get_lock(self):
            return self._Lock()

        def __getitem__(self, idx):
            return self.data[idx]

        def __setitem__(self, idx, val):
            self.data[idx] = val

    monkeypatch.setattr(signal, "signal", lambda *a, **kw: None)
    monkeypatch.setattr(listener, "Storage", FakeStorage)
    monkeypatch.setattr(rules, "RuleEngine", FakeEngine)
    monkeypatch.setattr(forwarder, "ForwarderManager", FakeNoop)
    monkeypatch.setattr(threatintel, "IOCMatcher", FakeNoop)
    monkeypatch.setattr(normalize, "FieldIndexer", FakeNoop)

    work = pyqueue.Queue()
    work.put({"received_at": T0.isoformat(), "source_ip": "192.0.2.5", "message": "boom"})
    work.put(None)
    counters = FakeArray()

    ingest_workers._child_main(0, {}, work, counters, 514)
    assert calls["rollback"] == 1
    assert counters[1] == 1
    assert calls["stop_monitor"] == 1
    assert calls["close"] == 1


def test_file_lock_share_downgrades_to_shared_on_posix(tmp_path, monkeypatch):
    import os
    if os.name == "nt":
        pytest.skip("POSIX-only flock downgrade check")
    from ingest_journal import FileLock

    lock_path = tmp_path / "generation.lock"
    lock = FileLock(lock_path, shared=False)
    unlocked = []
    orig_unlock = lock._unlock
    monkeypatch.setattr(lock, "_unlock", lambda: (unlocked.append(True), orig_unlock()))
    try:
        lock.share()
        assert unlocked == []
        # Another shared lock must succeed while exclusive lock must fail.
        shared_peer = FileLock(lock_path, shared=True)
        try:
            with pytest.raises(BlockingIOError):
                FileLock(lock_path, shared=False)
        finally:
            shared_peer.close()
    finally:
        lock.close()


def test_durable_ingest_worker_survives_broken_rollback_and_reconnects(tmp_path, monkeypatch):
    import os
    import durable_ingest
    import event_work
    from ingest_journal import FileLock

    cfg = db.config_from_path(str(tmp_path / "durable_rb.db"))
    cfg["ingest"] = {"spool_directory": str(tmp_path / "spool")}
    db.initialize(cfg)
    journal = Journal(cfg)
    gen = "testgen123"
    lock = FileLock(journal.root / "generation.lock", shared=False)
    os.ftruncate(lock.fd, 0)
    os.write(lock.fd, gen.encode())
    os.fsync(lock.fd)
    lock.share()

    stop = durable_ingest.StopToken(journal.root / (gen + ".stop"))
    created = {"count": 0, "closed": 0}

    class BrokenEventWorker:
        def __init__(self, config, index, count, listen_port):
            created["count"] += 1
            self.telemetry = {}
            self.real = self

        def run_once(self, stage):
            if created["count"] == 1:
                raise RuntimeError("db connection lost")
            stop.set()
            return False

        def rollback(self):
            raise RuntimeError("connection already closed")

        def close(self):
            created["closed"] += 1

    monkeypatch.setattr(event_work, "EventWorker", BrokenEventWorker)
    orig_wait = stop.wait
    monkeypatch.setattr(stop, "wait", lambda seconds: orig_wait(0.01))
    try:
        durable_ingest._worker(cfg, gen, 0, 1, "event", stop, 514, {})
        assert created["count"] >= 2
        assert created["closed"] >= 2
    finally:
        lock.close()


def test_intelligent_probe_prefix_clause_uses_sqlite_index_and_matches_exact_prefix(store):
    import intelligent_probe

    base = intelligent_probe.prefix("probe-a") + "entry:"
    keys = [
        base + "1",
        base + "2",
        intelligent_probe.prefix("probe-a") + "entry;other",   # chr(ord(':') + 1) == ';'
        intelligent_probe.prefix("probe-b") + "entry:1",
    ]
    for k in keys:
        store.conn.execute("INSERT INTO app_config(key,value) VALUES(?,?)", (k, "{}"))
    store.conn.commit()

    clause, params = intelligent_probe.prefix_clause(store.conn, base)
    rows = store.conn.execute(
        "SELECT key FROM app_config WHERE " + clause + " ORDER BY key", params
    ).fetchall()
    assert [r["key"] for r in rows] == [base + "1", base + "2"]

    plan = store.conn.execute(
        "EXPLAIN QUERY PLAN SELECT key FROM app_config WHERE " + clause + " ORDER BY key", params
    ).fetchall()
    plan_text = " ".join(str(row["detail"]) for row in plan)
    assert "sqlite_autoindex_app_config_1" in plan_text and "SEARCH app_config" in plan_text, plan_text

    # Verify PostgreSQL branch escapes LIKE wildcards safely.
    class FakePgConn:
        backend = "postgres"

    pg_clause, pg_params = intelligent_probe.prefix_clause(FakePgConn(), r"a_b%c\d:")
    assert pg_clause == "key LIKE ? ESCAPE '\\'"
    assert pg_params == (r"a\_b\%c\\d:%",)


def test_forwarder_bad_regex_does_not_break_reload_and_self_loop_closes_tcp(store):
    import forwarder

    store.conn.execute(
        "INSERT INTO forwarders(name,host,port,protocol,enabled,filter_pattern) VALUES(?,?,?,?,?,?)",
        ("bad_regex", "192.0.2.50", 5140, "udp", 1, "[unclosed("),
    )
    store.conn.execute(
        "INSERT INTO forwarders(name,host,port,protocol,enabled,filter_pattern) VALUES(?,?,?,?,?,?)",
        ("good_fw", "192.0.2.51", 5140, "tcp", 1, ""),
    )
    store.conn.commit()
    mgr = forwarder.ForwarderManager(store, listen_port=514, background=False)
    try:
        assert len(mgr._forwarders) == 2
        bad = next(fw for fw in mgr._forwarders.values() if fw.name == "bad_regex")
        good = next(fw for fw in mgr._forwarders.values() if fw.name == "good_fw")
        assert bad._regex_error is not None
        assert bad.wants({"raw": "hello"}) is False
        assert good.wants({"raw": "hello"}) is True

        # Removing a forwarder converted into a self-loop must close its TCP socket.
        closed = []

        class FakeSock:
            def close(self):
                closed.append(True)

        good._tcp_sock = FakeSock()
        store.conn.execute("UPDATE forwarders SET host='127.0.0.1', port=514 WHERE name='good_fw'")
        store.conn.commit()
        mgr._reload()
        assert closed == [True]
        assert good.id not in mgr._forwarders
    finally:
        mgr.close()


def test_forwarder_flush_stats_preserves_pending_count_on_db_failure(store, monkeypatch):
    import forwarder

    store.conn.execute(
        "INSERT INTO forwarders(name,host,port,protocol,enabled) VALUES(?,?,?,?,?)",
        ("fw1", "192.0.2.52", 5140, "udp", 1),
    )
    store.conn.commit()
    mgr = forwarder.ForwarderManager(store, listen_port=514, background=False)
    try:
        fw = next(iter(mgr._forwarders.values()))
        fw.pending_count = 7
        fw.last_forward_at = T0.isoformat()

        real_conn = store.conn

        class FailingConn:
            def execute(self, *args, **kwargs):
                raise RuntimeError("simulated DB lock timeout")

            def commit(self):
                pass

        store.conn = FailingConn()
        with pytest.raises(RuntimeError):
            mgr._flush_stats()
        assert fw.pending_count == 7

        store.conn = real_conn
        mgr._flush_stats()
        assert fw.pending_count == 0
        row = store.conn.execute("SELECT forwarded_count FROM forwarders WHERE id=?", (fw.id,)).fetchone()
        assert row["forwarded_count"] == 7
    finally:
        mgr.close()


def test_threatintel_process_rolls_back_on_error(store, monkeypatch):
    import threatintel

    store.conn.execute(
        "INSERT INTO iocs(ioc_type,value,value_norm,threat,source,severity,enabled) VALUES(?,?,?,?,?,?,?)",
        ("ip", "198.51.100.99", "198.51.100.99", "test", "manual", "warning", 1),
    )
    store.conn.commit()
    matcher = threatintel.IOCMatcher(store, background=False)
    try:
        rolled_back = []
        orig_conn = store.conn

        class ProxyConn:
            def __getattr__(self, name):
                return getattr(orig_conn, name)

            def rollback(self):
                rolled_back.append(True)
                return orig_conn.rollback()

        store.conn = ProxyConn()
        monkeypatch.setattr(matcher, "_record", lambda *a, **kw: (_ for _ in ()).throw(RuntimeError("boom")))
        with pytest.raises(RuntimeError, match="boom"):
            matcher.process(1, {"source_ip": "198.51.100.99", "message": "hit"})
        assert rolled_back == [True]
        store.conn = orig_conn
    finally:
        matcher.close()


def test_rules_threshold_prunes_stale_keys_and_replay_handles_out_of_order():
    import rules

    rule = rules.ThresholdRule("t", r"fail", threshold=5, window_seconds=60)
    # Seed > 1024 stale source IPs from an earlier window.
    for i in range(1030):
        rule.evaluate(i, {"received_at": "2026-12-25T00:00:00+00:00", "source_ip": f"10.0.{i // 250}.{i % 250}", "message": "fail"}, None)
    assert len(rule._hits) == 1030
    rule.evaluate(9999, {"received_at": "2026-12-25T00:10:00+00:00", "source_ip": "192.0.2.1", "message": "fail"}, None)
    assert list(rule._hits.keys()) == ["192.0.2.1"]

    # Replay must ignore an old out-of-order event outside the latest window (matching ThresholdRule).
    rows = [
        {"received_at": "2026-12-25T00:05:00+00:00", "source_ip": "192.0.2.5", "message": "failed password"},
        {"received_at": "2026-12-25T00:01:00+00:00", "source_ip": "192.0.2.5", "message": "failed password"},  # too old
        {"received_at": "2026-12-25T00:05:10+00:00", "source_ip": "192.0.2.5", "message": "failed password"},
    ]
    res = rules.replay_threshold_rules(rows, [{"id": "ssh_bruteforce", "threshold": 3, "window_seconds": 60, "enabled": True}])
    ssh = next(r for r in res if r["id"] == "ssh_bruteforce")
    assert ssh["fires"] == 0
    assert ssh["top"][0]["peak"] == 2


def test_secretbox_v2_aes_gcm_and_v1_backward_compat(monkeypatch):
    import base64
    import pytest
    import secretbox

    if not secretbox._HAS_CRYPTOGRAPHY:
        pytest.skip("cryptography is not installed")
    monkeypatch.setenv("MINISIEM_SECRETBOX_FORMAT", "sb2")

    master = secretbox.generate_master()
    plaintext = "s3cr3t-api-token-中文-測試"

    # Legacy SB1 encrypt/decrypt always works
    v1_tok = secretbox._encrypt_v1(plaintext, base64.b64decode(master))
    assert base64.b64decode(v1_tok)[:3] == b"SB1"
    assert secretbox.decrypt(v1_tok, master) == plaintext

    # With MINISIEM_SECRETBOX_FORMAT=sb2, encrypt() writes AES-256-GCM (SB2)
    tok = secretbox.encrypt(plaintext, master)
    raw = bytearray(base64.b64decode(tok))
    assert secretbox.backend_name() == "aes-256-gcm"
    assert raw[:3] == b"SB2"
    assert secretbox.decrypt(tok, master) == plaintext

    # Tampering with header/salt (AAD) or ciphertext must fail authentication
    raw[-1] ^= 0x01
    with pytest.raises(ValueError):
        secretbox.decrypt(base64.b64encode(bytes(raw)).decode("ascii"), master)

    raw_salt = bytearray(base64.b64decode(tok))
    raw_salt[5] ^= 0x01
    with pytest.raises(ValueError):
        secretbox.decrypt(base64.b64encode(bytes(raw_salt)).decode("ascii"), master)


def test_health_disk_usage_reports_status_thresholds():
    import health

    assert health._disk_status(50.0) == "ok"
    assert health._disk_status(80.0) == "warning"
    assert health._disk_status(90.0) == "critical"
    info = health.disk_usage(".")
    assert info["available"] is True
    assert info["status"] in ("ok", "warning", "critical")
    assert info["warn_percent"] == 80
    assert info["crit_percent"] == 90
    assert isinstance(info["free_gb"], float)


def test_attack_coverage_tactic_summary_groups_statuses():
    import attack_coverage

    rows = [
        {"technique": "T1059", "tactics": ["execution"], "status": "MAPPED_UNVERIFIED"},
        {"technique": "T1059.001", "tactics": ["execution"], "status": "DISABLED_OR_DRIFTED"},
        {"technique": "T1078", "tactics": ["execution", "persistence"], "status": "UNMAPPED"},
    ]
    summary = attack_coverage.tactic_summary(rows)
    by_tactic = {item["tactic"]: item for item in summary}
    assert by_tactic["execution"] == {
        "tactic": "execution", "total": 3,
        "mapped_unverified": 1, "disabled_or_drifted": 1, "unmapped": 1,
    }
    assert by_tactic["persistence"] == {
        "tactic": "persistence", "total": 1,
        "mapped_unverified": 0, "disabled_or_drifted": 0, "unmapped": 1,
    }


def test_secretbox_format_is_explicit_not_whatever_is_installed(monkeypatch):
    import base64
    import secretbox

    master = secretbox.generate_master()
    monkeypatch.delenv("MINISIEM_SECRETBOX_FORMAT", raising=False)
    token = secretbox.encrypt("x", master)
    assert base64.b64decode(token)[:3] == b"SB1"             # default: readable on every host
    monkeypatch.setenv("MINISIEM_SECRETBOX_FORMAT", "sb2")
    monkeypatch.setattr(secretbox, "_HAS_CRYPTOGRAPHY", False)
    with pytest.raises(RuntimeError, match="cryptography"):
        secretbox.encrypt("x", master)                       # never silently falls back
    monkeypatch.setenv("MINISIEM_SECRETBOX_FORMAT", "sb3")
    with pytest.raises(ValueError):
        secretbox.encrypt("x", master)
    assert secretbox.decrypt(token, master) == "x"


def test_threshold_rule_prunes_stale_keys_without_rescanning_every_event(monkeypatch):
    import rules
    rule = rules.ThresholdRule("burst", "fail", threshold=100, window_seconds=60)
    base = datetime(2026, 12, 27, tzinfo=timezone.utc)

    def hit(ip, second):
        when = (base + timedelta(seconds=second)).isoformat()
        rule.evaluate(1, {"message": "fail", "source_ip": ip, "received_at": when}, None)

    for i in range(1100):                         # all live in one window
        hit(f"10.0.{i // 250}.{i % 250}", 0)
    assert len(rule._hits) == 1100 and rule._prune_at >= 2048     # swept once, nothing stale
    from collections import defaultdict, deque
    sweeps = []

    class Counting(defaultdict):
        def items(self):
            sweeps.append(1)
            return super().items()

    counting = Counting(deque)
    counting.update(rule._hits)
    rule._hits = counting
    for i in range(200):                          # same window, set has not doubled
        hit(f"10.9.{i // 250}.{i % 250}", 1)
    assert sweeps == []                           # no full scan per event
    hit("192.0.2.1", 3600)                        # a window later: one sweep drops the stale keys
    assert sweeps == [1] and list(rule._hits) == ["192.0.2.1"]
