"""Receive durability, atomic receipts and independent processing boundaries."""
import time

import pytest

import db
from durable_ingest import DurableIngest
from event_work import EventWorker, store_batch
from ingest_journal import FileLock, Journal
from listener import Storage
from normalize import FieldIndexer


@pytest.fixture
def config(tmp_path):
    cfg = db.config_from_path(str(tmp_path / "events.db"))
    db.initialize(cfg)
    return cfg


def wait_for(predicate, seconds=20):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.05)
    raise AssertionError("Durable receive work did not finish")


def test_journal_survives_restart_and_ambiguous_database_commit(config):
    journal = Journal(config)
    receipt = journal.submit("original event", "192.0.2.1")
    reopened = Journal(config)
    rows = reopened.next_batch(0, 1)
    assert len(rows) == 1 and rows[0]["receipt_id"] == receipt
    storage = Storage(db_config=config)
    indexer = FieldIndexer(storage, background=False)
    try:
        store_batch(storage, rows, indexer.extract)
        # Simulate a crash after database COMMIT and before local ACK.
        store_batch(storage, reopened.next_batch(0, 1), indexer.extract)
        assert storage.conn.execute("SELECT COUNT(*) n FROM logs").fetchone()["n"] == 1
        assert storage.conn.execute("SELECT COUNT(*) n FROM event_work").fetchone()["n"] == 1
        reopened.acknowledge(rows)
        assert reopened.stats()["queued"] == 0
    finally:
        storage.close()


def test_receipt_and_raw_log_roll_back_together(config):
    journal = Journal(config)
    journal.submit("one", "source")
    journal.submit("two", "source")
    rows = journal.next_batch(0, 1)
    store = Storage(db_config=config)
    try:
        def extract(event):
            if event["message"] == "two":
                raise ValueError("synthetic parse failure")
            return {}
        with pytest.raises(ValueError):
            store_batch(store, rows, extract)
        assert store.conn.execute("SELECT COUNT(*) n FROM logs").fetchone()["n"] == 0
        assert store.conn.execute("SELECT COUNT(*) n FROM ingest_receipts").fetchone()["n"] == 0
        assert journal.stats()["queued"] == 2
    finally:
        store.close()


def test_checksum_mismatch_is_retained(config):
    journal = Journal(config)
    journal.submit("original", "source")
    rows = journal.next_batch(0, 1)
    rows[0]["payload"] = rows[0]["payload"].replace("original", "modified")
    store = Storage(db_config=config)
    try:
        with pytest.raises(ValueError, match="checksum"):
            store_batch(store, rows, lambda _: {})
        assert journal.stats()["queued"] == 1
    finally:
        store.close()


def test_source_assignments_and_retry_do_not_block_other_sources(config):
    journal = Journal(config)
    journal.submit("one", "source-a")
    journal.submit("two", "source-b")
    assignments = {"source-a": 0, "source-b": 1}
    assert [r["source"] for r in journal.next_batch(0, 2, assignments)] == ["source-a"]
    assert [r["source"] for r in journal.next_batch(1, 2, assignments)] == ["source-b"]
    journal.failed("source-a", ValueError())
    assert not journal.next_batch(0, 2, assignments)
    assert journal.next_batch(1, 2, assignments)


def test_generation_lock_excludes_successor_while_old_consumers_run(config):
    journal = Journal(config)
    a = FileLock(journal.root / "generation.lock", shared=True)
    b = FileLock(journal.root / "generation.lock", shared=True)
    try:
        with pytest.raises(BlockingIOError):
            FileLock(journal.root / "generation.lock")
    finally:
        a.close()
        b.close()
    FileLock(journal.root / "generation.lock").close()


def test_rule_failure_retries_without_duplicate_alert_and_allows_ioc(config):
    journal = Journal(config)
    journal.submit("critical evidence", "192.0.2.1")
    store = Storage(db_config=config)
    try:
        store_batch(store, journal.next_batch(0, 1), lambda _: {})
    finally:
        store.close()
    worker = EventWorker(config)
    try:
        original = worker.engine._process
        def fail_after_effect(log_id, event, fields):
            worker.storage.insert_alert("synthetic", "warning", "source", "synthetic", [log_id])
            raise ValueError("synthetic rule failure")
        worker.engine._process = fail_after_effect
        with pytest.raises(RuntimeError):
            worker.run_once("rules")
        assert worker.real.execute("SELECT COUNT(*) n FROM alerts").fetchone()["n"] == 0
        assert worker.run_once("ioc")
        assert worker.run_once("forward")
        row = worker.real.execute("SELECT rules_done,ioc_done,forward_done FROM event_work").fetchone()
        assert tuple(row) == (0, 1, 1)
        worker.engine._process = original
        worker.real.execute("UPDATE event_work SET rules_retry=0")
        worker.real.commit()
        assert worker.run_once("rules")
        assert worker.real.execute("SELECT log_id FROM event_work").fetchone() is None
    finally:
        worker.close()


def test_cross_source_thresholds_after_source_owned_storage(config):
    pipeline = DurableIngest(config, threads=2)
    try:
        for i in range(10):
            assert pipeline.submit(f"Failed password for root from 203.0.113.9 port 22", f"192.0.2.{i % 4}")
        wait_for(lambda: pipeline.stats()["processed"] == 10 and pipeline.stats()["event_work"]["pending"] == 0)
        conn = db.connect(config)
        try:
            assert conn.execute("SELECT COUNT(*) n FROM logs").fetchone()["n"] == 10
            assert conn.execute("SELECT COUNT(*) n FROM alerts WHERE rule_name='ssh_bruteforce'").fetchone()["n"] == 2
        finally:
            conn.close()
    finally:
        pipeline.stop()


def test_unprocessed_evidence_cannot_be_evicted(config):
    import archive
    journal = Journal(config)
    journal.submit("retain evidence", "source")
    store = Storage(db_config=config)
    try:
        store_batch(store, journal.next_batch(0, 1), lambda _: {})
        log_id = store.conn.execute("SELECT id FROM logs").fetchone()["id"]
        with pytest.raises(archive.ArchiveError, match="waiting"):
            archive._remove_hot_copies_locked(store, [log_id])
        assert store.conn.execute("SELECT id FROM logs").fetchone()
    finally:
        store.close()


def test_receive_buffer_limit_and_target_binding(config):
    config["ingest"] = {"spool_max_bytes": 100}
    journal = Journal(config)
    assert journal.submit("a" * 200, "source") is None
    assert journal.stats()["refused"] == 1 and journal.stats()["queued"] == 0
    other = db.config_from_path(config["sqlite"]["path"] + ".other")
    other["ingest"] = {"spool_directory": str(journal.root)}
    with pytest.raises(RuntimeError, match="another database"):
        Journal(other)


def test_receive_clock_keeps_backlog_from_becoming_false_burst():
    from rules import ThresholdRule
    rule = ThresholdRule("test", "failed", 2, 60)
    assert rule.evaluate(1, {"message": "failed", "source_ip": "source", "received_at": "2026-11-23T00:00:00Z"}, None) is None
    assert rule.evaluate(2, {"message": "failed", "source_ip": "source", "received_at": "2026-11-23T01:00:00Z"}, None) is None


def test_process_kill_and_restart_recover_original_queue(config):
    config["ingest"] = {"source_assignments": {f"192.0.2.{i}": 0 for i in range(4)}}
    blocked = db.connect(config)
    blocked.execute("BEGIN IMMEDIATE")
    pipeline = DurableIngest(config, processes=2)
    try:
        for i in range(60):
            assert pipeline.submit(f"event number={i}", f"192.0.2.{i % 4}")
        process = pipeline.workers[("ingest", 0)]
        process.kill()
        process.join(timeout=5)
        blocked.rollback()
        wait_for(lambda: pipeline.stats()["restarts"] >= 1)
        wait_for(lambda: pipeline.stats()["processed"] == 60 and pipeline.stats()["event_work"]["pending"] == 0, 45)
        assert pipeline.stats()["restarts"] >= 1
    finally:
        blocked.rollback()
        blocked.close()
        pipeline.stop()
    conn = db.connect(config)
    try:
        assert conn.execute("SELECT COUNT(*) n FROM logs").fetchone()["n"] == 60
        assert conn.execute("SELECT COUNT(*) n FROM ingest_receipts").fetchone()["n"] == 60
    finally:
        conn.close()


def test_http_acknowledges_durable_queue_before_ingest(config, monkeypatch):
    import dashboard
    # Preserve Flask's setup state for modules that initialize the shared app
    # later in this test process. The endpoint still uses its real request path.
    monkeypatch.setattr(dashboard.app, "_got_first_request", dashboard.app._got_first_request)
    monkeypatch.setattr(dashboard, "DB_CONFIG", config)
    monkeypatch.setattr(dashboard, "_INGEST_HOOK", None)
    monkeypatch.setattr(dashboard, "_verify_api_key", lambda _: {"id": 1})
    client = dashboard.app.test_client()
    response = client.post("/api/ingest", json={"message": "accepted HTTP event"}, headers={"X-API-Key": "test"})
    assert response.status_code == 202, response.get_json()
    assert response.get_json() == {"ok": True, "accepted": 1, "queued": 1, "ingested": 0}
    assert Journal(config).stats()["queued"] == 1
    rows = Journal(config).next_batch(0, 1)
    assert "accepted HTTP event" in rows[0]["payload"]


def test_post_commit_response_loss_does_not_repeat_ioc_effects(config, monkeypatch):
    journal = Journal(config)
    journal.submit("IOC 203.0.113.9", "source")
    store = Storage(db_config=config)
    try:
        store.conn.execute("INSERT INTO iocs(ioc_type,value,value_norm) VALUES('ip','203.0.113.9','203.0.113.9')")
        store.conn.commit()
        store_batch(store, journal.next_batch(0, 1), lambda _: {})
    finally:
        store.close()
    worker = EventWorker(config)
    try:
        worker.refreshed = time.monotonic()
        original = worker.real.commit
        fired = []
        def response_lost():
            original()
            if not fired:
                fired.append(True)
                raise OSError("synthetic lost COMMIT response")
        monkeypatch.setattr(worker.real, "commit", response_lost)
        assert worker.run_once("ioc")
        assert worker.run_once("ioc") is False
        assert worker.real.execute("SELECT COUNT(*) n FROM ioc_matches").fetchone()["n"] == 1
        assert worker.real.execute("SELECT COUNT(*) n FROM alerts WHERE rule_name='threat_intel_match'").fetchone()["n"] == 1
    finally:
        worker.close()


def test_old_publisher_uses_current_receive_limit(config):
    journal = Journal(config)
    with journal.connect() as conn:
        conn.execute("UPDATE journal_settings SET max_bytes=10 WHERE id=1")
    assert journal.submit("event", "source") is None


def test_status_read_does_not_create_spool(config):
    from ingest_journal import directory, status_from_disk
    assert status_from_disk(config) is None
    assert not directory(config).exists()


def test_unidentified_source_diagnostic_is_in_receive_transaction(config):
    journal = Journal(config)
    journal.submit('{"custom_field":"value"}', "source")
    store = Storage(db_config=config)
    indexer = FieldIndexer(store, background=False)
    try:
        store_batch(store, journal.next_batch(0, 1), indexer.extract,
                    lambda log_id, event, count: indexer._maybe_capture_unidentified(log_id, event, count, commit=False))
        assert store.conn.execute("SELECT value FROM app_config WHERE key='last_unidentified_log'").fetchone()
    finally:
        store.close()


def test_backlog_does_not_make_telemetry_look_fresh():
    from detection_runtime import TelemetryMonitor
    monitor = TelemetryMonitor(None)
    fields = {"event.id": "4688", "host.name": "server", "event.time": "2026-11-23T00:00:00Z"}
    monitor.observe(fields, received_at="2026-11-23T01:00:00Z")
    monitor.observe(fields, received_at="2026-11-23T00:00:00Z")
    assert monitor._pending["server|security_4688"]["last_received_at"] == "2026-11-23T01:00:00+00:00"


@pytest.mark.parametrize("entrypoint", ["listener.py", "siem.py"])
def test_normal_entrypoints_store_udp_tcp_and_publish_health(config, tmp_path, entrypoint):
    import json
    from pathlib import Path
    import socket
    import subprocess
    import sys

    root = Path(__file__).resolve().parents[1]
    config_path = tmp_path / "db-config.json"
    config_path.write_text(json.dumps(config), encoding="utf-8")
    with socket.socket() as reserve:
        reserve.bind(("127.0.0.1", 0))
        port = reserve.getsockname()[1]
    args = [sys.executable, "-u", "-B", str(root / entrypoint), "--db-config", str(config_path),
            "--host", "127.0.0.1", "--port", str(port), "--protocol", "both"]
    if entrypoint == "siem.py":
        args.append("--no-dashboard")
    process = subprocess.Popen(args, cwd=root, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        def ready():
            assert process.poll() is None, process.stdout.read().decode(errors="replace")
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=.1):
                    return True
            except OSError:
                return False
        wait_for(ready)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
            sender.sendto(b"durable UDP evidence", ("127.0.0.1", port))
        with socket.create_connection(("127.0.0.1", port), timeout=2) as sender:
            sender.sendall(b"durable TCP evidence\n")

        def completed():
            conn = db.connect(config)
            try:
                health = conn.execute("SELECT value_text FROM runtime_stats WHERE key='listener_health'").fetchone()
                return (conn.execute("SELECT COUNT(*) n FROM logs").fetchone()["n"] == 2
                        and conn.execute("SELECT COUNT(*) n FROM event_work").fetchone()["n"] == 0
                        and health and json.loads(health["value_text"])["processed_events"] == 2)
            finally:
                conn.close()
        wait_for(completed)
        assert Journal(config).stats()["stored"] == 2
    finally:
        process.terminate()
        try:
            process.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate(timeout=5)
