"""Recovery check for a restored Central: database, ingest spool and archive together."""
import json
import shutil
import sqlite3
from pathlib import Path
from datetime import datetime, timedelta, timezone

import pytest

import db
from event_work import store_batch
from ingest_journal import FileLock, Journal
from listener import Storage
from normalize import FieldIndexer
from tools import recovery_check


def make_config(tmp_path, name):
    cfg = db.config_from_path(str(tmp_path / f"{name}.db"))
    cfg["ingest"] = {"spool_directory": str(tmp_path / f"{name}-spool")}
    return cfg


def store_without_ack(cfg, journal, count):
    """A crash between the database commit and the spool acknowledgement."""
    store = Storage(db_config=cfg)
    try:
        extract = FieldIndexer(store, background=False).extract
        rows = journal.next_batch(0, 1, limit=count)
        store_batch(store, rows, extract)
        return rows
    finally:
        store.close()


@pytest.fixture
def original(tmp_path):
    cfg = make_config(tmp_path, "original")
    db.initialize(cfg)
    journal = Journal(cfg)
    for i in range(3):
        journal.submit(f"<134>Dec 22 10:00:0{i} web01 sshd: failed login {i}", "192.0.2.10")
    store_without_ack(cfg, journal, 2)              # 2 stored, 1 only in the spool
    return cfg


def restore(tmp_path, cfg):
    """Copy the database and spool to a new location, as a restore to another host does."""
    restored = make_config(tmp_path, "restored")
    shutil.copy(cfg["sqlite"]["path"], restored["sqlite"]["path"])
    shutil.copytree(cfg["ingest"]["spool_directory"], restored["ingest"]["spool_directory"])
    return restored


def test_matching_spool_reports_replay_split_and_rpo(original):
    report = recovery_check.run(original)
    j = report["journal"]
    assert report["verdict"] == "READY" and j["identity"]["matches"]
    assert (j["queued"], j["replay_already_stored"], j["replay_new"], j["receipt_conflicts"]) == (3, 2, 1, 0)
    assert report["database"]["logs"] == 2 and report["database"]["schema_version"] == 45
    assert report["rpo"]["spool_until"] >= report["rpo"]["database_until"]
    assert set(report["durations_ms"]) == {"database", "journal", "archive", "probes"}


def test_restored_spool_is_rebound_once_then_replays(tmp_path, original):
    restored = restore(tmp_path, original)
    with pytest.raises(RuntimeError, match="another database"):
        Journal(restored)
    report = recovery_check.run(restored)
    assert report["verdict"] == "READY_AFTER_REBIND" and not report["journal"]["identity"]["matches"]
    done = recovery_check.run(restored, rebind=True)
    assert done["verdict"] == "READY" and done["rebind"]["current"] == report["journal"]["identity"]["expected"]
    journal = Journal(restored)                     # the listener accepts it now
    raw = sqlite3.connect(journal.path)
    assert raw.execute("SELECT COUNT(*) FROM journal_rebinds").fetchone()[0] == 1
    raw.close()
    rows = store_without_ack(restored, journal, 10)
    journal.acknowledge(rows)
    conn = db.connect(restored)
    try:
        assert conn.execute("SELECT COUNT(*) AS n FROM logs").fetchone()["n"] == 3     # no duplicates
    finally:
        conn.close()
    assert recovery_check.run(restored)["journal"]["queued"] == 0


def test_conflicts_running_listener_and_broken_archive_block(tmp_path, original):
    restored = restore(tmp_path, original)
    conn = db.connect(restored)
    raw = sqlite3.connect(restored["ingest"]["spool_directory"] + "/receive.sqlite3")
    receipt = raw.execute("SELECT receipt_id FROM receive_queue ORDER BY seq LIMIT 1").fetchone()[0]
    raw.close()
    conn.execute("UPDATE ingest_receipts SET payload_sha256=? WHERE receipt_id=?", ("0" * 64, receipt))
    conn.execute("INSERT INTO archive_segments(segment_id,path,state,mode,created_at,sha256) VALUES(?,?,?,?,?,?)",
                 ("seg-1", str(tmp_path / "missing.jsonl.gz"), "SEALED", "copy",
                  datetime.now(timezone.utc).isoformat(), "1" * 64))
    conn.commit()
    conn.close()
    report = recovery_check.run(restored)
    assert report["verdict"] == "BLOCKED"
    assert report["journal"]["receipt_conflicts"] == 1 and report["archive"]["failed"][0]["segment_id"] == "seg-1"
    with pytest.raises(SystemExit, match="Refusing to rebind"):
        recovery_check.run(restored, rebind=True)
    config_file = tmp_path / "restored-config.json"
    config_file.write_text(json.dumps(restored), encoding="utf-8")
    out = tmp_path / "evidence.json"
    assert recovery_check.main(["--config", str(config_file), "--output", str(out)]) == 2   # BLOCKED
    assert json.loads(out.read_text(encoding="utf-8"))["verdict"] == "BLOCKED"


def test_running_listener_and_old_records(tmp_path, original):
    spool = original["ingest"]["spool_directory"]
    lock = FileLock(Path(spool) / "generation.lock", shared=True)
    try:
        report = recovery_check.run(original)
        assert report["journal"]["listener_running"] and report["verdict"] == "BLOCKED"
    finally:
        lock.close()
    later = datetime.now(timezone.utc) + timedelta(days=31)
    report = recovery_check.run(original, now=later)
    assert report["journal"]["older_than_receipt_retention"] == 1
    assert any("older than 30 days" in step for step in report["next_steps"])


def test_missing_spool_and_probe_resend_points(tmp_path):
    cfg = make_config(tmp_path, "nospool")
    db.initialize(cfg)
    conn = db.connect(cfg)
    try:
        conn.execute("INSERT INTO app_config(key,value) VALUES(?,?)", ("sensor_probe_registry_v1", json.dumps(
            {"sites": {}, "probes": {"p1": {"probe_id": "p1", "site_id": "s1", "status": "ACTIVE"}}, "credentials": {}})))
        conn.execute("INSERT INTO log_sites(log_id,site_id,received_at,committed_at,receipt_id,payload_sha256) "
                     "VALUES(1,'s1','2026-12-20T00:00:00+00:00','2026-12-20T00:00:05+00:00','probe:p1:event:e1',?)",
                     ("2" * 64,))
        conn.commit()
    finally:
        conn.close()
    from probe_registry import KEY
    assert KEY == "sensor_probe_registry_v1"
    report = recovery_check.run(cfg)
    assert report["journal"]["present"] is False and report["verdict"] == "READY"
    assert report["probes"] == [{"probe_id": "p1", "site_id": "s1", "status": "ACTIVE",
                                 "last_committed_at": "2026-12-20T00:00:05+00:00"}]
    assert any("lost unless the spool directory is restored" in step for step in report["next_steps"])
