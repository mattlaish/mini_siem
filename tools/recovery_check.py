#!/usr/bin/env python3
"""Check a restored Central (database + ingest spool + archive) before restart.

Run on the recovery host after restoring the database
(tools/postgres_backup_restore.py or tools/restore_sqlite_central.py) and
copying the ingest spool directory and archive directory into place, with the
listener and dashboard stopped. Read-only unless --rebind-journal is given.

It reports, as JSON:
- database: schema version, event and receipt counts, newest event;
- journal (ingest spool): whether it is bound to this database, queued
  records, how many replay as new, how many are already stored (skipped on
  replay), receipt conflicts that would stop replay, and records older than
  the receipt retention whose earlier storage can no longer be proven;
- archive: every cataloged segment's checksum;
- probes: per registered Probe, the last committed Probe event, from which
  the Probe resends anything it has not had acknowledged;
- rpo: newest event in the database and in the spool;
- timings for each check (the RTO measurement aids), and a verdict.

A spool restored next to a new or renamed database is refused by the
listener ("Receive journal belongs to another database"). --rebind-journal
rebinds it to this database, only when the listener is stopped, the database
schema is ready and replay has no receipt conflicts, and records the change
in the spool (journal_rebinds). Never delete a spool to get past that error:
its records exist nowhere else.
"""
import argparse
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sqlite3
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import archive  # noqa: E402
import db  # noqa: E402
import ingest_journal  # noqa: E402
from event_work import RECEIPT_RETENTION_DAYS  # noqa: E402

SELF_RECEIPT_TRANSPORTS = ("probe-v1", "cloudflare-poll")   # per-event receipts of their own
CHUNK = 500
LIST_LIMIT = 20


class Timer:
    def __init__(self):
        self.durations = {}

    def run(self, name, fn):
        started = time.perf_counter()
        try:
            return fn()
        finally:
            self.durations[name] = round((time.perf_counter() - started) * 1000, 1)


def _newest(conn, sql):
    row = conn.execute(sql).fetchone()
    return (row["v"] if row else None) or None


def check_database(conn):
    version = conn.execute("SELECT MAX(version) AS v FROM schema_migrations").fetchone()["v"]
    return {"backend": conn.backend, "schema_version": version,
            "logs": conn.execute("SELECT COUNT(*) AS n FROM logs").fetchone()["n"],
            "newest_received_at": _newest(conn, "SELECT MAX(received_at) AS v FROM logs"),
            "receipts": conn.execute("SELECT COUNT(*) AS n FROM ingest_receipts").fetchone()["n"],
            "newest_receipt_at": _newest(conn, "SELECT MAX(committed_at) AS v FROM ingest_receipts")}


def _journal_rows(path):
    raw = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=5)
    raw.row_factory = sqlite3.Row
    try:
        stored = raw.execute("SELECT target FROM journal_identity WHERE id=1").fetchone()
        rows = [dict(r) for r in raw.execute(
            "SELECT seq, receipt_id, source, payload, sha256, accepted_at FROM receive_queue ORDER BY seq")]
        return (stored[0] if stored else None), rows
    finally:
        raw.close()


def _listener_running(root):
    for name in ("generation.lock", "supervisor.lock"):
        if not (root / name).exists():
            continue
        try:
            lock = ingest_journal.FileLock(root / name)
        except BlockingIOError:
            return True
        lock.close()
    return False


def check_journal(conn, config, root, now):
    path = root / "receive.sqlite3"
    if not path.is_file():
        return {"path": str(path), "present": False}
    stored_target, rows = _journal_rows(path)
    expected = ingest_journal.target_identity(config)
    plain, self_receipt, times = [], 0, []
    for row in rows:
        record = json.loads(row["payload"])
        if record.get("received_at"):
            times.append(record["received_at"])
        if record.get("transport") in SELF_RECEIPT_TRANSPORTS:
            self_receipt += 1
        else:
            plain.append(row)
    known = {}
    for offset in range(0, len(plain), CHUNK):
        chunk = plain[offset:offset + CHUNK]
        marks = ",".join("?" for _ in chunk)
        sql = "SELECT receipt_id, payload_sha256, source_key FROM ingest_receipts WHERE receipt_id IN (" + marks + ")"
        for r in conn.execute(sql, [row["receipt_id"] for row in chunk]).fetchall():   # placeholders only
            known[r["receipt_id"]] = r
    conflicts, already, fresh, unprovable = [], 0, 0, 0
    cutoff = (now - timedelta(days=RECEIPT_RETENTION_DAYS)).timestamp()
    for row in plain:
        old = known.get(row["receipt_id"])
        if old is None:
            fresh += 1
            if row["accepted_at"] < cutoff:
                unprovable += 1
        elif old["payload_sha256"] != row["sha256"] or old["source_key"] != row["source"]:
            conflicts.append(row["receipt_id"])
        else:
            already += 1
    return {"path": str(path), "present": True,
            "identity": {"stored": stored_target, "expected": expected, "matches": stored_target == expected},
            "listener_running": _listener_running(root),
            "queued": len(rows), "sources": len({row["source"] for row in rows}),
            "oldest_received_at": min(times) if times else None,
            "newest_received_at": max(times) if times else None,
            "replay_new": fresh, "replay_already_stored": already,
            "replay_self_receipt_batches": self_receipt,
            "receipt_conflicts": len(conflicts), "receipt_conflict_examples": conflicts[:LIST_LIMIT],
            "older_than_receipt_retention": unprovable}


def check_archive(conn):
    results = archive.verify_catalog(conn)
    failed = [r for r in results if not r["ok"]]
    return {"segments": len(results), "ok": len(results) - len(failed), "failed": failed[:LIST_LIMIT]}


def check_probes(conn):
    from probe_registry import state
    out = []
    for probe in state(conn)["probes"].values():
        row = conn.execute("SELECT MAX(committed_at) AS v FROM log_sites WHERE receipt_id LIKE ?",
                           ("probe:" + probe["probe_id"] + ":%",)).fetchone()
        out.append({"probe_id": probe["probe_id"], "site_id": probe.get("site_id"), "status": probe.get("status"),
                    "last_committed_at": row["v"] if row else None})
    return sorted(out, key=lambda p: p["probe_id"])


def expected_schema_version():
    return len(db._migrations())


def verdict(report):
    problems, steps = [], []
    database, journal, archived = report["database"], report["journal"], report["archive"]
    expected = expected_schema_version()
    if database.get("schema_version") != expected:
        problems.append(f"Database schema is {database.get('schema_version')}, expected {expected}: "
                        "run owner setup or the upgrade tool first.")
    if archived["failed"]:
        problems.append(f"{len(archived['failed'])} archive segment(s) failed verification: restore the archive "
                        "directory from its backup before starting.")
    rebind = False
    if journal.get("present"):
        if journal["receipt_conflicts"]:
            problems.append(f"{journal['receipt_conflicts']} spooled record(s) conflict with stored receipts; replay "
                            "would stop. The spool and database come from different points: keep both and investigate.")
        if journal["listener_running"]:
            problems.append("The listener is running on this spool: stop it before checking or rebinding.")
        if not journal["identity"]["matches"]:
            rebind = True
            steps.append("Rebind the spool to this database: run again with --rebind-journal.")
        if journal["older_than_receipt_retention"]:
            steps.append(f"{journal['older_than_receipt_retention']} spooled record(s) are older than "
                         f"{RECEIPT_RETENTION_DAYS} days; if they were stored before the backup was taken they will "
                         "be stored again (receipts are kept for that long).")
    else:
        steps.append("No ingest spool found: events received after the backup and not yet stored are lost unless "
                     "the spool directory is restored too.")
    for probe in report["probes"]:
        steps.append(f"Probe {probe['probe_id']} will resend anything not acknowledged after "
                     f"{probe['last_committed_at'] or 'its first event'}; keep it connected after restart.")
    if not problems:
        steps.append("Start the listener and dashboard, wait for the spool to drain, then run this check again: "
                     "queued should reach 0.")
    report["verdict"] = "BLOCKED" if problems else ("READY_AFTER_REBIND" if rebind else "READY")
    report["problems"], report["next_steps"] = problems, steps
    return report


def rebind_journal(config, root, report):
    if report["verdict"] != "READY_AFTER_REBIND":
        raise SystemExit("Refusing to rebind: verdict is " + report["verdict"])
    locks = []
    try:
        for name in ("supervisor.lock", "generation.lock"):
            locks.append(ingest_journal.FileLock(root / name))
        raw = sqlite3.connect(root / "receive.sqlite3", timeout=10)
        try:
            raw.execute("PRAGMA synchronous=FULL")
            raw.execute("BEGIN IMMEDIATE")
            raw.execute("CREATE TABLE IF NOT EXISTS journal_rebinds (at TEXT NOT NULL, previous TEXT NOT NULL, "
                        "current TEXT NOT NULL, queued INTEGER NOT NULL)")
            row = raw.execute("SELECT target FROM journal_identity WHERE id=1").fetchone()
            previous = row[0] if row else ""
            current = ingest_journal.target_identity(config)
            raw.execute("INSERT INTO journal_identity(id, target) VALUES(1, ?) "
                        "ON CONFLICT(id) DO UPDATE SET target=excluded.target", (current,))
            raw.execute("INSERT INTO journal_rebinds VALUES (?,?,?,?)",
                        (datetime.now(timezone.utc).isoformat(), previous, current, report["journal"]["queued"]))
            raw.commit()
        finally:
            raw.close()
    finally:
        for lock in locks:
            lock.close()
    return {"previous": previous, "current": current}


def run(config, *, now=None, rebind=False):
    now = now or datetime.now(timezone.utc)
    timer = Timer()
    started = time.perf_counter()
    root = ingest_journal.directory(config)
    conn = db.connect(config)
    try:
        report = {"checked_at": now.isoformat()}
        report["database"] = timer.run("database", lambda: check_database(conn))
        report["journal"] = timer.run("journal", lambda: check_journal(conn, config, root, now))
        report["archive"] = timer.run("archive", lambda: check_archive(conn))
        report["probes"] = timer.run("probes", lambda: check_probes(conn))
    finally:
        conn.close()
    journal = report["journal"]
    report["rpo"] = {"database_until": report["database"]["newest_received_at"],
                     "spool_until": journal.get("newest_received_at"),
                     "newest_recoverable": max(filter(None, (report["database"]["newest_received_at"],
                                                             journal.get("newest_received_at"))), default=None)}
    verdict(report)
    if rebind:
        report["rebind"] = timer.run("rebind", lambda: rebind_journal(config, root, report))
        report["verdict"] = "READY"
    report["durations_ms"] = timer.durations
    report["total_ms"] = round((time.perf_counter() - started) * 1000, 1)
    return report


def main(argv=None):
    ap = argparse.ArgumentParser(description="Check a restored Central database, ingest spool and archive")
    ap.add_argument("--config", default="db-config.json")
    ap.add_argument("--db-credentials", default=None, help="Credential overlay (owner or maintenance)")
    ap.add_argument("--rebind-journal", action="store_true",
                    help="Bind the restored spool to this database (listener must be stopped)")
    ap.add_argument("--output", default=None, help="Also write the JSON report to this file")
    args = ap.parse_args(argv)
    config = db.load_config(args.config, credentials_path=args.db_credentials)
    report = run(config, rebind=args.rebind_journal)
    text = json.dumps(report, indent=2, sort_keys=True, default=str)
    if args.output:
        Path(args.output).write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0 if report["verdict"] != "BLOCKED" else 2


if __name__ == "__main__":
    raise SystemExit(main())
