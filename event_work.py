"""Atomic ingest receipts and independent, retryable post-ingest stages."""
import copy
from datetime import datetime, timezone
import hashlib
import json
import threading
import time

from ingest_journal import BUCKETS, bucket, source_key
import script_assembly

STAGES = ("rules", "ioc", "forward")
PROCESSING_STAGES = (*STAGES, "correlation")
# Per-stage statements, built once from the fixed STAGES names.
STAGE_SQL = {stage: {
    "done": (f"UPDATE event_work SET {stage}_done=?,{stage}_error='',"
             f"{stage}_attempts=0,{stage}_retry=0 WHERE log_id=?"),
    "state": f"SELECT {stage}_done AS done FROM event_work WHERE log_id=?",
    "retry": (f"UPDATE event_work SET {stage}_attempts=?,{stage}_retry=?,{stage}_error=? "
              f"WHERE log_id=? AND {stage}_done=?"),
} for stage in STAGES}


def schema_statements():
    return [
        """CREATE TABLE IF NOT EXISTS ingest_receipts (
            receipt_id TEXT PRIMARY KEY, payload_sha256 TEXT NOT NULL,
            source_key TEXT NOT NULL, log_id BIGINT NOT NULL, committed_at TEXT NOT NULL)""",
        """CREATE TABLE IF NOT EXISTS event_work (
            log_id BIGINT PRIMARY KEY, route_key TEXT NOT NULL, route_bucket INTEGER NOT NULL,
            event_json TEXT NOT NULL, fields_json TEXT NOT NULL, created_at DOUBLE PRECISION NOT NULL,
            rules_done INTEGER NOT NULL DEFAULT 0, rules_attempts INTEGER NOT NULL DEFAULT 0,
            rules_retry DOUBLE PRECISION NOT NULL DEFAULT 0, rules_error TEXT NOT NULL DEFAULT '',
            ioc_done INTEGER NOT NULL DEFAULT 0, ioc_attempts INTEGER NOT NULL DEFAULT 0,
            ioc_retry DOUBLE PRECISION NOT NULL DEFAULT 0, ioc_error TEXT NOT NULL DEFAULT '',
            forward_done INTEGER NOT NULL DEFAULT 0, forward_attempts INTEGER NOT NULL DEFAULT 0,
            forward_retry DOUBLE PRECISION NOT NULL DEFAULT 0, forward_error TEXT NOT NULL DEFAULT '')""",
        "CREATE INDEX IF NOT EXISTS idx_event_work_route ON event_work(route_key,log_id) WHERE rules_done=0",
        *(f"CREATE INDEX IF NOT EXISTS idx_event_work_{stage} ON event_work(route_bucket,log_id) WHERE {stage}_done=0"
          for stage in STAGES),
        # Receipts only prevent a replayed delivery from being stored twice,
        # so they are kept for RECEIPT_RETENTION_DAYS and pruned by time.
        "CREATE INDEX IF NOT EXISTS idx_ingest_receipts_committed ON ingest_receipts(committed_at)",
        # Permanent provenance of each Probe event: its site, receipt key and
        # content hash. Written once per Probe event, kept with the evidence
        # (archive MOVE does not remove it), read by the site viewer workspace
        # through these indexes and used as the proof of origin.
        """CREATE TABLE IF NOT EXISTS log_sites (
            log_id BIGINT PRIMARY KEY, site_id TEXT NOT NULL,
            received_at TEXT NOT NULL, committed_at TEXT NOT NULL,
            receipt_id TEXT NOT NULL, payload_sha256 TEXT NOT NULL)""",
        "CREATE INDEX IF NOT EXISTS idx_log_sites_site ON log_sites(site_id, log_id, received_at)",
        # Earlier releases recorded the site only in the receipt key. Fill the
        # table once from those receipts (it is empty only before first use).
        """INSERT INTO log_sites(log_id, site_id, received_at, committed_at, receipt_id, payload_sha256)
           SELECT r.log_id, substr(r.source_key, 6, 36),
                  COALESCE((SELECT l.received_at FROM logs l WHERE l.id = r.log_id), r.committed_at),
                  r.committed_at, r.receipt_id, r.payload_sha256
             FROM ingest_receipts r
            WHERE r.receipt_id LIKE 'probe:%:event:%' AND r.source_key LIKE 'site:%:ip:%'
              AND NOT EXISTS (SELECT 1 FROM log_sites)
           ON CONFLICT (log_id) DO NOTHING""",
        # Pending fragments of split PowerShell 4104 script blocks (rules stage).
        *script_assembly.schema_statements(),
    ]


# Receipts stop a replayed delivery from being stored twice. Replays arrive
# within minutes (journal re-entry after a crash) or after a lost Probe or
# Cloudflare acknowledgement; 30 days leaves wide margin. A Listener that stays
# down longer than this with an unacknowledged committed batch could store it
# again. Probe provenance (receipt key and content hash) is kept permanently
# in log_sites, so pruning does not remove proof of origin.
RECEIPT_RETENTION_DAYS = 30


def postgres_schema_statements():
    """PostgreSQL-only: the bounded receipt pruner (maintenance role only).

    The queue row layout is deliberately unchanged. Measured on PostgreSQL 16
    over the full insert/three-update/delete lifecycle, moving the JSON out of
    line or into a separate table did not reduce WAL per event consistently;
    full-page writes and index entries dominate the queue's cost.
    """
    return [
        """CREATE OR REPLACE FUNCTION public.minisiem_prune_ingest_receipts(p_days INTEGER DEFAULT 30)
           RETURNS INTEGER LANGUAGE plpgsql SECURITY DEFINER
           SET search_path = pg_catalog, public
           SET timezone = 'UTC' AS $fn$
           DECLARE
               removed INTEGER;
           BEGIN
               IF p_days < 7 OR p_days > 3650 THEN
                   RAISE EXCEPTION 'p_days must be between 7 and 3650';
               END IF;
               DELETE FROM public.ingest_receipts
                WHERE committed_at < to_char(now() - make_interval(days => p_days), 'YYYY-MM-DD"T"HH24:MI:SS');
               GET DIAGNOSTICS removed = ROW_COUNT;
               RETURN removed;
           END;
           $fn$""",
        "REVOKE ALL ON FUNCTION public.minisiem_prune_ingest_receipts(INTEGER) FROM PUBLIC",
    ]


def prune_receipts(conn, days=RECEIPT_RETENTION_DAYS):
    """SQLite receipt retention (PostgreSQL uses the maintenance function)."""
    from datetime import timedelta
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%S")
    cur = conn.execute("DELETE FROM ingest_receipts WHERE committed_at < ?", (cutoff,))
    conn.commit()
    return max(0, int(getattr(cur, "rowcount", 0) or 0))


def enqueue(conn, log_id, event, fields):
    from ingest_workers import route_key
    key = route_key(event)
    conn.execute("""INSERT INTO event_work(log_id,route_key,route_bucket,event_json,fields_json,created_at)
                    VALUES(?,?,?,?,?,?)""",
                 (log_id, key, bucket(key), json.dumps(event, ensure_ascii=False),
                  json.dumps(fields, ensure_ascii=False), time.time()))


def store_batch(storage, rows, extract, diagnostic=None):
    """Commit one source, including receipts and work, before local ack.

    Re-entry after an ambiguous COMMIT checks each receipt's original digest.
    Source advisory locks also fence accidental concurrent consumers in PG.
    """
    from listener import parse_syslog
    with storage.lock:
        conn = storage.conn
        try:
            if conn.backend == "postgres":
                conn.execute("SET LOCAL synchronous_commit=on")
                key = int.from_bytes(hashlib.sha256(rows[0]["source"].encode()).digest()[:8], "big") & ((1 << 63) - 1)
                conn.execute("SELECT pg_advisory_xact_lock(?)", (key,))
            else:
                conn.execute("PRAGMA synchronous=FULL")
                conn.execute("BEGIN IMMEDIATE")
            for row in rows:
                if hashlib.sha256(row["payload"].encode("utf-8")).hexdigest() != row["sha256"]:
                    raise ValueError("Receive journal checksum mismatch")
                record = json.loads(row["payload"])
                if source_key(record["source"]) != row["source"]:
                    raise ValueError("Receive journal source mismatch")
                if record.get("transport") == "cloudflare-poll":
                    from cloudflare_poller import commit_plan
                    commit_plan(storage, record, row, extract, diagnostic)
                    continue
                if record.get("transport") == "probe-v1":
                    from probe_delivery import commit_batch
                    commit_batch(storage, record, row, extract, diagnostic)
                    continue
                old = conn.execute("SELECT payload_sha256,source_key FROM ingest_receipts WHERE receipt_id=?",
                                   (row["receipt_id"],)).fetchone()
                if old:
                    if old["payload_sha256"] != row["sha256"] or old["source_key"] != row["source"]:
                        raise ValueError("Receive receipt identity mismatch")
                    continue
                event = parse_syslog(record["raw"], record["source"])
                event["received_at"] = record["received_at"]
                event["_receive_source"] = row["source"]
                fields = extract(event)
                log_id = storage._append_log(event, fields)
                if diagnostic is not None:
                    diagnostic(log_id, event, len(fields))
                enqueue(conn, log_id, event, fields)
                conn.execute("INSERT INTO ingest_receipts(receipt_id,payload_sha256,source_key,log_id,committed_at) VALUES(?,?,?,?,?)",
                             (row["receipt_id"], row["sha256"], row["source"], log_id,
                              datetime.now(timezone.utc).isoformat()))
            conn.commit()
        except BaseException:
            conn.rollback()
            raise


class DeferredConnection:
    """Existing rule/IOC helpers commit through the worker's outer transaction."""
    def __init__(self, conn):
        self.conn = conn
        self.active = False
        self.failed = False

    def __getattr__(self, name):
        return getattr(self.conn, name)

    def commit(self):
        if not self.active:
            self.conn.commit()

    def rollback(self):
        if self.active:
            self.failed = True
        else:
            self.conn.rollback()


class EventWorker:
    def __init__(self, config, index=0, count=1, listen_port=514):
        from listener import Storage
        from rules import RuleEngine
        from threatintel import IOCMatcher
        from forwarder import ForwarderManager

        self.storage = Storage(db_config=config)
        self.storage.lock = threading.RLock()
        self.real = self.storage.conn
        self.storage.conn = DeferredConnection(self.real)
        self.index, self.count = index, count
        self.refreshed = 0
        self.correlation_next = 0
        self.owned_buckets = set()
        self.telemetry = {"completed": {stage: 0 for stage in PROCESSING_STAGES}, "delay_seconds": {}}
        try:
            self.engine = RuleEngine(self.storage)
            self.ioc = IOCMatcher(self.storage, background=False)
            self.forwarders = ForwarderManager(self.storage, listen_port, background=False)
            self._claim_rule_buckets()
            self.engine.start_monitor()
        except BaseException:
            try:
                self._release_rule_buckets()
            finally:
                self.real.close()
            raise

    def _claim_rule_buckets(self):
        # A second receive host may share PostgreSQL. Keep one authoritative
        # in-memory counter owner per actor bucket across all local journals.
        if self.real.backend != "postgres":
            return
        for slot in range(self.index, BUCKETS, self.count):
            if slot not in self.owned_buckets:
                row = self.real.execute("SELECT pg_try_advisory_lock(1297302615,?) AS held", (slot,)).fetchone()
                if row["held"]:
                    self.owned_buckets.add(slot)
        self.real.commit()

    def _release_rule_buckets(self):
        try:
            self.real.rollback()
            for slot in self.owned_buckets:
                self.real.execute("SELECT pg_advisory_unlock(1297302615,?)", (slot,))
            self.real.commit()
        finally:
            self.owned_buckets.clear()

    def run_once(self, stage):
        if stage not in PROCESSING_STAGES:
            raise ValueError("Unknown event processing stage")
        column = "rules" if stage == "correlation" else stage
        pending = 2 if stage == "correlation" else 0
        if stage == "correlation" and time.monotonic() < self.correlation_next:
            return False
        with self.storage.lock:
            conn = self.storage.conn
            if time.monotonic() - self.refreshed >= 5:
                self._claim_rule_buckets()
                self.engine._reload_config()
                self.ioc._reload()
                self.forwarders._reload()
                self.forwarders._flush_stats()
                self.real.commit()
                self.refreshed = time.monotonic()
            hits = None
            row = None
            try:
                if self.real.backend == "postgres":
                    self.real.execute("SET LOCAL synchronous_commit=on")
                    if stage == "correlation":
                        self.real.execute("SET LOCAL statement_timeout='2s'")
                        self.real.execute("SET LOCAL lock_timeout='1s'")
                else:
                    self.real.execute("PRAGMA synchronous=FULL")
                    self.real.execute("BEGIN IMMEDIATE")
                order_guard = ("AND NOT EXISTS (SELECT 1 FROM event_work older WHERE older.route_key=w.route_key "
                               "AND older.log_id<w.log_id AND older.rules_done=0)" if stage == "rules" else "")
                sql = (f"SELECT w.* FROM event_work w WHERE w.{column}_done={pending} AND w.{column}_retry<=? "
                       f"AND (w.route_bucket % {self.count})={self.index} {order_guard} ORDER BY w.log_id LIMIT 1")
                params = [time.time()]
                if stage == "rules" and self.real.backend == "postgres":
                    if not self.owned_buckets:
                        self.real.rollback()
                        return False
                    slots = sorted(self.owned_buckets)
                    sql = sql.replace(f"(w.route_bucket % {self.count})={self.index}",
                                      "w.route_bucket IN (" + ",".join("?" for _ in slots) + ")")
                    params.extend(slots)
                if self.real.backend == "postgres":
                    # Percent modulo is trusted SQL, but psycopg also sees its
                    # format marker when parameters are bound.
                    sql = sql.replace(" % ", " %% ") + " FOR UPDATE OF w SKIP LOCKED"
                row = self.real.execute(sql, params).fetchone()
                if row is None:
                    self.real.rollback()
                    if stage == "correlation":
                        self.correlation_next = time.monotonic() + 1
                    return False
                event, fields = json.loads(row["event_json"]), json.loads(row["fields_json"])
                conn.active, conn.failed = True, False
                completed_value = 1
                if stage == "rules":
                    hits = [copy.deepcopy(getattr(rule, "_hits", None)) for rule in self.engine.rules]
                    errors = self.engine.errors
                    result = self.engine.process(row["log_id"], event, fields=fields)
                    if self.engine.errors != errors:
                        raise RuntimeError("Rule processing failed")
                    if result:
                        from detection_correlation import policies, prepare
                        evaluated, normalized = result
                        envelope = prepare(row["log_id"], event, normalized, self.engine.config, evaluated)
                        if envelope:
                            try:
                                if not any(item["enabled"] for item in policies(self.real).values()):
                                    envelope = None
                            except (ValueError, TypeError, KeyError, AttributeError):
                                # Recovery can inspect the envelope if policy data is corrupt.
                                pass
                        if envelope:
                            event["_managed_correlation"] = envelope
                            self.real.execute("UPDATE event_work SET event_json=? WHERE log_id=?",
                                              (json.dumps(event, ensure_ascii=False), row["log_id"]))
                            completed_value = 2
                            self.correlation_next = 0
                elif stage == "ioc":
                    self.ioc.process(row["log_id"], event, fields)
                elif stage == "correlation":
                    from detection_correlation import consume
                    consume(self.real, event["_managed_correlation"])
                else:
                    event.pop("_managed_correlation", None)
                    self.forwarders.forward(event, require_success=True)
                if conn.failed:
                    raise RuntimeError("Event processing rolled back")
                self.real.execute(STAGE_SQL[column]["done"], (completed_value, row["log_id"]))
                self.real.execute("DELETE FROM event_work WHERE log_id=? AND rules_done=1 AND ioc_done=1 AND forward_done=1",
                                  (row["log_id"],))
                self.real.commit()
                self._completed(stage, row)
                return True
            except Exception as exc:
                self.real.rollback()
                if row is not None and conn.active:
                    # A driver can report a lost response after COMMIT. Read
                    # the durable stage marker before restoring live counters
                    # or scheduling another execution of its side effects.
                    completed = self.real.execute(STAGE_SQL[column]["state"], (row["log_id"],)).fetchone()
                    self.real.rollback()
                    if completed is None or completed["done"] != pending:
                        self._completed(stage, row)
                        return True
                if hits is not None:
                    for rule, previous in zip(self.engine.rules, hits):
                        if previous is not None:
                            rule._hits = previous
                if row is not None:
                    attempt = int(row[f"{column}_attempts"]) + 1
                    self.real.execute(STAGE_SQL[column]["retry"],
                                      (attempt, time.time() + min(60, 2 ** min(attempt, 6)), type(exc).__name__,
                                       row["log_id"], pending))
                    self.real.commit()
                raise
            finally:
                conn.active = False

    def _completed(self, stage, row):
        self.telemetry["completed"][stage] += 1
        self.telemetry["delay_seconds"][stage] = round(max(0, time.time() - row["created_at"]), 3)

    def close(self):
        self.engine.stop_monitor()
        try:
            self._release_rule_buckets()
        finally:
            self.storage.close()


def status(conn):
    row = conn.execute("""SELECT COUNT(*) AS pending,MIN(created_at) AS oldest,
        COALESCE(SUM(CASE WHEN rules_error<>'' OR ioc_error<>'' OR forward_error<>'' THEN 1 ELSE 0 END),0) AS retrying,
        COALESCE(SUM(CASE WHEN rules_done=2 THEN 1 ELSE 0 END),0) AS correlation_pending,
        COALESCE(SUM(CASE WHEN rules_done=2 AND rules_error<>'' THEN 1 ELSE 0 END),0) AS correlation_retrying
        FROM event_work""").fetchone()
    return {"pending": row["pending"], "retrying": row["retrying"],
            "correlation_pending": row["correlation_pending"], "correlation_retrying": row["correlation_retrying"],
            "oldest_seconds": max(0, time.time() - row["oldest"]) if row["oldest"] else 0}


def verify_privileges(conn, identity):
    row = conn.execute("""SELECT
        has_table_privilege(current_user,'ingest_receipts','SELECT') AS read_receipts,
        has_table_privilege(current_user,'ingest_receipts','INSERT') AS append_receipts,
        has_any_column_privilege(current_user,'ingest_receipts','UPDATE') AS update_receipts,
        has_table_privilege(current_user,'ingest_receipts','DELETE,TRUNCATE') AS remove_receipts,
        has_table_privilege(current_user,'event_work','SELECT') AS read_work,
        has_table_privilege(current_user,'event_work','INSERT') AS insert_work,
        has_table_privilege(current_user,'event_work','UPDATE') AS update_work,
        has_table_privilege(current_user,'event_work','DELETE') AS delete_work,
        has_table_privilege(current_user,'event_work','TRUNCATE') AS truncate_work,
        has_table_privilege(current_user,'script_fragments','INSERT') AS insert_fragments,
        has_table_privilege(current_user,'script_fragments','DELETE') AS delete_fragments,
        has_any_column_privilege(current_user,'script_fragments','UPDATE') AS update_fragments,
        has_table_privilege(current_user,'script_fragments','TRUNCATE') AS truncate_fragments,
        has_table_privilege(current_user,'entity_labels','SELECT') AS read_labels,
        has_table_privilege(current_user,'entity_labels','INSERT') AS insert_labels,
        has_any_column_privilege(current_user,'entity_labels','UPDATE') AS update_labels,
        has_table_privilege(current_user,'entity_labels','DELETE') AS delete_labels,
        has_table_privilege(current_user,'entity_labels','TRUNCATE') AS truncate_labels""").fetchone()
    expected = identity == "listener"
    if (not row["read_receipts"] or not row["read_work"] or row["update_receipts"] or row["remove_receipts"]
            or row["truncate_work"] or row["update_fragments"] or row["truncate_fragments"]
            or any(bool(row[key]) != expected for key in
                   ("append_receipts", "insert_work", "update_work", "delete_work",
                    "insert_fragments", "delete_fragments"))):
        raise RuntimeError(f"{identity} durable ingest privilege mismatch")
    # Analyst entity labels: everyone reads, only the dashboard writes.
    labels_writer = identity == "dashboard"
    if (not row["read_labels"] or row["truncate_labels"]
            or any(bool(row[key]) != labels_writer for key in ("insert_labels", "update_labels", "delete_labels"))):
        raise RuntimeError(f"{identity} entity label privilege mismatch")
    return dict(row)
