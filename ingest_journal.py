"""Local, FULL-synchronous receive journal. Application data stays in its DB.

An accepted submission is committed here before returning to its caller. Rows
are removed only after the application database commits a matching receipt.
SQLite WAL provides bounded transactions, torn-write recovery and reusable disk
space without one filesystem entry per event. Keep this directory on local disk.
"""
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import sqlite3
import stat
import time
import uuid
import zlib


BUCKETS = 256
MAX_MESSAGE_BYTES = 1024 * 1024



# Fixed counter statements (no interpolation).
COUNT_REFUSED = "UPDATE journal_stats SET refused=refused+1 WHERE id=1"
COUNT_ACCEPTED = "UPDATE journal_stats SET queued=queued+1,bytes=bytes+?,accepted=accepted+1 WHERE id=1"
COUNT_FAILED = "UPDATE journal_stats SET failures=failures+1 WHERE id=1"


def source_key(value):
    text = str(value or "unknown").strip()
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return text.casefold()


def bucket(value):
    return zlib.crc32(value.encode("utf-8")) % BUCKETS


def directory(config):
    explicit = os.environ.get("MINISIEM_INGEST_SPOOL") or (config.get("ingest") or {}).get("spool_directory")
    if explicit:
        return Path(explicit).absolute()
    if config.get("backend") != "postgres":
        return Path(config["sqlite"]["path"]).absolute().with_suffix(".ingest")
    base = Path(config.get("_path") or "db-config.json").absolute().parent
    return base / "ingest-spool"


def target_identity(config):
    target = ({k: config["postgres"].get(k) for k in ("host", "port", "dbname")}
              if config.get("backend") == "postgres" else {"sqlite": str(Path(config["sqlite"]["path"]).absolute())})
    return json.dumps(target, sort_keys=True)


def status_from_disk(config):
    """Dashboard observation never creates or repairs a receive journal."""
    path = directory(config) / "receive.sqlite3"
    if not path.is_file() or path.is_symlink():
        return None
    conn = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=1)
    conn.row_factory = sqlite3.Row
    try:
        identity = conn.execute("SELECT target FROM journal_identity WHERE id=1").fetchone()
        if not identity or identity[0] != target_identity(config):
            return None
        row = dict(conn.execute("SELECT queued,bytes,refused FROM journal_stats WHERE id=1").fetchone())
        oldest = conn.execute("SELECT accepted_at FROM receive_queue ORDER BY seq LIMIT 1").fetchone()
        row["oldest_seconds"] = max(0, time.time() - oldest[0]) if oldest else 0
        return row
    finally:
        conn.close()


def _private_file(path, mode=0o660):
    fd = os.open(path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), mode)
    if Path(path).is_symlink() or not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise RuntimeError("Receive journal files must be regular local files")
    return fd


class FileLock:
    """Kernel-held locks survive parent death while child consumers still run."""
    def __init__(self, path, shared=False):
        self.fd = _private_file(path)
        self.shared = shared
        try:
            self._acquire(shared)
        except BaseException:
            os.close(self.fd)
            raise

    def _acquire(self, shared):
        if os.name == "nt":
            import ctypes
            from ctypes import wintypes
            import msvcrt

            class Overlapped(ctypes.Structure):
                _fields_ = [("Internal", ctypes.c_size_t), ("InternalHigh", ctypes.c_size_t),
                            ("Offset", wintypes.DWORD), ("OffsetHigh", wintypes.DWORD),
                            ("hEvent", wintypes.HANDLE)]

            self.overlap = Overlapped()
            self.handle = wintypes.HANDLE(msvcrt.get_osfhandle(self.fd))
            self.kernel = ctypes.WinDLL("kernel32", use_last_error=True)
            self.kernel.LockFileEx.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD,
                                              wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(Overlapped)]
            self.kernel.UnlockFileEx.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD,
                                                wintypes.DWORD, ctypes.POINTER(Overlapped)]
            flags = 1 | (0 if shared else 2)
            if not self.kernel.LockFileEx(self.handle, flags, 0, 1, 0, ctypes.byref(self.overlap)):
                raise BlockingIOError(ctypes.get_last_error(), "Receive workers already own this journal")
        else:
            import fcntl
            fcntl.flock(self.fd, (fcntl.LOCK_SH if shared else fcntl.LOCK_EX) | fcntl.LOCK_NB)

    def _unlock(self):
        if os.name == "nt":
            import ctypes
            self.kernel.UnlockFileEx(self.handle, 0, 1, 0, ctypes.byref(self.overlap))
        else:
            import fcntl
            fcntl.flock(self.fd, fcntl.LOCK_UN)

    def share(self):
        if os.name == "nt":
            self._unlock()
            self._acquire(True)
        else:
            # flock converts LOCK_EX to LOCK_SH in one call. Linux does not
            # guarantee the conversion is atomic (a waiting locker may get in
            # between), so this behaves like the unlock + lock above; callers
            # must still handle BlockingIOError.
            self._acquire(True)

    def close(self):
        if self.fd is not None:
            self._unlock()
            os.close(self.fd)
            self.fd = None


class Journal:
    def __init__(self, config):
        self.root = directory(config)
        if self.root.is_symlink():
            raise RuntimeError("Receive journal directory must not be a symlink")
        self.root.mkdir(mode=0o2770, parents=True, exist_ok=True)
        if os.name != "nt" and self.root.stat().st_mode & 0o002:
            raise RuntimeError("Receive journal directory must not be world-writable")
        self.path = self.root / "receive.sqlite3"
        self.limit = int((config.get("ingest") or {}).get("spool_max_bytes", 4 * 1024**3))
        identity = target_identity(config)
        os.close(_private_file(self.path))
        with self.connect() as conn:
            had_sources = conn.execute("SELECT 1 FROM sqlite_master WHERE name='journal_sources'").fetchone()
            had_progress = conn.execute("SELECT 1 FROM sqlite_master WHERE name='source_progress'").fetchone()
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS journal_identity (id INTEGER PRIMARY KEY CHECK(id=1), target TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS receive_queue (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT, receipt_id TEXT UNIQUE NOT NULL,
                    source TEXT NOT NULL, bucket INTEGER NOT NULL,
                    payload TEXT NOT NULL, sha256 TEXT NOT NULL, size INTEGER NOT NULL,
                    accepted_at REAL NOT NULL);
                CREATE INDEX IF NOT EXISTS receive_source ON receive_queue(source,seq);
                CREATE INDEX IF NOT EXISTS receive_bucket ON receive_queue(bucket,seq);
                CREATE TABLE IF NOT EXISTS journal_sources (
                    source TEXT PRIMARY KEY, bucket INTEGER NOT NULL, first_seq INTEGER NOT NULL);
                CREATE INDEX IF NOT EXISTS source_first_seq ON journal_sources(first_seq);
                CREATE INDEX IF NOT EXISTS source_bucket_seq ON journal_sources(bucket,first_seq);
                CREATE TABLE IF NOT EXISTS source_retries (
                    source TEXT PRIMARY KEY, attempts INTEGER NOT NULL, retry_at REAL NOT NULL, error TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS journal_stats (
                    id INTEGER PRIMARY KEY CHECK(id=1), queued INTEGER NOT NULL DEFAULT 0,
                    bytes INTEGER NOT NULL DEFAULT 0, accepted INTEGER NOT NULL DEFAULT 0,
                    stored INTEGER NOT NULL DEFAULT 0, refused INTEGER NOT NULL DEFAULT 0,
                    failures INTEGER NOT NULL DEFAULT 0);
                INSERT OR IGNORE INTO journal_stats(id) VALUES(1);
                CREATE TABLE IF NOT EXISTS journal_settings (id INTEGER PRIMARY KEY CHECK(id=1), max_bytes INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS receive_workers (
                    name TEXT PRIMARY KEY, heartbeat REAL NOT NULL, error TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS source_progress (
                    source TEXT PRIMARY KEY, accepted INTEGER NOT NULL DEFAULT 0,
                    stored INTEGER NOT NULL DEFAULT 0, last_received_at TEXT, last_receipt TEXT);
                CREATE INDEX IF NOT EXISTS source_progress_recent ON source_progress(last_received_at);
                CREATE TABLE IF NOT EXISTS journal_runtime (id INTEGER PRIMARY KEY CHECK(id=1), settings TEXT NOT NULL);
            """)
            if "telemetry" not in {row[1] for row in conn.execute("PRAGMA table_info(receive_workers)")}:
                try:
                    conn.execute("ALTER TABLE receive_workers ADD COLUMN telemetry TEXT NOT NULL DEFAULT '{}'")
                except sqlite3.OperationalError:
                    if "telemetry" not in {row[1] for row in conn.execute("PRAGMA table_info(receive_workers)")}:
                        raise
            conn.execute("INSERT OR IGNORE INTO journal_identity(id,target) VALUES(1,?)", (identity,))
            if conn.execute("SELECT target FROM journal_identity WHERE id=1").fetchone()[0] != identity:
                raise RuntimeError("Receive journal belongs to another database")
            conn.execute("INSERT OR IGNORE INTO journal_settings(id,max_bytes) VALUES(1,?)", (self.limit,))
            if not had_sources:
                conn.execute("INSERT OR IGNORE INTO journal_sources(source,bucket,first_seq) "
                             "SELECT source,bucket,MIN(seq) FROM receive_queue GROUP BY source,bucket")
            if not had_progress:
                conn.execute("INSERT OR IGNORE INTO source_progress(source,accepted,last_received_at) "
                             "SELECT source,COUNT(*),MAX(json_extract(payload,'$.received_at')) FROM receive_queue GROUP BY source")

    @contextmanager
    def connect(self):
        conn = sqlite3.connect(self.path, timeout=10)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=FULL")
            conn.execute("PRAGMA busy_timeout=10000")
            yield conn
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
        finally:
            conn.close()

    def submit(self, raw, source, transport="udp", received_at=None, count_refusal=True, *, receipt_id=None):
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8", errors="replace")
        raw = str(raw)
        maximum = MAX_MESSAGE_BYTES
        if transport == "probe-v1":
            from probe_delivery import MAX_ENVELOPE
            maximum = MAX_ENVELOPE
        if len(raw.encode("utf-8")) > maximum:
            raise ValueError("Receive journal payload exceeds its transport limit" if transport == "probe-v1"
                             else "Received event exceeds 1 MiB")
        record = {"raw": raw, "source": str(source or "unknown"), "transport": str(transport),
                  "received_at": received_at or datetime.now(timezone.utc).isoformat()}
        source = source_key(source)
        payload = json.dumps(record, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        encoded = payload.encode("utf-8")
        receipt = receipt_id if receipt_id is not None else uuid.uuid4().hex
        with self.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            if receipt_id is not None:
                pending = conn.execute("SELECT source FROM receive_queue WHERE receipt_id=?", (receipt,)).fetchone()
                if pending:
                    if pending["source"] != source:
                        raise ValueError("Receive receipt source mismatch")
                    return receipt
            used = conn.execute("SELECT bytes FROM journal_stats WHERE id=1").fetchone()[0]
            maximum = conn.execute("SELECT max_bytes FROM journal_settings WHERE id=1").fetchone()[0]
            if used + len(encoded) > maximum:
                if count_refusal:
                    conn.execute(COUNT_REFUSED)
                return None
            cur = conn.execute("INSERT INTO receive_queue(receipt_id,source,bucket,payload,sha256,size,accepted_at) VALUES(?,?,?,?,?,?,?)",
                               (receipt, source, bucket(source), payload, hashlib.sha256(encoded).hexdigest(), len(encoded), time.time()))
            conn.execute("INSERT OR IGNORE INTO journal_sources(source,bucket,first_seq) VALUES(?,?,?)",
                         (source, bucket(source), cur.lastrowid))
            conn.execute(COUNT_ACCEPTED, (len(encoded),))
            conn.execute("INSERT INTO source_progress(source,accepted,last_received_at,last_receipt) VALUES(?,1,?,?) "
                         "ON CONFLICT(source) DO UPDATE SET accepted=source_progress.accepted+1,"
                         "last_received_at=excluded.last_received_at,last_receipt=excluded.last_receipt",
                         (source, record["received_at"], receipt))
        return receipt

    @contextmanager
    def read_snapshot(self):
        """Short consistent WAL read; no write-mode PRAGMAs on idle polls."""
        conn = sqlite3.connect(self.path.as_uri() + "?mode=ro", uri=True, timeout=10)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA query_only=ON")
            conn.execute("BEGIN")
            yield conn
        finally:
            conn.close()

    def next_batch(self, index, count, assignments=None, limit=64):
        with self.read_snapshot() as conn:
            slots = [slot for slot in range(BUCKETS) if slot % count == index]
            eligible = "q.bucket IN (" + ",".join("?" for _ in slots) + ")"
            params = [time.time()] + slots
            if assignments:
                eligible = "(" + eligible + " AND q.source NOT IN (" + ",".join("?" for _ in assignments) + "))"
                params.extend(assignments)
                owned = [name for name, worker in assignments.items() if worker == index]
                if owned:
                    eligible = "(" + eligible + " OR q.source IN (" + ",".join("?" for _ in owned) + "))"
                    params.extend(owned)
            source_sql = ("""SELECT q.source FROM journal_sources q
                LEFT JOIN source_retries r ON r.source=q.source
                WHERE (r.retry_at IS NULL OR r.retry_at<=?) AND """ + eligible
                + " ORDER BY q.first_seq LIMIT 1")              # placeholders only
            row = conn.execute(source_sql, params).fetchone()
            if row:
                batch, size = [], 0
                for record in conn.execute("SELECT * FROM receive_queue WHERE source=? ORDER BY seq LIMIT ?",
                                           (row["source"], limit)):
                    if batch and size + record["size"] > 8 * 1024**2:
                        break
                    batch.append(dict(record))
                    size += record["size"]
                return batch
        return []

    def acknowledge(self, rows):
        if not rows:
            return
        source = rows[0]["source"]
        if any(row["source"] != source for row in rows):
            raise ValueError("ACK batch must contain one source")
        with self.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            removed, size = 0, 0
            for row in rows:
                # Size/source must match the durable row, not just caller metadata.
                changed = conn.execute("DELETE FROM receive_queue WHERE seq=? AND receipt_id=? AND sha256=? AND source=? AND size=?",
                                       (row["seq"], row["receipt_id"], row["sha256"], source, row["size"])).rowcount
                if changed:
                    removed += 1
                    size += row["size"]
                elif conn.execute("SELECT 1 FROM receive_queue WHERE seq=?", (row["seq"],)).fetchone():
                    raise ValueError("ACK identity mismatch")
            if removed:
                conn.execute("UPDATE journal_stats SET queued=queued-?,bytes=bytes-?,stored=stored+? WHERE id=1", (removed, size, removed))
                conn.execute("INSERT INTO source_progress(source,stored) VALUES(?,?) "
                             "ON CONFLICT(source) DO UPDATE SET stored=source_progress.stored+excluded.stored", (source, removed))
                conn.execute("DELETE FROM source_retries WHERE source=?", (source,))
                first = conn.execute("SELECT MIN(seq) FROM receive_queue WHERE source=?", (source,)).fetchone()[0]
                if first is None:
                    conn.execute("DELETE FROM journal_sources WHERE source=?", (source,))
                else:
                    conn.execute("UPDATE journal_sources SET first_seq=? WHERE source=?", (first, source))

    def failed(self, source, exc):
        with self.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT attempts FROM source_retries WHERE source=?", (source,)).fetchone()
            attempts = (row[0] if row else 0) + 1
            delay = min(60, 2 ** min(attempts, 6))
            conn.execute("INSERT INTO source_retries(source,attempts,retry_at,error) VALUES(?,?,?,?) "
                         "ON CONFLICT(source) DO UPDATE SET attempts=excluded.attempts,retry_at=excluded.retry_at,error=excluded.error",
                         (source, attempts, time.time() + delay, type(exc).__name__))
            conn.execute(COUNT_FAILED)

    def heartbeat(self, name, error="", telemetry=None):
        with self.connect() as conn:
            conn.execute("INSERT INTO receive_workers(name,heartbeat,error,telemetry) VALUES(?,?,?,?) "
                         "ON CONFLICT(name) DO UPDATE SET heartbeat=excluded.heartbeat,error=excluded.error,telemetry=excluded.telemetry",
                         (name, time.time(), error, json.dumps(telemetry or {})))

    def stats(self):
        with self.read_snapshot() as conn:
            result = dict(conn.execute("SELECT * FROM journal_stats WHERE id=1").fetchone())
            oldest = conn.execute("SELECT accepted_at FROM receive_queue ORDER BY seq LIMIT 1").fetchone()
            result["oldest_seconds"] = max(0, time.time() - oldest[0]) if oldest else 0
            result["blocked_sources"] = conn.execute("SELECT COUNT(*) FROM source_retries").fetchone()[0]
            result["max_bytes"] = conn.execute("SELECT max_bytes FROM journal_settings WHERE id=1").fetchone()[0]
        return result
