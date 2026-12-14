"""Durable queue; removal only by exact ACK or explicitly approved durable quarantine."""
import contextlib
import datetime as dt
import fcntl
import ipaddress
import os
import shutil
import sqlite3
import stat
import uuid
from pathlib import Path

DB_NAME = 'queue.sqlite3'
APPLICATION_ID = 0x53505242
SCHEMA = 1
TRANSPORT_SCHEMA = 2
QUARANTINE_SCHEMA = 3
BOUND_SCHEMAS = (TRANSPORT_SCHEMA, QUARANTINE_SCHEMA)
QUEUE_SCHEMAS = (SCHEMA, *BOUND_SCHEMAS)


class Refused(Exception):
    pass


def utc_now():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec='microseconds').replace('+00:00', 'Z')


def secure_dir(path, create=False):
    # Existing ancestor directories are a trusted operator prerequisite.
    if path.resolve() != path:
        raise ValueError('queue path contains symlink or noncanonical component')
    if create:
        path.mkdir(mode=0o700, exist_ok=True)
    info = path.stat(follow_symlinks=False)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError('queue directory must be private and owned by service user')
    for name in (DB_NAME, DB_NAME+'-wal', DB_NAME+'-shm', DB_NAME+'-journal', 'writer.lock', 'health.json', 'health.tmp'):
        p = path / name
        try:
            info = p.lstat()
        except FileNotFoundError:
            continue
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077 or info.st_nlink != 1:
            raise ValueError('unsafe queue state file')


@contextlib.contextmanager
def writer_lock(path):
    fd = os.open(path/'writer.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield fd
    finally:
        os.close(fd)


def connect(path, mode):
    conn = sqlite3.connect(path.as_uri()+'?mode='+mode, uri=True, timeout=0.5, isolation_level=None)
    conn.row_factory = sqlite3.Row
    return conn


def init_queue(cfg):
    secure_dir(cfg.queue_dir, create=True)
    with writer_lock(cfg.queue_dir):
        path = cfg.queue_dir/DB_NAME
        # Explicit first initialization only; never overwrite or recreate an
        # existing queue or a missing database accompanied by recovery evidence.
        if any(p.name != 'writer.lock' for p in cfg.queue_dir.iterdir()):
            raise ValueError('queue directory is not empty; refusing initialization')
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        os.close(fd)
        conn = connect(path, 'rw')
        try:
            setup(conn)
            conn.executescript(f'''BEGIN IMMEDIATE;
            PRAGMA application_id={APPLICATION_ID};
            PRAGMA user_version={SCHEMA};
            CREATE TABLE state (singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                installation_id TEXT NOT NULL, accepted INTEGER NOT NULL CHECK(accepted>=0),
                raw_bytes INTEGER NOT NULL CHECK(raw_bytes>=0));
            CREATE TABLE events (sequence INTEGER PRIMARY KEY, event_id TEXT NOT NULL UNIQUE,
                peer_ip TEXT NOT NULL, origin_sender_port INTEGER NOT NULL CHECK(origin_sender_port BETWEEN 0 AND 65535),
                origin_transport TEXT NOT NULL CHECK(origin_transport IN ('udp','tcp')),
                received_at TEXT NOT NULL, raw_text TEXT NOT NULL, raw_bytes INTEGER NOT NULL CHECK(raw_bytes>0));
            COMMIT;''')
            conn.execute('INSERT INTO state VALUES (1,?,0,0)', (str(uuid.uuid4()),))
        finally:
            conn.close()
        dfd = os.open(cfg.queue_dir, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)


def setup(conn):
    if conn.execute('PRAGMA journal_mode=WAL').fetchone()[0].lower() != 'wal':
        raise ValueError('WAL unavailable')
    conn.execute('PRAGMA synchronous=FULL')
    if conn.execute('PRAGMA synchronous').fetchone()[0] != 2:
        raise ValueError('FULL sync unavailable')
    conn.execute('PRAGMA wal_autocheckpoint=128')


def verify(conn):
    if conn.execute('PRAGMA application_id').fetchone()[0] != APPLICATION_ID or conn.execute('PRAGMA user_version').fetchone()[0] not in QUEUE_SCHEMAS:
        raise ValueError('unknown queue database schema')
    if conn.execute('PRAGMA quick_check').fetchone()[0] != 'ok':
        raise ValueError('queue integrity check failed')
    row = conn.execute('SELECT * FROM state WHERE singleton=1').fetchone()
    counts = conn.execute('SELECT count(*),coalesce(sum(raw_bytes),0),coalesce(max(sequence),0),coalesce(min(sequence),0) FROM events').fetchone()
    if row is None:raise ValueError('missing queue state')
    retired=0
    if conn.execute('PRAGMA user_version').fetchone()[0]in BOUND_SCHEMAS:
        state=conn.execute('SELECT * FROM transport_state WHERE id=1').fetchone()
        if state is None:raise ValueError('missing transport state')
        retired=state['retired']
        pending_fields=('batch_id','created_at','last_sequence','payload_hash')
        if any(state[k] is None for k in pending_fields)!=all(state[k] is None for k in pending_fields):raise ValueError('incomplete pending batch')
        if state['batch_id'] is not None and not retired<state['last_sequence']<=row['accepted']:raise ValueError('invalid pending batch boundary')
    if row is None or not 0<=retired<=row['accepted'] or tuple(counts) != (row['accepted']-retired,row['raw_bytes'],row['accepted'] if row['accepted']>retired else 0,retired+1 if row['accepted']>retired else 0):
        raise ValueError('queue accounting mismatch')
    version=conn.execute('PRAGMA user_version').fetchone()[0]
    if version==QUARANTINE_SCHEMA:
        from .transport import verify_quarantine
        verify_quarantine(conn,row,state)
    elif conn.execute("SELECT 1 FROM sqlite_master WHERE name IN ('quarantine_state','quarantine_rejection','quarantine_audit')").fetchone():
        raise ValueError('unexpected quarantine state on legacy schema')
    return row


def quarantine_totals(conn):
    if conn.execute('PRAGMA user_version').fetchone()[0]!=QUARANTINE_SCHEMA:
        return (0,0)
    row=conn.execute('SELECT events,raw_bytes FROM quarantine_state WHERE id=1').fetchone()
    if row is None:raise ValueError('missing quarantine accounting')
    return tuple(row)


def capture_fenced(path):
    try:
        (path/'b5-capture-fence.json').lstat()
        return True
    except FileNotFoundError:
        return False


class Queue:
    def __init__(self, cfg):
        self.cfg = cfg
        self.path = cfg.queue_dir/DB_NAME
        self.conn = connect(self.path, 'rw')
        try:
            # Verify identity before any persistent journal-mode change.
            row = verify(self.conn)
            setup(self.conn)
            self.highwater, self.raw_bytes = row['accepted'], row['raw_bytes']
            self.retired = self.highwater-self.conn.execute('SELECT count(*) FROM events').fetchone()[0]
            self.accepted = self.highwater-self.retired
            self.installation_id = row['installation_id']
            pages = cfg.max_disk_bytes // self.conn.execute('PRAGMA page_size').fetchone()[0]
            self.conn.execute(f'PRAGMA max_page_count={pages}')
        except BaseException:
            self.conn.close()
            raise

    def close(self):
        self.conn.close()

    def disk_bytes(self):
        return sum(p.stat().st_size for p in self.cfg.queue_dir.iterdir() if p.name in (DB_NAME, DB_NAME+'-wal', DB_NAME+'-shm', DB_NAME+'-journal'))

    def admission(self, size):
        if self.accepted >= self.cfg.max_events or self.raw_bytes + size > self.cfg.max_queue_bytes:
            raise Refused('QUEUE_CAPACITY')
        # Conservative per-transaction growth guard, not a filesystem quota.
        reserve = max(2*size + 1024*1024, 2*1024*1024)
        if self.disk_bytes() + reserve > self.cfg.max_disk_bytes:
            self.conn.execute('PRAGMA wal_checkpoint(TRUNCATE)')
        if self.disk_bytes() + reserve > self.cfg.max_disk_bytes:
            raise Refused('DISK_BUDGET')
        if shutil.disk_usage(self.cfg.queue_dir).free < self.cfg.min_free_bytes + reserve:
            raise Refused('DISK_WATERMARK')

    def capture_fenced(self):
        return capture_fenced(self.cfg.queue_dir)

    def append(self, raw, peer, transport, received_at=None):
        if self.capture_fenced():raise Refused('B5_CAPTURE_FENCED')
        if not raw or len(raw) > self.cfg.max_frame_bytes:
            raise Refused('FRAME_SIZE')
        try:
            text = raw.decode('utf-8', errors='strict')
        except UnicodeDecodeError:
            raise Refused('INVALID_UTF8') from None
        address = str(ipaddress.ip_address(peer[0]))
        try:
            self.admission(len(raw))
            self.conn.execute('BEGIN IMMEDIATE')
            event_id = str(uuid.uuid4())
            self.conn.execute('INSERT INTO events VALUES (?,?,?,?,?,?,?,?)',
                (self.highwater+1,event_id,address,peer[1],transport,received_at or utc_now(),text,len(raw)))
            self.conn.execute('UPDATE state SET accepted=accepted+1, raw_bytes=raw_bytes+? WHERE singleton=1',(len(raw),))
            self.conn.execute('COMMIT')
        except sqlite3.Error:
            if self.conn.in_transaction:
                self.conn.execute('ROLLBACK')
            # If COMMIT outcome is uncertain, stop instead of reusing sequence.
            raise
        self.highwater += 1
        self.accepted += 1
        self.raw_bytes += len(raw)
        return event_id

    def status(self):
        quarantined,quarantined_bytes=quarantine_totals(self.conn)
        first = self.conn.execute('SELECT received_at FROM events ORDER BY sequence LIMIT 1').fetchone()
        return {'installation_id':self.installation_id,'events':self.accepted,'raw_bytes':self.raw_bytes,
                'quarantined_events':quarantined,'quarantined_raw_bytes':quarantined_bytes,
                'central_acknowledged_events':self.retired-quarantined,
                'disk_bytes':self.disk_bytes(),'oldest_received_at':first[0] if first else None,
                'free_bytes':shutil.disk_usage(self.cfg.queue_dir).free,
                'last_ack_at':self.conn.execute('SELECT last_ack_at FROM transport_state WHERE id=1').fetchone()[0] if self.conn.execute('PRAGMA user_version').fetchone()[0]in BOUND_SCHEMAS else None}
