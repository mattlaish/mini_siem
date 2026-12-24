"""
mini-SIEM database abstraction
==============================
Lets the whole SIEM run on either SQLite (local, zero-setup, the
default) or PostgreSQL (external server, scales past SQLite's
single-writer ceiling) without any other module knowing the
difference.

Every other module writes SQL with '?' placeholders and dict-style row
access (row["col"]); this layer translates placeholders and normalizes
row access per backend, and centralizes the handful of genuine dialect
differences (auto-increment column type, INSERT ... RETURNING id).

Backend is chosen in db-config.json (see load_config), so the decision
is made before anything is installed — no code change to switch. Choose
it with the interactive configure-db.py, or edit db-config.json.

PostgreSQL needs the psycopg2 driver:  pip install psycopg2-binary
(imported lazily, so SQLite users don't need it installed).
"""

import json
import re
import os
import sqlite3
import threading
import time

from sql_helpers import sqlite_integrity_pragma, placeholders

# --------------------------------------------------------------------------
# Config
# --------------------------------------------------------------------------

DEFAULT_CONFIG = {
    "backend": "sqlite",
    "sqlite": {"path": "siem.db"},
    "postgres": {
        "host": "localhost",
        "port": 5432,
        "dbname": "minisiem",
        "user": "minisiem",
        "password": "",
        "connect_timeout": 5,
        "connect_retries": 5,
        "connect_retry_delay": 2,
    },
    "archive": {
        "enabled": False,
        "directory": "archive",
        "hot_days": 30,
        "mode": "copy",
        "batch_rows": 500,
        "max_batches_per_cycle": 20,
        "run_interval_seconds": 3600,
        "verify_on_create": True,
    },
    "maintenance": {
        "wal_checkpoint_mb": 256,
        "incremental_vacuum_pages": 2000,
        "quick_check_interval_seconds": 86400,
    },
}

# Runtime components must never need PostgreSQL DDL/owner privileges.  The
# owner/migration identity creates these objects; listener/dashboard identities
# only validate that the expected schema is already present.
RUNTIME_REQUIRED_TABLES = (
    "logs", "alerts", "forwarders", "source_profiles", "app_config",
    "api_pollers", "users", "iocs", "ioc_matches", "reports", "ioc_feeds",
    "audit_log", "log_fields", "api_keys", "schema_migrations", "ai_usage_audit",
    "runtime_stats", "archive_segments", "archive_occurrence_catalog", "log_source_last_seen",
    "security_events", "assets", "identities",
    "ingest_receipts", "event_work", "log_sites", "script_fragments", "entity_labels",
    "dashboard_reader_tokens", "dashboard_export_counters",
    "dashboard_export_records", "dashboard_export_snapshots",
    "dashboard_export_snapshot_records",
)



def config_from_path(sqlite_path: str) -> dict:
    """Build a sqlite config dict from a bare path (back-compat with the
    old --db flag)."""
    cfg = json.loads(json.dumps(DEFAULT_CONFIG))
    cfg["backend"] = "sqlite"
    cfg["sqlite"]["path"] = sqlite_path or "siem.db"
    return cfg


def load_config(config_path: str = None, sqlite_fallback: str = "siem.db",
                credentials_path: str = None) -> dict:
    """Resolve DB config and optionally overlay a component credential file.

    ``db-config.json`` remains the non-secret application/database settings
    file.  A PostgreSQL privilege-boundary deployment passes a separate
    credentials file for each process (listener/dashboard/maintenance).  Only
    the PostgreSQL ``user`` and ``password`` values are accepted from that
    overlay, so a compromised component cannot silently redirect itself to a
    different database through the credential file.
    """
    candidates = []
    explicit_config = bool(config_path)
    if config_path:
        candidates.append(config_path)
    here = os.path.dirname(os.path.abspath(__file__))
    candidates.append(os.path.join(here, "db-config.json"))

    merged = None
    for path in candidates:
        if path and os.path.exists(path):
            try:
                with open(path, encoding="utf-8") as f:
                    user_cfg = json.load(f)
            except Exception as exc:
                raise RuntimeError(f"Invalid database configuration {path}: {exc}") from exc
            merged = json.loads(json.dumps(DEFAULT_CONFIG))
            for k, v in user_cfg.items():
                if k in ("sqlite", "postgres", "archive", "maintenance") and isinstance(v, dict):
                    merged[k].update(v)
                else:
                    merged[k] = v
            backend = merged.get("backend")
            if backend not in ("sqlite", "postgres"):
                raise RuntimeError(
                    f"Database configuration {path} must explicitly select sqlite or postgres"
                )
            break

    if merged is None:
        if explicit_config:
            raise RuntimeError(f"Database configuration not found: {config_path}")
        merged = config_from_path(sqlite_fallback)

    if credentials_path:
        with open(credentials_path) as f:
            cred = json.load(f)
        pg = cred.get("postgres") if isinstance(cred, dict) else None
        if not isinstance(pg, dict):
            raise RuntimeError("DB credentials file must contain a 'postgres' object")
        unexpected = set(pg) - {"user", "password"}
        if unexpected:
            raise RuntimeError(
                "DB credentials file may contain only postgres.user/postgres.password; "
                f"unexpected: {', '.join(sorted(unexpected))}"
            )
        if not pg.get("user"):
            raise RuntimeError("DB credentials file is missing postgres.user")
        merged["postgres"]["user"] = pg["user"]
        merged["postgres"]["password"] = pg.get("password", "")
        merged["_credentials_identity"] = str(cred.get("identity") or "")
        merged["_credentials_path"] = os.path.abspath(credentials_path)

    boundary = merged.get("postgres_privilege_boundary") or {}
    if (merged.get("backend") == "postgres" and boundary.get("enabled")
            and not credentials_path and not merged["postgres"].get("password")):
        raise RuntimeError(
            "PostgreSQL privilege boundary is enabled but no component credential file "
            "was supplied. Use --db-credentials with the listener/dashboard credential file."
        )
    return merged


def describe(config: dict) -> str:
    if config.get("backend") == "postgres":
        p = config["postgres"]
        return f"postgres://{p['user']}@{p['host']}:{p['port']}/{p['dbname']}"
    return f"sqlite://{config['sqlite']['path']}"


# --------------------------------------------------------------------------
# Connection wrapper — one interface over sqlite3 and psycopg2
# --------------------------------------------------------------------------

class Connection:
    """Normalizes both drivers to: execute(sql, params) -> cursor with
    fetchone()/fetchall() returning dict-like rows; commit(); close();
    and insert_returning_id() for auto-increment inserts.

    All callers use '?' placeholders; for postgres they're translated to
    '%s'. Rows are dict-like on both backends (sqlite3.Row / psycopg2
    RealDictRow), so row["col"] and dict(row) work everywhere."""

    def __init__(self, raw, backend: str, release=None):
        self.raw = raw
        self.backend = backend
        self._release = release
        self._closed = False

    def _sql(self, sql: str) -> str:
        return sql.replace("?", "%s") if self.backend == "postgres" else sql

    def execute(self, sql: str, params=()):
        sql = self._sql(sql)
        if self.backend == "postgres":
            cur = self.raw.cursor()
            cur.execute(sql, params)
            return cur
        return self.raw.execute(sql, params)

    def execute_raw(self, sql: str):
        """Execute trusted SQL text without placeholder interpretation.

        Migration DDL may legitimately contain PostgreSQL literal percent signs
        (for example LIKE patterns, check expressions, or generated SQL).  The
        normal execute() path intentionally performs parameter handling and is
        not suitable for static migration statements.
        """
        if self.backend == "postgres":
            cur = self.raw.cursor()
            cur.execute(sql)
            return cur
        return self.raw.execute(sql)

    def executemany(self, sql: str, seq_of_params):
        sql = self._sql(sql)
        if self.backend == "postgres":
            cur = self.raw.cursor()
            cur.executemany(sql, seq_of_params)
            return cur
        return self.raw.executemany(sql, seq_of_params)

    def insert_returning_id(self, sql: str, params=()):
        """Run an INSERT and return the new row's integer id."""
        if self.backend == "postgres":
            cur = self.raw.cursor()
            returning_sql = self._sql(sql) + " RETURNING id"
            cur.execute(returning_sql, params)
            row = cur.fetchone()
            return row["id"] if isinstance(row, dict) else row[0]
        cur = self.raw.execute(sql, params)
        return cur.lastrowid

    def commit(self):
        self.raw.commit()

    def rollback(self):
        self.raw.rollback()

    def close(self):
        if self._closed:
            return
        self._closed = True
        if self._release is not None:
            self._release(self.raw)
        else:
            self.raw.close()


# --------------------------------------------------------------------------
# Schema (rendered per dialect)
# --------------------------------------------------------------------------

def _schema_statements(backend: str):
    pk = "BIGSERIAL PRIMARY KEY" if backend == "postgres" else "INTEGER PRIMARY KEY AUTOINCREMENT"
    id_ref = "BIGINT" if backend == "postgres" else "INTEGER"
    stmts = [
        f"""CREATE TABLE IF NOT EXISTS logs (
            id            {pk},
            received_at   TEXT NOT NULL,
            source_ip     TEXT,
            peer_ip       TEXT,
            format        TEXT,
            priority      INTEGER,
            facility      TEXT,
            severity      TEXT,
            device_timestamp TEXT,
            hostname      TEXT,
            destination   TEXT,
            app_name      TEXT,
            proc_id       TEXT,
            msg_id        TEXT,
            message       TEXT,
            raw           TEXT
        )""",
        "CREATE INDEX IF NOT EXISTS idx_logs_received_at ON logs(received_at)",
        "CREATE INDEX IF NOT EXISTS idx_logs_source_ip ON logs(source_ip)",
        "CREATE INDEX IF NOT EXISTS idx_logs_hostname ON logs(hostname)",
        "CREATE INDEX IF NOT EXISTS idx_logs_destination ON logs(destination)",
        "CREATE INDEX IF NOT EXISTS idx_logs_peer_ip ON logs(peer_ip)",
        f"""CREATE TABLE IF NOT EXISTS alerts (
            id            {pk},
            created_at    TEXT NOT NULL,
            rule_name     TEXT NOT NULL,
            severity      TEXT NOT NULL,
            source_ip     TEXT,
            description   TEXT,
            log_ids       TEXT,
            ai_status     TEXT DEFAULT 'pending',
            ai_analysis   TEXT,
            ai_triaged_at TEXT,
            ai_attempts   INTEGER DEFAULT 0,
            ticket_status TEXT DEFAULT '',
            ticket_ref    TEXT,
            ticket_attempts INTEGER DEFAULT 0,
            workflow_status TEXT DEFAULT 'new',
            workflow_assignee TEXT DEFAULT '',
            workflow_updated_at TEXT,
            workflow_updated_by TEXT,
            workflow_resolution_note TEXT DEFAULT '',
            workflow_outcome TEXT DEFAULT ''
        )""",
        "CREATE INDEX IF NOT EXISTS idx_alerts_created_at ON alerts(created_at)",
        "CREATE INDEX IF NOT EXISTS idx_alerts_workflow_status ON alerts(workflow_status)",
        f"""CREATE TABLE IF NOT EXISTS alert_workflow_events (
            id          {pk},
            alert_id    {id_ref} NOT NULL,
            at          TEXT NOT NULL,
            actor       TEXT,
            from_status TEXT,
            to_status   TEXT,
            assignee    TEXT,
            note        TEXT,
            outcome     TEXT DEFAULT ''
        )""",
        "CREATE INDEX IF NOT EXISTS idx_alert_workflow_events_alert ON alert_workflow_events(alert_id, id)",
        f"""CREATE TABLE IF NOT EXISTS forwarders (
            id              {pk},
            name            TEXT NOT NULL,
            host            TEXT NOT NULL,
            port            INTEGER NOT NULL,
            protocol        TEXT NOT NULL DEFAULT 'udp',
            enabled         INTEGER NOT NULL DEFAULT 1,
            filter_pattern  TEXT DEFAULT '',
            min_severity    TEXT DEFAULT '',
            forwarded_count INTEGER DEFAULT 0,
            last_forward_at TEXT,
            last_error      TEXT,
            origin_mode     TEXT DEFAULT 'off',
            tcp_framing     TEXT DEFAULT 'newline'
        )""",
        f"""CREATE TABLE IF NOT EXISTS source_profiles (
            id           {pk},
            name         TEXT NOT NULL,
            match_type   TEXT DEFAULT 'source_ip',
            match_value  TEXT DEFAULT '',
            map_host     TEXT DEFAULT '',
            map_message  TEXT DEFAULT '',
            map_app      TEXT DEFAULT '',
            map_msgid    TEXT DEFAULT '',
            map_severity TEXT DEFAULT '',
            map_timestamp TEXT DEFAULT '',
            ts_format    TEXT DEFAULT '',
            priority     INTEGER DEFAULT 100,
            enabled      INTEGER NOT NULL DEFAULT 1
        )""",
        """CREATE TABLE IF NOT EXISTS app_config (
            key   TEXT PRIMARY KEY,
            value TEXT
        )""",
        f"""CREATE TABLE IF NOT EXISTS api_pollers (
            id              {pk},
            name            TEXT NOT NULL,
            auth_scheme     TEXT DEFAULT 'oauth2_client_credentials',
            token_url       TEXT NOT NULL DEFAULT '',
            events_url      TEXT NOT NULL,
            whoami_url      TEXT DEFAULT '',
            tenant_header   TEXT DEFAULT '',
            client_id       TEXT DEFAULT '',
            client_secret   TEXT DEFAULT '',
            api_key_header  TEXT DEFAULT '',
            secret_mode     TEXT DEFAULT 'encrypted',
            scope           TEXT DEFAULT '',
            interval_seconds INTEGER DEFAULT 60,
            initial_lookback_seconds INTEGER DEFAULT 86400,
            enabled         INTEGER NOT NULL DEFAULT 0,
            cursor          TEXT,
            pulled_count    INTEGER DEFAULT 0,
            last_poll_at    TEXT,
            last_error      TEXT
        )""",
        """CREATE TABLE IF NOT EXISTS users (
            username             TEXT PRIMARY KEY,
            password_hash        TEXT,
            role                 TEXT DEFAULT 'admin',
            auth_source          TEXT DEFAULT 'local',
            must_change_password INTEGER DEFAULT 0,
            created_at           TEXT
        )""",
        f"""CREATE TABLE IF NOT EXISTS iocs (
            id          {pk},
            ioc_type    TEXT NOT NULL,
            value       TEXT NOT NULL,
            value_norm  TEXT NOT NULL,
            threat      TEXT,
            source      TEXT,
            severity    TEXT DEFAULT 'warning',
            enabled     INTEGER NOT NULL DEFAULT 1,
            created_at  TEXT
        )""",
        "CREATE INDEX IF NOT EXISTS idx_iocs_value_norm ON iocs(value_norm)",
        "CREATE INDEX IF NOT EXISTS idx_iocs_type ON iocs(ioc_type)",
        f"""CREATE TABLE IF NOT EXISTS ioc_matches (
            id          {pk},
            matched_at  TEXT NOT NULL,
            ioc_id      INTEGER,
            ioc_type    TEXT,
            ioc_value   TEXT,
            threat      TEXT,
            log_id      INTEGER,
            source_ip   TEXT,
            hostname    TEXT,
            message     TEXT
        )""",
        "CREATE INDEX IF NOT EXISTS idx_ioc_matches_at ON ioc_matches(matched_at)",
        f"""CREATE TABLE IF NOT EXISTS reports (
            id           {pk},
            created_at   TEXT NOT NULL,
            kind         TEXT DEFAULT 'playbooks',
            trigger      TEXT DEFAULT 'manual',
            window_days  INTEGER,
            summary      TEXT,
            findings     INTEGER DEFAULT 0,
            results_json TEXT
        )""",
        f"""CREATE TABLE IF NOT EXISTS ioc_feeds (
            id             {pk},
            name           TEXT NOT NULL,
            url            TEXT NOT NULL,
            severity       TEXT DEFAULT 'warning',
            threat         TEXT DEFAULT '',
            default_type   TEXT DEFAULT '',
            refresh_hours  INTEGER DEFAULT 0,
            enabled        INTEGER NOT NULL DEFAULT 1,
            last_fetch_at  TEXT,
            last_status    TEXT,
            last_added     INTEGER DEFAULT 0,
            auth_scheme    TEXT DEFAULT 'none',
            header_name    TEXT DEFAULT '',
            header_prefix  TEXT DEFAULT '',
            query_param    TEXT DEFAULT '',
            basic_user     TEXT DEFAULT '',
            key_encrypted  TEXT DEFAULT ''
        )""",
        f"""CREATE TABLE IF NOT EXISTS audit_log (
            id         {pk},
            at         TEXT NOT NULL,
            username   TEXT,
            source_ip  TEXT,
            action     TEXT NOT NULL,
            target     TEXT,
            detail     TEXT
        )""",
        "CREATE INDEX IF NOT EXISTS idx_audit_at ON audit_log(at)",
        "CREATE INDEX IF NOT EXISTS idx_audit_user ON audit_log(username)",
        "CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_log(action)",
        # Per-alert history (SAAC merges, ticket delivery) in the alert workspace.
        "CREATE INDEX IF NOT EXISTS idx_audit_target ON audit_log(target, at)",
        # Analyst labels for IPs, hosts and accounts (13.4). Display-only
        # context: never changes severity or rules. value_key is the canonical
        # IP or the case-folded host/account name.
        """CREATE TABLE IF NOT EXISTS entity_labels (
            kind        TEXT NOT NULL,
            value_key   TEXT NOT NULL,
            value       TEXT NOT NULL,
            label       TEXT NOT NULL,
            criticality TEXT NOT NULL DEFAULT 'medium',
            owner       TEXT NOT NULL DEFAULT '',
            note        TEXT NOT NULL DEFAULT '',
            updated_by  TEXT NOT NULL,
            updated_at  TEXT NOT NULL,
            PRIMARY KEY (kind, value_key)
        )""",
        """CREATE TABLE IF NOT EXISTS ai_usage_audit (
            at                TEXT NOT NULL,
            provider          TEXT NOT NULL,
            api_style         TEXT NOT NULL,
            model             TEXT NOT NULL,
            endpoint_host     TEXT,
            request_id        TEXT,
            client_request_id TEXT,
            status            TEXT NOT NULL,
            http_status       INTEGER DEFAULT 0,
            input_tokens      INTEGER DEFAULT 0,
            output_tokens     INTEGER DEFAULT 0,
            total_tokens      INTEGER DEFAULT 0,
            cached_tokens     INTEGER DEFAULT 0,
            reasoning_tokens  INTEGER DEFAULT 0,
            retry_count       INTEGER DEFAULT 0,
            latency_ms        INTEGER DEFAULT 0,
            error_code        TEXT
        )""",
        "CREATE INDEX IF NOT EXISTS idx_ai_usage_at ON ai_usage_audit(at)",
        "CREATE INDEX IF NOT EXISTS idx_ai_usage_model ON ai_usage_audit(model)",
        "CREATE INDEX IF NOT EXISTS idx_ai_usage_status ON ai_usage_audit(status)",
        ("""CREATE TABLE IF NOT EXISTS log_fields (
            id BIGSERIAL NOT NULL,
            log_id BIGINT NOT NULL,
            field TEXT NOT NULL,
            value TEXT,
            value_norm TEXT,
            event_time TIMESTAMPTZ NOT NULL DEFAULT '-infinity',
            PRIMARY KEY (event_time, id)
        ) PARTITION BY RANGE (event_time)""" if backend == "postgres" else f"""CREATE TABLE IF NOT EXISTS log_fields (
            id      {pk},
            log_id  INTEGER NOT NULL,
            field   TEXT NOT NULL,
            value   TEXT,
            value_norm TEXT
        )"""),
        "CREATE INDEX IF NOT EXISTS idx_lf_log_id ON log_fields(log_id)",
        # API ingest keys: products that can only POST logs authenticate with
        # one of these. Only the hash is stored; the plaintext key is shown
        # once at creation and never again.
        f"""CREATE TABLE IF NOT EXISTS api_keys (
            id          {pk},
            name        TEXT NOT NULL,
            key_hash    TEXT NOT NULL,
            key_prefix  TEXT,
            enabled     INTEGER DEFAULT 1,
            created_at  TEXT NOT NULL,
            last_used   TEXT,
            use_count   INTEGER DEFAULT 0
        )""",
        "CREATE INDEX IF NOT EXISTS idx_apikeys_hash ON api_keys(key_hash)",
        """CREATE TABLE IF NOT EXISTS runtime_stats (
            key        TEXT PRIMARY KEY,
            value_num  REAL,
            value_text TEXT,
            updated_at TEXT NOT NULL
        )""",
        """CREATE TABLE IF NOT EXISTS archive_segments (
            segment_id             TEXT PRIMARY KEY,
            path                   TEXT NOT NULL,
            manifest_path          TEXT,
            state                  TEXT NOT NULL,
            mode                   TEXT NOT NULL,
            created_at             TEXT NOT NULL,
            start_at               TEXT,
            end_at                 TEXT,
            min_log_id             INTEGER,
            max_log_id             INTEGER,
            event_count            INTEGER NOT NULL DEFAULT 0,
            unique_payloads        INTEGER NOT NULL DEFAULT 0,
            duplicate_occurrences  INTEGER NOT NULL DEFAULT 0,
            sha256                 TEXT NOT NULL,
            bytes                  INTEGER NOT NULL DEFAULT 0
        )""",
        "CREATE INDEX IF NOT EXISTS idx_archive_segments_end_at ON archive_segments(end_at)",
        """CREATE TABLE IF NOT EXISTS archive_occurrence_catalog (
            log_id      INTEGER PRIMARY KEY,
            segment_id  TEXT NOT NULL,
            archived_at TEXT NOT NULL
        )""",
        "CREATE INDEX IF NOT EXISTS idx_archive_occ_segment ON archive_occurrence_catalog(segment_id)",
        """CREATE TABLE IF NOT EXISTS dashboard_reader_tokens (
            id              TEXT PRIMARY KEY,
            principal_id    TEXT NOT NULL,
            tenant_id       TEXT NOT NULL,
            source_instance_id TEXT NOT NULL,
            token_digest    TEXT NOT NULL UNIQUE,
            token_prefix    TEXT NOT NULL,
            scopes_json     TEXT NOT NULL,
            created_at      TEXT NOT NULL,
            expires_at      TEXT NOT NULL,
            revoked_at      TEXT,
            rotation_group  TEXT NOT NULL,
            last_used_at    TEXT
        )""",
        "CREATE INDEX IF NOT EXISTS idx_dashboard_tokens_principal ON dashboard_reader_tokens(principal_id, tenant_id)",
        """CREATE TABLE IF NOT EXISTS dashboard_export_counters (
            tenant_id       TEXT NOT NULL,
            lane            TEXT NOT NULL,
            next_sequence   INTEGER NOT NULL,
            PRIMARY KEY (tenant_id, lane)
        )""",
        """CREATE TABLE IF NOT EXISTS dashboard_export_records (
            tenant_id       TEXT NOT NULL,
            lane            TEXT NOT NULL,
            external_id     TEXT NOT NULL,
            revision        INTEGER NOT NULL,
            stream_sequence INTEGER NOT NULL,
            fingerprint     TEXT NOT NULL,
            record_json     TEXT NOT NULL,
            updated_at      TEXT NOT NULL,
            PRIMARY KEY (tenant_id, lane, external_id)
        )""",
        "CREATE INDEX IF NOT EXISTS idx_dashboard_export_stream ON dashboard_export_records(tenant_id, lane, stream_sequence)",
        """CREATE TABLE IF NOT EXISTS dashboard_export_snapshots (
            snapshot_id     TEXT PRIMARY KEY,
            tenant_id       TEXT NOT NULL,
            principal_id    TEXT NOT NULL,
            source_instance_id TEXT NOT NULL,
            lane            TEXT NOT NULL,
            watermark       INTEGER NOT NULL,
            created_at      TEXT NOT NULL,
            expires_at      TEXT NOT NULL,
            record_count    INTEGER NOT NULL
        )""",
        "CREATE INDEX IF NOT EXISTS idx_dashboard_snapshots_expiry ON dashboard_export_snapshots(expires_at)",
        """CREATE TABLE IF NOT EXISTS dashboard_export_snapshot_records (
            snapshot_id     TEXT NOT NULL,
            position        INTEGER NOT NULL,
            record_json     TEXT NOT NULL,
            PRIMARY KEY (snapshot_id, position)
        )""",
        "CREATE INDEX IF NOT EXISTS idx_dashboard_snapshot_page ON dashboard_export_snapshot_records(snapshot_id, position)",
        # Background-job leases (leases.py): one holder per job across
        # processes/hosts. Times are Unix epoch seconds. Runtime identities
        # receive ordinary CRUD through the schema-wide runtime grant.
        """CREATE TABLE IF NOT EXISTS worker_leases (
            name        TEXT PRIMARY KEY,
            owner       TEXT NOT NULL,
            expires_at  DOUBLE PRECISION NOT NULL,
            acquired_at DOUBLE PRECISION NOT NULL,
            renewed_at  DOUBLE PRECISION NOT NULL
        )""",
    ]
    from event_work import schema_statements as event_work_schema
    stmts.extend(event_work_schema())
    if backend == "postgres":
        from event_work import postgres_schema_statements as event_work_pg
        stmts.extend(event_work_pg())
        from storage_stats import postgres_schema_statements as stats_schema
        stmts.extend(stats_schema())
        stmts.extend([
            """DO $ddl$ BEGIN
                IF EXISTS (SELECT 1 FROM pg_class WHERE oid='public.log_fields'::regclass AND relkind='p') THEN
                    CREATE TABLE IF NOT EXISTS public.log_fields_default PARTITION OF public.log_fields DEFAULT;
                END IF;
            END $ddl$""",
        ])
        # PostgreSQL Event Storage v2 is an owner-created typed query projection.
        # The historical logs/log_fields tables remain the raw evidence plane.
        from event_storage_v2 import postgres_schema_statements
        stmts.extend(postgres_schema_statements())
    return stmts


def _sqlite_fts5_schema_statements():
    """SQLite FTS5 objects, kept separate because FTS5 is optional.

    The base SQLite schema must remain usable on runtimes that do not provide
    the FTS5 virtual-table module.  Callers must gate this group with the
    runtime capability probe so the table and all dependent triggers are
    created (or skipped) together.
    """
    return [
        "CREATE VIRTUAL TABLE IF NOT EXISTS logs_fts USING fts5("
        "message, content='logs', content_rowid='id', tokenize='unicode61')",
        "CREATE TRIGGER IF NOT EXISTS logs_ai AFTER INSERT ON logs BEGIN "
        "INSERT INTO logs_fts(rowid, message) VALUES (new.id, new.message); END",
        "CREATE TRIGGER IF NOT EXISTS logs_ad AFTER DELETE ON logs BEGIN "
        "INSERT INTO logs_fts(logs_fts, rowid, message) "
        "VALUES('delete', old.id, old.message); END",
        "CREATE TRIGGER IF NOT EXISTS logs_au AFTER UPDATE ON logs BEGIN "
        "INSERT INTO logs_fts(logs_fts, rowid, message) "
        "VALUES('delete', old.id, old.message); "
        "INSERT INTO logs_fts(rowid, message) VALUES (new.id, new.message); END",
    ]


def _disable_sqlite_fts5_triggers(conn):
    """Detach FTS-maintenance triggers when FTS5 is unavailable.

    This matters for a database created previously by an FTS5-capable SQLite
    binary and later opened by one without FTS5: leaving the triggers in place
    would make ordinary log INSERT/UPDATE/DELETE operations depend on a virtual
    table module that the current runtime cannot load.  The virtual table is
    left intact so a later FTS5-capable runtime can recreate the triggers and
    rebuild the index without discarding prior metadata.
    """
    for sql in (
        "DROP TRIGGER IF EXISTS logs_ai",
        "DROP TRIGGER IF EXISTS logs_ad",
        "DROP TRIGGER IF EXISTS logs_au",
    ):
        conn.execute(sql)


# --------------------------------------------------------------------------
# Connection factories
# --------------------------------------------------------------------------

_INT_PRAGMAS = frozenset({"busy_timeout", "cache_size", "mmap_size", "wal_autocheckpoint"})


def _set_int_pragma(raw, name, value):
    """Set an allow-listed SQLite PRAGMA to an integer value."""
    if name not in _INT_PRAGMAS or type(value) is not int:
        raise ValueError("unsupported SQLite PRAGMA setting")
    statement = "PRAGMA %s=%d" % (name, value)
    raw.execute(statement)


def _connect_sqlite(config: dict, *, initialize_empty=False) -> Connection:
    sq = config.get("sqlite", {}) or {}
    raw = sqlite3.connect(sq.get("path", "siem.db"), check_same_thread=False)
    raw.row_factory = sqlite3.Row
    if initialize_empty:
        try:
            # Once WAL creates pages, SQLite treats auto-vacuum as an existing
            # on-disk choice. Preserve that choice on every populated database.
            if raw.execute("PRAGMA page_count").fetchone()[0] == 0:
                raw.execute("PRAGMA auto_vacuum=INCREMENTAL")
        except BaseException:
            raw.close()
            raise
    # WAL journal: readers don't block the writer and commits are far
    # cheaper (no full-file fsync per transaction). synchronous=NORMAL
    # is the standard safe pairing with WAL — durable against app
    # crashes; only an OS/power failure can lose the last moments,
    # which is an acceptable trade for a log store (fields are also
    # rebuildable via re-index).
    try:
        raw.execute("PRAGMA journal_mode=WAL")
        raw.execute("PRAGMA synchronous=NORMAL")
        raw.execute("PRAGMA cell_size_check=ON")   # catch some corruption at write time
        # Optional, bounded runtime tuning through an allow-listed integer helper
        # (PRAGMA values cannot be bound parameters).
        _set_int_pragma(raw, "busy_timeout", max(0, int(sq.get("busy_timeout_ms", 5000))))
        if sq.get("cache_size_kib") is not None:
            # negative cache_size is interpreted by SQLite as KiB, not pages.
            _set_int_pragma(raw, "cache_size", -max(0, int(sq["cache_size_kib"])))
        if sq.get("temp_store_memory"):
            raw.execute("PRAGMA temp_store=MEMORY")
        if sq.get("mmap_size_mb") is not None:
            _set_int_pragma(raw, "mmap_size", max(0, int(sq["mmap_size_mb"])) * 1024 * 1024)
        if sq.get("wal_autocheckpoint_pages") is not None:
            _set_int_pragma(raw, "wal_autocheckpoint", max(0, int(sq["wal_autocheckpoint_pages"])))
    except sqlite3.Error:
        pass  # e.g. read-only media; fall back to defaults
    return Connection(raw, "sqlite")


_PG_POOLS = {}
_PG_POOLS_LOCK = threading.Lock()


def is_statement_timeout(exc):
    return getattr(exc, "pgcode", None) == "57014"


def apply_local_statement_timeout(conn, config, ceiling_ms):
    """Limit queries within the current PostgreSQL transaction."""
    configured_ms = int(config["postgres"].get("dashboard_statement_timeout_ms", 30000))
    conn.execute("SELECT set_config(?, ?, true)", (
        "statement_timeout", str(min(ceiling_ms, configured_ms)),
    ))


def read_dashboard_sample(conn, config, load):
    """Bound a read sample without borrowing a second pooled connection."""
    conn.execute("SAVEPOINT dashboard_sample")
    try:
        apply_local_statement_timeout(conn, config, 3000)
        return load(conn)
    finally:
        # Discard the temporary timeout and recover the request transaction if
        # a cancelled query left the savepoint in an error state.
        conn.execute("ROLLBACK TO SAVEPOINT dashboard_sample")
        conn.execute("RELEASE SAVEPOINT dashboard_sample")


def connect_dashboard(config):
    """Use a separate PostgreSQL pool for interactive queries, not owner work."""
    if config.get("backend") != "postgres":
        return connect(config)
    options = config["postgres"]
    try:
        timeout = int(options.get("dashboard_statement_timeout_ms", 30000))
    except (ValueError, TypeError):
        raise ValueError("dashboard_statement_timeout_ms must be an integer") from None
    if not 1000 <= timeout <= 60000:
        raise ValueError("dashboard_statement_timeout_ms must be between 1000 and 60000")
    return _connect_postgres(config, statement_timeout_ms=timeout)


def _postgres_pool(config: dict, statement_timeout_ms=None):
    try:
        import psycopg2.extras
        from psycopg2.pool import ThreadedConnectionPool
    except ImportError as exc:
        raise RuntimeError(
            "PostgreSQL backend selected but psycopg2 is not installed. "
            "Run: pip install psycopg2-binary"
        ) from exc

    p = config["postgres"]
    minconn = max(1, int(p.get("pool_min", 1)))
    maxconn = max(minconn, int(p.get("pool_max", 10)))
    key = (p.get("host"), int(p.get("port", 5432)), p.get("dbname"),
           p.get("user"), p.get("password"), minconn, maxconn, statement_timeout_ms)

    retries = int(p.get("connect_retries", 5))
    delay = float(p.get("connect_retry_delay", 2))
    last_error = None

    with _PG_POOLS_LOCK:
        pool = _PG_POOLS.get(key)
        if pool is not None:
            return pool

        for attempt in range(1, retries + 1):
            try:
                # Preserve startup options such as the measurement tool's
                # read-only flag when setting the interactive timeout.
                import os
                options = (os.environ.get("PGOPTIONS", "") +
                           f" -c statement_timeout={statement_timeout_ms}").strip() if statement_timeout_ms else None
                pool = ThreadedConnectionPool(
                    minconn, maxconn, host=p["host"], port=p["port"],
                    dbname=p["dbname"], user=p["user"], password=p["password"],
                    connect_timeout=int(p.get("connect_timeout", 5)),
                    cursor_factory=psycopg2.extras.RealDictCursor,
                    **({"options": options} if options is not None else {}),
                )
                _PG_POOLS[key] = pool
                return pool
            except Exception as exc:
                last_error = exc
                if attempt >= retries:
                    break
                time.sleep(delay)

    raise last_error


def _connect_postgres(config: dict, statement_timeout_ms=None) -> Connection:
    pool = (_postgres_pool(config) if statement_timeout_ms is None
            else _postgres_pool(config, statement_timeout_ms))
    raw = pool.getconn()

    def release(connection):
        broken = bool(getattr(connection, "closed", False))
        if not broken:
            try:
                connection.rollback()  # never leak transaction state to the next borrower
            except Exception:
                broken = True
        pool.putconn(connection, close=broken)

    return Connection(raw, "postgres", release=release)


def connect(config: dict) -> Connection:
    if config.get("backend") == "postgres":
        return _connect_postgres(config)
    return _connect_sqlite(config)


def _migrations():
    """Ordered schema migrations.

    PostgreSQL and SQLite both run migrations through the same layer.
    Migration state is stored in schema_migrations so startup does not
    repeatedly execute ALTER TABLE statements forever.
    """
    return [
        "ALTER TABLE alerts ADD COLUMN ai_status TEXT DEFAULT 'pending'",
        "ALTER TABLE alerts ADD COLUMN ai_analysis TEXT",
        "ALTER TABLE alerts ADD COLUMN ai_triaged_at TEXT",
        "ALTER TABLE alerts ADD COLUMN ai_attempts INTEGER DEFAULT 0",
        "ALTER TABLE alerts ADD COLUMN ticket_status TEXT DEFAULT ''",
        "ALTER TABLE alerts ADD COLUMN ticket_ref TEXT",
        "ALTER TABLE alerts ADD COLUMN ticket_attempts INTEGER DEFAULT 0",
        # Per-destination origin preservation for the syslog relay:
        # 'off' (byte-faithful passthrough), 'hostname', 'sd', or 'both'.
        "ALTER TABLE forwarders ADD COLUMN origin_mode TEXT DEFAULT 'off'",
        # TCP framing: 'newline' (LF-delimited, non-transparent) or 'octet'
        # (RFC 6587 octet-counting, length-prefixed). Ignored for UDP.
        "ALTER TABLE forwarders ADD COLUMN tcp_framing TEXT DEFAULT 'newline'",
        # Sophos-style multi-tenancy discovery endpoint for API pollers.
        "ALTER TABLE api_pollers ADD COLUMN whoami_url TEXT DEFAULT ''",
        # Destination field: dst/target from firewall-style logs, kept separate
        # from hostname (the host that generated the log).
        "ALTER TABLE logs ADD COLUMN destination TEXT",
        # peer_ip: the true network sender (log source), preserved separately
        # from source_ip which may be overwritten by an explicit src= actor.
        "ALTER TABLE logs ADD COLUMN peer_ip TEXT",
        "ALTER TABLE api_pollers ADD COLUMN auth_scheme TEXT DEFAULT 'oauth2_client_credentials'",
        "ALTER TABLE api_pollers ADD COLUMN tenant_header TEXT DEFAULT ''",
        "ALTER TABLE api_pollers ADD COLUMN api_key_header TEXT DEFAULT ''",
        # IOC feed authentication — covers the common threat-intel feed auth
        # patterns (static header key, raw Authorization key, query-param
        # key, HTTP basic auth). 'none' preserves today's unauthenticated
        # behavior for existing feeds.
        "ALTER TABLE ioc_feeds ADD COLUMN auth_scheme TEXT DEFAULT 'none'",
        "ALTER TABLE ioc_feeds ADD COLUMN header_name TEXT DEFAULT ''",
        "ALTER TABLE ioc_feeds ADD COLUMN header_prefix TEXT DEFAULT ''",
        "ALTER TABLE ioc_feeds ADD COLUMN query_param TEXT DEFAULT ''",
        "ALTER TABLE ioc_feeds ADD COLUMN basic_user TEXT DEFAULT ''",
        "ALTER TABLE ioc_feeds ADD COLUMN key_encrypted TEXT DEFAULT ''",
        "CREATE TABLE IF NOT EXISTS runtime_stats (key TEXT PRIMARY KEY, value_num REAL, value_text TEXT, updated_at TEXT NOT NULL)",
        "CREATE TABLE IF NOT EXISTS archive_segments (segment_id TEXT PRIMARY KEY, path TEXT NOT NULL, manifest_path TEXT, state TEXT NOT NULL, mode TEXT NOT NULL, created_at TEXT NOT NULL, start_at TEXT, end_at TEXT, min_log_id INTEGER, max_log_id INTEGER, event_count INTEGER NOT NULL DEFAULT 0, unique_payloads INTEGER NOT NULL DEFAULT 0, duplicate_occurrences INTEGER NOT NULL DEFAULT 0, sha256 TEXT NOT NULL, bytes INTEGER NOT NULL DEFAULT 0)",
        "CREATE TABLE IF NOT EXISTS archive_occurrence_catalog (log_id INTEGER PRIMARY KEY, segment_id TEXT NOT NULL, archived_at TEXT NOT NULL)",
        "CREATE INDEX IF NOT EXISTS idx_archive_segments_end_at ON archive_segments(end_at)",
        "CREATE INDEX IF NOT EXISTS idx_archive_occ_segment ON archive_occurrence_catalog(segment_id)",
        "CREATE TABLE IF NOT EXISTS ai_usage_audit (at TEXT NOT NULL, provider TEXT NOT NULL, api_style TEXT NOT NULL, model TEXT NOT NULL, endpoint_host TEXT, request_id TEXT, client_request_id TEXT, status TEXT NOT NULL, http_status INTEGER DEFAULT 0, input_tokens INTEGER DEFAULT 0, output_tokens INTEGER DEFAULT 0, total_tokens INTEGER DEFAULT 0, cached_tokens INTEGER DEFAULT 0, reasoning_tokens INTEGER DEFAULT 0, retry_count INTEGER DEFAULT 0, latency_ms INTEGER DEFAULT 0, error_code TEXT)",
        "CREATE INDEX IF NOT EXISTS idx_ai_usage_at ON ai_usage_audit(at)",
        "CREATE INDEX IF NOT EXISTS idx_ai_usage_model ON ai_usage_audit(model)",
        "CREATE INDEX IF NOT EXISTS idx_ai_usage_status ON ai_usage_audit(status)",
        # Migration ledger markers 31-33. The owner-only initialize path uses
        # idempotent dialect-aware helpers for legacy log_fields and Event
        # Storage v2 before these markers are recorded.
        "SELECT 1",
        "SELECT 1",
        "SELECT 1",
        # Alert lifecycle / analyst workflow.  The actual dialect-aware schema
        # repair is performed by ensure_alert_workflow_schema(); these stable
        # ledger markers keep migration numbering compatible across SQLite and
        # PostgreSQL without embedding SQLite-only auto-increment DDL here.
        "SELECT 1",
        "SELECT 1",
        "SELECT 1",
        "SELECT 1",
        "SELECT 1",
        "SELECT 1",
        "SELECT 1",
        "SELECT 1",
        # Owner initialization installs the PostgreSQL search projection/layout
        # above; this marker prevents older schemas from starting new runtimes.
        "SELECT 1",
        # PostgreSQL owner setup also creates the source summary and trigger.
        "SELECT 1",
        # PostgreSQL owner setup installs the compact event and field indexes.
        "SELECT 1",
        # Owner setup installs durable ingest receipts and post-ingest work.
        "SELECT 1",
    ]



def ensure_alert_workflow_schema(conn: Connection):
    """Owner/setup-only, dialect-aware Alert Lifecycle schema repair.

    Existing databases predate the workflow columns/table.  This helper is
    intentionally called only from ``initialize`` (owner/setup path); runtime
    services remain DDL-free on PostgreSQL.
    """
    columns = (
        ("workflow_status", "TEXT DEFAULT 'new'"),
        ("workflow_assignee", "TEXT DEFAULT ''"),
        ("workflow_updated_at", "TEXT"),
        ("workflow_updated_by", "TEXT"),
        ("workflow_resolution_note", "TEXT DEFAULT ''"),
        ("workflow_outcome", "TEXT DEFAULT ''"),
    )
    if conn.backend == "postgres":
        for name, ddl in columns:
            if not postgres_schema_has_column(conn.raw, "alerts", name):
                _execute_schema_sql(conn, f"ALTER TABLE alerts ADD COLUMN {name} {ddl}")
        pk = "BIGSERIAL PRIMARY KEY"
        alert_id_type = "BIGINT"
    else:
        existing = {row[1] for row in conn.execute("PRAGMA table_info(alerts)").fetchall()}
        for name, ddl in columns:
            if name not in existing:
                _execute_schema_sql(conn, f"ALTER TABLE alerts ADD COLUMN {name} {ddl}")
        pk = "INTEGER PRIMARY KEY AUTOINCREMENT"
        alert_id_type = "INTEGER"

    _execute_schema_sql(conn, "CREATE INDEX IF NOT EXISTS idx_alerts_workflow_status ON alerts(workflow_status)")
    _execute_schema_sql(
        conn,
        f"""CREATE TABLE IF NOT EXISTS alert_workflow_events (
            id          {pk},
            alert_id    {alert_id_type} NOT NULL,
            at          TEXT NOT NULL,
            actor       TEXT,
            from_status TEXT,
            to_status   TEXT,
            assignee    TEXT,
            note        TEXT,
            outcome     TEXT DEFAULT ''
        )""",
    )
    _execute_schema_sql(conn, "CREATE INDEX IF NOT EXISTS idx_alert_workflow_events_alert ON alert_workflow_events(alert_id, id)")
    # The table predates the outcome column on existing installs.
    if conn.backend == "postgres":
        if not postgres_schema_has_column(conn.raw, "alert_workflow_events", "outcome"):
            _execute_schema_sql(conn, "ALTER TABLE alert_workflow_events ADD COLUMN outcome TEXT DEFAULT ''")
    elif "outcome" not in {row[1] for row in conn.execute("PRAGMA table_info(alert_workflow_events)").fetchall()}:
        _execute_schema_sql(conn, "ALTER TABLE alert_workflow_events ADD COLUMN outcome TEXT DEFAULT ''")
    conn.commit()


def ensure_ioc_match_evidence_schema(conn: Connection):
    """Owner/setup-only: keep IOC match evidence with the match row.

    Earlier releases wrote one app_config row per IOC hit (key
    ``ioc_match_evidence_v1:<log>:<ioc>``) and rewrote it with the evidence,
    which grew the settings table by every hit forever. The evidence now lives
    in ``ioc_matches.evidence``; a partial unique index on (log_id, ioc_id)
    takes over duplicate protection and (ioc_id, id) serves the Explorer.
    Existing evidence rows are moved here once and removed from app_config.
    """
    if conn.backend == "postgres":
        if not postgres_schema_has_column(conn.raw, "ioc_matches", "evidence"):
            _execute_schema_sql(conn, "ALTER TABLE ioc_matches ADD COLUMN evidence TEXT")
        same_match = "(c.value::jsonb->>'match_id') = m.id::text"
    else:
        existing = {row[1] for row in conn.execute("PRAGMA table_info(ioc_matches)").fetchall()}
        if "evidence" not in existing:
            _execute_schema_sql(conn, "ALTER TABLE ioc_matches ADD COLUMN evidence TEXT")
        same_match = "CAST(json_extract(c.value, '$.match_id') AS TEXT) = CAST(m.id AS TEXT)"
    legacy = ("c.key = 'ioc_match_evidence_v1:' || CAST(m.log_id AS TEXT) || ':' || CAST(m.ioc_id AS TEXT)")
    _execute_schema_sql(conn, f"""UPDATE ioc_matches SET evidence = (
            SELECT c.value FROM app_config c WHERE {legacy.replace('m.', 'ioc_matches.')}
              AND {same_match.replace('m.', 'ioc_matches.')})
        WHERE evidence IS NULL AND EXISTS (
            SELECT 1 FROM app_config c WHERE {legacy.replace('m.', 'ioc_matches.')}
              AND {same_match.replace('m.', 'ioc_matches.')})""")
    _execute_schema_sql(conn, f"""DELETE FROM app_config WHERE key IN (
            SELECT c.key FROM app_config c JOIN ioc_matches m ON {legacy}
             WHERE m.evidence IS NOT NULL)""")
    _execute_schema_sql(conn, "CREATE UNIQUE INDEX IF NOT EXISTS idx_ioc_matches_event "
                              "ON ioc_matches(log_id, ioc_id) WHERE evidence IS NOT NULL")
    _execute_schema_sql(conn, "CREATE INDEX IF NOT EXISTS idx_ioc_matches_ioc ON ioc_matches(ioc_id, id)")
    conn.commit()


def ensure_log_fields_normalized_schema(conn: Connection):
    """Owner/setup-only repair for legacy log_fields normalization columns.

    This runs from ``initialize`` only; PostgreSQL runtime services never call
    it because ``ensure_runtime_ready`` is DDL-free.
    """
    if conn.backend == "postgres":
        if not postgres_schema_has_column(conn.raw, "log_fields", "value_norm"):
            _execute_schema_sql(conn, "ALTER TABLE log_fields ADD COLUMN value_norm TEXT")
    else:
        cols = {row[1] for row in conn.execute("PRAGMA table_info(log_fields)").fetchall()}
        if "value_norm" not in cols:
            _execute_schema_sql(conn, "ALTER TABLE log_fields ADD COLUMN value_norm TEXT")
    if conn.backend == "postgres":
        for stmt in postgres_field_index_statements():
            _execute_schema_sql(conn, stmt)
    else:
        # value_norm is stored case-folded and the field-filter queries compare
        # with `COLLATE NOCASE`; the index must be NOCASE too or SQLite cannot
        # use it (a plain BINARY index is skipped for a NOCASE comparison).
        existing = conn.execute(
            "SELECT sql FROM sqlite_master WHERE type='index' AND name='idx_lf_field_value_norm'"
        ).fetchone()
        idx_sql = ((existing["sql"] if existing else "") or "").upper()
        if "NOCASE" not in idx_sql:
            _execute_schema_sql(conn, "DROP INDEX IF EXISTS idx_lf_field_value_norm")
            _execute_schema_sql(conn, "CREATE INDEX idx_lf_field_value_norm ON log_fields(field, value_norm COLLATE NOCASE)")
    conn.commit()


def postgres_field_index_statements():
    return [
        "ALTER TABLE log_fields ADD COLUMN IF NOT EXISTS event_time TIMESTAMPTZ NOT NULL DEFAULT '-infinity'",
        "CREATE INDEX IF NOT EXISTS idx_lf_exact_digest ON log_fields(field, md5(value_norm))",
        "CREATE INDEX IF NOT EXISTS idx_lf_prefix_v2 ON log_fields(field, left(value_norm,300) text_pattern_ops)",
        "CREATE EXTENSION IF NOT EXISTS pg_trgm",
        """CREATE INDEX IF NOT EXISTS idx_lf_dns_url_trgm
           ON log_fields USING GIN(value_norm gin_trgm_ops)
           WHERE field IN ('query','url')""",
        "DROP INDEX IF EXISTS idx_lf_field_value_norm",
        "DROP INDEX IF EXISTS idx_lf_prefix",
    ]


def _ensure_performance_indexes(conn):
    """Idempotent index tuning applied on every initialize().

    Kept in one place so the backend differences are explicit: SQLite needs
    case-insensitive (COLLATE NOCASE) identity indexes to match its
    ``COLLATE NOCASE`` filters, while PostgreSQL search uses lower()/native
    types on security_events and needs no equivalent here. Partial indexes keep
    the alert-poller scans proportional to pending work rather than history.
    """
    shared = [
        # Poller queues: only ever scan pending rows, so a partial index stays
        # tiny regardless of how much alert history accumulates.
        "CREATE INDEX IF NOT EXISTS idx_alerts_ai_pending ON alerts(id) "
        "WHERE ai_status IS NULL OR ai_status = 'pending'",
        "CREATE INDEX IF NOT EXISTS idx_alerts_ticket_pending ON alerts(id) "
        "WHERE ticket_status IS NULL OR ticket_status = ''",
        # Alert de-duplication / AI-twin lookups filter by rule_name.
        "CREATE INDEX IF NOT EXISTS idx_alerts_rule_id ON alerts(rule_name, id)",
    ]
    if conn.backend == "postgres":
        stmts = shared + [
            # The new GIN targets normalized search_fields, not raw fields.
            # BRIN(event_time) duplicates the partition's time-led primary key.
            "DROP INDEX IF EXISTS idx_se_fields_gin",
            "DROP INDEX IF EXISTS idx_se_event_time_brin",
        ]
    else:
        stmts = [
            # Composite (identity COLLATE NOCASE, received_at): lets the
            # case-insensitive host/source/destination filters seek by identity
            # and read the time column from the same index.
            "CREATE INDEX IF NOT EXISTS idx_logs_host_time_ci ON logs(hostname COLLATE NOCASE, received_at)",
            "CREATE INDEX IF NOT EXISTS idx_logs_src_time_ci ON logs(source_ip COLLATE NOCASE, received_at)",
            "CREATE INDEX IF NOT EXISTS idx_logs_dest_time_ci ON logs(destination COLLATE NOCASE, received_at)",
        ] + shared + [
            # Retire indexes no query can use: every severity filter wraps the
            # column in LOWER(), and nothing filters log_fields on raw value
            # (searches use the case-folded value_norm column instead).
            "DROP INDEX IF EXISTS idx_logs_severity",
            "DROP INDEX IF EXISTS idx_lf_field_value",
        ]
    for s in stmts:
        _execute_schema_sql(conn, s)
    conn.commit()


_ADD_COLUMN = re.compile(r"^\s*ALTER TABLE (\w+) ADD COLUMN (\w+) ", re.IGNORECASE)


def _repair_missing_migration_columns(conn, backend):
    """Add columns an ADD COLUMN migration is recorded as applied for but
    which are absent. A fresh database is baselined as fully migrated (its
    base schema is meant to include every migration), so a column missing
    from the base schema was silently never created; forwarders.origin_mode
    and tcp_framing were. Owner/initialization identity only."""
    for stmt in _migrations():
        match = _ADD_COLUMN.match(stmt)
        if not match:
            continue
        table, column = match.group(1), match.group(2)
        if backend == "postgres":
            row = conn.execute(
                "SELECT 1 FROM information_schema.columns WHERE table_schema='public' "
                "AND table_name=? AND column_name=?", (table, column)).fetchone()
            present = row is not None
        else:
            present = conn.raw.execute(
                "SELECT 1 FROM pragma_table_info(?) WHERE name=?", (table, column)).fetchone() is not None
        if not present:
            _execute_schema_sql(conn, stmt)
            conn.commit()


def ensure_schema_baseline(conn, config: dict):
    """Baseline existing databases created before migration tracking existed."""
    _execute_schema_sql(
        conn,
        """CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            applied_at TEXT NOT NULL
        )"""
    )
    rows = conn.execute(
        "SELECT version FROM schema_migrations ORDER BY version"
    ).fetchall()
    if rows:
        return

    # Existing installs have schema but no history. Record the current
    # migration state instead of replaying old ALTER statements.
    try:
        conn.execute("SELECT 1 FROM logs LIMIT 1")
        import datetime as _datetime
        now = _datetime.datetime.utcnow().isoformat()
        # The Connection wrapper exposes execute(), not executemany(); insert
        # each baseline row individually so every already-satisfied migration
        # is recorded and startup does not replay ALTER statements the base
        # schema already applied.
        for version in range(1, len(_migrations()) + 1):
            conn.execute(
                "INSERT INTO schema_migrations(version, applied_at) VALUES (?, ?)",
                (version, now),
            )
        conn.commit()
    except Exception:
        try:
            conn.raw.rollback()
        except Exception:
            pass


def postgres_schema_has_table(conn, table_name: str) -> bool:
    """Return whether a PostgreSQL table exists.

    Used by startup/schema safety paths to avoid assuming an empty database.
    """
    cur = conn.cursor()
    try:
        cur.execute(
            """
            SELECT EXISTS (
                SELECT 1
                FROM information_schema.tables
                WHERE table_schema = 'public'
                  AND table_name = %s
            )
            """,
            (table_name,),
        )
        row = cur.fetchone()
        if isinstance(row, dict):
            return bool(next(iter(row.values())))
        return bool(row[0])
    finally:
        cur.close()


def postgres_schema_has_column(conn, table_name: str, column_name: str) -> bool:
    """Return whether a PostgreSQL column exists."""
    cur = conn.cursor()
    try:
        cur.execute(
            """
            SELECT EXISTS (
                SELECT 1
                FROM information_schema.columns
                WHERE table_schema = 'public'
                  AND table_name = %s
                  AND column_name = %s
            )
            """,
            (table_name, column_name),
        )
        row = cur.fetchone()
        if isinstance(row, dict):
            return bool(next(iter(row.values())))
        return bool(row[0])
    finally:
        cur.close()


def ensure_bootstrap_admin_exists(conn, username="admin"):
    """Create bootstrap admin only when no matching user exists.

    Existing identities are preserved during backend migration.
    """
    cur = conn.cursor()
    try:
        cur.execute("SELECT 1 FROM users WHERE username = %s LIMIT 1", (username,))
        if cur.fetchone():
            return False
        return False
    finally:
        cur.close()



def postgres_schema_apply_once(conn, statements):
    """
    Execute schema statements only when they are safe to re-run.

    Migration/runtime initialization must tolerate existing PostgreSQL
    databases instead of assuming a clean database.
    """
    cur = conn.cursor()
    try:
        for statement in statements:
            cur.execute(statement)
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        cur.close()


def postgres_required_tables_present(conn, tables):
    """
    Validate that required application tables exist before runtime use.
    """
    missing = []
    for table in tables:
        if not postgres_schema_has_table(conn, table):
            missing.append(table)
    return missing



def ensure_admin_bootstrap_safe(conn, username="admin") -> bool:
    """Return whether the bootstrap admin identity already exists.

    Used by the first-run seeder to avoid overwriting an operator's existing
    admin account — e.g. after a SQLite -> PostgreSQL migration that already
    carried the users table across. Backend-portable: it goes through the
    Connection wrapper (which rewrites ``?`` to ``%s`` for PostgreSQL) rather
    than assuming a raw psycopg2 cursor. This function never modifies data.
    """
    try:
        row = conn.execute(
            "SELECT 1 FROM users WHERE username = ? LIMIT 1", (username,)
        ).fetchone()
        return row is not None
    except Exception:
        # If the users table is not present yet, no bootstrap account exists.
        return False



def postgres_migration_state(conn):
    """
    Return migration-relevant PostgreSQL state.

    Keeps runtime initialization from assuming a fresh database.
    """
    cur = conn.cursor()
    try:
        cur.execute(
            """
            SELECT table_name
            FROM information_schema.tables
            WHERE table_schema = 'public'
            ORDER BY table_name
            """
        )
        tables = [row[0] for row in cur.fetchall()]
        return {
            "tables": tables,
            "table_count": len(tables),
        }
    finally:
        cur.close()


def postgres_validate_application_state(conn, required_tables):
    """
    Validate application-required tables before runtime activation.
    """
    return postgres_required_tables_present(conn, required_tables) == []


def ensure_runtime_ready(config: dict, required_tables=None):
    """Prepare a database for application runtime without PostgreSQL DDL.

    SQLite keeps the historical zero-setup behavior and initializes itself.
    PostgreSQL is fail-closed: a runtime login only validates the owner-created
    schema and migration ledger.  Missing/pending schema must be repaired with
    an owner/migration credential, never by listener/dashboard credentials.
    """
    if config.get("backend") != "postgres":
        initialize(config)
        return

    tables = tuple(required_tables or RUNTIME_REQUIRED_TABLES)
    conn = connect(config)
    try:
        missing = postgres_required_tables_present(conn.raw, tables)
        if missing:
            raise RuntimeError(
                "PostgreSQL runtime schema is incomplete; owner migration required. "
                "Missing tables: " + ", ".join(missing)
            )
        rows = conn.execute(
            "SELECT version FROM schema_migrations ORDER BY version"
        ).fetchall()
        applied = {int(r["version"] if isinstance(r, dict) else r[0]) for r in rows}
        pending = [v for v in range(1, len(_migrations()) + 1) if v not in applied]
        if pending:
            raise RuntimeError(
                "PostgreSQL runtime schema has pending migrations: "
                + ", ".join(map(str, pending))
                + ". Run migrations with the owner identity before starting services."
            )
    finally:
        conn.close()


def _execute_schema_sql(conn: Connection, sql: str):
    """Execute trusted static schema/migration SQL without parameter parsing.

    PostgreSQL DDL may legitimately contain percent tokens (for example PL/pgSQL
    format() calls using %I/%L). Those are SQL text, not psycopg2 parameters.
    Runtime/query SQL must continue using ``execute()`` with parameters.
    """
    if conn.backend == "postgres":
        return conn.execute_raw(sql)
    return conn.execute(sql)


def initialize(config: dict):
    """Create all tables and indexes if missing, then apply migrations.
    Idempotent. SQLite FTS5 is an optional acceleration capability."""
    backend = config.get("backend", "sqlite")
    conn = connect(config) if backend == "postgres" else _connect_sqlite(config, initialize_empty=True)
    sqlite_fts5 = backend != "postgres" and fts5_available(conn)
    try:
        for stmt in _schema_statements(backend):
            _execute_schema_sql(conn, stmt)

        if backend != "postgres":
            if sqlite_fts5:
                for stmt in _sqlite_fts5_schema_statements():
                    _execute_schema_sql(conn, stmt)
            else:
                _disable_sqlite_fts5_triggers(conn)

        ensure_log_fields_normalized_schema(conn)
        ensure_alert_workflow_schema(conn)
        ensure_ioc_match_evidence_schema(conn)
        _ensure_performance_indexes(conn)

        # Durable migration tracking. This prevents repeated PostgreSQL
        # ALTER TABLE execution on every service restart.
        ensure_schema_baseline(conn, config)

        rows = conn.execute("SELECT version FROM schema_migrations ORDER BY version").fetchall()
        applied = {row["version"] if isinstance(row, dict) else row[0] for row in rows}

        import datetime as _datetime
        for version, stmt in enumerate(_migrations(), start=1):
            if version in applied:
                continue
            try:
                _execute_schema_sql(conn, stmt)
                conn.execute(
                    "INSERT INTO schema_migrations(version, applied_at) VALUES (?, ?)",
                    (version, _datetime.datetime.utcnow().isoformat()),
                )
                conn.commit()
            except Exception:
                try:
                    conn.raw.rollback()
                except Exception:
                    pass
                raise
        _repair_missing_migration_columns(conn, backend)
        # Keep value_norm deterministic for legacy rows after the owner-only
        # migration. New writes populate it directly.
        try:
            conn.execute("UPDATE log_fields SET value_norm=lower(value) WHERE value_norm IS NULL AND value IS NOT NULL")
            conn.commit()
        except Exception:
            try:
                conn.raw.rollback()
            except Exception:
                pass
            raise

        # Fresh PostgreSQL installs pre-create the current and next two months of
        # partitions. Runtime insertions still have a DEFAULT safety partition,
        # while a maintenance timer can call the bounded SECURITY DEFINER
        # function to stay ahead without general DDL privileges.
        if config.get("backend") == "postgres":
            from event_storage_v2 import ensure_partitions_owner
            layout = (config.get("postgres") or {}).get("partition_granularity")
            if layout is not None:
                if layout not in ("month", "week", "day"):
                    raise ValueError("postgres.partition_granularity must be month, week, or day")
                conn.execute("SELECT set_config('minisiem.partition_granularity', ?, true)", (layout,))
            ensure_partitions_owner(conn, months=3)
            conn.commit()

        # seed default source profiles (Windows/NXLog, Sophos) if none exist
        try:
            import profiles as _profiles_mod
            _profiles_mod.seed_defaults(conn)
        except Exception:
            pass
        # one-time FTS backfill: if the logs_fts index is empty but logs
        # exist (existing DB predating FTS), populate it now so message
        # search works on historical rows. Uses the internal 'docsize' shadow
        # table to detect a truly-empty index (external-content FTS otherwise
        # reflects the content table and looks non-empty).
        if config.get("backend") != "postgres" and sqlite_fts5:
            try:
                have_logs = conn.execute("SELECT 1 FROM logs LIMIT 1").fetchone()
                indexed = 0
                try:
                    r = conn.execute("SELECT COUNT(*) AS n FROM logs_fts_docsize").fetchone()
                    indexed = r["n"] if r else 0
                except Exception:
                    # docsize shadow not present/queryable — fall back to a
                    # MATCH probe (empty index returns nothing)
                    try:
                        conn.execute("SELECT rowid FROM logs_fts WHERE logs_fts MATCH 'a*' LIMIT 1").fetchone()
                        indexed = 1  # query worked and (maybe) has data; skip backfill
                    except Exception:
                        indexed = 0
                if have_logs and indexed == 0:
                    conn.execute("INSERT INTO logs_fts(logs_fts) VALUES('rebuild')")
                    conn.commit()
            except Exception:
                pass
    finally:
        conn.close()


def fts5_available(conn) -> bool:
    """Return whether the current SQLite connection can actually use FTS5.

    FTS5 is optional acceleration, not a startup requirement.  Probe the
    runtime module directly with an ephemeral TEMP virtual table rather than
    relying only on compile-option metadata, which can be incomplete for
    dynamically supplied SQLite builds.  Probe errors degrade to False.
    """
    if getattr(conn, "backend", "sqlite") == "postgres":
        return False
    cached = getattr(conn, "_minisiem_fts5_available", None)
    if cached is not None:
        return bool(cached)
    available = False
    try:
        conn.execute("DROP TABLE IF EXISTS temp.__minisiem_fts5_probe")
        conn.execute("CREATE VIRTUAL TABLE temp.__minisiem_fts5_probe USING fts5(value)")
        conn.execute("DROP TABLE temp.__minisiem_fts5_probe")
        available = True
    except Exception:
        try:
            conn.execute("DROP TABLE IF EXISTS temp.__minisiem_fts5_probe")
        except Exception:
            pass
        available = False
    try:
        setattr(conn, "_minisiem_fts5_available", available)
    except Exception:
        pass
    return available


def rebuild_fts(config: dict, progress=None):
    """(Re)build the logs_fts full-text index from existing logs. Needed once
    on an existing DB that predates FTS, or to repair the index. sqlite-only;
    no-op on postgres. Returns the number of rows indexed."""
    if config.get("backend") == "postgres":
        return 0
    conn = connect(config)
    try:
        if not fts5_available(conn):
            return 0
        # 'rebuild' repopulates an external-content FTS table from its source
        try:
            conn.execute("INSERT INTO logs_fts(logs_fts) VALUES('rebuild')")
            conn.commit()
        except Exception:
            # fallback: manual repopulate if rebuild unsupported
            conn.execute("DELETE FROM logs_fts")
            conn.execute(
                "INSERT INTO logs_fts(rowid, message) SELECT id, message FROM logs")
            conn.commit()
        row = conn.execute("SELECT COUNT(*) AS n FROM logs").fetchone()
        return row["n"] if row else 0
    finally:
        conn.close()


def runtime_stat_upsert(conn: Connection, key: str, value_num=None, value_text=None, updated_at=None):
    """Insert/update one lightweight operational status value.

    Runtime stats are observability metadata, not security evidence.  The helper
    is backend-portable and deliberately keeps arbitrary SQL out of callers.
    """
    if updated_at is None:
        from datetime import datetime, timezone
        updated_at = datetime.now(timezone.utc).isoformat()
    conn.execute(
        """INSERT INTO runtime_stats(key,value_num,value_text,updated_at)
           VALUES (?,?,?,?)
           ON CONFLICT(key) DO UPDATE SET
             value_num=excluded.value_num,
             value_text=excluded.value_text,
             updated_at=excluded.updated_at""",
        (str(key), value_num, value_text, str(updated_at)),
    )


def read_runtime_stats(conn: Connection, keys=None):
    """Return runtime_stats rows keyed by name."""
    if keys:
        wanted = [str(k) for k in keys]
        placeholders_sql = placeholders(len(wanted))
        sql = (
            "SELECT key,value_num,value_text,updated_at FROM runtime_stats "
            "WHERE key IN (" + placeholders_sql + ")"
        )
        rows = conn.execute(sql, wanted).fetchall()
    else:
        rows = conn.execute(
            "SELECT key,value_num,value_text,updated_at FROM runtime_stats"
        ).fetchall()
    return {str(row["key"]): dict(row) for row in rows}


def migration_readiness(conn: Connection):
    """Return read-only schema migration readiness for Health/Web Console."""
    rows = conn.execute("SELECT version FROM schema_migrations ORDER BY version").fetchall()
    applied = sorted({int(r["version"] if isinstance(r, dict) else r[0]) for r in rows})
    expected = len(_migrations())
    pending = [v for v in range(1, expected + 1) if v not in set(applied)]
    return {
        "applied_versions": applied,
        "current_version": max(applied) if applied else 0,
        "expected_version": expected,
        "pending_versions": pending,
        "ready": not pending,
    }


def integrity_check(config: dict, quick: bool = True):
    """Run SQLite's self-verification. Returns (ok: bool, detail: str).
    For postgres, reports that the check is sqlite-only."""
    if config.get("backend") == "postgres":
        return True, "integrity_check is a SQLite feature; PostgreSQL manages its own integrity."
    try:
        conn = connect(config)
        pragma = sqlite_integrity_pragma(quick=quick)
        pragma_sql = "PRAGMA " + pragma
        rows = conn.execute(pragma_sql).fetchall()
        conn.close()
        results = []
        for r in rows:
            results.append(r[0] if not isinstance(r, dict) else list(r.values())[0])
        ok = len(results) == 1 and str(results[0]).lower() == "ok"
        return ok, ("ok" if ok else "; ".join(str(x) for x in results[:20]))
    except Exception as exc:
        return False, f"{type(exc).__name__}: {exc}"


def db_file_info(config: dict):
    """Size + WAL info for the sqlite DB, for monitoring display."""
    if config.get("backend") == "postgres":
        return {"backend": "postgres"}
    import os
    path = config["sqlite"]["path"]
    info = {"backend": "sqlite", "path": path}
    try:
        info["size_bytes"] = os.path.getsize(path)
    except OSError:
        info["size_bytes"] = None
    for suffix, key in (("-wal", "wal_bytes"), ("-shm", "shm_bytes")):
        try:
            info[key] = os.path.getsize(path + suffix)
        except OSError:
            info[key] = 0
    return info


def test_connection(config: dict):
    """Returns ``(ok, detail)`` after a minimal round-trip query."""
    conn = None
    try:
        conn = connect(config)
        conn.execute("SELECT 1")
        return True, f"Connected: {describe(config)}"
    except Exception as exc:
        return False, f"{type(exc).__name__}: {exc}"
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
