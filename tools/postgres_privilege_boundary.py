#!/usr/bin/env python3
"""Provision PostgreSQL least-privilege identities for mini-SIEM.

This is application security setup, not data migration.  It keeps the hot
``logs`` table append-only for normal listener/dashboard identities while
reserving DELETE to the dedicated maintenance identity.

Run as a PostgreSQL database owner/administrator after the application schema
has been initialized/migrated.  The tool generates component credential files
and scrubs the owner password from db-config.json.
"""

from __future__ import annotations

import argparse
import getpass
import json
from pathlib import Path
import secrets
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import db as dbmod


DEFAULT_RUNTIME_ROLE = "minisiem_runtime"
DEFAULT_INGEST_ROLE = "minisiem_ingest"
DEFAULT_DASHBOARD_ROLE = "minisiem_dashboard"
DEFAULT_MAINTENANCE_ROLE = "minisiem_maintenance"
OWNER_PASSWORD_ENV = "MINISIEM_PG_OWNER_PASSWORD"


LOG_INSERT_COLUMNS = (
    "received_at", "source_ip", "peer_ip", "format", "priority", "facility",
    "severity", "device_timestamp", "hostname", "destination", "app_name",
    "proc_id", "msg_id", "message", "raw", "projection_time",
)


def _write_json(path: Path, payload: dict, mode: int = 0o600):
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    try:
        path.chmod(mode)
    except OSError:
        pass


def _role_exists(cur, name: str) -> bool:
    cur.execute("SELECT 1 FROM pg_roles WHERE rolname=%s", (name,))
    return cur.fetchone() is not None


def _ensure_group_role(cur, sql, name: str):
    ident = sql.Identifier(name)
    attrs = "NOLOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS"
    if _role_exists(cur, name):
        cur.execute(sql.SQL("ALTER ROLE {} " + attrs).format(ident))
    else:
        cur.execute(sql.SQL("CREATE ROLE {} " + attrs).format(ident))


def _ensure_login_role(cur, sql, name: str, password: str):
    ident = sql.Identifier(name)
    pw = sql.Literal(password)
    attrs = "LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS"
    if _role_exists(cur, name):
        cur.execute(sql.SQL("ALTER ROLE {} " + attrs + " PASSWORD {}").format(ident, pw))
    else:
        cur.execute(sql.SQL("CREATE ROLE {} " + attrs + " PASSWORD {}").format(ident, pw))


def _assert_roles_do_not_own_protected_tables(cur, roles):
    cur.execute(
        """
        SELECT c.relname, r.rolname
          FROM pg_class c
          JOIN pg_namespace n ON n.oid=c.relnamespace
          JOIN pg_roles r ON r.oid=c.relowner
         WHERE n.nspname='public' AND c.relname IN (
             'logs','schema_migrations','ai_usage_audit','security_events','assets','identities','log_source_last_seen',
             'ingest_receipts','event_work','log_sites',
             'dashboard_reader_tokens','dashboard_export_counters','dashboard_export_records',
             'dashboard_export_snapshots','dashboard_export_snapshot_records')
        """
    )
    protected = cur.fetchall()
    bad = [(table, owner) for table, owner in protected if owner in roles]
    if bad:
        details = ", ".join(f"{table} owned by {owner}" for table, owner in bad)
        raise RuntimeError(
            "Refusing unsafe privilege boundary: runtime identities own protected tables: "
            + details
        )
    # Ownership can also be inherited through role membership. A runtime login
    # that can SET ROLE to the table owner could disable the guard trigger or
    # change grants, so reject that relationship as well.
    for table, owner in protected:
        for role in roles:
            cur.execute("SELECT pg_has_role(%s,%s,'member')", (role, owner))
            row = cur.fetchone()
            inherited = bool(row[0] if not isinstance(row, dict) else next(iter(row.values())))
            if inherited:
                raise RuntimeError(
                    f"Refusing unsafe privilege boundary: {role} inherits owner role {owner} for {table}"
                )


def _validate_existing_runtime_roles(raw, *, runtime_role, ingest_role, dashboard_role, maintenance_role):
    """Validate an existing split-role topology without mutating role passwords/membership."""
    cur = raw.cursor()
    try:
        expected = {
            runtime_role: False,
            ingest_role: True,
            dashboard_role: True,
            maintenance_role: True,
        }
        for role, should_login in expected.items():
            cur.execute(
                "SELECT rolcanlogin,rolsuper,rolcreatedb,rolcreaterole,rolreplication,rolbypassrls "
                "FROM pg_roles WHERE rolname=%s",
                (role,),
            )
            row = cur.fetchone()
            if row is None:
                raise RuntimeError(f"existing split-role upgrade requires role {role!r}")
            values = list(row.values()) if isinstance(row, dict) else list(row)
            can_login, superuser, createdb, createrole, replication, bypassrls = map(bool, values)
            if can_login != should_login:
                raise RuntimeError(f"role {role!r} login attribute mismatch for preserve-existing mode")
            if any((superuser, createdb, createrole, replication, bypassrls)):
                raise RuntimeError(f"role {role!r} has unexpected elevated PostgreSQL attributes")

        for role in (ingest_role, dashboard_role, maintenance_role):
            cur.execute("SELECT pg_has_role(%s,%s,'member')", (role, runtime_role))
            row = cur.fetchone()
            member = bool(next(iter(row.values())) if isinstance(row, dict) else row[0])
            if not member:
                raise RuntimeError(f"role {role!r} is not a member of {runtime_role!r}")
        for role in (ingest_role, dashboard_role):
            cur.execute("SELECT pg_has_role(%s,%s,'member')", (role, maintenance_role))
            row = cur.fetchone()
            member = bool(next(iter(row.values())) if isinstance(row, dict) else row[0])
            if member:
                raise RuntimeError(f"role {role!r} unexpectedly inherits maintenance role {maintenance_role!r}")
    finally:
        cur.close()


def harden_owner_default_privileges(raw, *, runtime_role=DEFAULT_RUNTIME_ROLE):
    """Tighten future owner-created objects before an existing-deployment migration.

    This is deliberately role/password neutral.  It is safe for a NOCREATEROLE
    schema owner and must run before Event Storage v2 creates partitions/tables
    on an older deployment that may still have broad historical defaults.
    """
    from psycopg2 import sql
    cur = raw.cursor()
    try:
        if not _role_exists(cur, runtime_role):
            raise RuntimeError(f"existing split-role upgrade requires role {runtime_role!r}")
        runtime = sql.Identifier(runtime_role)
        cur.execute(sql.SQL(
            "ALTER DEFAULT PRIVILEGES IN SCHEMA public "
            "REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLES FROM {}"
        ).format(runtime))
        cur.execute(sql.SQL(
            "ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO {}"
        ).format(runtime))
        cur.execute(sql.SQL(
            "ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO {}"
        ).format(runtime))
        raw.commit()
    except Exception:
        raw.rollback()
        raise
    finally:
        cur.close()


def _provision_runtime_roles(raw, *, runtime_role, ingest_role, dashboard_role, maintenance_role, passwords=None):
    """Create/rotate runtime identities using a PostgreSQL role administrator.

    This connection needs CREATEROLE (or equivalent DBA authority) but does not
    need to own mini-SIEM application tables.  Keeping this separate from
    object grants lets ``minisiem_owner`` remain NOCREATEROLE.
    """
    from psycopg2 import sql

    cur = raw.cursor()
    try:
        _ensure_group_role(cur, sql, runtime_role)
        if passwords is None:
            passwords = {
                ingest_role: secrets.token_urlsafe(32),
                dashboard_role: secrets.token_urlsafe(32),
                maintenance_role: secrets.token_urlsafe(32),
            }
        else:
            passwords = dict(passwords)
            expected = {ingest_role, dashboard_role, maintenance_role}
            if set(passwords) != expected or not all(passwords.values()):
                raise RuntimeError("runtime password set does not match the split runtime identities")
        for role, password in passwords.items():
            _ensure_login_role(cur, sql, role, password)

        runtime = sql.Identifier(runtime_role)
        ingest = sql.Identifier(ingest_role)
        dashboard = sql.Identifier(dashboard_role)
        maintenance = sql.Identifier(maintenance_role)
        cur.execute(sql.SQL("GRANT {} TO {}, {}, {}").format(
            runtime, ingest, dashboard, maintenance
        ))
        cur.execute(sql.SQL("REVOKE {} FROM {}, {}").format(
            maintenance, ingest, dashboard
        ))
        for role_name in (ingest_role, dashboard_role):
            cur.execute("SELECT pg_has_role(%s,%s,'member')", (role_name, maintenance_role))
            row = cur.fetchone()
            inherited = bool(row[0] if not isinstance(row, dict) else next(iter(row.values())))
            if inherited:
                raise RuntimeError(
                    f"{role_name} still inherits maintenance role {maintenance_role} through nested membership"
                )
        raw.commit()
        return passwords
    except Exception:
        raw.rollback()
        raise
    finally:
        cur.close()


def _apply_grants(raw, *, runtime_role, ingest_role, dashboard_role, maintenance_role,
                  role_admin_raw=None, preserve_existing_roles=False, runtime_passwords=None):
    """Apply the split-role boundary to owner-created application objects.

    ``raw`` is the schema-owner connection.  ``role_admin_raw`` may be a
    separate temporary customer DBA/CREATEROLE connection used only to create
    or rotate login roles.  When omitted, legacy behavior uses ``raw`` for both
    duties; that requires the caller to have CREATEROLE.
    """
    from psycopg2 import sql

    if preserve_existing_roles:
        _validate_existing_runtime_roles(
            raw,
            runtime_role=runtime_role,
            ingest_role=ingest_role,
            dashboard_role=dashboard_role,
            maintenance_role=maintenance_role,
        )
        passwords = {}
    else:
        passwords = _provision_runtime_roles(
            role_admin_raw or raw,
            runtime_role=runtime_role,
            ingest_role=ingest_role,
            dashboard_role=dashboard_role,
            maintenance_role=maintenance_role,
            passwords=runtime_passwords,
        )

    cur = raw.cursor()
    try:
        _assert_roles_do_not_own_protected_tables(
            cur, {runtime_role, ingest_role, dashboard_role, maintenance_role}
        )

        runtime = sql.Identifier(runtime_role)
        ingest = sql.Identifier(ingest_role)
        dashboard = sql.Identifier(dashboard_role)
        maintenance = sql.Identifier(maintenance_role)

        # Dedicated mini-SIEM DB: runtime identities can use the schema and all
        # normal application tables, but cannot own/alter schema objects.
        cur.execute(sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(
            sql.Identifier(raw.info.dbname), runtime
        ))
        cur.execute(sql.SQL("GRANT USAGE ON SCHEMA public TO {}").format(runtime))
        cur.execute(sql.SQL(
            "GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO {}"
        ).format(runtime))
        # Remove any legacy direct sequence privileges first; runtime receives
        # only nextval/currval-style access, never setval/ownership-like UPDATE.
        for role in (ingest, dashboard, maintenance):
            cur.execute(sql.SQL(
                "REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public FROM {}"
            ).format(role))
        cur.execute(sql.SQL(
            "GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO {}"
        ).format(runtime))
        # These ALTER DEFAULT PRIVILEGES statements execute as the schema owner.
        # Future owner-created tables fail closed as read-only to runtime. This is
        # especially important for Event Storage v2 partitions created later by
        # the SECURITY DEFINER maintenance function: a future child partition
        # must never silently inherit INSERT/UPDATE/DELETE/TRUNCATE from a broad
        # runtime default grant. Explicit mutable privileges are applied only to
        # known current tables by this boundary tool.
        cur.execute(sql.SQL(
            "ALTER DEFAULT PRIVILEGES IN SCHEMA public "
            "REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLES FROM {}"
        ).format(runtime))
        cur.execute(sql.SQL(
            "ALTER DEFAULT PRIVILEGES IN SCHEMA public "
            "GRANT SELECT ON TABLES TO {}"
        ).format(runtime))
        cur.execute(sql.SQL(
            "ALTER DEFAULT PRIVILEGES IN SCHEMA public "
            "GRANT USAGE, SELECT ON SEQUENCES TO {}"
        ).format(runtime))

        # Evidence boundary: runtime is read+append on raw logs.  No UPDATE,
        # DELETE, or TRUNCATE.  Column-level INSERT also prevents choosing a
        # caller-controlled primary key.
        cur.execute(sql.SQL(
            "REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE public.logs FROM {}"
        ).format(runtime))
        cols = sql.SQL(", ").join(sql.Identifier(c) for c in LOG_INSERT_COLUMNS)
        cur.execute(sql.SQL(
            "GRANT SELECT ON TABLE public.logs TO {}; "
            "GRANT INSERT ({}) ON TABLE public.logs TO {}"
        ).format(runtime, cols, runtime))

        # Event Storage v2 is a derived hot query plane. Runtime may read it,
        # but only the listener can append/refresh projection rows and only
        # maintenance can evict verified hot projections. Child partitions
        # are also stripped of inherited broad mutation grants so direct
        # partition access cannot bypass the parent policy.
        cur.execute(
            "SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace "
            "WHERE n.nspname='public' AND (c.relname='security_events' OR c.relname LIKE 'security_events_%') "
            "AND c.relkind IN ('r','p')"
        )
        event_tables = [r[0] if not isinstance(r, dict) else r['relname'] for r in cur.fetchall()]
        for table_name in event_tables:
            table = sql.Identifier('public', table_name)
            for role in (runtime, ingest, dashboard, maintenance):
                cur.execute(sql.SQL(
                    "REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE {} FROM {}"
                ).format(table, role))
                cur.execute(sql.SQL("REVOKE UPDATE (identity_id) ON TABLE {} FROM {}").format(table, role))
            cur.execute(sql.SQL("GRANT SELECT ON TABLE {} TO {}").format(table, runtime))

        cur.execute(sql.SQL(
            "GRANT INSERT ON TABLE public.security_events TO {}"
        ).format(ingest))
        cur.execute(sql.SQL(
            "GRANT UPDATE (fields,search_fields,user_name,src_port,dst_port,event_type,event_code,vendor,product) "
            "ON TABLE public.security_events TO {}"
        ).format(ingest))
        cur.execute(sql.SQL(
            "GRANT DELETE ON TABLE public.security_events TO {}"
        ).format(maintenance))

        for table_name in ('assets', 'identities'):
            table = sql.Identifier('public', table_name)
            for role in (runtime, ingest, dashboard, maintenance):
                cur.execute(sql.SQL(
                    "REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE {} FROM {}"
                ).format(table, role))
            cur.execute(sql.SQL("GRANT SELECT ON TABLE {} TO {}").format(table, runtime))

        for table_name in ('ingest_receipts', 'event_work', 'log_sites'):
            table = sql.Identifier('public', table_name)
            cur.execute(sql.SQL("REVOKE ALL ON TABLE {} FROM PUBLIC").format(table))
            for role in (runtime, ingest, dashboard, maintenance):
                cur.execute(sql.SQL("REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE {} FROM {}").format(table, role))
            cur.execute(sql.SQL("GRANT SELECT ON TABLE {} TO {}").format(table, runtime))
        cur.execute(sql.SQL("GRANT INSERT ON TABLE public.ingest_receipts TO {}").format(ingest))
        cur.execute(sql.SQL("GRANT INSERT, UPDATE, DELETE ON TABLE public.event_work TO {}").format(ingest))
        # Site ownership of Probe events: appended at ingest, read by the
        # site viewer workspace, never changed afterwards.
        cur.execute(sql.SQL("GRANT INSERT ON TABLE public.log_sites TO {}").format(ingest))
        # Pending PowerShell script-block fragments: the rules stage (listener)
        # stores, reads and removes them; nobody updates them in place.
        fragments = sql.Identifier('public', 'script_fragments')
        cur.execute(sql.SQL("REVOKE ALL ON TABLE {} FROM PUBLIC").format(fragments))
        for role in (runtime, ingest, dashboard, maintenance):
            cur.execute(sql.SQL("REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE {} FROM {}").format(fragments, role))
        cur.execute(sql.SQL("GRANT SELECT ON TABLE {} TO {}").format(fragments, runtime))
        cur.execute(sql.SQL("GRANT INSERT, DELETE ON TABLE {} TO {}").format(fragments, ingest))
        # Analyst entity labels: edited through the dashboard only, read by all.
        labels = sql.Identifier('public', 'entity_labels')
        cur.execute(sql.SQL("REVOKE ALL ON TABLE {} FROM PUBLIC").format(labels))
        for role in (runtime, ingest, dashboard, maintenance):
            cur.execute(sql.SQL("REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE {} FROM {}").format(labels, role))
        cur.execute(sql.SQL("GRANT SELECT ON TABLE {} TO {}").format(labels, runtime))
        cur.execute(sql.SQL("GRANT INSERT, UPDATE, DELETE ON TABLE {} TO {}").format(labels, dashboard))

        # INSERT on logs is already shared across these components. The
        # invoker trigger needs only summary read/append/update, not deletion.
        for role in (runtime, ingest, dashboard, maintenance):
            cur.execute(sql.SQL(
                "REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE public.log_source_last_seen FROM {}"
            ).format(role))
        cur.execute(sql.SQL(
            "GRANT SELECT, INSERT, UPDATE ON TABLE public.log_source_last_seen TO {}"
        ).format(runtime))

        partition_fn = sql.SQL(
            "public.minisiem_ensure_security_event_partitions(TIMESTAMPTZ, INTEGER)"
        )
        for role in (runtime, ingest, dashboard, maintenance):
            cur.execute(sql.SQL("REVOKE ALL ON FUNCTION {} FROM {}").format(partition_fn, role))
        cur.execute(sql.SQL("GRANT EXECUTE ON FUNCTION {} TO {}").format(partition_fn, maintenance))

        # Removing old senders from the source summary is maintenance-only and
        # goes through the bounded SECURITY DEFINER function.
        for prune_fn in (sql.SQL("public.minisiem_prune_log_sources(INTEGER)"),
                         sql.SQL("public.minisiem_prune_ingest_receipts(INTEGER)")):
            for role in (runtime, ingest, dashboard, maintenance):
                cur.execute(sql.SQL("REVOKE ALL ON FUNCTION {} FROM {}").format(prune_fn, role))
            cur.execute(sql.SQL("GRANT EXECUTE ON FUNCTION {} TO {}").format(prune_fn, maintenance))

        # Runtime services may inspect, but never alter, the migration ledger.
        cur.execute(sql.SQL(
            "REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE public.schema_migrations FROM {}; "
            "GRANT SELECT ON TABLE public.schema_migrations TO {}"
        ).format(runtime, runtime))

        # AI provider usage evidence is append-only from the dashboard process.
        # Other runtime identities may read it but cannot forge or rewrite rows.
        cur.execute(sql.SQL(
            "REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE public.ai_usage_audit FROM {}; "
            "GRANT SELECT ON TABLE public.ai_usage_audit TO {}"
        ).format(runtime, runtime))
        for role in (ingest, dashboard, maintenance):
            cur.execute(sql.SQL(
                "REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE public.ai_usage_audit FROM {}"
            ).format(role))
        cur.execute(sql.SQL(
            "GRANT INSERT ON TABLE public.ai_usage_audit TO {}"
        ).format(dashboard))

        # The dashboard connector is read-only to its consumer but maintains
        # authentication usage, revisions, and durable snapshot/cursor state.
        # Token creation/revocation remains an owner/setup CLI operation.
        connector_state_tables = (
            "dashboard_export_counters", "dashboard_export_records",
            "dashboard_export_snapshots", "dashboard_export_snapshot_records",
        )
        token_table = sql.Identifier("public", "dashboard_reader_tokens")
        for role in (runtime, ingest, dashboard, maintenance):
            cur.execute(sql.SQL(
                "REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE {} FROM {}"
            ).format(token_table, role))
        cur.execute(sql.SQL(
            "GRANT UPDATE (last_used_at) ON TABLE {} TO {}"
        ).format(token_table, dashboard))
        for table_name in connector_state_tables:
            table = sql.Identifier("public", table_name)
            for role in (runtime, ingest, dashboard, maintenance):
                cur.execute(sql.SQL(
                    "REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE {} FROM {}"
                ).format(table, role))
            cur.execute(sql.SQL(
                "GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE {} TO {}"
            ).format(table, dashboard))

        # Remove legacy direct privileges that could otherwise override the
        # group-role REVOKE.
        for role in (ingest, dashboard):
            cur.execute(sql.SQL(
                "REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE public.logs FROM {}; "
                "GRANT SELECT ON TABLE public.logs TO {}; "
                "GRANT INSERT ({}) ON TABLE public.logs TO {}"
            ).format(role, role, cols, role))
            cur.execute(sql.SQL(
                "REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE public.schema_migrations FROM {}; "
                "GRANT SELECT ON TABLE public.schema_migrations TO {}"
            ).format(role, role))

        # Archive catalog is operational evidence. Listener/dashboard may read
        # it for search/health, but only the maintenance identity may mutate it.
        for table_name in ("archive_segments", "archive_occurrence_catalog"):
            table = sql.Identifier("public", table_name)
            cur.execute(sql.SQL(
                "REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE {} FROM {}"
            ).format(table, runtime))
            cur.execute(sql.SQL("GRANT SELECT ON TABLE {} TO {}").format(table, runtime))
            for role in (ingest, dashboard):
                cur.execute(sql.SQL(
                    "REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE {} FROM {}"
                ).format(table, role))
                cur.execute(sql.SQL("GRANT SELECT ON TABLE {} TO {}").format(table, role))
            cur.execute(sql.SQL(
                "GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE {} TO {}"
            ).format(table, maintenance))
            cur.execute(sql.SQL("REVOKE TRUNCATE ON TABLE {} FROM {}").format(table, maintenance))

        # Only maintenance receives the hot-copy eviction capability.
        cur.execute(sql.SQL("GRANT DELETE ON TABLE public.logs TO {}").format(maintenance))

        # Defense in depth: even if DELETE/UPDATE is accidentally granted later,
        # the raw log table remains immutable unless DELETE is executed by a
        # member of the dedicated maintenance identity. UPDATE/TRUNCATE are never
        # accepted from application roles.
        maintenance_literal = sql.Literal(maintenance_role)
        cur.execute(sql.SQL(
            """
            CREATE OR REPLACE FUNCTION public.minisiem_guard_logs_mutation()
            RETURNS trigger
            LANGUAGE plpgsql
            SECURITY INVOKER
            SET search_path = pg_catalog, public
            AS $guard$
            BEGIN
                IF TG_OP = 'DELETE'
                   AND (current_user = {} OR pg_has_role(current_user, {}, 'member')) THEN
                    RETURN OLD;
                END IF;
                RAISE EXCEPTION 'mini-SIEM logs are append-only; operation % denied for role %',
                                TG_OP, current_user
                      USING ERRCODE = '42501';
            END
            $guard$;
            """
        ).format(maintenance_literal, maintenance_literal))
        cur.execute("DROP TRIGGER IF EXISTS minisiem_logs_no_mutation ON public.logs")
        cur.execute(
            "CREATE TRIGGER minisiem_logs_no_mutation "
            "BEFORE UPDATE OR DELETE ON public.logs "
            "FOR EACH ROW EXECUTE FUNCTION public.minisiem_guard_logs_mutation()"
        )
        cur.execute("DROP TRIGGER IF EXISTS minisiem_logs_no_truncate ON public.logs")
        cur.execute(
            "CREATE TRIGGER minisiem_logs_no_truncate "
            "BEFORE TRUNCATE ON public.logs "
            "FOR EACH STATEMENT EXECUTE FUNCTION public.minisiem_guard_logs_mutation()"
        )

        # PUBLIC must not be able to create shadow objects in the application
        # schema or invoke table privileges through accidental grants.
        cur.execute("REVOKE CREATE ON SCHEMA public FROM PUBLIC")
        cur.execute("REVOKE ALL ON TABLE public.logs FROM PUBLIC")
        cur.execute("REVOKE ALL ON TABLE public.archive_segments FROM PUBLIC")
        cur.execute("REVOKE ALL ON TABLE public.archive_occurrence_catalog FROM PUBLIC")
        cur.execute("REVOKE ALL ON TABLE public.ai_usage_audit FROM PUBLIC")
        cur.execute("REVOKE ALL ON TABLE public.dashboard_reader_tokens FROM PUBLIC")
        cur.execute("REVOKE ALL ON TABLE public.dashboard_export_counters FROM PUBLIC")
        cur.execute("REVOKE ALL ON TABLE public.dashboard_export_records FROM PUBLIC")
        cur.execute("REVOKE ALL ON TABLE public.dashboard_export_snapshots FROM PUBLIC")
        cur.execute("REVOKE ALL ON TABLE public.dashboard_export_snapshot_records FROM PUBLIC")
        cur.execute("REVOKE ALL ON TABLE public.security_events FROM PUBLIC")
        cur.execute("REVOKE ALL ON TABLE public.assets FROM PUBLIC")
        cur.execute("REVOKE ALL ON TABLE public.identities FROM PUBLIC")
        cur.execute("REVOKE ALL ON TABLE public.log_source_last_seen FROM PUBLIC")
        cur.execute("REVOKE ALL ON FUNCTION public.minisiem_ensure_security_event_partitions(TIMESTAMPTZ, INTEGER) FROM PUBLIC")
        cur.execute("REVOKE ALL ON FUNCTION public.minisiem_prune_log_sources(INTEGER) FROM PUBLIC")
        cur.execute("REVOKE ALL ON FUNCTION public.minisiem_prune_ingest_receipts(INTEGER) FROM PUBLIC")
        raw.commit()
        return passwords
    except Exception:
        raw.rollback()
        raise
    finally:
        cur.close()


def _component_config(base: dict, user: str, password: str, identity: str) -> dict:
    return {
        "identity": identity,
        "postgres": {"user": user, "password": password},
    }


def _verify_login(base_cfg: dict, cred_path: Path, identity: str):
    cfg = dbmod.load_config(str(base_cfg["_path"]), credentials_path=str(cred_path))
    if cfg.get("_credentials_identity") != identity:
        raise RuntimeError(f"credential identity mismatch for {cred_path.name}")
    conn = dbmod.connect(cfg)
    try:
        row = conn.execute(
            """
            SELECT current_user AS role,
                   has_table_privilege(current_user,'public.logs','SELECT') AS can_select,
                   has_table_privilege(current_user,'public.logs','DELETE') AS can_delete,
                   has_table_privilege(current_user,'public.logs','TRUNCATE') AS can_truncate,
                   has_column_privilege(current_user,'public.logs','received_at','INSERT') AS can_insert,
                   has_column_privilege(current_user,'public.logs','raw','UPDATE') AS can_update_raw,
                   has_table_privilege(current_user,'public.schema_migrations','SELECT') AS can_read_migrations,
                   has_table_privilege(current_user,'public.schema_migrations','UPDATE') AS can_edit_migrations,
                   has_table_privilege(current_user,'public.ai_usage_audit','SELECT') AS can_read_ai_usage,
                   has_table_privilege(current_user,'public.ai_usage_audit','INSERT') AS can_insert_ai_usage,
                   has_table_privilege(current_user,'public.ai_usage_audit','UPDATE') AS can_update_ai_usage,
                   has_table_privilege(current_user,'public.ai_usage_audit','DELETE') AS can_delete_ai_usage,
                   has_table_privilege(current_user,'public.ai_usage_audit','TRUNCATE') AS can_truncate_ai_usage,
                   has_table_privilege(current_user,'public.security_events','SELECT') AS can_read_events_v2,
                   has_table_privilege(current_user,'public.security_events','INSERT') AS can_insert_events_v2,
                   has_table_privilege(current_user,'public.security_events','DELETE') AS can_delete_events_v2,
                   has_table_privilege(current_user,'public.assets','INSERT') AS can_insert_assets,
                   has_table_privilege(current_user,'public.identities','INSERT') AS can_insert_identities,
                   has_table_privilege(current_user,'public.assets','UPDATE') AS can_update_assets,
                   has_any_column_privilege(current_user,'public.identities','UPDATE') AS can_update_identities,
                   (has_table_privilege(current_user,'public.log_source_last_seen','SELECT')
                    AND has_table_privilege(current_user,'public.log_source_last_seen','INSERT')
                    AND has_table_privilege(current_user,'public.log_source_last_seen','UPDATE')) AS can_access_source_summary,
                   has_table_privilege(current_user,'public.log_source_last_seen','DELETE,TRUNCATE') AS can_remove_source_summary,
                   has_function_privilege(current_user,'public.minisiem_ensure_security_event_partitions(timestamptz,integer)','EXECUTE') AS can_manage_event_partitions,
                   has_function_privilege(current_user,'public.minisiem_prune_log_sources(integer)','EXECUTE') AS can_prune_source_summary,
                   has_function_privilege(current_user,'public.minisiem_prune_ingest_receipts(integer)','EXECUTE') AS can_prune_receipts
            """
        ).fetchone()
        data = dict(row)
        expected_delete = identity == "maintenance"
        if not data["can_select"] or not data["can_insert"]:
            raise RuntimeError(f"{identity} cannot read/append logs: {data}")
        if bool(data["can_delete"]) != expected_delete:
            raise RuntimeError(f"{identity} DELETE privilege mismatch: {data}")
        if data["can_truncate"] or data["can_update_raw"]:
            raise RuntimeError(f"{identity} has forbidden log mutation privilege: {data}")
        if not data["can_read_migrations"] or data["can_edit_migrations"]:
            raise RuntimeError(f"{identity} migration-ledger privilege mismatch: {data}")
        if not data["can_read_ai_usage"]:
            raise RuntimeError(f"{identity} cannot read AI usage audit evidence: {data}")
        expected_usage_insert = identity == "dashboard"
        if bool(data["can_insert_ai_usage"]) != expected_usage_insert:
            raise RuntimeError(f"{identity} AI usage INSERT privilege mismatch: {data}")
        if data["can_update_ai_usage"] or data["can_delete_ai_usage"] or data["can_truncate_ai_usage"]:
            raise RuntimeError(f"{identity} can mutate AI usage audit evidence: {data}")
        if not data["can_read_events_v2"]:
            raise RuntimeError(f"{identity} cannot read Event Storage v2: {data}")
        if bool(data["can_insert_events_v2"]) != (identity == "listener"):
            raise RuntimeError(f"{identity} Event Storage v2 INSERT privilege mismatch: {data}")
        if bool(data["can_delete_events_v2"]) != (identity == "maintenance"):
            raise RuntimeError(f"{identity} Event Storage v2 DELETE privilege mismatch: {data}")
        if any(data[k] for k in ("can_insert_assets", "can_insert_identities",
                                "can_update_assets", "can_update_identities")):
            raise RuntimeError(f"{identity} entity-observation privilege mismatch: {data}")
        if not data["can_access_source_summary"] or data["can_remove_source_summary"]:
            raise RuntimeError(f"{identity} source summary privilege mismatch: {data}")
        if bool(data["can_manage_event_partitions"]) != (identity == "maintenance"):
            raise RuntimeError(f"{identity} partition-maintenance privilege mismatch: {data}")
        if bool(data["can_prune_source_summary"]) != (identity == "maintenance"):
            raise RuntimeError(f"{identity} source-summary pruning privilege mismatch: {data}")
        if bool(data["can_prune_receipts"]) != (identity == "maintenance"):
            raise RuntimeError(f"{identity} receipt pruning privilege mismatch: {data}")
        dbmod.ensure_runtime_ready(cfg)
        from event_work import verify_privileges
        data["durable_ingest"] = verify_privileges(conn, identity)
        return data
    finally:
        conn.close()


def main():
    ap = argparse.ArgumentParser(description="Provision mini-SIEM PostgreSQL privilege boundary")
    ap.add_argument("--db-config", default=str(Path(__file__).resolve().parents[1] / "db-config.json"))
    ap.add_argument("--owner-user", default="", help="DB owner/migration username (defaults to db-config user)")
    ap.add_argument("--runtime-role", default=DEFAULT_RUNTIME_ROLE)
    ap.add_argument("--ingest-role", default=DEFAULT_INGEST_ROLE)
    ap.add_argument("--dashboard-role", default=DEFAULT_DASHBOARD_ROLE)
    ap.add_argument("--maintenance-role", default=DEFAULT_MAINTENANCE_ROLE)
    ap.add_argument("--preserve-existing-credentials", action="store_true",
                    help="grants-only refresh for an existing split-role deployment; never creates roles or rotates passwords")
    args = ap.parse_args()

    base_path = Path(args.db_config).resolve()
    raw_base = json.loads(base_path.read_text(encoding="utf-8"))
    cfg = json.loads(json.dumps(dbmod.DEFAULT_CONFIG))
    for key, value in raw_base.items():
        if key in ("sqlite", "postgres") and isinstance(value, dict):
            cfg[key].update(value)
        else:
            cfg[key] = value
    if cfg.get("backend") != "postgres":
        raise SystemExit("PostgreSQL backend is required")

    owner_user = args.owner_user or cfg.get("postgres_privilege_boundary", {}).get("owner_role") or cfg["postgres"].get("user") or ""
    owner_password = cfg["postgres"].get("password") or __import__("os").environ.get(OWNER_PASSWORD_ENV) or getpass.getpass(
        f"PostgreSQL password for owner '{owner_user}': "
    )
    if not owner_user:
        raise SystemExit("Owner/migration username is required")
    owner_cfg = json.loads(json.dumps(cfg))
    owner_cfg["postgres"]["user"] = owner_user
    owner_cfg["postgres"]["password"] = owner_password

    # Owner performs schema setup/migration once; runtime accounts never do DDL.
    dbmod.initialize(owner_cfg)

    try:
        import psycopg2
    except ImportError as exc:
        raise SystemExit("psycopg2-binary is required") from exc
    p = owner_cfg["postgres"]
    raw = psycopg2.connect(
        host=p["host"], port=p["port"], dbname=p["dbname"],
        user=p["user"], password=p.get("password", ""),
        connect_timeout=int(p.get("connect_timeout", 5)),
    )
    try:
        passwords = _apply_grants(
            raw,
            runtime_role=args.runtime_role,
            ingest_role=args.ingest_role,
            dashboard_role=args.dashboard_role,
            maintenance_role=args.maintenance_role,
            preserve_existing_roles=args.preserve_existing_credentials,
        )
    finally:
        raw.close()

    root = base_path.parent
    paths = {
        "listener": root / "db-listener-credentials.json",
        "dashboard": root / "db-dashboard-credentials.json",
        "maintenance": root / "db-maintenance-credentials.json",
    }
    if args.preserve_existing_credentials:
        missing = [str(p) for p in paths.values() if not p.is_file()]
        if missing:
            raise SystemExit("preserve-existing mode requires existing credential files: " + ", ".join(missing))
        verify_base = {"_path": str(base_path)}
        results = {name: _verify_login(verify_base, path, name) for name, path in paths.items()}
        print("PostgreSQL grants refreshed; existing runtime roles/passwords were preserved.")
        for name, result in results.items():
            print(f"  {name}: role={result['role']} => verified")
        return
    _write_json(paths["listener"], _component_config(raw_base, args.ingest_role, passwords[args.ingest_role], "listener"))
    _write_json(paths["dashboard"], _component_config(raw_base, args.dashboard_role, passwords[args.dashboard_role], "dashboard"))
    _write_json(paths["maintenance"], _component_config(raw_base, args.maintenance_role, passwords[args.maintenance_role], "maintenance"))

    # Base config becomes non-secret.  Operators should retain owner credentials
    # in their external secret store; they are intentionally not persisted here.
    pg = raw_base.setdefault("postgres", {})
    pg["user"] = ""
    pg["password"] = ""
    raw_base["postgres_privilege_boundary"] = {
        "enabled": True,
        "runtime_role": args.runtime_role,
        "ingest_role": args.ingest_role,
        "dashboard_role": args.dashboard_role,
        "maintenance_role": args.maintenance_role,
    }
    _write_json(base_path, raw_base, mode=0o640)

    verify_base = {"_path": str(base_path)}
    results = {
        name: _verify_login(verify_base, path, name)
        for name, path in paths.items()
    }

    print("PostgreSQL privilege boundary applied and verified.")
    print(f"Base config (non-secret): {base_path}")
    for name, path in paths.items():
        print(f"{name:11s}: {path}")
    print("Verification:")
    for name, result in results.items():
        print(f"  {name}: role={result['role']} delete_logs={bool(result['can_delete'])} "
              f"update_logs={bool(result['can_update_raw'])} truncate_logs={bool(result['can_truncate'])}")
    print("Re-run install-services.sh so systemd uses the component credential files.")


if __name__ == "__main__":
    main()
