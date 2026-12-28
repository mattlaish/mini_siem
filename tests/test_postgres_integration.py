"""Live PostgreSQL integration tests.

These exercise the PostgreSQL backend end to end — schema init, Event Storage v2
projection, index design, and the case-insensitive field search — against a real
server. They are skipped unless the connection env vars are present, so the
default SQLite-only test run is unaffected. CI provides a postgres service and
sets these variables.

Required env (admin/superuser able to CREATE DATABASE):
    MINISIEM_TEST_PG_HOST, MINISIEM_TEST_PG_PORT,
    MINISIEM_TEST_PG_USER, MINISIEM_TEST_PG_PASSWORD
"""

import os
import uuid

import pytest

psycopg2 = pytest.importorskip("psycopg2")

import db
import event_storage_v2
import normalize


def _admin():
    host = os.environ.get("MINISIEM_TEST_PG_HOST")
    if not host:
        return None
    return {
        "host": host,
        "port": int(os.environ.get("MINISIEM_TEST_PG_PORT", "5432")),
        "user": os.environ.get("MINISIEM_TEST_PG_USER", "postgres"),
        "password": os.environ.get("MINISIEM_TEST_PG_PASSWORD", ""),
    }


pytestmark = pytest.mark.skipif(
    _admin() is None,
    reason="set MINISIEM_TEST_PG_HOST to run PostgreSQL integration tests",
)


@pytest.fixture()
def pg_cfg():
    adm = _admin()
    name = "minisiem_test_" + uuid.uuid4().hex[:12]
    admin_conn = psycopg2.connect(dbname="postgres", **adm)
    admin_conn.autocommit = True
    with admin_conn.cursor() as c:
        c.execute(f'CREATE DATABASE "{name}"')
    cfg = {"backend": "postgres",
           "postgres": {**adm, "dbname": name, "connect_timeout": 5}}
    try:
        yield cfg
    finally:
        with admin_conn.cursor() as c:
            c.execute(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                "WHERE datname=%s AND pid<>pg_backend_pid()", (name,))
            c.execute(f'DROP DATABASE IF EXISTS "{name}"')
        admin_conn.close()


def _index_names(cfg):
    conn = db.connect(cfg)
    try:
        rows = conn.execute(
            "SELECT indexname FROM pg_indexes WHERE schemaname='public'").fetchall()
        return {(r["indexname"] if isinstance(r, dict) else r[0]) for r in rows}
    finally:
        conn.close()


def test_cloudflare_schema45_atomic_listener_commit(pg_cfg, tmp_path):
    import time
    from datetime import datetime, timezone
    import cloudflare_poller as cf
    from event_work import store_batch
    from ingest_journal import Journal
    from listener import Storage

    pg_cfg["ingest"] = {"spool_directory": str(tmp_path / "receive")}
    db.initialize(pg_cfg)
    storage = Storage(db_config=pg_cfg)
    try:
        conn = storage.conn
        now = int(time.time())
        initial = cf.initial_cursor(120, now)
        rid = conn.insert_returning_id(
            "INSERT INTO api_pollers(name,auth_scheme,events_url,client_id,client_secret,enabled,cursor)"
            " VALUES(?,?,?,?,?,1,?)", ("cf-fixture", cf.SCHEME, cf.ENDPOINT, "c"*32, "fixture", initial))
        conn.commit()
        row = dict(conn.execute("SELECT * FROM api_pollers WHERE id=?", (rid,)).fetchone())
        conn.commit()
        state = {**cf.read_cursor(initial), "frontier": now, "lag_seconds": 0}
        item = {"datetime": datetime.fromtimestamp(now-1, timezone.utc).isoformat(),
                "clientIP": "2001:db8::42", "action": "block"}
        batch = {"poller_id": rid, "binding": cf.binding(row), "expected": initial, "next": state,
                 "since": now-120, "partial": False, "saturated": [], "events": [item]}
        journal = Journal(pg_cfg)
        journal.submit(cf.canonical(batch), row["name"], cf.TRANSPORT, receipt_id=cf.queue_id(batch))
        queued = journal.next_batch(0, 1)

        def interrupt(*_):
            raise RuntimeError("before commit")
        with pytest.raises(RuntimeError, match="before commit"):
            store_batch(storage, queued, lambda _: {}, interrupt)
        observer = db.connect(pg_cfg)
        try:
            assert observer.execute("SELECT cursor FROM api_pollers WHERE id=?", (rid,)).fetchone()["cursor"] == initial
            assert observer.execute("SELECT COUNT(*) AS n FROM logs").fetchone()["n"] == 0
            observer.rollback()
            store_batch(storage, queued, lambda _: {})
            store_batch(storage, queued, lambda _: {})
            assert observer.execute("SELECT cursor FROM api_pollers WHERE id=?", (rid,)).fetchone()["cursor"] == cf.canonical(state)
            assert observer.execute("SELECT COUNT(*) AS n FROM ingest_receipts").fetchone()["n"] == 1
            assert observer.execute("SELECT COUNT(*) AS n FROM event_work").fetchone()["n"] == 1
            assert observer.execute("SELECT src_ip::text AS ip FROM security_events").fetchone()["ip"].startswith("2001:db8::42")
        finally:
            observer.close()
    finally:
        storage.close()


def test_initialize_is_idempotent_and_creates_core_schema(pg_cfg):
    db.initialize(pg_cfg)
    db.initialize(pg_cfg)  # must not raise on a populated DB
    conn = db.connect(pg_cfg)
    try:
        for table in ("logs", "alerts", "log_fields", "security_events",
                      "schema_migrations", "users"):
            reg = conn.execute("SELECT to_regclass(?)", (f"public.{table}",)).fetchone()
            assert (reg["to_regclass"] if isinstance(reg, dict) else reg[0]) is not None, table
    finally:
        conn.close()


def test_managed_window_and_single_ticket_claim_on_postgres(pg_cfg):
    import json
    from datetime import datetime, timedelta, timezone
    import detection
    from detection_windows import observe
    import ticket_delivery

    db.initialize(pg_cfg)
    writer = db.connect(pg_cfg)
    other = db.connect(pg_cfg)
    try:
        config = detection.defaults()
        config["rules"].append({"id": "threshold_native", "name": "Native threshold", "kind": "match",
                                "scope": "all", "enabled": True, "severity": "warning",
                                "conditions": [{"field": "message", "op": "equals", "value": "fixture"}],
                                "execution": {"mode": "threshold", "seconds": 60, "count": 2,
                                              "group_fields": ["source.ip"]}})
        config = detection.save_config(writer, config, "fixture")
        active = config["rules"][-1]
        finding = detection.evaluate(config, {"source.ip": "192.0.2.1", "message": "fixture"})["findings"][0]
        now = datetime.now(timezone.utc)
        assert observe(writer, config, active, finding, 1,
                       {"_receive_source": "native", "received_at": now.isoformat()}) is None
        writer.commit()
        completed = observe(other, config, active, finding, 2,
                            {"_receive_source": "native", "received_at": (now + timedelta(seconds=1)).isoformat()})
        assert completed["window_evidence_ids"] == [1, 2]
        alert_id = detection.emit(other, completed, 2, "192.0.2.1")
        settings = {"enabled": True, "url": "https://fixture.invalid"}
        build = lambda row, _: json.dumps({"alert": row["id"]})
        claim, _ = ticket_delivery.start(writer, alert_id, settings, build, lambda _: True, 3)
        assert ticket_delivery.start(other, alert_id, settings, build, lambda _: True, 3) is None
        assert ticket_delivery.finish(writer, alert_id, claim, 201, "FIXTURE-1", 3)
        assert other.execute("SELECT ticket_status,ticket_ref FROM alerts WHERE id=?", (alert_id,)).fetchone()["ticket_ref"] == "FIXTURE-1"
    finally:
        other.close()
        writer.close()


def test_source_summary_upgrade_and_dashboard_timeout(pg_cfg, monkeypatch):
    from datetime import datetime, timedelta, timezone
    import dashboard
    import storage_stats
    from tools.postgres_upgrade_existing import _upgrade_existing_owner_schema

    db.initialize(pg_cfg)
    now = datetime.now(timezone.utc)
    conn = db.connect(pg_cfg)
    try:
        # Simulate the previous schema on this disposable database only.
        conn.execute("DROP TRIGGER minisiem_track_log_sources ON logs")
        conn.execute("DROP TABLE log_source_last_seen")
        conn.execute("DELETE FROM schema_migrations WHERE version=43")
        conn.execute("INSERT INTO logs(received_at,source_ip,message) VALUES (?,?,?)",
                     ((now-timedelta(days=4)).isoformat(), "192.0.2.1", "pre-upgrade"))
        conn.commit()
    finally:
        conn.close()
    assert 43 in _upgrade_existing_owner_schema(pg_cfg)
    assert 43 in _upgrade_existing_owner_schema(pg_cfg)
    db.ensure_runtime_ready(pg_cfg)
    conn = db.connect(pg_cfg)
    try:
        assert storage_stats.silent_sources(conn, (now-timedelta(days=14)).isoformat(),
                                           (now-timedelta(days=3)).isoformat()) == (1, ["192.0.2.1"])
        conn.execute("INSERT INTO logs(received_at,source_ip,message) VALUES (?,?,?),(?,?,?),(?,?,?)",
                     (now.isoformat(), "192.0.2.1", "current",
                      (now-timedelta(days=8)).isoformat(), "192.0.2.1", "late replay",
                      "not a timestamp", "192.0.2.2", "malformed receipt"))
        conn.commit()
        row = conn.execute("SELECT source_ip,last_seen FROM log_source_last_seen").fetchone()
        assert row["source_ip"] == "192.0.2.1"
        assert row["last_seen"] == now.replace(second=0, microsecond=0)
        assert storage_stats.silent_sources(conn, (now-timedelta(days=14)).isoformat(),
                                           (now-timedelta(days=3)).isoformat()) == (0, [])
        assert storage_stats.log_total(conn)[1:] == (True, True)
        conn.execute("INSERT INTO logs(received_at,source_ip) VALUES (?,?)",
                     (now.isoformat(), "192.0.2.3"))
        conn.rollback()
        assert conn.execute("SELECT 1 FROM log_source_last_seen WHERE source_ip=?",
                            ("192.0.2.3",)).fetchone() is None
    finally:
        conn.close()

    cfg = dict(pg_cfg, postgres={**pg_cfg["postgres"], "dashboard_statement_timeout_ms": 1000})
    monkeypatch.setattr(dashboard, "DB_CONFIG", cfg)
    with dashboard.app.test_request_context("/api/stats"):
        stats = dashboard.api_stats().get_json()
        assert stats["has_logs"] and stats["total_logs_estimated"]
        assert stats["silent_sources"]["count"] == 0
        from health import siem_metrics
        assert siem_metrics(dashboard.get_conn(), cfg)["total_logs_estimated"]
    with dashboard.app.test_request_context("/api/logs"):
        with pytest.raises(psycopg2.errors.QueryCanceled) as cancelled:
            dashboard.get_conn().execute("SELECT pg_sleep(2)")
        response, status = dashboard.app.handle_user_exception(cancelled.value)
        assert status == 504 and response.json["code"] == "database_query_timeout"
    with dashboard.app.test_request_context("/api/logs"):
        assert dashboard.get_conn().execute("SELECT 1 AS ok").fetchone()["ok"] == 1
    background = db.connect(cfg)
    try:
        assert background.execute("SHOW statement_timeout").fetchone()["statement_timeout"] == "0"
    finally:
        background.close()


def test_projection_keeps_typed_values_without_writing_entity_tables(pg_cfg):
    import event_storage_v2 as es
    db.initialize(pg_cfg)
    conn = db.connect(pg_cfg)
    try:
        assert es.append_projection(conn, 1, {"source_ip": "192.0.2.1", "peer_ip": "192.0.2.2"},
                                    {"user": "Alice", "dpt": 443}, search_ready=True) == 1
        row = conn.execute("SELECT user_name, dst_port, asset_id, identity_id FROM security_events").fetchone()
        assert dict(row) == {"user_name": "Alice", "dst_port": 443, "asset_id": None, "identity_id": None}
        es.update_projection_fields(conn, 1, {}, {"user": "Bob"}, search_ready=True)
        assert conn.execute("SELECT user_name FROM security_events").fetchone()["user_name"] == "Bob"
        assert conn.execute("SELECT COUNT(*) AS n FROM assets").fetchone()["n"] == 0
        assert conn.execute("SELECT COUNT(*) AS n FROM identities").fetchone()["n"] == 0
    finally:
        conn.rollback()
        conn.close()


def test_split_roles_can_append_logs_but_not_write_entities(pg_cfg):
    from psycopg2 import sql
    from tools.postgres_privilege_boundary import _apply_grants

    db.initialize(pg_cfg)
    p = pg_cfg["postgres"]
    raw = psycopg2.connect(dbname=p["dbname"], **_admin())
    roles = {name: name + "_" + p["dbname"].rsplit("_", 1)[-1]
             for name in ("runtime", "ingest", "dashboard", "maintenance")}
    try:
        _apply_grants(raw, **{name + "_role": role for name, role in roles.items()})
        for identity in ("ingest", "dashboard"):
            with raw.cursor() as cur:
                cur.execute(sql.SQL("SET LOCAL ROLE {}").format(sql.Identifier(roles[identity])))
                cur.execute("INSERT INTO logs(received_at,source_ip) VALUES (%s,%s)",
                            ("2026-11-13T00:00:00+00:00", "192.0.2.3"))
                cur.execute("SELECT source_ip FROM log_source_last_seen")
                assert cur.fetchone()[0] == "192.0.2.3"
                cur.execute("""SELECT has_table_privilege(current_user,'assets','INSERT'),
                                      has_table_privilege(current_user,'identities','UPDATE'),
                                      has_table_privilege(current_user,'log_source_last_seen','DELETE')""")
                assert cur.fetchone() == (False, False, False)
            raw.rollback()
        for identity in ("runtime", "ingest", "dashboard", "maintenance"):
            with raw.cursor() as cur:
                for fn in ("minisiem_prune_log_sources", "minisiem_prune_ingest_receipts"):
                    cur.execute(f"SELECT has_function_privilege(%s,'public.{fn}(integer)','EXECUTE')",
                                (roles[identity],))
                    assert cur.fetchone()[0] is (identity == "maintenance"), (identity, fn)
                # Site ownership: appended by ingest only, never changed.
                cur.execute("""SELECT has_table_privilege(%s,'log_sites','SELECT'),
                                      has_table_privilege(%s,'log_sites','INSERT'),
                                      has_table_privilege(%s,'log_sites','UPDATE,DELETE,TRUNCATE')""",
                            (roles[identity],) * 3)
                assert cur.fetchone() == (True, identity == "ingest", False), identity
                # Split PowerShell blocks: stored and removed by the rules stage only.
                cur.execute("""SELECT has_table_privilege(%s,'script_fragments','SELECT'),
                                      has_table_privilege(%s,'script_fragments','INSERT,DELETE'),
                                      has_table_privilege(%s,'script_fragments','UPDATE,TRUNCATE')""",
                            (roles[identity],) * 3)
                assert cur.fetchone() == (True, identity == "ingest", False), identity
        import script_assembly
        with raw.cursor() as cur:
            cur.execute(sql.SQL("SET LOCAL ROLE {}").format(sql.Identifier(roles["ingest"])))
        from psycopg2.extensions import cursor as plain_cursor
        from psycopg2.extras import RealDictCursor
        raw.cursor_factory = RealDictCursor
        conn = db.Connection(raw, "postgres")
        from event_work import verify_privileges
        for identity, role in (("listener", roles["ingest"]), ("dashboard", roles["dashboard"]),
                               ("maintenance", roles["maintenance"])):
            conn.execute_raw('SET LOCAL ROLE "' + role + '"')
            checked = verify_privileges(conn, identity)
            assert checked["insert_fragments"] is (identity == "listener")
            assert checked["update_labels"] is (identity == "dashboard")
            raw.rollback()
        # A widened label grant is reported, not silently accepted.
        with raw.cursor() as cur:
            cur.execute(sql.SQL("GRANT UPDATE ON TABLE public.entity_labels TO {}").format(sql.Identifier(roles["ingest"])))
            cur.execute(sql.SQL("SET LOCAL ROLE {}").format(sql.Identifier(roles["ingest"])))
        with pytest.raises(RuntimeError, match="entity label privilege mismatch"):
            verify_privileges(conn, "listener")
        raw.rollback()
        with raw.cursor() as cur:
            cur.execute(sql.SQL("SET LOCAL ROLE {}").format(sql.Identifier(roles["ingest"])))
        base = {"event.kind": "script_execution", "host.name": "HMSWEB1", "script.id": "block-1", "script.parts": "2"}
        assert script_assembly.observe(conn, {**base, "script.part": "2", "script.text": "Down"}, 11, {"r1"}) is None
        assert script_assembly.observe(conn, {**base, "script.part": "2", "script.text": "dup"}, 12) is None
        done = script_assembly.observe(conn, {**base, "script.part": "1", "script.text": "IEX "}, 13)
        assert done["fields"]["script.text"] == "IEX Down" and done["log_ids"] == [13, 11]
        assert done["matched"] == {"r1"}
        assert conn.execute("SELECT COUNT(*) AS n FROM script_fragments").fetchone()["n"] == 0
        raw.rollback()
        raw.cursor_factory = plain_cursor
        with raw.cursor() as cur:
            cur.execute(sql.SQL("SET LOCAL ROLE {}").format(sql.Identifier(roles["maintenance"])))
            cur.execute("SELECT public.minisiem_prune_log_sources(15), public.minisiem_prune_ingest_receipts(30)")
            assert min(cur.fetchone()) >= 0
        raw.rollback()
    finally:
        raw.close()


def test_index_design_applied(pg_cfg):
    db.initialize(pg_cfg)
    idx = _index_names(pg_cfg)
    # Partial poller indexes and the dedup index are present.
    assert {"idx_alerts_ai_pending", "idx_alerts_ticket_pending",
            "idx_alerts_rule_id"} <= idx
    # Dead indexes are retired.
    assert "idx_se_fields_gin" not in idx
    assert "idx_se_event_time_brin" not in idx
    assert "idx_logs_severity" not in idx
    assert "idx_lf_field_value" not in idx
    assert not (idx & set(event_storage_v2.RETIRED_EVENT_INDEXES))
    assert {"idx_se_message_terms_gin", "idx_lf_exact_digest", "idx_lf_prefix_v2"} <= idx


def test_durable_ingest_receipts_jobs_and_split_permissions(pg_cfg, tmp_path):
    from psycopg2 import sql
    from ingest_journal import Journal
    from event_work import EventWorker, store_batch
    from ingest_settings_store import saved_settings, stage
    from listener import Storage
    from tools.postgres_privilege_boundary import _apply_grants
    from tools.postgres_upgrade_existing import _upgrade_existing_owner_schema

    db.initialize(pg_cfg)
    conn = db.connect(pg_cfg)
    conn.execute("DROP TABLE event_work, ingest_receipts")
    conn.execute("DELETE FROM schema_migrations WHERE version=45")
    conn.commit()
    conn.close()
    assert 45 in _upgrade_existing_owner_schema(pg_cfg)
    pg_cfg["ingest"] = {"spool_directory": str(tmp_path / "journal")}
    roles = {name: name + "_" + pg_cfg["postgres"]["dbname"].rsplit("_", 1)[-1]
             for name in ("runtime", "ingest", "dashboard", "maintenance")}
    raw = psycopg2.connect(dbname=pg_cfg["postgres"]["dbname"], **_admin())
    try:
        _apply_grants(raw, **{name + "_role": role for name, role in roles.items()})
        with raw.cursor() as cur:
            cur.execute(sql.SQL("SET LOCAL ROLE {}").format(sql.Identifier(roles["dashboard"])))
            cur.execute("SELECT has_table_privilege(current_user,'event_work','UPDATE'), "
                        "has_table_privilege(current_user,'ingest_receipts','INSERT')")
            assert cur.fetchone() == (False, False)
        raw.rollback()
    finally:
        raw.close()
    staged = db.connect(pg_cfg)
    try:
        with staged.raw.cursor() as cursor:
            cursor.execute(sql.SQL("SET LOCAL ROLE {}").format(sql.Identifier(roles["dashboard"])))
        stage(staged, pg_cfg, {"assignment_changes": {"192.0.2.1": 1}})
        staged.commit()
    finally:
        staged.close()
    journal = Journal(pg_cfg)
    journal.submit("critical evidence", "192.0.2.1")
    rows = journal.next_batch(0, 1)
    store = Storage(db_config=pg_cfg)
    try:
        store.conn.execute_raw('SET ROLE "' + roles["ingest"] + '"')
        store.conn.commit()
        assert saved_settings(store.conn, pg_cfg)["source_assignments"] == {"192.0.2.1": 1}
        store_batch(store, rows, lambda _: {})
        store_batch(store, rows, lambda _: {})
        assert store.conn.execute("SELECT COUNT(*) n FROM logs").fetchone()["n"] == 1
        store.conn.commit()
    finally:
        store.close()
    worker = EventWorker(pg_cfg)
    try:
        worker.real.execute_raw('SET ROLE "' + roles["ingest"] + '"')
        worker.real.commit()
        for stage in ("rules", "ioc", "forward"):
            assert worker.run_once(stage)
        assert worker.real.execute("SELECT log_id FROM event_work").fetchone() is None
    finally:
        worker.close()



def test_probe_batch_durable_with_split_postgres_roles(pg_cfg, tmp_path):
    from datetime import datetime, timezone
    from event_work import store_batch
    from ingest_journal import Journal
    from listener import Storage
    from probe_delivery import existing, submit
    from probe_registry import Registry, Reject, digest
    from sensor_probe import transport_contract as wire
    from tools.postgres_privilege_boundary import _apply_grants

    db.initialize(pg_cfg)
    pg_cfg["ingest"] = {"spool_directory": str(tmp_path / "journal")}
    roles = {name: name + "_" + pg_cfg["postgres"]["dbname"].rsplit("_", 1)[-1]
             for name in ("runtime", "ingest", "dashboard", "maintenance")}
    admin = psycopg2.connect(dbname=pg_cfg["postgres"]["dbname"], **_admin())
    try:
        _apply_grants(admin, **{name + "_role": role for name, role in roles.items()})
    finally:
        admin.close()

    dashboard = db.connect(pg_cfg)
    storage = Storage(db_config=pg_cfg)
    try:
        dashboard.execute_raw('SET ROLE "' + roles["dashboard"] + '"')
        dashboard.commit()
        reg = Registry(dashboard, "admin", "127.0.0.1")
        site = reg.create_site("Fixture")["site_id"]
        probe = reg.create_probe(site, "Fixture probe")["probe_id"]
        token = reg.issue(probe)["enrollment_token"]
        secret = "pr_" + uuid.uuid4().hex + uuid.uuid4().hex
        reg.enroll(token, digest(secret), "5.12", 1)
        reg.transition(probe, "approve")
        t = datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")
        events = [{"event_id": str(uuid.uuid4()), "received_at": t,
                   "source": {"sender_ip": "192.0.2.10", "sender_port": 514, "transport": "udp"},
                   "raw": "  test event " + str(i) + "  "} for i in range(256)]
        batch = {"protocol_version": 1, "probe_id": probe, "batch_id": str(uuid.uuid4()),
                 "created_at": t, "events": events}
        with pytest.raises(Reject, match="STORE_PENDING"):
            submit(reg, pg_cfg, secret, lambda: batch)
        dashboard.commit()
        storage.conn.execute_raw('SET ROLE "' + roles["ingest"] + '"')
        storage.conn.commit()
        journal = Journal(pg_cfg)
        rows = journal.next_batch(0, 1)
        store_batch(storage, rows, lambda _: {})
        store_batch(storage, rows, lambda _: {})
        journal.acknowledge(rows)
        status, receipt = submit(reg, pg_cfg, secret, lambda: batch)
        assert wire.ack(batch, receipt, status)["new_events"] == 256
        conn = storage.conn
        assert conn.execute("SELECT COUNT(*) AS n FROM ingest_receipts").fetchone()["n"] == 256
        assert conn.execute("SELECT COUNT(*) AS n FROM event_work").fetchone()["n"] == 256
        assert conn.execute("SELECT COUNT(*) AS n FROM security_events").fetchone()["n"] == 256
        assert conn.execute("SELECT raw FROM logs ORDER BY id LIMIT 1").fetchone()["raw"] == events[0]["raw"]
        assert conn.execute("SELECT MAX(version) AS n FROM schema_migrations").fetchone()["n"] == 45
        assert existing(dashboard, probe, batch["batch_id"])["stored"]
    finally:
        dashboard.close()
        storage.close()



def test_intelligent_probe_metadata_native_postgres(pg_cfg):
    from test_probe_ab import native_persistence

    db.initialize(pg_cfg)
    native_persistence(pg_cfg)


def test_site_viewer_boundary_native_postgres(pg_cfg, tmp_path):
    import auth
    from ingest_journal import Journal
    from listener import Storage
    from site_access import alerts, assignment, evidence, logs, set_assignment
    from test_site_access import cases

    pg_cfg["ingest"] = {"spool_directory": str(tmp_path / "site-journal")}
    db.initialize(pg_cfg)
    store = Storage(db_config=pg_cfg)
    try:
        (north, south), ids = cases(store, Journal(pg_cfg), pg_cfg)
        conn = store.conn
        conn.execute("INSERT INTO users(username,role,auth_source,created_at) VALUES(?,?,?,?)",
                     ("site-reader", "viewer", "local", "2026-12-14T00:00:00Z"))
        conn.commit()
        user = auth.get_user(conn, "site-reader")
        assert set_assignment(conn, user, [north], 0, "admin", "127.0.0.1")["sites"] == [north]
        assert assignment(conn, auth.get_user(conn, "site-reader"))["sites"] == [north]
        assert [r["id"] for r in logs(conn, [north], {}, 10)] == [ids[0]]
        assert [r["rule_name"] for r in alerts(conn, [north], 20)] == ["north-alert"]
        assert {r["rule_name"] for r in alerts(conn, [north, south], 20)} == {
            "north-alert", "south-alert", "mixed-alert"}
        assert evidence(conn, [north], ids[1]) is None
        assert evidence(conn, [north], ids[0])["site_id"] == north
        assert conn.execute("SELECT MAX(version) AS n FROM schema_migrations").fetchone()["n"] == 45
    finally:
        store.close()


def test_one_rule_counter_owner_across_postgres_receive_pools(pg_cfg):
    from event_work import EventWorker
    db.initialize(pg_cfg)
    first = EventWorker(pg_cfg)
    second = EventWorker(pg_cfg)
    try:
        assert len(first.owned_buckets) == 256
        assert not second.owned_buckets
        assert second.run_once("rules") is False
        first.close()
        first = None
        second._claim_rule_buckets()
        assert len(second.owned_buckets) == 256
    finally:
        if first:
            first.close()
        second.close()


def test_compact_search_fields_clock_and_literal_filters(pg_cfg, monkeypatch):
    from datetime import datetime, timedelta, timezone
    from urllib.parse import urlencode
    import dashboard
    from listener import Storage, parse_syslog

    db.initialize(pg_cfg)
    monkeypatch.setattr(dashboard, "DB_CONFIG", pg_cfg)
    dashboard.init_auth(None)          # session signing key; the test signs in below
    received = datetime.now(timezone.utc) - timedelta(minutes=5)
    literal = "!value*"
    script = ("測" * 2000) + "\nTAILTEXT"
    event = parse_syslog("event payload uniqueword", "192.0.2.11")
    event["received_at"] = received.isoformat()
    event["device_timestamp"] = (received + timedelta(days=8)).isoformat()
    store = Storage(db_config=pg_cfg)
    try:
        a = store.insert_log(event, {"act": "deny", "tag": literal, "script.text": script})
        b = store.insert_log(event, {"act": "allow", "tag": "value", "zone": "remote"})
        c = store.insert_log(event, {"act": "deny", "tag": "other"})
        legacy = store.insert_log(event, {"act": "deny", "tag": literal})
    finally:
        store.close()
    conn = db.connect(pg_cfg)
    try:
        conn.execute("UPDATE security_events SET search_fields=NULL WHERE legacy_log_id=?", (legacy,))
        conn.commit()
        row = conn.execute(
            "SELECT event_time, device_event_time, message, raw FROM security_event_logs WHERE id=?", (a,),
        ).fetchone()
        assert row["event_time"] == received
        assert row["device_event_time"] == received + timedelta(days=8)
        assert row["message"] == event["message"] and row["raw"] == event["raw"]
    finally:
        conn.close()
    client = dashboard.app.test_client()

    from session_helpers import sign_in
    sign_in(dashboard, client)

    def search(expected, **filters):
        response = client.get("/api/logs?" + urlencode({"page": 1, **filters}))
        assert response.status_code == 200, response.get_json()
        assert {r["id"] for r in response.get_json()["items"]} == expected

    search({a, b, c, legacy}, q="uniqueword")
    search({b, c}, f_act="deny", f_zone="remote", fne_tag=literal, fc_op="or")
    search({a, legacy}, feq_tag=literal)
    search({a}, **{"f_script.text": "*tailtext*"})
    search({a}, **{"feq_script.text": script})
    search({a}, **{"f_script.text": ("測" * 1000) + "*"})
    search({a}, ids=str(a))
    search({a, b, c, legacy}, source_ip="192.0.2.11/31")


def test_owner_upgrade_removes_only_verified_duplicate_evidence(pg_cfg):
    from tools.postgres_upgrade_existing import _upgrade_existing_owner_schema

    db.initialize(pg_cfg)
    conn = db.connect(pg_cfg)
    try:
        conn.execute("DELETE FROM schema_migrations WHERE version=44")
        log_id = conn.insert_returning_id(
            "INSERT INTO logs(received_at,message,raw) VALUES (?,?,?)",
            ("2026-11-13T00:00:00+00:00", "legacy message", "raw original"),
        )
        conn.execute("ALTER TABLE security_events ADD COLUMN message TEXT, ADD COLUMN raw_event TEXT")
        conn.execute("CREATE INDEX idx_se_type_time ON security_events(event_type,event_time DESC)")
        conn.execute(
            """INSERT INTO security_events(legacy_log_id,event_time,ingested_at,message,raw_event)
               VALUES (?,now(),now(),'legacy message','unmatched evidence')""", (log_id,),
        )
        conn.commit()
        with pytest.raises(RuntimeError, match="contains evidence missing from or different from logs"):
            _upgrade_existing_owner_schema(pg_cfg)
        assert conn.execute("SELECT raw_event FROM security_events").fetchone()["raw_event"] == "unmatched evidence"
        conn.execute("UPDATE security_events SET raw_event='raw original'")
        conn.commit()
        assert 44 in _upgrade_existing_owner_schema(pg_cfg)
        assert 44 in _upgrade_existing_owner_schema(pg_cfg)
        assert not db.postgres_schema_has_column(conn.raw, "security_events", "raw_event")
        assert not db.postgres_schema_has_column(conn.raw, "security_events", "message")
        row = conn.execute("SELECT id,raw,message FROM security_event_logs WHERE message_terms @@ to_tsquery('simple','legacy')").fetchone()
        assert dict(row) == {"id": log_id, "raw": "raw original", "message": "legacy message"}
        assert "idx_se_type_time" not in _index_names(pg_cfg)
    finally:
        conn.close()


def test_compact_projection_archive_move_keeps_original_evidence(pg_cfg, tmp_path):
    from datetime import datetime, timedelta, timezone
    import archive
    from listener import Storage, parse_syslog

    db.initialize(pg_cfg)
    cfg = {**pg_cfg, "archive": {"enabled": True, "directory": str(tmp_path),
                                "hot_days": 1, "mode": "move"}}
    now = datetime.now(timezone.utc)
    event = parse_syslog("original message", "192.0.2.8")
    event["received_at"] = (now - timedelta(days=2)).isoformat()
    storage = Storage(db_config=cfg)
    try:
        log_id = storage.insert_log(event, {"script.text": "a" * 4096 + "tail"})
        result = archive.run_archive_cycle(storage, cfg, now=now)
        assert result["hot_evicted"] == 1, result
        assert storage.conn.execute("SELECT id FROM security_event_logs WHERE id=?", (log_id,)).fetchone() is None
        segment = archive.list_segments(storage.conn, ids=[log_id])[0]
        archived = archive.open_archive(segment["path"])
        try:
            row = archived.execute("SELECT message,raw FROM logs WHERE id=?", (log_id,)).fetchone()
            assert (row["message"], row["raw"]) == (event["message"], event["raw"])
            field = archived.execute("SELECT value FROM log_fields WHERE log_id=?", (log_id,)).fetchone()
            assert field["value"].endswith("tail")
        finally:
            archived.close()
    finally:
        storage.close()


def test_schema45_archive_move_waits_for_field_reindex(pg_cfg, tmp_path):
    from datetime import datetime, timedelta, timezone
    from psycopg2 import sql
    import archive
    from listener import Storage, parse_syslog
    from tools.postgres_privilege_boundary import _apply_grants

    db.initialize(pg_cfg)
    suffix = pg_cfg["postgres"]["dbname"].rsplit("_", 1)[-1]
    roles = {name + "_role": f"{name}_{suffix}" for name in (
        "runtime", "ingest", "dashboard", "maintenance",
    )}
    owner = psycopg2.connect(dbname=pg_cfg["postgres"]["dbname"], **_admin())
    try:
        _apply_grants(owner, **roles)
    finally:
        owner.close()
    cfg = {**pg_cfg, "archive": {
        "enabled": True, "directory": str(tmp_path), "hot_days": 1, "mode": "move",
    }}
    now = datetime.now(timezone.utc)
    event = parse_syslog("original evidence", "192.0.2.8")
    event["received_at"] = (now - timedelta(days=2)).isoformat()
    storage = Storage(db_config=cfg)
    reindex = db.connect(cfg)
    try:
        log_id = storage.insert_log(event, {"user": "Straße"})
        storage.commit_locked()
        with storage.conn.raw.cursor() as cursor:
            cursor.execute(sql.SQL("SET ROLE {}").format(sql.Identifier(roles["maintenance_role"])))
        storage.commit_locked()
        assert reindex.execute("SELECT MAX(version) n FROM schema_migrations").fetchone()["n"] == 45
        archive.lock_field_mutation(reindex)
        first = archive.run_archive_cycle(storage, cfg, now=now)
        assert first["hot_evicted"] == 0 and "Field update" in first["error"]
        assert not archive.list_segments(storage.conn, ids=[log_id])
        reindex.commit()
        second = archive.run_archive_cycle(storage, cfg, now=now)
        assert second["hot_evicted"] == 1, second
    finally:
        reindex.close()
        storage.rollback_locked()
        storage.conn.execute("RESET ROLE")
        storage.commit_locked()
        storage.close()


def test_dashboard_sample_restores_request_transaction_on_error(pg_cfg):
    db.initialize(pg_cfg)
    conn = db.connect_dashboard(pg_cfg)
    try:
        before = conn.execute("SHOW statement_timeout").fetchone()["statement_timeout"]
        assert db.read_dashboard_sample(conn, pg_cfg, lambda c: c.execute(
            "SHOW statement_timeout"
        ).fetchone()["statement_timeout"]) == "3s"
        with pytest.raises(psycopg2.Error):
            db.read_dashboard_sample(conn, pg_cfg, lambda c: c.execute("SELECT 1/0"))
        assert conn.execute("SHOW statement_timeout").fetchone()["statement_timeout"] == before
        assert conn.execute("SELECT 1 AS n").fetchone()["n"] == 1
    finally:
        conn.close()


def test_bootstrap_object_ownership_verification_runs(pg_cfg):
    """Regression: the fresh-bootstrap SCHEMA_VERIFIED gate must not crash.

    `_verify_object_ownership` passes a params tuple, so its ``LIKE 'pg_%'`` /
    ``'sql_%'`` literals must be doubled (``%%``) or psycopg2 raises
    ``IndexError: tuple index out of range`` and aborts every PostgreSQL
    install before grants are applied.
    """
    from tools import postgres_bootstrap as bs

    db.initialize(pg_cfg)
    pg = pg_cfg["postgres"]
    raw = psycopg2.connect(
        host=pg["host"], port=pg["port"], user=pg["user"],
        password=pg["password"], dbname=pg["dbname"])
    try:
        rows = bs._verify_object_ownership(raw, pg["user"])
        # Owner created every object, so nothing is mis-owned.
        assert rows == [], rows
    finally:
        raw.close()


def test_field_search_is_case_insensitive_via_alias(pg_cfg):
    """Regression: a mixed-case host that lives only in an alias field must
    match. Before the case-fold fix, `DC01` returned zero rows on PostgreSQL."""
    import dashboard
    db.initialize(pg_cfg)
    conn = db.connect(pg_cfg)
    try:
        event = {
            "received_at": "2026-09-20T10:00:00Z", "source_ip": "10.0.0.5",
            "peer_ip": "10.0.0.5", "format": "json", "priority": 134,
            "facility": "local0", "severity": "warning",
            "device_timestamp": "2026-09-20T10:00:00Z", "hostname": "",
            "destination": "", "app_name": "nxlog", "proc_id": "", "msg_id": "",
            "message": "logon", "raw": "{}",
        }
        new_id = conn.insert_returning_id(
            "INSERT INTO logs (received_at,source_ip,peer_ip,format,priority,"
            "facility,severity,device_timestamp,hostname,destination,app_name,"
            "proc_id,msg_id,message,raw) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (event["received_at"], event["source_ip"], event["peer_ip"],
             event["format"], event["priority"], event["facility"],
             event["severity"], event["device_timestamp"], event["hostname"],
             event["destination"], event["app_name"], event["proc_id"],
             event["msg_id"], event["message"], event["raw"]))
        normalize.write_fields(conn, int(new_id), {"computer": "DC01"})
        event_storage_v2.append_projection(conn, int(new_id), event, {"computer": "DC01"})
        conn.commit()

        orig = dashboard.get_search_aliases
        dashboard.get_search_aliases = lambda: {"source": [], "host": ["computer"], "destination": []}
        try:
            for term in ("DC01", "dc01", "Dc01"):
                clause, params = dashboard._concept_clause(
                    "l.hostname", "host", term, False, backend="postgres_v2")
                row = conn.execute(
                    f"SELECT count(*) AS c FROM security_event_logs l WHERE {clause}",
                    params).fetchone()
                count = row["c"] if isinstance(row, dict) else row[0]
                assert count == 1, f"host search {term!r} returned {count}, expected 1"
        finally:
            dashboard.get_search_aliases = orig
    finally:
        conn.close()


def test_detection_config_and_concurrent_duplicate_evidence(pg_cfg):
    """Independent PostgreSQL sessions must link one process to one alert."""
    import json
    from concurrent.futures import ThreadPoolExecutor
    from datetime import datetime, timezone
    import detection
    from listener import Storage, parse_syslog
    db.initialize(pg_cfg)
    store = Storage(db_config=pg_cfg)
    try:
        saved = detection.save_config(store.conn, detection.defaults(), "pg-fixture")
        assert saved["revision"] == 1
        raw = json.dumps({"EventID": 4688, "Channel": "Security", "SourceName": "Microsoft-Windows-Security-Auditing",
                          "Hostname": "web-fixture", "EventTime": datetime.now(timezone.utc).isoformat(),
                          "NewProcessName": "cmd.exe", "ParentProcessName": "tomcat7.exe", "NewProcessId": "100", "ProcessId": "50"})
        event = parse_syslog(raw, "192.0.2.10")
        ids = [store.insert_log(event, fields=event["_normalized"]) for _ in range(2)]
        finding = detection.evaluate(saved, event["_normalized"])["findings"][0]
        fields = {role: "field." + role for role in ("actor", "target", "session", "operation")}
        finding["correlation"] = {"fields": fields, "window_seconds": 15}
        finding["fields"].update({key: role + "_fixture" for role, key in fields.items()})
        def emit(log_id):
            conn = db.connect(pg_cfg)
            try:
                return detection.emit(conn, finding, log_id, "192.0.2.10")
            finally:
                conn.close()
        with ThreadPoolExecutor(max_workers=2) as pool:
            emitted = list(pool.map(emit, ids))
        assert emitted[0] == emitted[1]
        row = store.conn.execute("SELECT log_ids,description FROM alerts WHERE id=?", (emitted[0],)).fetchone()
        assert set(map(int, row["log_ids"].split(","))) == set(ids)
        assert detection.describe_alert(dict(row))["detection_evidence"]["evidence_revision"] == 2
        # Hold the alert lock while a new emitter waits. ACK commits revision 2;
        # the emitter must then observe it, append revision 3 and reopen.
        import saac
        from dashboard import _apply_alert_workflow
        third = store.insert_log(event)
        review_conn = db.connect(pg_cfg)
        try:
            locked = saac.lock_alert(review_conn, emitted[0])
            req = {"requested": "acknowledged", "shown_revision": 2, "confirm_review": False,
                   "assignee_supplied": False, "note": "", "outcome": ""}
            with ThreadPoolExecutor(max_workers=1) as pool:
                pending = pool.submit(emit, third)
                _apply_alert_workflow(review_conn, locked, req, "fixture-user", datetime.now(timezone.utc).isoformat())
                review_conn.commit()
                assert pending.result(timeout=10) == emitted[0]
        finally:
            review_conn.close()
        row = store.conn.execute("SELECT * FROM alerts WHERE id=?", (emitted[0],)).fetchone()
        latest = detection.describe_alert(dict(row))
        assert latest["workflow_status"] == "new"
        assert latest["detection_evidence"]["reviewed_revision"] == 2
        assert latest["detection_evidence"]["renotify_revision"] == 3
    finally:
        store.close()


def test_concurrent_json_feed_queue_claims_and_publishes_once(pg_cfg, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    import ioc_connector as connector
    import ioc_quality

    db.initialize(pg_cfg)
    conn = db.connect(pg_cfg)
    try:
        fid = conn.insert_returning_id("INSERT INTO ioc_feeds(name,url,enabled) VALUES(?,?,1)",
                                       ("Fixture", "https://feed.invalid"))
        connector.save_profile(conn, fid, {"mapping": {
            "records": "records", "value": "value", "type": "type", "tlp": "tlp",
        }})
        conn.commit()

        def queue():
            current = db.connect(pg_cfg)
            try:
                job, created = connector.enqueue(current, fid, "fixture-admin")
                current.commit()
                return job["id"], created
            finally:
                current.close()

        with ThreadPoolExecutor(max_workers=2) as pool:
            ids = [future.result(10) for future in [pool.submit(queue), pool.submit(queue)]]
        assert ids[0][0] == ids[1][0]
        assert sum(created for _, created in ids) == 1
        monkeypatch.setattr(connector, "_request", lambda *args: ({
            "records": [{"type": "domain", "value": "fixture.test", "tlp": "CLEAR"}],
        }, 42))

        def run():
            return connector.run_pending(lambda: db.connect(pg_cfg), lambda feed: (feed["url"], {}))

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = [future.result(15) for future in [pool.submit(run), pool.submit(run)]]
        assert sum(results) == 1
        result = ioc_quality.get(conn, connector.JOB + str(fid))
        assert result["state"] == "SUCCEEDED" and result["counts"]["created"] == 1
        assert conn.execute("SELECT COUNT(*) AS n FROM iocs").fetchone()["n"] == 1
    finally:
        conn.close()


def test_operator_receipt_clock_literal_filters_and_cloud_source(pg_cfg, monkeypatch):
    """An incident window must survive a skewed device clock and field lookup."""
    from datetime import datetime, timedelta, timezone
    import dashboard
    from listener import Storage, parse_syslog
    db.initialize(pg_cfg)
    store = Storage(db_config=pg_cfg)
    now = datetime.now(timezone.utc).replace(microsecond=0)
    try:
        event = parse_syslog("cloud evidence", "cloud-source")
        event.update(received_at=now.isoformat(), device_timestamp=(now-timedelta(days=2)).isoformat(), hostname="WEB1")
        log_id = store.insert_log(event, fields={"query": "!special*%", "user.name": "alice"})
        monkeypatch.setattr(dashboard, "DB_CONFIG", pg_cfg)
        args = {"clock": "received", "from": (now-timedelta(minutes=5)).isoformat(), "to": (now+timedelta(minutes=5)).isoformat(),
                "peer": "cloud-source", "fields": "query,user.name"}
        for key, value in (("feq_query", "!special*%"), ("fpre_query", "!special*"), ("fcontains_query", "special*%")):
            rows = dashboard._query_logs_extracted({**args, key: value}, 10, "id,received_at,peer_ip,hostname")
            assert [row["id"] for row in rows] == [log_id]
            assert datetime.fromisoformat(rows[0]["received_at"]) == now
            assert rows[0]["extracted"]["user.name"] == "alice"
        from urllib.parse import urlencode
        with dashboard.app.test_request_context("/api/logs/facets?"+urlencode({**args,"field":"query"})):
            values = dashboard.api_logs_facets().get_json()["values"]
            assert values == [{"value":"!special*%","count":1}]
        import ai_soc
        result=ai_soc.gather_named_investigation(store.conn,"alice","account",args["from"],args["to"])
        assert [row["id"] for row in result["events"]] == [log_id]
    finally:
        store.close()


def test_operator_work_observations_use_original_receive_source(pg_cfg, tmp_path):
    import collection_status
    from ingest_journal import Journal
    from listener import Storage
    from event_work import store_batch
    db.initialize(pg_cfg)
    pg_cfg["ingest"] = {"spool_directory": str(tmp_path / "spool")}
    journal=Journal(pg_cfg)
    journal.submit("actor 203.0.113.5", "Cloud-Source")
    store=Storage(db_config=pg_cfg)
    try:
        batch=journal.next_batch(0,1)
        store_batch(store,batch,lambda _: {})
        journal.acknowledge(batch)
        rows,partial,failures=collection_status.work_snapshot(store.conn)
        assert rows[0]["source"]=="cloud-source" and rows[0]["rules_pending"]==1
        assert not partial and not failures
    finally:
        store.close()

def test_source_summary_keys_senders_never_deadlocks_and_prunes(pg_cfg):
    import threading
    from datetime import datetime, timedelta, timezone

    db.initialize(pg_cfg)
    p = pg_cfg["postgres"]
    connect = lambda: psycopg2.connect(dbname=p["dbname"], **_admin())  # noqa: E731
    ins = "INSERT INTO logs(received_at, source_ip, peer_ip, message, raw) VALUES (%s,%s,%s,'x','x')"
    now = datetime.now(timezone.utc).replace(second=0, microsecond=0)
    old, new = (now - timedelta(minutes=5)).isoformat(), now.isoformat()

    seed = connect()
    with seed.cursor() as cur:
        # A firewall (peer) reporting two attacker addresses, and an API source.
        cur.execute(ins, (old, "203.0.113.1", "10.0.0.1"))
        cur.execute(ins, (old, "203.0.113.2", "10.0.0.2"))
        cur.execute(ins, (old, "sophos", ""))
        cur.execute("SELECT source_ip FROM log_source_last_seen ORDER BY 1")
        assert [r[0] for r in cur.fetchall()] == ["10.0.0.1", "10.0.0.2", "sophos"]
    seed.commit()

    # Two batched writers touch the same senders in opposite order.
    a, b, outcome = connect(), connect(), {}
    a.cursor().execute(ins, (new, "198.51.100.1", "10.0.0.1"))
    b.cursor().execute(ins, (new, "198.51.100.2", "10.0.0.2"))

    def second_half():
        try:
            a.cursor().execute(ins, (new, "198.51.100.1", "10.0.0.2"))
            a.commit()
            outcome["a"] = "ok"
        except Exception as exc:  # noqa: BLE001
            outcome["a"] = type(exc).__name__

    t = threading.Thread(target=second_half)
    t.start()
    t.join(0.5)
    b.cursor().execute(ins, (new, "198.51.100.2", "10.0.0.1"))
    b.commit()
    t.join(5)
    assert outcome == {"a": "ok"}
    with seed.cursor() as cur:
        cur.execute("SELECT source_ip, last_seen FROM log_source_last_seen WHERE source_ip LIKE '10.%' ORDER BY 1")
        assert [(r[0], r[1]) for r in cur.fetchall()] == [("10.0.0.1", now), ("10.0.0.2", now)]

        # Pruning is bounded and removes only senders older than the window.
        cur.execute("UPDATE log_source_last_seen SET last_seen = now() - interval '20 days' WHERE source_ip='sophos'")
        cur.execute("SELECT public.minisiem_prune_log_sources(15)")
        assert cur.fetchone()[0] == 1
        cur.execute("SELECT count(*) FROM log_source_last_seen")
        assert cur.fetchone()[0] == 2
    seed.commit()
    with seed.cursor() as cur:
        with pytest.raises(psycopg2.Error):
            cur.execute("SELECT public.minisiem_prune_log_sources(3)")
    seed.rollback()
    for c in (a, b, seed):
        c.close()


def test_source_summary_rekeys_an_older_source_ip_summary(pg_cfg):
    from datetime import datetime, timedelta, timezone
    import storage_stats

    db.initialize(pg_cfg)
    now = datetime.now(timezone.utc)
    conn = db.connect(pg_cfg)
    try:
        conn.execute("INSERT INTO logs(received_at,source_ip,peer_ip,message) VALUES (?,?,?,?)",
                     ((now - timedelta(days=4)).isoformat(), "203.0.113.9", "10.0.0.7", "old"))
        # The previous release keyed rows by source_ip and set no marker.
        conn.execute("DELETE FROM log_source_last_seen")
        conn.execute("INSERT INTO log_source_last_seen VALUES ('203.0.113.9', now() - interval '4 days')")
        conn.execute("COMMENT ON TABLE log_source_last_seen IS NULL")
        conn.commit()
        for statement in storage_stats.postgres_schema_statements():
            conn.execute(statement)
        conn.commit()
        assert storage_stats.silent_sources(conn, (now - timedelta(days=14)).isoformat(),
                                            (now - timedelta(days=3)).isoformat()) == (1, ["10.0.0.7"])
    finally:
        conn.close()


def test_playbook_scan_pages_and_all_history_steps_on_postgres(pg_cfg, monkeypatch):
    from datetime import datetime, timedelta, timezone
    import contextlib
    import io
    from werkzeug.datastructures import MultiDict
    import correlations
    import dashboard
    from listener import Storage, parse_syslog

    db.initialize(pg_cfg)
    now = datetime.now(timezone.utc)
    with contextlib.redirect_stdout(io.StringIO()):
        storage = Storage(db_config=pg_cfg)
        for i, days in enumerate([0, 0, 0, 3, 3, 40, 400]):
            ev = parse_syslog(f"<38>Nov 14 10:00:00 web01 sshd[1]: Failed password for root from 203.0.113.{i} port 22",
                              "10.0.0.5")
            ev["received_at"] = (now - timedelta(days=days, minutes=i)).isoformat()
            ev["device_timestamp"] = ""
            storage.insert_log(ev, fields={"act": "deny"})
        storage.conn.commit()
        storage.close()

    conn = db.connect(pg_cfg)
    try:
        monkeypatch.setattr(correlations, "PAGE_ROWS", 2)
        out = correlations.run_correlation(conn, {"type": "threshold", "pattern": "failed password",
                                                  "group_by": "hostname", "threshold": 1,
                                                  "window_minutes": 5 * 1440})
        assert out["coverage"]["complete"] and out["coverage"]["scanned"] == 5
        assert out["groups"][0]["count"] == 5
        out = correlations.run_correlation(conn, {"type": "threshold", "pattern": "failed password",
                                                  "group_by": "hostname", "threshold": 1,
                                                  "window_minutes": 5 * 1440}, scan_limit=3)
        assert not out["coverage"]["complete"] and out["groups"][0]["count"] == 3
    finally:
        conn.close()

    monkeypatch.setattr(dashboard, "DB_CONFIG", pg_cfg)
    cols = "id, received_at, source_ip, message"
    with dashboard.app.test_request_context("/"):
        stepped = dashboard._query_logs_extracted(MultiDict([("f_act", "deny"), ("scope", "all")]), 4, cols)
        unbounded = dashboard._query_logs_window(MultiDict([("f_act", "deny"), ("scope", "all")]), 4, cols)
        assert [r["id"] for r in stepped] == [r["id"] for r in unbounded] and len(stepped) == 4
        everything = dashboard._query_logs_extracted(MultiDict([("f_act", "deny"), ("scope", "all")]), 50, cols)
        assert len(everything) == 7


def test_site_evidence_uses_log_sites_and_receipts_are_pruned(pg_cfg):
    from datetime import datetime, timedelta, timezone
    import event_work
    import site_access

    db.initialize(pg_cfg)
    now = datetime.now(timezone.utc)
    north, south = str(uuid.uuid4()), str(uuid.uuid4())
    conn = db.connect(pg_cfg)
    try:
        ids = []
        for i, site in enumerate([north, north, south]):
            log_id = conn.insert_returning_id(
                "INSERT INTO logs(received_at,source_ip,message,raw) VALUES (?,?,?,?)",
                (now.isoformat(), "192.0.2.12", f"site event {i}", "raw"))
            conn.execute("INSERT INTO log_sites(log_id,site_id,received_at,committed_at,receipt_id,payload_sha256) "
                         "VALUES (?,?,?,?,?,?)", (log_id, site, now.isoformat(), now.isoformat(),
                                                  f"probe:p:event:{i}", "0" * 64))
            ids.append(log_id)
        unscoped = conn.insert_returning_id("INSERT INTO logs(received_at,source_ip,message) VALUES (?,?,?)",
                                            (now.isoformat(), "192.0.2.13", "no site"))
        for rule, log_ids in (("north", f"{ids[0]},{ids[1]}"), ("mixed", f"{ids[0]},{ids[2]}"),
                              ("unscoped", str(unscoped)), ("malformed", f"{ids[0]},x1"), ("empty", "")):
            conn.execute("INSERT INTO alerts(created_at,rule_name,severity,description,log_ids) VALUES (?,?,?,?,?)",
                         (now.isoformat(), rule, "warning", "d", log_ids))
        conn.commit()

        rows = site_access.logs(conn, [north], {}, 10)
        assert [r["id"] for r in rows] == [ids[1], ids[0]] and {r["site_id"] for r in rows} == {north}
        assert [r["id"] for r in site_access.logs(conn, [north, south], {}, 2)] == [ids[2], ids[1]]
        assert site_access.evidence(conn, [south], ids[0]) is None
        assert site_access.evidence(conn, [north], ids[0])["site_id"] == north
        assert [a["rule_name"] for a in site_access.alerts(conn, [north], 10)] == ["north"]
        assert sorted(a["rule_name"] for a in site_access.alerts(conn, [north, south], 10)) == ["mixed", "north"]

        # The site query reads log_sites through its index, not ingest_receipts.
        plan = "\n".join(r["QUERY PLAN"] for r in conn.execute(
            "EXPLAIN SELECT log_id FROM log_sites s WHERE s.site_id = ? ORDER BY s.log_id DESC LIMIT 10",
            (north,)).fetchall())
        assert "idx_log_sites_site" in plan or "Seq Scan" in plan   # tiny tables may still seq-scan
        conn.rollback()

        old, fresh = (now - timedelta(days=45)).isoformat(), now.isoformat()
        for key, stamp in (("old", old), ("fresh", fresh)):
            conn.execute("INSERT INTO ingest_receipts(receipt_id,payload_sha256,source_key,log_id,committed_at) "
                         "VALUES (?,?,?,?,?)", (key, "0" * 64, "src", ids[0], stamp))
        conn.commit()
        assert conn.execute("SELECT public.minisiem_prune_ingest_receipts(?) AS n",
                            (event_work.RECEIPT_RETENTION_DAYS,)).fetchone()["n"] == 1
        assert [r["receipt_id"] for r in conn.execute("SELECT receipt_id FROM ingest_receipts").fetchall()] == ["fresh"]
        conn.commit()
        with pytest.raises(Exception):
            conn.execute("SELECT public.minisiem_prune_ingest_receipts(1)")
        conn.rollback()
    finally:
        conn.close()


def test_log_sites_backfill_from_earlier_receipts(pg_cfg):
    from datetime import datetime, timezone
    import event_work

    db.initialize(pg_cfg)
    site = str(uuid.uuid4())
    now = datetime.now(timezone.utc).isoformat()
    conn = db.connect(pg_cfg)
    try:
        log_id = conn.insert_returning_id("INSERT INTO logs(received_at,source_ip,message) VALUES (?,?,?)",
                                          (now, "192.0.2.12", "earlier probe event"))
        conn.execute("INSERT INTO ingest_receipts(receipt_id,payload_sha256,source_key,log_id,committed_at) "
                     "VALUES (?,?,?,?,?)", (f"probe:{uuid.uuid4()}:event:{uuid.uuid4()}", "0" * 64,
                                            f"site:{site}:ip:192.0.2.12", log_id, now))
        conn.execute("INSERT INTO ingest_receipts(receipt_id,payload_sha256,source_key,log_id,committed_at) "
                     "VALUES (?,?,?,?,?)", ("syslog:x", "0" * 64, "192.0.2.12", log_id + 1, now))
        conn.execute("DELETE FROM log_sites")
        conn.commit()
        for statement in event_work.schema_statements():
            db._execute_schema_sql(conn, statement)
        conn.commit()
        rows = [dict(r) for r in conn.execute(
            "SELECT log_id, site_id, received_at, receipt_id, payload_sha256 FROM log_sites").fetchall()]
        assert len(rows) == 1 and rows[0]["log_id"] == log_id and rows[0]["site_id"] == site
        assert rows[0]["received_at"] == now and rows[0]["receipt_id"].startswith("probe:")
        assert rows[0]["payload_sha256"] == "0" * 64
    finally:
        conn.close()


def test_ioc_match_evidence_moves_out_of_app_config_on_postgres(pg_cfg):
    import json
    from datetime import datetime, timezone

    db.initialize(pg_cfg)
    conn = db.connect(pg_cfg)
    try:
        now = datetime.now(timezone.utc).isoformat()
        ioc = conn.insert_returning_id(
            "INSERT INTO iocs(ioc_type,value,value_norm,threat,source,severity,enabled,created_at) "
            "VALUES ('ip','198.51.100.7','198.51.100.7','t','manual','warning',1,?)", (now,))
        match = conn.insert_returning_id(
            "INSERT INTO ioc_matches(matched_at,ioc_id,ioc_type,ioc_value,threat,log_id) VALUES (?,?,?,?,?,?)",
            (now, ioc, "ip", "198.51.100.7", "t", 77))
        conn.execute("INSERT INTO app_config(key,value) VALUES (?,?)",
                     (f"ioc_match_evidence_v1:77:{ioc}", json.dumps({"match_id": match, "decision": "RECORDED"})))
        conn.execute("INSERT INTO app_config(key,value) VALUES ('unrelated_setting','not json')")
        conn.commit()
        db.ensure_ioc_match_evidence_schema(conn)
        row = conn.execute("SELECT evidence FROM ioc_matches WHERE id=?", (match,)).fetchone()
        assert json.loads(row["evidence"])["decision"] == "RECORDED"
        keys = [r["key"] for r in conn.execute("SELECT key FROM app_config WHERE key LIKE ? OR key='unrelated_setting'",
                                               ("ioc_match_evidence_v1:%",)).fetchall()]
        assert keys == ["unrelated_setting"]
        # Duplicate protection now comes from the partial unique index.
        with pytest.raises(Exception):
            conn.execute("INSERT INTO ioc_matches(matched_at,ioc_id,log_id,evidence) VALUES (?,?,?,?)",
                         (now, ioc, 77, "{}"))
        conn.rollback()
    finally:
        conn.close()


def test_field_row_allow_list_keeps_search_display_and_reindex_complete(pg_cfg, monkeypatch):
    """Unlisted fields lose their rows but stay searchable from the JSONB copy."""
    from datetime import datetime, timedelta, timezone
    from urllib.parse import urlencode
    import dashboard
    import field_rows
    import normalize
    import json
    from listener import Storage, parse_syslog
    from normalize import FieldIndexer
    from session_helpers import sign_in

    db.initialize(pg_cfg)
    monkeypatch.setattr(dashboard, "DB_CONFIG", pg_cfg)
    dashboard.init_auth(None)
    field_rows.forget_cache()
    def insert(**fields):
        # Fields come from the raw JSON, so a reindex can rebuild them.
        event = parse_syslog(json.dumps({"msg": "allowlist payload", **fields}), "192.0.2.21")
        event["received_at"] = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
        store = Storage(db_config=pg_cfg)
        try:
            return store.insert_log(event, FieldIndexer(store, background=False).extract(event))
        finally:
            store.close()

    def rows(log_id):
        conn = db.connect(pg_cfg)
        try:
            return {r["field"] for r in conn.execute("SELECT field FROM log_fields WHERE log_id=?", (log_id,))}
        finally:
            conn.close()

    before = insert(act="deny", zone="remote-office", SrcIP="198.51.100.4")
    client = dashboard.app.test_client()
    sign_in(dashboard, client)
    saved = client.post("/api/field-rows", json={"enabled": True, "fields": ["act"]},
                        headers={"X-CSRF-Token": "t"})
    assert saved.status_code == 200, saved.get_json()
    assert saved.get_json()["reads_from_copy"] is True
    during = insert(act="allow", zone="remote-lab", SrcIP="198.51.100.5", user="Alice")
    other = insert(act="allow", zone="hq")
    # Only listed and core fields (case-insensitive) get rows for new events.
    assert rows(before) >= {"msg", "act", "zone", "srcip"}
    assert "zone" not in rows(during) and "msg" not in rows(during)
    assert rows(during) >= {"act", "srcip", "user"}

    def search(expected, **filters):
        response = client.get("/api/logs?" + urlencode({"page": 1, **filters}))
        assert response.status_code == 200, response.get_json()
        assert {r["id"] for r in response.get_json()["items"]} == expected
        return response.get_json()["items"]

    search({before, during}, fpre_zone="remote")
    search({during}, fcontains_zone="lab")
    search({other}, feq_zone="hq")
    search({other}, fne_zone="remote-office", f_act="allow", fc_op="and", **{"f_zone": "h*"})
    items = search({before, during, other}, fields="zone", sort="x_zone", dir="asc")
    assert [i["extracted"]["zone"] for i in items] == ["hq", "remote-lab", "remote-office"]
    detail = client.get(f"/api/log-fields/{during}").get_json()
    assert detail["stored"] is True and detail["fields"]["zone"] == "remote-lab"
    picker = client.get("/api/detection/fields").get_json()["fields"]
    assert "field.zone" in {f["name"] for f in picker}

    # Disabling keeps reading unlisted fields from the copy: `during` has no row.
    client.post("/api/field-rows", json={"enabled": False, "fields": ["act"]}, headers={"X-CSRF-Token": "t"})
    after = insert(act="deny", zone="remote-dc")
    search({before, during, after}, fpre_zone="remote")
    # A full reindex with the list off restores every row and clears the marker.
    conn = db.connect(pg_cfg)
    try:
        # The pass would normally have to start after listeners' policy
        # caches expire; let it count here.
        monkeypatch.setattr(field_rows, "CACHE_SECONDS", -2)
        normalize.reindex(conn)
        assert field_rows.load(conn, fresh=True)["reliable"] is None
    finally:
        conn.close()
    assert "zone" in rows(during)
    search({before, during, after}, fpre_zone="remote")
    with pytest.raises(ValueError):
        conn = db.connect(pg_cfg)
        try:
            field_rows.save(conn, True, ["x" * 61])
        finally:
            conn.close()


def test_alert_outcome_columns_upgrade_and_resolve_on_postgres(pg_cfg, monkeypatch):
    import dashboard
    from session_helpers import sign_in

    db.initialize(pg_cfg)
    conn = db.connect(pg_cfg)
    try:
        # An install from before the outcome existed.
        conn.execute("ALTER TABLE alerts DROP COLUMN workflow_outcome")
        conn.execute("ALTER TABLE alert_workflow_events DROP COLUMN outcome")
        conn.execute("INSERT INTO alerts(created_at,rule_name,severity,source_ip,description,log_ids) "
                     "VALUES('2026-12-01T00:00:00+00:00','ssh_bruteforce','critical','203.0.113.5','burst','')")
        conn.commit()
    finally:
        conn.close()
    db.initialize(pg_cfg)                      # owner setup re-applies the idempotent DDL
    monkeypatch.setattr(dashboard, "DB_CONFIG", pg_cfg)
    dashboard.init_auth(None)
    client = dashboard.app.test_client()
    sign_in(dashboard, client, "alice", "analyst")
    H = {"X-CSRF-Token": "t"}
    assert client.post("/api/alerts/1/workflow", json={"status": "resolved"}, headers=H).status_code == 400
    done = client.post("/api/alerts/1/workflow", json={"status": "resolved", "outcome": "benign"}, headers=H)
    assert done.status_code == 200 and done.get_json()["workflow_outcome"] == "benign"
    events = client.get("/api/alerts/1/workflow").get_json()["events"]
    assert [(e["to_status"], e["outcome"]) for e in events] == [("resolved", "benign")]


def test_alert_workspace_endpoints_on_postgres(pg_cfg, monkeypatch):
    import json
    from datetime import datetime, timedelta, timezone
    import dashboard
    from listener import Storage, parse_syslog
    from session_helpers import sign_in

    db.initialize(pg_cfg)
    store = Storage(db_config=pg_cfg)
    try:
        ids = []
        for i in range(3):
            event = parse_syslog(f"<134>Oct 15 14:00:00 web01 sshd: failed login {i}", "198.51.100.8")
            event["received_at"] = (datetime.now(timezone.utc) - timedelta(minutes=5, seconds=-i)).isoformat()
            ids.append(store.insert_log(event))
        store.conn.commit()
    finally:
        store.close()
    conn = db.connect(pg_cfg)
    try:
        alert = conn.insert_returning_id(
            "INSERT INTO alerts(created_at,rule_name,severity,source_ip,description,log_ids) VALUES(?,?,?,?,?,?)",
            (datetime.now(timezone.utc).isoformat(), "ssh_bruteforce", "critical", "198.51.100.8", "burst",
             ",".join(map(str, ids))))
        conn.execute("INSERT INTO audit_log(at,username,source_ip,action,target,detail) VALUES(?,?,?,?,?,?)",
                     (datetime.now(timezone.utc).isoformat(), "saac", "", "alert_correlation", str(alert),
                      json.dumps({"decision": "merged_verified_identity", "revision": 2})))
        conn.commit()
        assert "idx_audit_target" in {r["indexname"] for r in conn.execute(
            "SELECT indexname FROM pg_indexes WHERE tablename='audit_log'")}
    finally:
        conn.close()
    monkeypatch.setattr(dashboard, "DB_CONFIG", pg_cfg)
    dashboard.init_auth(None)
    client = dashboard.app.test_client()
    sign_in(dashboard, client, "alice", "analyst")
    entries = client.get(f"/api/alerts/{alert}/timeline").get_json()["entries"]
    assert [e["kind"] for e in entries].count("event") == 3
    assert any(e["kind"] == "evidence" and "revision 2" in e["title"] for e in entries)
    events = client.get(f"/api/alerts/{alert}/evidence-events").get_json()
    assert [e["id"] for e in events["events"]] == sorted(ids, reverse=True)
    pivot = client.get(f"/api/alerts/{alert}/pivots?kind=ip&entity=198.51.100.8").get_json()
    assert pivot["evidence_count"] >= 1
    assert client.get(f"/api/alerts/{alert}/summary").get_json()["text"].startswith(f"# Alert #{alert}")


def test_soc_metrics_match_between_sqlite_and_postgres(pg_cfg, tmp_path):
    import soc_metrics
    from soc_metrics_fixture import NOW, build

    db.initialize(pg_cfg)
    lite_cfg = db.config_from_path(str(tmp_path / "parity.db"))
    db.initialize(lite_cfg)
    results = []
    for cfg in (pg_cfg, lite_cfg):
        conn = db.connect(cfg)
        try:
            build(conn)
            results.append([soc_metrics.compute(conn, window, now=NOW) for window in ("7d", "30d")])
        finally:
            conn.close()
    assert results[0] == results[1]
    assert results[0][0]["noisy_rules"] == ["noisy_rule"]


def test_entity_profiles_match_sqlite_and_use_the_account_index(pg_cfg, tmp_path):
    from datetime import timedelta
    import entity_context
    from entity_fixture import NOW, build

    db.initialize(pg_cfg)
    lite = db.config_from_path(str(tmp_path / "entity.db"))
    db.initialize(lite)
    results = []
    for cfg in (pg_cfg, lite):
        build(cfg)
        conn = db.connect(cfg)
        try:
            out = []
            for kind, value in (("account", "alice"), ("ip", "203.0.113.77"), ("ip", "198.51.100.200"), ("host", "web01")):
                p = entity_context.profile(conn, kind, value, (NOW - timedelta(days=7)).isoformat(), NOW.isoformat(), now=NOW)
                p.pop("clock")
                p["alerts"]["recent"] = sorted(a["rule"] for a in p["alerts"]["recent"])
                out.append(p)
            results.append(out)
        finally:
            conn.close()
    assert results[0] == results[1]
    conn = db.connect(pg_cfg)
    try:
        conn.execute("SET enable_seqscan = off")
        sql, _ = entity_context._events_sql(conn, "account")
        plan = " ".join(r["QUERY PLAN"] for r in conn.execute(
            "EXPLAIN " + sql, ["alice", (NOW - timedelta(days=7)).isoformat(), NOW.isoformat(), 10]).fetchall())
        # Partitions report their own copy of idx_se_user_lower_time.
        assert "Index Scan" in plan and "Index Cond: ((lower(user_name) =" in plan, plan
    finally:
        conn.close()


def test_entity_labels_written_by_dashboard_role_only(pg_cfg):
    from psycopg2 import sql
    from psycopg2.extras import RealDictCursor
    from psycopg2.extensions import cursor as plain_cursor
    import entity_labels
    from tools.postgres_privilege_boundary import _apply_grants

    db.initialize(pg_cfg)
    p = pg_cfg["postgres"]
    raw = psycopg2.connect(dbname=p["dbname"], **_admin())
    roles = {name: name + "_" + p["dbname"].rsplit("_", 1)[-1] for name in ("runtime", "ingest", "dashboard", "maintenance")}
    try:
        _apply_grants(raw, **{name + "_role": role for name, role in roles.items()})
        with raw.cursor() as cur:
            for identity, role in roles.items():
                cur.execute("""SELECT has_table_privilege(%s,'entity_labels','SELECT'),
                                      has_table_privilege(%s,'entity_labels','INSERT,UPDATE,DELETE'),
                                      has_table_privilege(%s,'entity_labels','TRUNCATE')""", (role,) * 3)
                assert cur.fetchone() == (True, identity == "dashboard", False), identity
        raw.commit()
        raw.cursor_factory = RealDictCursor
        conn = db.Connection(raw, "postgres")
        conn.execute_raw('SET LOCAL ROLE "' + roles["dashboard"] + '"')
        entity_labels.save(conn, "host", "DC01", {"label": "Domain controller", "criticality": "critical"}, "alice")
        entity_labels.save(conn, "host", "dc01", {"label": "Domain controller", "criticality": "high"}, "bob")
        found = entity_labels.lookup(conn, [("host", "Dc01")])
        assert [(l["label"], l["criticality"], l["updated_by"]) for l in found.values()] == [("Domain controller", "high", "bob")]
        raw.rollback()
        conn.execute_raw('SET LOCAL ROLE "' + roles["ingest"] + '"')
        with pytest.raises(Exception):
            entity_labels.save(conn, "host", "x", {"label": "y"}, "ingest")
        raw.rollback()
        raw.cursor_factory = plain_cursor
    finally:
        raw.close()


def test_recovery_check_rebinds_spool_to_restored_postgres_database(pg_cfg, tmp_path):
    """Restore into a new recovery database: the spool needs an explicit rebind, then replays once."""
    import copy
    from event_work import store_batch
    from ingest_journal import Journal
    from listener import Storage
    from normalize import FieldIndexer
    from tools import recovery_check

    original = {**pg_cfg, "ingest": {"spool_directory": str(tmp_path / "spool")}}
    db.initialize(original)
    journal = Journal(original)
    for i in range(2):
        journal.submit(f"<134>Dec 22 10:00:0{i} web01 sshd: failed login {i}", "192.0.2.10")
    store = Storage(db_config=original)
    try:
        store_batch(store, journal.next_batch(0, 1, limit=1), FieldIndexer(store, background=False).extract)
    finally:
        store.close()
    adm = _admin()
    recovery = "minisiem_recovery_" + uuid.uuid4().hex[:8]
    admin = psycopg2.connect(dbname="postgres", **adm)
    admin.autocommit = True
    try:
        source = pg_cfg["postgres"]["dbname"]
        # A template copy needs the source database idle (pooled sessions closed).
        admin.cursor().execute("SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                               "WHERE datname=%s AND pid<>pg_backend_pid()", (source,))
        admin.cursor().execute(f'CREATE DATABASE "{recovery}" TEMPLATE "{source}"')
        restored = copy.deepcopy(original)
        restored["postgres"]["dbname"] = recovery
        report = recovery_check.run(restored)
        assert report["verdict"] == "READY_AFTER_REBIND"
        assert (report["journal"]["replay_already_stored"], report["journal"]["replay_new"]) == (1, 1)
        assert recovery_check.run(restored, rebind=True)["verdict"] == "READY"
        journal = Journal(restored)
        store = Storage(db_config=restored)
        try:
            rows = journal.next_batch(0, 1, limit=10)
            store_batch(store, rows, FieldIndexer(store, background=False).extract)
            journal.acknowledge(rows)
            assert store.conn.execute("SELECT COUNT(*) AS n FROM logs").fetchone()["n"] == 2
        finally:
            store.close()
        assert recovery_check.run(restored)["journal"]["queued"] == 0
    finally:
        admin.cursor().execute(f"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname='{recovery}' AND pid<>pg_backend_pid()")
        admin.cursor().execute(f'DROP DATABASE IF EXISTS "{recovery}"')
        admin.close()


def test_process_tree_on_postgres_uses_search_fields(pg_cfg):
    import process_tree
    from listener import Storage
    import test_process_tree as fixture

    db.initialize(pg_cfg)
    store = Storage(db_config=pg_cfg)
    try:
        fixture.sysmon(store, 0, "explorer.exe", "{G1}", "{G0}")
        root = fixture.sysmon(store, 1, "cmd.exe", "{G2}", "{G1}")
        fixture.sysmon(store, 2, "powershell.exe", "{G3}", "{G2}")
        fixture.security(store, 0, "services.exe", 0x100, 0x4)
        pid_root = fixture.security(store, 1, "cmd.exe", 0x200, 0x100)
        fixture.security(store, 2, "whoami.exe", 0x300, 0x200)
        t = process_tree.tree(store.conn, root)
        assert [a["name"] for a in t["ancestors"]] == ["explorer.exe"]
        assert fixture.names(t["root"]) == ["cmd.exe", [["powershell.exe", []]]]
        p = process_tree.tree(store.conn, pid_root)
        assert [a["name"] for a in p["ancestors"]] == ["services.exe"] and p["pid_links"]
        assert fixture.names(p["root"]) == ["cmd.exe", [["whoami.exe", []]]]
    finally:
        store.close()


def test_source_names_in_log_search_and_alerts_on_postgres(pg_cfg, monkeypatch):
    import json as _json
    from datetime import datetime, timezone
    from urllib.parse import urlencode
    import dashboard
    import detection
    import source_properties
    from listener import Storage, parse_syslog
    from session_helpers import sign_in

    db.initialize(pg_cfg)
    monkeypatch.setattr(dashboard, "DB_CONFIG", pg_cfg)
    dashboard.init_auth(None)
    store = Storage(db_config=pg_cfg)
    try:
        named = [store.insert_log(parse_syslog(f"<134>Dec 20 12:00:0{i} fw app: deny", "192.0.2.10")) for i in range(2)]
        other = store.insert_log(parse_syslog("<134>Dec 20 12:00:05 sw app: link", "192.0.2.20"))
        store.conn.commit()
    finally:
        store.close()
    conn = db.connect(pg_cfg)
    try:
        source_properties.save(conn, {"source": "192.0.2.10", "name": "Head office firewall", "aliases": ["fw01"]}, "ada")
        alert = conn.insert_returning_id(
            "INSERT INTO alerts(created_at,rule_name,severity,source_ip,description,log_ids) VALUES(?,?,?,?,?,?)",
            (datetime.now(timezone.utc).isoformat(), "firewall_deny_burst", "high", "203.0.113.5",
             "x" + detection.EVIDENCE_MARKER + _json.dumps({"reason": "t", "fields": {}}),
             ",".join(map(str, named + [other]))))
        conn.commit()
    finally:
        conn.close()
    client = dashboard.app.test_client()
    sign_in(dashboard, client)
    for term in ("fw01", "Head office firewall", "192.0.2.10"):
        items = client.get("/api/logs?" + urlencode({"page": 1, "scope": "all", "peer": term})).get_json()["items"]
        assert {r["id"] for r in items} == set(named), term
        assert all(r["log_source"]["name"] == "Head office firewall" for r in items)
        assert {(r["peer_ip"], r["source_ip"]) for r in items} == {("192.0.2.10", "192.0.2.10")}   # no "/32"
    s = client.get(f"/api/alerts/{alert}/summary?format=json").get_json()
    assert [(r["source"], r["name"], r["events"]) for r in s["reported_by"]] == [
        ("192.0.2.10", "Head office firewall", 2), ("192.0.2.20", "", 1)]


def test_rule_exclusion_preview_reads_stored_fields_on_postgres(pg_cfg, monkeypatch):
    """The preview must not abort the request transaction, and it must judge
    events on the fields stored at ingest, including fields left out of the
    field-row allow-list (read from the JSONB copy)."""
    import dashboard
    import detection
    from listener import Storage, parse_syslog
    from session_helpers import sign_in
    db.initialize(pg_cfg)
    monkeypatch.setattr(dashboard, "DB_CONFIG", pg_cfg)
    dashboard.init_auth(None)
    client = dashboard.app.test_client()
    sign_in(dashboard, client)
    headers = {"X-CSRF-Token": "t"}
    saved = client.post("/api/field-rows", json={"enabled": True, "fields": ["act"]}, headers=headers)
    assert saved.status_code == 200, saved.get_json()

    store = Storage(db_config=pg_cfg)
    try:
        hit = store.insert_log(parse_syslog(
            "<134>Dec 28 10:00:00 fw01 filter: verdict=blocked src=198.51.100.7", "198.51.100.7"))
        miss = store.insert_log(parse_syslog(
            "<134>Dec 28 10:00:01 fw01 filter: verdict=allowed src=198.51.100.8", "198.51.100.8"))
        store.conn.commit()
    finally:
        store.close()
    conn = db.connect(pg_cfg)
    try:
        # "verdict" is not on the allow-list, so it has no log_fields row.
        assert not conn.execute("SELECT 1 FROM log_fields WHERE log_id=%s AND field='verdict'", (hit,)).fetchall()
        alert_id = conn.insert_returning_id(
            "INSERT INTO alerts(created_at,rule_name,severity,source_ip,description,log_ids)"
            " VALUES(now()::text,'r_custom','high','198.51.100.7','x',?)", (str(hit),))
        conn.commit()
    finally:
        conn.close()

    original = detection.load_config_or_fallback

    def with_rule(c):
        result = original(c)
        config = dict(result[0])
        config["rules"] = list(config.get("rules", [])) + [{
            "id": "r_custom", "name": "Custom", "kind": "match", "enabled": True, "severity": "high",
            "where": {"field": "source.ip", "op": "exists"}}]
        return (config,) + tuple(result[1:])

    monkeypatch.setattr(detection, "load_config_or_fallback", with_rule)
    reply = client.post(f"/api/detection/alerts/{alert_id}/exclusion/preview", headers=headers,
                        json={"predicate": {"field": "field.verdict", "op": "eq", "value": "blocked"}, "hours": 24})
    assert reply.status_code == 200, reply.get_data(as_text=True)[:500]
    body = reply.get_json()
    assert body["evidence_matched"] == 1 and body["recent_matched"] == 1
    assert [s["id"] for s in body["samples"]] == [hit]
    assert miss not in [s["id"] for s in body["samples"]]
    draft = client.get(f"/api/detection/alerts/{alert_id}/exclusion-draft")
    assert draft.status_code == 200 and draft.get_json()["eligible"] is True
