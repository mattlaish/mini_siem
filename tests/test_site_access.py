"""Site viewer boundary and site-aware evidence from the mini-SIEM Listener."""
from datetime import datetime, timedelta, timezone
import uuid

import archive
from event_work import EventWorker, store_batch
from ingest_journal import Journal
from listener import Storage
from probe_delivery import submit
from probe_registry import Registry, Reject, digest
from sensor_probe import transport_contract as wire
from session_helpers import sign_in
from test_operator_workflows import H, config, web
import pytest

WORK = "/api/site-workspace"


def register(reg, name):
    site = reg.create_site(name)["site_id"]
    probe = reg.create_probe(site, name)["probe_id"]
    token = "pr_" + uuid.uuid4().hex + uuid.uuid4().hex
    en = reg.issue(probe)["enrollment_token"]
    reg.enroll(en, digest(token), "5.12", 1)
    reg.transition(probe, "approve")
    return site, probe, token


def send(reg, cfg, probe, token, label, count=1):
    timestamp = datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")
    events = [{"event_id": str(uuid.uuid4()), "received_at": timestamp,
               "raw": label + f" {i}",
               "source": {"sender_ip": "192.0.2.12", "sender_port": 514, "transport": "udp"}}
              for i in range(count)]
    batch = {"protocol_version": 1, "probe_id": probe, "batch_id": str(uuid.uuid4()),
             "created_at": timestamp, "events": events}
    with pytest.raises(Reject, match="STORE_PENDING"):
        submit(reg, cfg, token, lambda: batch)
    reg.conn.commit()
    return batch


def save(admin, username, sites, revision):
    from werkzeug.datastructures import MultiDict

    return admin.post("/site-access", headers=H, data=MultiDict(
        [("username", username), ("revision", str(revision)), *(("site", site) for site in sites)],
    ))


def drain_work(config):
    from event_work import PROCESSING_STAGES

    worker = EventWorker(config)
    try:
        for stage in PROCESSING_STAGES:
            while worker.run_once(stage):
                pass
    finally:
        worker.close()


def cases(store, journal, config):
    reg = Registry(store.conn, "fixture", "127.0.0.1")
    north, p1, t1 = register(reg, "North")
    south, p2, t2 = register(reg, "South")
    batch1 = send(reg, config, p1, t1, "=north-private")
    batch2 = send(reg, config, p2, t2, "south-private")
    journal.submit("foreign event claiming the north site", "192.0.2.12")
    while rows := journal.next_batch(0, 1):
        store_batch(store, rows, lambda _: {"probe.site_id": north})
        journal.acknowledge(rows)
    ids = [
        store.conn.execute("SELECT log_id AS id FROM ingest_receipts WHERE receipt_id=?",
                           (wire.receipt(batch["probe_id"], batch["events"][0]["event_id"]),)).fetchone()["id"]
        for batch in (batch1, batch2)
    ]
    false = store.conn.execute("SELECT id FROM logs WHERE message LIKE ?", ("foreign event%",)).fetchone()["id"]
    for rule, log_ids in (
        ("north-alert", str(ids[0])), ("south-alert", str(ids[1])),
        ("mixed-alert", ",".join(map(str, ids))), ("spoofed-alert", str(false)),
        ("empty-alert", ""), ("incomplete-alert", str(ids[0]) + ",999999"),
        ("malformed-alert", str(ids[0]) + ",malformed"),
    ):
        store.conn.execute("INSERT INTO alerts(created_at,rule_name,severity,description,log_ids) VALUES(?,?,?,?,?)",
                           (datetime.now(timezone.utc).isoformat(), rule, "warning", "private notes", log_ids))
    store.conn.commit()
    return (north, south), [*ids, false]


def test_site_boundary_search_alerts_evidence_export_and_archive(config, web, tmp_path):
    dashboard, admin = web
    viewer = dashboard.app.test_client()
    sign_in(dashboard, viewer, "site-reader", "site_viewer", csrf="reader")
    assert viewer.get(WORK).json["items"] == []
    store = Storage(db_config=config)
    try:
        sites, ids = cases(store, Journal(config), config)
        north, south = sites
        assert admin.post("/site-access", data={"username": "site-reader", "revision": 0}).status_code == 403
        assert viewer.get("/site-access").status_code == 403
        assert save(admin, "site-reader", [north], 0).status_code == 302
        assert save(admin, "site-reader", [south], 0).status_code == 409
        for path in ("/api/logs", "/api/alerts", "/api/stats", "/api/ai/chat", "/api/logs/export",
                     "/api/archive/status", "/api/detection/config", "/api/detection/attack-coverage/analyses",
                     "/api/sensor-probes", "/api/audit", "/health", "/sources", "/api/users"):
            assert viewer.get(path).status_code == 403, path
        assert admin.get("/api/logs").status_code == 200
        assert viewer.get("/").location == "/site-workspace"
        assert viewer.get("/site-workspace").status_code == 200
        assert viewer.get(WORK + "?site_id=" + south).json["items"] == []
        result = viewer.get(WORK + "?site_id=" + north)
        assert result.headers["Cache-Control"] == "private, no-store"
        assert [row["id"] for row in result.json["items"]] == [ids[0]]
        assert [row["rule_name"] for row in viewer.get(WORK + "?storage=alerts").json["items"]] == ["north-alert"]
        for idx in ids[1:]:
            assert viewer.get(f"{WORK}/evidence/{idx}").status_code == 404
        assert viewer.get(f"{WORK}/evidence/{ids[0]}").json["site_id"] == north
        csv = viewer.get(WORK + "/export").get_data(as_text=True)
        assert "'=north-private" in csv and "south-private" not in csv
        assert "private notes" not in viewer.get(WORK + "?storage=alerts").get_data(as_text=True)
        assert viewer.get(WORK + "?q=south-private").json["items"] == []
        assert viewer.get(WORK + "?q=%25").json["items"] == []
        drain_work(config)
        config["archive"].update(enabled=True, hot_days=1, mode="move", batch_rows=100,
                                 directory=str(tmp_path / "archive"))
        moved = archive.run_archive_cycle(store, config, now=datetime.now(timezone.utc) + timedelta(days=3))
        assert moved["hot_evicted"] == 3, moved
        assert viewer.get(WORK).json["items"] == []
        result = viewer.get(WORK + "?storage=archive")
        assert [row["id"] for row in result.json["items"]] == [ids[0]]
        assert viewer.get(f"{WORK}/evidence/{ids[0]}").json["raw"] == "=north-private 0"
        assert viewer.get(f"{WORK}/evidence/{ids[1]}").status_code == 404
        assert south not in viewer.get(WORK + "/export?storage=archive").get_data(as_text=True)
        assert save(admin, "site-reader", [], 1).status_code == 302
        assert viewer.get(WORK + "?storage=archive").json["items"] == []
        assert viewer.get(f"{WORK}/evidence/{ids[0]}").status_code == 404
        assert store.conn.execute("SELECT COUNT(*) AS n FROM audit_log "
                                  "WHERE action='site_viewer_assignment'").fetchone()["n"] == 2
        assert store.conn.execute("SELECT MAX(version) AS n FROM schema_migrations").fetchone()["n"] == 45
    finally:
        store.close()


def test_two_source_slots_replay_preserves_scope_and_worker_stages(config):
    store = Storage(db_config=config)
    journal = Journal(config)
    try:
        reg = Registry(store.conn, "fixture", "127.0.0.1")
        a, pa, ta = register(reg, "North")
        b, pb, tb = register(reg, "South")
        expected = {a: send(reg, config, pa, ta, "North", 256),
                    b: send(reg, config, pb, tb, "South", 256)}
        assignments = {"probe:" + pa: 0, "probe:" + pb: 1}
        for index in range(2):
            rows = journal.next_batch(index, 2, assignments)
            assert len(rows) == 1
            store_batch(store, rows, lambda _: {})
            # The configured source slot survives consumer reconstruction before local ACK.
            journal = Journal(config)
            store_batch(store, journal.next_batch(index, 2, assignments), lambda _: {})
            journal.acknowledge(rows)
        assert not journal.next_batch(0, 2, assignments) and not journal.next_batch(1, 2, assignments)
        from site_access import logs
        for site, batch in expected.items():
            assert len(logs(store.conn, [site], {}, 300)) == 256
            status, ack = submit(reg, config, ta if site == a else tb, lambda: batch)
            assert wire.ack(batch, ack, status)["stored"]
        drain_work(config)
        assert store.conn.execute("SELECT COUNT(*) AS n FROM logs").fetchone()["n"] == 512
        assert store.conn.execute("SELECT COUNT(*) AS n FROM ingest_receipts").fetchone()["n"] == 512
        assert store.conn.execute("SELECT COUNT(*) AS n FROM event_work").fetchone()["n"] == 0
    finally:
        store.close()


def test_new_sso_account_can_require_site_assignment(web):
    import auth

    dashboard, admin = web
    with dashboard.app.app_context():
        conn = dashboard.get_conn()
        try:
            assert auth.upsert_sso_user(conn, "legacy-sso", "oauth")["role"] == "viewer"
            configure = {"action": "sso_policy", "restrict_sso": "1"}
            assert admin.post("/site-access", data=configure).status_code == 403
            assert admin.post("/site-access", headers=H, data=configure).status_code == 302
            assert auth.upsert_sso_user(conn, "new-sso", "oauth")["role"] == "site_viewer"
            assert auth.upsert_sso_user(conn, "legacy-sso", "oauth")["role"] == "viewer"
        finally:
            conn.close()


def test_unknown_role_fails_closed(tmp_path, monkeypatch):
    """A role this release does not know must not be treated as viewer."""
    import auth
    import dashboard
    import db
    from datetime import datetime, timezone

    cfg = db.config_from_path(str(tmp_path / "siem.db"))
    monkeypatch.setattr(dashboard, "DB_CONFIG", cfg)
    dashboard.init_auth(None)
    conn = db.connect(cfg)
    conn.execute("INSERT INTO users(username,password_hash,role,auth_source,must_change_password,created_at) "
                 "VALUES(?,?,?,?,?,?)", ("future", "x", "auditor", "local", 0, datetime.now(timezone.utc).isoformat()))
    conn.commit()
    user = auth.get_user(conn, "future")
    conn.close()
    with dashboard.app.app_context():
        stamp = auth.session_stamp(user)
    client = dashboard.app.test_client()
    with client.session_transaction() as sess:
        sess.update(user="future", auth_source="local", auth_stamp=stamp, role="viewer")
    response = client.get("/api/alerts")
    assert response.status_code == 403
    with client.session_transaction() as sess:
        assert "user" not in sess


def test_probe_provenance_survives_receipt_pruning(config):
    """Site membership and proof of origin live in log_sites, not in receipts."""
    import event_work

    store = Storage(db_config=config)
    journal = Journal(config)
    try:
        reg = Registry(store.conn, "fixture", "127.0.0.1")
        site, probe, token = register(reg, "West")
        batch = send(reg, config, probe, token, "west event")
        while rows := journal.next_batch(0, 1):
            store_batch(store, rows, lambda _: {})
            journal.acknowledge(rows)
        key = wire.receipt(probe, batch["events"][0]["event_id"])
        before = dict(store.conn.execute("SELECT log_id, payload_sha256 FROM ingest_receipts WHERE receipt_id=?",
                                         (key,)).fetchone())
        store.conn.execute("UPDATE ingest_receipts SET committed_at='2000-01-01T00:00:00+00:00'")
        store.conn.commit()
        assert event_work.prune_receipts(store.conn) >= 1
        row = store.conn.execute("SELECT site_id, receipt_id, payload_sha256 FROM log_sites WHERE log_id=?",
                                 (before["log_id"],)).fetchone()
        assert (row["site_id"], row["receipt_id"], row["payload_sha256"]) == (site, key, before["payload_sha256"])
    finally:
        store.close()
