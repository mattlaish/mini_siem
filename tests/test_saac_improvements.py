"""Tests for SAAC per-fingerprint isolation, relaxed session mode, and source identity."""

from datetime import datetime, timedelta, timezone

import db
import detection
import pytest
import saac
from listener import Storage


def _base_finding(**policy_overrides):
    policy = {
        "window_seconds": 60,
        "fields": {
            "actor": "field.actor",
            "target": "field.target",
            "session": "field.session",
            "operation": "field.operation",
        },
    }
    policy.update(policy_overrides)
    return {
        "rule_id": "syslog_auth_fail",
        "config_revision": 1,
        "reason": "Authentication failed",
        "severity": "warning",
        "event_time_utc": datetime.now(timezone.utc).isoformat(),
        "fields": {
            "host.name": "fw-01",
            "field.actor": "alice",
            "field.target": "ssh",
            "field.session": "sess-1",
            "field.operation": "login",
        },
        "correlation": policy,
    }


def test_validate_policy_supports_new_flags():
    policy = {
        "window_seconds": 60,
        "fields": {
            "actor": "field.actor",
            "target": "field.target",
            "operation": "field.operation",
        },
        "allow_missing_session": True,
        "include_source": True,
    }
    saac.validate_policy(policy)

    # Without allow_missing_session, missing session must still fail validation.
    with pytest.raises(ValueError):
        saac.validate_policy({
            "window_seconds": 60,
            "fields": {
                "actor": "field.actor",
                "target": "field.target",
                "operation": "field.operation",
            },
        })


def test_allow_missing_session_deduplicates_syslog(tmp_path):
    cfg = db.config_from_path(str(tmp_path / "saac.db"))
    store = Storage(db_config=cfg)
    conn = store.conn
    try:
        finding = _base_finding(allow_missing_session=True)
        del finding["fields"]["field.session"]
        first = detection.emit(conn, finding, 1, "192.0.2.1")
        second = detection.emit(conn, finding, 2, "192.0.2.1")
        assert first == second

        # Default strict mode must still split missing session.
        strict = _base_finding()
        del strict["fields"]["field.session"]
        s1 = detection.emit(conn, strict, 3, "192.0.2.1")
        s2 = detection.emit(conn, strict, 4, "192.0.2.1")
        assert s1 != s2
    finally:
        store.close()


def test_include_source_separates_same_hostname_across_collectors(tmp_path):
    cfg = db.config_from_path(str(tmp_path / "saac_source.db"))
    store = Storage(db_config=cfg)
    conn = store.conn
    try:
        finding = _base_finding(include_source=True)
        site_a_1 = detection.emit(conn, finding, 10, "10.0.1.5")
        site_a_2 = detection.emit(conn, finding, 11, "10.0.1.5")
        site_b_1 = detection.emit(conn, finding, 12, "10.0.2.5")
        assert site_a_1 == site_a_2
        assert site_a_1 != site_b_1

        # Explicit collector/source_id overrides source_ip.
        f1 = _base_finding(include_source=True)
        f1["source_id"] = "site-taipei"
        f2 = _base_finding(include_source=True)
        f2["source_id"] = "site-hk"
        assert detection.emit(conn, f1, 13, "10.0.1.5") != detection.emit(conn, f2, 14, "10.0.1.5")
    finally:
        store.close()


def test_per_fingerprint_storage_exceeds_512_identities(tmp_path):
    cfg = db.config_from_path(str(tmp_path / "saac_scale.db"))
    store = Storage(db_config=cfg)
    conn = store.conn
    try:
        first_finding = _base_finding()
        first_finding["fields"]["field.actor"] = "user-0"
        first_alert = detection.emit(conn, first_finding, 1000, "192.0.2.10")

        for i in range(1, 600):
            f = _base_finding()
            f["fields"]["field.actor"] = f"user-{i}"
            detection.emit(conn, f, 1000 + i, "192.0.2.10", commit=False)
        conn.commit()

        # Under old 512-entry cap, user-0 would have been evicted and reopened a new alert.
        replayed = detection.emit(conn, first_finding, 2000, "192.0.2.10")
        assert replayed == first_alert

        count = conn.execute(
            "SELECT COUNT(*) AS n FROM app_config WHERE key LIKE ?",
            (detection.SAAC_FP_PREFIX + "%",),
        ).fetchone()["n"]
        assert count == 600
    finally:
        store.close()


def test_out_of_order_events_within_window_merge(tmp_path):
    cfg = db.config_from_path(str(tmp_path / "saac_ooo.db"))
    store = Storage(db_config=cfg)
    conn = store.conn
    try:
        base_time = datetime.now(timezone.utc)
        later = _base_finding()
        later["event_time_utc"] = base_time.isoformat()
        earlier = _base_finding()
        earlier["event_time_utc"] = (base_time - timedelta(seconds=15)).isoformat()
        too_early = _base_finding()
        too_early["event_time_utc"] = (base_time - timedelta(seconds=120)).isoformat()

        a1 = detection.emit(conn, later, 1, "192.0.2.10")
        a2 = detection.emit(conn, earlier, 2, "192.0.2.10")
        a3 = detection.emit(conn, too_early, 3, "192.0.2.10")
        assert a1 == a2
        assert a3 != a1
    finally:
        store.close()


def test_include_source_ignores_event_provider(tmp_path):
    """event.provider names the Windows log provider, the same on every host:
    it must not hide the sender's address."""
    cfg = db.config_from_path(str(tmp_path / "saac_provider.db"))
    store = Storage(db_config=cfg)
    try:
        a = _base_finding(include_source=True)
        b = _base_finding(include_source=True)
        for f in (a, b):
            f["fields"]["event.provider"] = "Microsoft-Windows-Security-Auditing"
        assert detection.emit(store.conn, a, 1, "10.0.1.5") != detection.emit(store.conn, b, 2, "10.0.2.5")
    finally:
        store.close()


def test_identity_rows_are_pruned_to_the_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(detection, "SAAC_MAX_IDENTITIES", 5)
    cfg = db.config_from_path(str(tmp_path / "saac_prune.db"))
    store = Storage(db_config=cfg)
    conn = store.conn
    try:
        stale = (datetime.now(timezone.utc) - timedelta(minutes=10)).isoformat()
        for i in range(3):        # expired identities from earlier activity
            conn.execute("INSERT INTO app_config(key,value) VALUES(?,?)",
                         (detection.SAAC_FP_PREFIX + f"old{i}", '{"seen_at": "%s"}' % stale))
        conn.commit()
        alerts = []
        for i in range(8):
            f = _base_finding()
            f["fields"]["field.actor"] = f"user-{i}"
            alerts.append(detection.emit(conn, f, 100 + i, "192.0.2.10"))
        keys = [r["key"] for r in conn.execute(
            "SELECT key FROM app_config WHERE key>=? AND key<? ORDER BY key",
            (detection.SAAC_FP_PREFIX, "saac_fp_v1;")).fetchall()]
        assert len(keys) == 5
        assert not any(k.endswith(("old0", "old1", "old2")) for k in keys)
        newest = _base_finding()
        newest["fields"]["field.actor"] = "user-7"
        assert detection.emit(conn, newest, 200, "192.0.2.10") == alerts[7]   # newest kept
    finally:
        store.close()
