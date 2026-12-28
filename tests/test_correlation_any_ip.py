"""Tests for any_ip correlation scope (matching an IP whether it is source or destination)."""
import json
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import detection_correlation


class _CompatConn:
    backend = "sqlite"

    def __init__(self, conn):
        self._conn = conn

    def execute(self, sql, params=()):
        return self._conn.execute(sql, params)

    def insert_returning_id(self, sql, params=()):
        cur = self._conn.execute(sql, params)
        return cur.lastrowid

    def commit(self):
        self._conn.commit()

    def rollback(self):
        self._conn.rollback()


def test_any_ip_extracts_source_and_destination():
    scopes = detection_correlation._scopes(
        1,
        {"source_ip": "10.0.0.5", "_receive_source": "fw1"},
        {"field.dstip": "203.0.113.9", "destination.ip": "0.0.0.0"},
    )
    assert scopes["source_ip"] == ["10.0.0.5"]
    assert scopes["any_ip"] == ["10.0.0.5", "203.0.113.9"]


def test_any_ip_correlates_across_source_and_destination():
    raw = sqlite3.connect(":memory:")
    raw.row_factory = sqlite3.Row
    raw.execute("CREATE TABLE app_config (key TEXT PRIMARY KEY, value TEXT)")
    raw.execute(
        "CREATE TABLE alerts (id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT, "
        "rule_name TEXT, severity TEXT, source_ip TEXT, description TEXT, log_ids TEXT, ticket_status TEXT)"
    )
    raw.execute(
        "CREATE TABLE audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT, "
        "username TEXT, source_ip TEXT, action TEXT, target TEXT, detail TEXT)"
    )
    now_ts = datetime.now(timezone.utc).timestamp()
    policy_id = "pol_any_ip"
    rule_a_sha = "sha_a"
    rule_b_sha = "sha_b"
    policies = {
        policy_id: {
            "id": policy_id,
            "name": "Cross-direction IP chain",
            "mode": "distinct",
            "scope": "any_ip",
            "members": {"rule_a": "scan", "rule_b": "c2"},
            "window_minutes": 10,
            "threshold": 2,
            "cooldown_minutes": 10,
            "severity": "critical",
            "enabled": True,
            "enabled_at": now_ts - 60,
            "retired_at": None,
            "rules": {"rule_a": rule_a_sha, "rule_b": rule_b_sha},
        }
    }
    raw.execute(
        "INSERT INTO app_config VALUES (?, ?)",
        (detection_correlation.CONFIG_KEY, json.dumps(policies)),
    )
    conn = _CompatConn(raw)

    # Event 1: 203.0.113.9 is DESTINATION
    env1 = {
        "log_id": 101,
        "received": now_ts,
        "event_time": now_ts,
        "input_sha256": "in1",
        "scopes": detection_correlation._scopes(
            101, {"source_ip": "10.0.0.5"}, {"field.dstip": "203.0.113.9"}
        ),
        "hits": [{"rule": "rule_a", "rule_sha256": rule_a_sha, "excluded": False}],
    }
    # Event 2: 203.0.113.9 is SOURCE
    env2 = {
        "log_id": 102,
        "received": now_ts + 5,
        "event_time": now_ts + 5,
        "input_sha256": "in2",
        "scopes": detection_correlation._scopes(
            102, {"source_ip": "203.0.113.9"}, {"field.dstip": "192.168.1.20"}
        ),
        "hits": [{"rule": "rule_b", "rule_sha256": rule_b_sha, "excluded": False}],
    }
    detection_correlation.consume(conn, env1)
    assert raw.execute("SELECT COUNT(*) FROM alerts").fetchone()[0] == 0

    detection_correlation.consume(conn, env2)
    rows = raw.execute("SELECT * FROM alerts").fetchall()
    assert len(rows) == 1
    assert rows[0]["source_ip"] == "203.0.113.9"
    assert rows[0]["severity"] == "critical"
    assert "101,102" in rows[0]["log_ids"]
    _, _, detail_json = rows[0]["description"].rpartition(detection_correlation.MARKER)
    detail = json.loads(detail_json)
    assert detail["matched_ip"] == "203.0.113.9"
    assert detail["scope"] == "any_ip"
