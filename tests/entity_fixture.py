"""Shared events for entity profile tests (SQLite and PostgreSQL)."""
from datetime import datetime, timedelta, timezone

NOW = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)


def at(**delta):
    return (NOW - timedelta(**delta)).isoformat()


def build(cfg):
    import db
    from listener import Storage, parse_syslog
    store = Storage(db_config=cfg)
    ids = {}

    def event(when, src, dst, host, user=None, peer="192.0.2.1", app="sshd"):
        e = parse_syslog("<134>Dec 20 12:00:00 x app: entity fixture", peer)
        e.update(received_at=when, device_timestamp=when, source_ip=src, destination=dst, hostname=host,
                 peer_ip=peer, app_name=app)
        return store.insert_log(e, {"user.name": user} if user else {})
    try:
        # alice on web01 from 198.51.100.4 once a day for five days ...
        ids["alice"] = [event(at(days=d, hours=1), "198.51.100.4", "10.0.0.5", "web01", "alice") for d in range(1, 6)]
        # ... then on six hosts on the latest day (a spread signal).
        ids["alice"] += [event(at(hours=2, minutes=i), "198.51.100.4", "10.0.0.5", f"ws{i:02d}", "alice")
                         for i in range(6)]
        # bob on web01, so web01 has two accounts.
        ids["bob"] = [event(at(days=2), "198.51.100.9", "10.0.0.5", "web01", "bob", app="nginx")]
        # A new IP: first seen yesterday, nothing in the 30 days before; listed by threat intel.
        ids["new_ip"] = [event(at(hours=20), "203.0.113.77", "10.0.0.5", "web01")]
        # An IP seen 20 days ago and again in the window: not new.
        ids["old_ip"] = [event(at(days=20), "198.51.100.200", "10.0.0.9", "db01"),
                         event(at(days=3), "198.51.100.200", "10.0.0.9", "db01")]
        store.conn.commit()
    finally:
        store.close()
    conn = db.connect(cfg)
    try:
        conn.execute("INSERT INTO alerts(created_at,rule_name,severity,source_ip,description,log_ids,workflow_status) "
                     "VALUES(?,?,?,?,?,?,?)", (at(hours=1), "ssh_bruteforce", "critical", "198.51.100.4", "x",
                                               ",".join(map(str, ids["alice"][-2:])), "new"))
        conn.execute("INSERT INTO alerts(created_at,rule_name,severity,source_ip,description,log_ids,workflow_status) "
                     "VALUES(?,?,?,?,?,?,?)", (at(days=2), "web_server_shell", "error", "203.0.113.77", "x", "", "resolved"))
        conn.execute("INSERT INTO iocs(ioc_type,value,value_norm,threat,source,severity,enabled,created_at) "
                     "VALUES('ip','203.0.113.77','203.0.113.77','botnet C2','fixture-feed','critical',1,?)", (at(days=9),))
        conn.commit()
    finally:
        conn.close()
    return ids
