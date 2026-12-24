"""Shared alert/workflow fixture for SOC metric tests (SQLite and PostgreSQL)."""
from datetime import datetime, timedelta, timezone

NOW = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)


def at(**delta):
    return (NOW - timedelta(**delta)).isoformat()


def build(conn):
    """Returns ids. All times are relative to NOW."""
    def alert(created, rule="ssh_bruteforce", severity="critical", status="new", assignee="", outcome="", ticket=""):
        return conn.insert_returning_id(
            "INSERT INTO alerts(created_at,rule_name,severity,source_ip,description,log_ids,workflow_status,"
            "workflow_assignee,workflow_outcome,ticket_status) VALUES(?,?,?,?,?,?,?,?,?,?)",
            (created, rule, severity, "203.0.113.5", "x", "", status, assignee, outcome, ticket))

    def event(alert_id, when, frm, to, actor="alice", outcome=""):
        conn.execute("INSERT INTO alert_workflow_events(alert_id,at,actor,from_status,to_status,assignee,note,outcome) "
                     "VALUES(?,?,?,?,?,?,?,?)", (alert_id, when, actor, frm, to, "", "", outcome))

    ids = {}
    # Acknowledged after 10 min, resolved after 60 min, false positive, ticketed.
    a = ids["fp"] = alert(at(days=2), status="resolved", assignee="alice", outcome="false_positive", ticket="created")
    event(a, at(days=2, minutes=-1), "new", "new")                       # note only: ignored
    event(a, at(days=2, minutes=-10), "new", "acknowledged")
    event(a, at(days=2, minutes=-60), "acknowledged", "resolved", outcome="false_positive")
    # Resolved, reopened by new evidence, resolved again: first resolve counts.
    b = ids["reopened"] = alert(at(days=1), status="resolved", assignee="bob", outcome="true_positive",
                                rule="web_server_shell", severity="error")
    event(b, at(days=1, minutes=-20), "new", "investigating")
    event(b, at(days=1, minutes=-30), "investigating", "resolved", outcome="true_positive")
    event(b, at(days=1, minutes=-40), "resolved", "investigating")
    event(b, at(days=1, minutes=-45), "investigating", "new", actor="saac")
    event(b, at(days=1, minutes=-90), "new", "resolved", outcome="true_positive")
    # Closed before outcomes existed.
    ids["legacy"] = alert(at(days=3), status="closed", rule="web_server_shell", severity="warning")
    # Open alerts of different ages; one outside the 7-day window.
    ids["open_new"] = alert(at(minutes=30))
    ids["open_ack"] = alert(at(hours=5), status="acknowledged", assignee="alice")
    ids["open_old"] = alert(at(days=10), status="investigating", assignee="alice")
    # A noisy rule: 20 resolved, 16 false positive or benign (80%).
    for i in range(20):
        alert(at(days=4, minutes=i), rule="noisy_rule", severity="warning", status="resolved",
              outcome=("benign" if i % 2 else "false_positive") if i < 16 else "true_positive")
    # 19 resolved, all benign: below the minimum, not noisy.
    for i in range(19):
        alert(at(days=5, minutes=i), rule="quiet_rule", severity="notice", status="resolved", outcome="benign")
    conn.commit()
    return ids
