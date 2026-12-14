"""Conservative detection correlation and evidence review on the existing alert row."""

import hashlib
import json

MARKER = "\n\nDetection evidence: "
CORRELATION_MARKER = "\n\nCorrelation evidence: "
IDENTITIES = ("actor", "target", "session", "operation")


def validate_policy(policy):
    if policy is None:
        return
    if (not isinstance(policy, dict) or not {"window_seconds", "fields"} <= policy.keys()
            or policy.keys() - {"window_seconds", "fields", "new_only"}):
        raise ValueError("Correlation requires a window and identity fields")
    if type(policy.get("new_only", False)) is not bool:
        raise ValueError("Group only open new alerts must be a boolean")
    window = policy["window_seconds"]
    fields = policy["fields"]
    if type(window) is not int or not 1 <= window <= 300:
        raise ValueError("Correlation window must be 1–300 seconds")
    if not isinstance(fields, dict) or set(fields) != set(IDENTITIES):
        raise ValueError("Correlation requires actor, target, session, and operation")
    names = list(fields.values())
    if any(not isinstance(name, str) or not 1 <= len(name) <= 100
           or name in {"host.name", "source.ip", "message"} for name in names):
        raise ValueError("Select specific identity fields for correlation")
    if len(set(names)) != len(IDENTITIES):
        raise ValueError("Correlation identity fields must be distinct")


def fingerprint(finding):
    policy = finding.get("correlation")
    if not policy:
        return None, "independent_policy"
    fields = finding["fields"]
    values = [fields.get("host.name"), *(fields.get(policy["fields"][role]) for role in IDENTITIES)]
    if any(not isinstance(value, str) or not value.strip()
           or value.strip().casefold() in {"-", "unknown", "null", "none", "n/a", "0x0", "0"}
           or len(value) > 256 for value in values):
        return None, "missing_identity"
    if not finding.get("event_time_utc"):
        return None, "missing_event_time"
    payload = [finding["rule_id"], finding["config_revision"], *values]
    return hashlib.sha256(json.dumps(payload).encode()).hexdigest(), "identity"


def evidence(text):
    summary, separator, raw = (text or "").rpartition(MARKER)
    correlation = False
    if not separator:
        summary, separator, raw = (text or "").rpartition(CORRELATION_MARKER)
        correlation = bool(separator)
    if not separator:
        return text or "", None
    try:
        payload = json.loads(raw)
    except ValueError:
        return text, None
    if not isinstance(payload, dict):
        return text, None
    if correlation and not (isinstance(payload.get("policy_id"), str) and isinstance(payload.get("evidence"), list)):
        return text, None
    if correlation:
        payload.setdefault("evidence_revision", 1)
        payload.setdefault("reviewed_revision", 0)
    return summary, payload


def lock_alert(conn, alert_id):
    if conn.backend == "postgres":
        return conn.execute("SELECT * FROM alerts WHERE id=? FOR UPDATE", (alert_id,)).fetchone()
    if not conn.raw.in_transaction:
        conn.execute("BEGIN IMMEDIATE")
    return conn.execute("SELECT * FROM alerts WHERE id=?", (alert_id,)).fetchone()


def review(row, requested, target, shown, confirm, actor, at):
    """Return a description update for an explicit review of the shown revision."""
    summary, detail = evidence(row["description"])
    if not detail or "evidence_revision" not in detail:
        return None
    revision = detail["evidence_revision"]
    acknowledged = detail.get("reviewed_revision", 0)
    if confirm or requested == "acknowledged":
        if type(shown) is not int or shown != revision:
            raise ValueError("Evidence changed or was not opened. Refresh and review the latest evidence.")
        detail.update(reviewed_revision=revision, reviewed_by=actor, reviewed_at=at)
        acknowledged = revision
    if requested and target in {"resolved", "closed"}:
        if type(shown) is not int or shown != revision or acknowledged != revision:
            raise ValueError("New evidence requires review before resolving or closing this alert.")
    marker = CORRELATION_MARKER if "policy_id" in detail else MARKER
    return summary + marker + json.dumps(detail) if confirm or requested == "acknowledged" else None
