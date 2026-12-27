"""Conservative detection correlation and evidence review on the existing alert row."""

import hashlib
import json

MARKER = "\n\nDetection evidence: "
CORRELATION_MARKER = "\n\nCorrelation evidence: "
IDENTITIES = ("actor", "target", "session", "operation")


OPTIONAL_POLICY_KEYS = {"new_only", "allow_missing_session", "include_source"}
PLACEHOLDER_VALUES = {"-", "unknown", "null", "none", "n/a", "0x0", "0"}


def _clean_identity(value):
    if not isinstance(value, str):
        return None
    stripped = value.strip()
    if not stripped or stripped.casefold() in PLACEHOLDER_VALUES or len(value) > 256:
        return None
    return stripped


def _source_identity(finding, source_ip=None):
    fields = finding.get("fields") or {}
    for candidate in (
        finding.get("source_id"),
        finding.get("collector"),
        fields.get("observer.name"),
        fields.get("event.collector"),
        fields.get("source.name"),
        source_ip,
        fields.get("source.ip"),
    ):
        cleaned = _clean_identity(candidate)
        if cleaned is not None:
            return cleaned.casefold()
    return ""


def validate_policy(policy):
    if policy is None:
        return
    if (not isinstance(policy, dict) or not {"window_seconds", "fields"} <= policy.keys()
            or policy.keys() - ({"window_seconds", "fields"} | OPTIONAL_POLICY_KEYS)):
        raise ValueError("Correlation requires a window and identity fields")
    for flag, label in (
        ("new_only", "Group only open new alerts"),
        ("allow_missing_session", "Allow missing session"),
        ("include_source", "Include source identity"),
    ):
        if type(policy.get(flag, False)) is not bool:
            raise ValueError(f"{label} must be a boolean")
    allow_missing_session = policy.get("allow_missing_session", False)
    window = policy["window_seconds"]
    fields = policy["fields"]
    if type(window) is not int or not 1 <= window <= 300:
        raise ValueError("Correlation window must be 1–300 seconds")
    required_roles = set(IDENTITIES) - ({"session"} if allow_missing_session else set())
    if (not isinstance(fields, dict) or not required_roles <= set(fields)
            or set(fields) - set(IDENTITIES)):
        raise ValueError("Correlation requires actor, target and operation fields, and session "
                         "unless missing sessions are allowed")
    names = []
    for role, name in fields.items():
        if allow_missing_session and role == "session" and name in (None, ""):
            continue
        if (not isinstance(name, str) or not 1 <= len(name) <= 100
                or name in {"host.name", "source.ip", "message"}):
            raise ValueError("Select specific identity fields for correlation")
        names.append(name)
    if len(set(names)) != len(names):
        raise ValueError("Correlation identity fields must be distinct")


def fingerprint(finding, *, source_ip=None):
    policy = finding.get("correlation")
    if not policy:
        return None, "independent_policy"
    fields = finding["fields"]
    allow_missing_session = bool(policy.get("allow_missing_session", False))
    include_source = bool(policy.get("include_source", False))
    host_val = _clean_identity(fields.get("host.name"))
    if host_val is None:
        return None, "missing_identity"
    values = [host_val]
    for role in IDENTITIES:
        field_name = policy["fields"].get(role)
        raw_value = fields.get(field_name) if field_name else None
        cleaned = _clean_identity(raw_value)
        if cleaned is None:
            if allow_missing_session and role == "session":
                values.append("__missing_session__")
                continue
            return None, "missing_identity"
        values.append(cleaned)
    if not finding.get("event_time_utc"):
        return None, "missing_event_time"
    payload = [finding["rule_id"], finding["config_revision"], *values]
    if include_source:
        payload.append(["source", _source_identity(finding, source_ip=source_ip)])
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
