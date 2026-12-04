"""Schema 45 IOC quality, local policy, and immutable match metadata."""

from datetime import datetime, timezone
import json

from severity import CANONICAL, index_of

POLICY_KEY = "ioc_alert_policy_v1"
DEFAULT_POLICY = {"enabled": True, "minimum_severity": "debug",
                  "minimum_confidence": None, "unknown": "severity"}
REASONS = {"FALSE_POSITIVE", "KNOWN_SERVICE", "STALE_INTELLIGENCE", "OTHER"}
ENRICHMENT = {"country", "isp", "domain", "sector", "title", "usage", "organization",
              "intermediary", "secure_network"}


def now():
    return datetime.now(timezone.utc)


def get(conn, key):
    row = conn.execute("SELECT value FROM app_config WHERE key=?", (key,)).fetchone()
    if not row:
        return {}
    data = json.loads(row["value"])
    if not isinstance(data, dict):
        raise ValueError("Invalid IOC settings or metadata")
    return data


def put(conn, key, data):
    conn.execute("INSERT INTO app_config(key,value) VALUES(?,?) "
                 "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                 (key, json.dumps(data, ensure_ascii=False)))


def quality_key(ioc_id):
    return f"ioc_quality_v1:{ioc_id}"


def suppression_key(ioc_id):
    return f"ioc_suppression_v1:{ioc_id}"


def evidence_key(log_id, ioc_id):
    return f"ioc_match_evidence_v1:{log_id}:{ioc_id}"


def confidence(value, origin):
    if value is None:
        return {"confidence": None, "provenance": "UNKNOWN"}
    if type(value) is int and 0 <= value <= 100:
        return {"confidence": value, "provenance": origin}
    return {"confidence": None, "provenance": "INVALID"}


def quality(body, origin):
    data = confidence(body.get("confidence"), origin)
    supplied = body.get("enrichment", {})
    if not isinstance(supplied, dict) or supplied.keys() - ENRICHMENT:
        raise ValueError("Unknown enrichment fields")
    if any(not isinstance(value, str) or len(value) > 256 or "\x00" in value for value in supplied.values()):
        raise ValueError("Enrichment values must be text up to 256 characters")
    data["enrichment"] = supplied
    expires = body.get("expires_at")
    if expires is not None:
        try:
            stamp = datetime.fromisoformat(expires)
            if stamp.utcoffset() is None:
                raise ValueError
            data["expires_at"] = stamp.astimezone(timezone.utc).isoformat()
        except (ValueError, TypeError):
            raise ValueError("Expiry must be an ISO timestamp with a time zone") from None
    return data


def policy(body):
    if not isinstance(body, dict) or body.keys() - DEFAULT_POLICY.keys():
        raise ValueError("Invalid IOC alert policy")
    value = {**DEFAULT_POLICY, **body}
    if (type(value["enabled"]) is not bool or value["minimum_severity"] not in CANONICAL
            or value["unknown"] not in ("severity", "record_only")):
        raise ValueError("Invalid IOC severity or unknown confidence policy")
    if confidence(value["minimum_confidence"], "MANUAL")["provenance"] == "INVALID":
        raise ValueError("Minimum confidence must be an integer from 0 to 100")
    return value


def suppression_active(row, at):
    return bool(row and (row["expires_at"] is None or row["expires_at"] > at.isoformat()))


def decision(settings, suppression, ioc, score, at):
    if not settings["enabled"]:
        return "RULE_DISABLED"
    if suppression_active(suppression, at):
        return "SUPPRESSED"
    if index_of(ioc["severity"] or "warning") > index_of(settings["minimum_severity"]):
        return "BELOW_SEVERITY"
    if score is None:
        return "UNKNOWN_CONFIDENCE" if settings["unknown"] == "record_only" else "PROMOTED"
    threshold = settings["minimum_confidence"]
    return "BELOW_CONFIDENCE" if threshold is not None and score < threshold else "PROMOTED"
