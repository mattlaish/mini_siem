"""Publish scoped, data-only R49 rule packages to a paired Intelligent Probe."""
import urllib.parse
import uuid
from datetime import datetime, timezone

import correlations
import detection
import threatintel
import intelligent_probe as metadata
import ioc_quality
from probe_registry import Reject, check, state
from sensor_probe import b2_contract as b2, transport_contract as wire

FETCH = "/api/v1/intelligent-probes/rules/fetch"
FETCH_KIND = "intelligent_rule_fetch_v1"
PACKAGE_KIND = "intelligent_rule_package_v1"
MAX_BYTES = 32768
MAX_VERSIONS = 64
MAX_IOCS = 1024
MAX_PLAYBOOKS = 16
IOC_KEYS = ("id", "kind", "value", "severity", "confidence", "expires_at", "suppressed_until")
PLAYBOOK_IDS = frozenset(p["id"] for p in correlations.PLAYBOOKS)
# Stable Probe IOC identity for a Central IOC (the Probe contract needs a UUID).
IOC_NAMESPACE = uuid.UUID("6f1d3b8e-2c4a-5b7d-9e0f-1a2b3c4d5e6f")


def validate_iocs(iocs):
    """The R49 Probe's IOC contract (b3_engine.validate_profile)."""
    if not isinstance(iocs, list) or len(iocs) > MAX_IOCS:
        raise ValueError("IOC inventory bound")
    seen = set()
    for item in iocs:
        wire.fields(item, IOC_KEYS)
        wire.uid(item["id"])
        if (item["id"] in seen or item["kind"] not in threatintel.IOC_TYPES
                or not isinstance(item["value"], str)
                or threatintel.normalize_ioc(item["kind"], item["value"]) != item["value"]
                or item["severity"] not in ioc_quality.CANONICAL):
            raise ValueError("IOC identity or value")
        seen.add(item["id"])
        if item["confidence"] is not None:
            b2.integer(item["confidence"], 0, 100)
        for key in ("expires_at", "suppressed_until"):
            if item[key] is not None:
                wire.timestamp(item[key])
    return iocs


def validate_playbooks(playbooks):
    if (not isinstance(playbooks, list) or len(playbooks) > MAX_PLAYBOOKS
            or sorted(set(playbooks)) != playbooks or not set(playbooks) <= PLAYBOOK_IDS):
        raise ValueError("Playbook scope")
    return playbooks


def _canonical_time(value):
    if not value:
        return None
    stamp = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    if stamp.utcoffset() is None:
        stamp = stamp.replace(tzinfo=timezone.utc)
    return stamp.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def ioc_entries(conn, ioc_ids):
    """Central IOCs in the Probe package format, for a profile's ``iocs``.

    Returns {"iocs": [...], "skipped": [{"id", "reason"}]}. Disabled IOCs,
    unknown IDs, values that do not normalize and IOCs suppressed with no end
    date (the Probe contract has no "indefinite") are skipped.
    """
    import severity as severity_mod
    wanted = list(dict.fromkeys(int(i) for i in ioc_ids))[:MAX_IOCS]
    out, skipped = [], []
    for ioc_id in wanted:
        row = conn.execute("SELECT * FROM iocs WHERE id=?", (ioc_id,)).fetchone()
        if not row or not row["enabled"]:
            skipped.append({"id": ioc_id, "reason": "missing or disabled"})
            continue
        try:
            value = threatintel.normalize_ioc(row["ioc_type"], row["value"])
        except (ValueError, TypeError):
            value = None
        severity = severity_mod.normalize(row["severity"]) or "warning"
        if not value or row["ioc_type"] not in threatintel.IOC_TYPES or severity not in ioc_quality.CANONICAL:
            skipped.append({"id": ioc_id, "reason": "value or type not supported"})
            continue
        quality = ioc_quality.get(conn, ioc_quality.quality_key(ioc_id))
        suppression = ioc_quality.get(conn, ioc_quality.suppression_key(ioc_id))
        if suppression and suppression.get("expires_at") is None:
            skipped.append({"id": ioc_id, "reason": "suppressed with no end date"})
            continue
        confidence = quality.get("confidence")
        out.append({"id": str(uuid.uuid5(IOC_NAMESPACE, f"{ioc_id}:{row['ioc_type']}:{value}")),
                    "kind": row["ioc_type"], "value": value, "severity": severity,
                    "confidence": confidence if type(confidence) is int and 0 <= confidence <= 100 else None,
                    "expires_at": _canonical_time(quality.get("expires_at")),
                    "suppressed_until": _canonical_time(suppression.get("expires_at")) if suppression else None})
    return {"iocs": validate_iocs(out), "skipped": skipped}


def exact_origin(origin):
    if (not isinstance(origin, str) or not 1 <= len(origin) <= 500 or "\\" in origin
            or any(not 33 <= ord(char) <= 126 for char in origin)):
        raise ValueError("Invalid Central origin")
    url = urllib.parse.urlsplit(origin)
    if (url.scheme != "https" or not url.hostname or url.username is not None or url.password is not None
            or url.path or url.query or url.fragment or origin != "https://" + url.netloc.lower()
            or (url.port is not None and not 1 <= url.port <= 65535)):
        raise ValueError("Invalid Central origin")
    return origin


def authority(probe, grant, origin):
    return {
        "site_id": probe["site_id"], "probe_id": probe["probe_id"],
        **b2.generation_scope(grant), "policy_revision": grant["policy_revision"],
        "central": origin, "policy": grant["policy"],
    }


def validate_profile(profile, scope):
    wire.fields(profile, ("version", "domain", "site_id", "probe_id", "policy_revision",
                          "sources", "detection", "iocs", "ioc_policy", "playbooks"))
    if type(profile["version"]) is not int or profile["version"] != 1 or profile["domain"] != "LOCAL_B":
        raise ValueError("Invalid Probe profile")
    if any(profile[key] != scope[key] for key in ("site_id", "probe_id", "policy_revision")):
        raise ValueError("Profile identity mismatch")
    b2.integer(profile["policy_revision"], 1, 2**31 - 1)
    sources = profile["sources"]
    if not isinstance(sources, list) or not 1 <= len(sources) <= 256:
        raise ValueError("Explicit Probe sources required")
    if sorted({wire.ip(source) for source in sources}) != sources or not set(sources) <= scope["policy"].keys():
        raise ValueError("Source outside Probe metadata policy")
    validate_iocs(profile["iocs"])
    validate_playbooks(profile["playbooks"])
    ioc_quality.policy(profile["ioc_policy"])
    ruleset = profile["detection"]
    detection.validate_config(ruleset, strict=True)
    if any(ruleset[key] for key in ("hosts", "schedules", "exceptions")):
        raise ValueError("This adapter accepts source-scoped built-ins only")
    for rule in ruleset["rules"]:
        if rule.get("execution") or rule.get("correlation") or rule.get("rule_exclusions"):
            raise ValueError("Central-only rule feature")
        if rule["enabled"] and (rule["kind"] != "builtin" or rule.get("threshold", 1) > 4096):
            raise ValueError("Unsupported Probe rule")


def publish(registry, probe_id, expected_revision, central, profile):
    check(lambda rev: b2.integer(rev, 0, MAX_VERSIONS), expected_revision)
    check(exact_origin, central)
    conn = registry.conn
    base = metadata.prefix(probe_id) + "rules:"
    with registry.change() as data:
        probe = registry.find(data, "probes", probe_id)
        grant = metadata.load(conn, metadata.prefix(probe_id) + "grant")
        if (metadata.mode(probe) != "intelligent" or probe["status"] != "ACTIVE"
                or not registry.site_active(data, probe) or not grant or probe.get("intelligent_hold") is not None):
            raise Reject("ACTIVE_INTELLIGENT_POLICY_REQUIRED", 403)
        if "parser_profile" in grant:
            raise Reject("DEFAULT_PROBE_PARSER_REQUIRED", 409)
        scope = authority(probe, grant, central)
        check(lambda obj: validate_profile(obj, scope), profile)
        head = metadata.load(conn, base + "head")
        current = head["revision"] if head else 0
        if current != expected_revision:
            raise Reject("STALE_RULE_PACKAGE", 409)
        if current >= MAX_VERSIONS:
            raise Reject("RULE_PACKAGE_CAPACITY", 409)
        if head and (head["central"] != central or profile["detection"]["revision"] <= head["detection_revision"]):
            raise Reject("RULE_PACKAGE_AUTHORITY_OR_REVISION_DRIFT", 409)
        package = {
            "kind": PACKAGE_KIND, "version": 1, "revision": current + 1,
            "parent_sha256": head["sha256"] if head else None,
            "authority_sha256": wire.sha(scope), "profile": profile,
        }
        if len(wire.canonical(package)) > MAX_BYTES:
            raise Reject("RULE_PACKAGE_TOO_LARGE", 413)
        pin = wire.sha(package)
        metadata.insert(conn, base + str(current + 1), package)
        if head:
            conn.execute("DELETE FROM app_config WHERE key=?", (base + "head",))
        metadata.insert(conn, base + "head", {"revision": current + 1, "central": central,
                                             "detection_revision": profile["detection"]["revision"], "sha256": pin})
        registry.audit("rule_package_published", probe_id)
        return {"revision": current + 1, "package_sha256": pin, "authority_sha256": package["authority_sha256"]}


def validate_fetch(body):
    wire.fields(body, ("kind", "version", "revision", "authority_sha256"))
    if body["kind"] != FETCH_KIND or type(body["version"]) is not int or body["version"] != 1:
        raise ValueError("Invalid rule fetch")
    b2.integer(body["revision"], 1, MAX_VERSIONS)
    b2.hexhash(body["authority_sha256"])


def fetch(registry, secret, body):
    probe, grant = metadata.authenticate(registry, secret)
    conn = registry.conn
    base = metadata.prefix(probe["probe_id"]) + "rules:"
    head = metadata.load(conn, base + "head")
    if not head:
        raise Reject("RULE_PACKAGE_NOT_FOUND", 404)
    pinned = wire.sha(authority(probe, grant, head["central"]))
    if body["authority_sha256"] != pinned:
        raise Reject("RULE_AUTHORITY_MISMATCH", 403)
    package = metadata.load(conn, base + str(body["revision"]))
    if not package:
        raise Reject("RULE_PACKAGE_NOT_FOUND", 404)
    current = package["revision"]
    next_package = metadata.load(conn, base + str(current + 1)) if current < head["revision"] else None
    expected_hash = next_package["parent_sha256"] if next_package else head["sha256"]
    if (current != body["revision"] or package["authority_sha256"] != pinned
            or wire.sha(package) != expected_hash):
        raise Reject("RULE_PACKAGE_INTEGRITY_FAILURE", 503)
    return package


def runtime_binding(registry, probe_id):
    """Expose the non-secret authority document expected by the R49 local runtime."""
    conn = registry.conn
    data = state(conn)
    probe = registry.find(data, "probes", probe_id)
    ns = metadata.prefix(probe_id)
    grant = metadata.load(conn, ns + "grant")
    head = metadata.load(conn, ns + "rules:head")
    if metadata.mode(probe) != "intelligent" or not grant or not head:
        raise Reject("RULE_AUTHORITY_REQUIRED", 409)
    scope = authority(probe, grant, head["central"])
    authority_hash = wire.sha(scope)
    package = metadata.load(conn, ns + "rules:" + str(head["revision"]))
    if (not package or package["revision"] != head["revision"]
            or wire.sha(package) != head["sha256"] or package["authority_sha256"] != authority_hash):
        raise Reject("RULE_PACKAGE_INTEGRITY_FAILURE", 503)
    held = probe.get("intelligent_hold") is not None
    summary_only = [rule["id"] for rule in package["profile"]["detection"]["rules"]
                    if rule["enabled"] and "threshold" not in rule]
    return {"authority": scope, "authority_sha256": authority_hash, "rule_revision": head["revision"],
            "rule_package_sha256": head["sha256"], "held": held,
            "summary_only_rules": summary_only,
            "central_admission_ready": (not held and probe["status"] == "ACTIVE"
                                        and registry.site_active(data, probe))}


def rollback_candidate(registry, probe_id, target_revision, target_sha256, current_sha256):
    check(lambda value: b2.integer(value, 1, MAX_VERSIONS), target_revision)
    check(b2.hexhash, target_sha256)
    check(b2.hexhash, current_sha256)
    conn = registry.conn
    base = metadata.prefix(probe_id) + "rules:"
    head = metadata.load(conn, base + "head")
    if not head or target_revision >= head["revision"] or head["sha256"] != current_sha256:
        raise Reject("RULE_ROLLBACK_PIN_MISMATCH", 409)
    old = metadata.load(conn, base + str(target_revision))
    current = metadata.load(conn, base + str(head["revision"]))
    if not old or not current or wire.sha(old) != target_sha256 or wire.sha(current) != current_sha256:
        raise Reject("RULE_ROLLBACK_PIN_MISMATCH", 409)
    if old["profile"]["sources"] != current["profile"]["sources"]:
        raise Reject("RULE_ROLLBACK_SOURCE_DRIFT", 409)
    for pkg in (old, current):
        profile = pkg["profile"]
        if profile["playbooks"] or any(rule["enabled"] and rule["kind"] == "builtin"
                                       for rule in profile["detection"]["rules"]):
            raise Reject("STATEFUL_RULE_ROLLBACK_UNSUPPORTED", 409)
    profile = old["profile"]
    profile["detection"]["revision"] = current["profile"]["detection"]["revision"] + 1
    result = publish(registry, probe_id, head["revision"], head["central"], profile)
    return {**result, "status": "PUBLISHED_NOT_ACTIVE", "execution_authorized": False}
