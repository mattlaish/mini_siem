"""Read-only ATT&CK coverage projection over the managed rule registry."""
import hashlib
import json
import os
import re
from datetime import datetime, timezone
from functools import lru_cache
from threading import Lock

import detection

MAPPING_KEY = "attack_reviewed_mappings"
MAX_CATALOG_BYTES = 128 * 1024 * 1024
_CATALOG_LOCK = Lock()
ID = re.compile(r"T[0-9]{4}(?:\.[0-9]{3})?\Z")


def unique_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key")
        result[key] = value
    return result


def invalid_constant(_value):
    raise ValueError("Invalid JSON number")


def catalog():
    path = os.environ.get("MINISIEM_ATTACK_CATALOG")
    digest = os.environ.get("MINISIEM_ATTACK_SHA256", "").lower()
    version = os.environ.get("MINISIEM_ATTACK_VERSION", "")
    if not path or not re.fullmatch(r"[0-9a-f]{64}", digest) or not re.fullmatch(r"[0-9]+\.[0-9]+", version):
        raise ValueError("Configure a pinned Enterprise ATT&CK catalog")
    with _CATALOG_LOCK:
        stat = os.stat(path)
        identity = (stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns)
        return _load_catalog(path, digest, version, identity)


@lru_cache(maxsize=1)
def _load_catalog(path, digest, version, file_identity):
    if file_identity[2] > MAX_CATALOG_BYTES:
        raise ValueError("ATT&CK catalog exceeds the size limit")
    with open(path, "rb") as handle:
        raw = handle.read(MAX_CATALOG_BYTES + 1)
    if len(raw) > MAX_CATALOG_BYTES or hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError("ATT&CK catalog size or SHA-256 does not match its pin")
    bundle = json.loads(raw, object_pairs_hook=unique_keys, parse_constant=invalid_constant)
    if not isinstance(bundle, dict) or bundle.get("type") != "bundle" or not isinstance(bundle.get("objects"), list):
        raise ValueError("Expected an ATT&CK STIX bundle")
    objects = bundle["objects"]
    collections = [obj for obj in objects if isinstance(obj, dict) and obj.get("type") == "x-mitre-collection"]
    if collections and (len(collections) != 1 or collections[0].get("x_mitre_version") != version):
        raise ValueError("ATT&CK version does not match the pinned collection")
    techniques = {}
    active = {}
    technique_refs = {}
    for obj in objects:
        if not isinstance(obj, dict):
            raise ValueError("Invalid STIX object")
        if obj.get("revoked") or obj.get("x_mitre_deprecated") or "enterprise-attack" not in obj.get("x_mitre_domains", []):
            continue
        ref = obj.get("id")
        if isinstance(ref, str):
            if ref in active:
                raise ValueError("Duplicate STIX object identity")
            active[ref] = obj
        if obj.get("type") != "attack-pattern":
            continue
        ids = {ref.get("external_id") for ref in obj.get("external_references", [])
               if ref.get("source_name") == "mitre-attack" and isinstance(ref.get("external_id"), str)}
        if len(ids) != 1 or not ID.fullmatch(tech := ids.pop()) or tech in techniques:
            raise ValueError("Invalid or duplicate Enterprise technique")
        if not isinstance(obj.get("name"), str) or not 1 <= len(obj["name"]) <= 512:
            raise ValueError("Invalid technique name")
        tactics = sorted({p["phase_name"] for p in obj.get("kill_chain_phases", [])
                          if p.get("kill_chain_name") == "mitre-attack"
                          and isinstance(p.get("phase_name"), str)})
        techniques[tech] = {"technique": tech, "name": obj["name"], "tactics": tactics,
                            "parent": None, "references": []}
        if ref in active:
            technique_refs[ref] = tech
    if not techniques:
        raise ValueError("No active Enterprise techniques")
    def reference(obj, pattern):
        return next((r["external_id"] for r in obj.get("external_references", [])
                     if r.get("source_name") == "mitre-attack" and isinstance(r.get("external_id"), str)
                     and re.fullmatch(pattern, r["external_id"])), "")

    for row in objects:
        if row.get("type") != "relationship" or row.get("revoked") or row.get("x_mitre_deprecated"):
            continue
        src, dst = row.get("source_ref"), row.get("target_ref")
        if row.get("relationship_type") == "subtechnique-of" and src in technique_refs and dst in technique_refs:
            parent, child = technique_refs[dst], technique_refs[src]
            if "." not in child or child.split(".")[0] != parent or techniques[child]["parent"] not in (None, parent):
                raise ValueError("Invalid ATT&CK sub-technique relationship")
            techniques[child]["parent"] = parent
        if row.get("relationship_type") != "detects" or dst not in technique_refs or src not in active:
            continue
        strategy = active[src]
        if strategy.get("type") != "x-mitre-detection-strategy":
            continue
        refs = []
        for analytic_ref in strategy.get("x_mitre_analytic_refs", []):
            analytic = active.get(analytic_ref, {})
            if analytic.get("type") != "x-mitre-analytic":
                continue
            sources = []
            for source in analytic.get("x_mitre_log_source_references", []):
                component = active.get(source.get("x_mitre_data_component_ref"), {})
                sources.append({"name": source.get("name", ""), "channel": source.get("channel", ""),
                                "data_component": reference(component, r"DC[0-9]{4}")})
            refs.append({"id": reference(analytic, r"AN[0-9]{4}"), "name": analytic.get("name", ""),
                         "sources": sources})
        techniques[technique_refs[dst]]["references"].append(
            {"id": reference(strategy, r"DET[0-9]{4}"), "name": strategy.get("name", ""), "analytics": refs})
    return version, digest, techniques


def rule_digest(rule):
    canonical = json.dumps(rule, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(canonical.encode()).hexdigest()


def read_mappings(conn):
    row = conn.execute("SELECT value FROM app_config WHERE key=?", (MAPPING_KEY,)).fetchone()
    return json.loads(row["value"]) if row else {}


def projection(conn, pinned):
    version, digest, techniques = pinned
    config, warning = detection.load_config_or_fallback(conn)
    rules = {row["id"]: row for row in config["rules"]}
    mappings = read_mappings(conn)
    by_technique = {tech: [] for tech in techniques}
    for row in mappings.values():
        tech = row["technique"]
        if row["catalog_sha256"] != digest or tech not in techniques:
            continue
        rule = rules.get(row["rule_id"])
        active = bool(not warning and rule and rule["enabled"]
                      and row["revision"] == config["revision"] and row["rule_sha256"] == rule_digest(rule))
        by_technique[tech].append({**row, "active": active})
    rows = []
    for tech, item in sorted(techniques.items()):
        links = by_technique[tech]
        status = ("MAPPED_UNVERIFIED" if any(link["active"] for link in links) else
                  "DISABLED_OR_DRIFTED" if links else "UNMAPPED")
        rows.append({**item, "status": status, "mappings": links})
    return {"version": version, "catalog_sha256": digest, "revision": config["revision"],
            "rules": [{"id": row["id"], "name": row["name"], "enabled": row["enabled"]}
                      for row in rules.values()],
            "warning": warning, "techniques": rows, "tactics": tactic_summary(rows),
            "other_catalog_mappings": sum(row["catalog_sha256"] != digest for row in mappings.values())}


def tactic_summary(rows):
    """Aggregate mapped/drifted/unmapped technique counts per ATT&CK tactic."""
    buckets = {}
    for row in rows:
        status = row.get("status", "UNMAPPED")
        for tactic in (row.get("tactics") or []):
            entry = buckets.setdefault(tactic, {
                "tactic": tactic, "total": 0,
                "mapped_unverified": 0, "disabled_or_drifted": 0, "unmapped": 0,
            })
            entry["total"] += 1
            if status == "MAPPED_UNVERIFIED":
                entry["mapped_unverified"] += 1
            elif status == "DISABLED_OR_DRIFTED":
                entry["disabled_or_drifted"] += 1
            else:
                entry["unmapped"] += 1
    return [buckets[key] for key in sorted(buckets)]


def save_mapping(conn, pinned, body, actor, source_ip):
    _version, digest, techniques = pinned
    if not isinstance(body, dict) or set(body) != {"rule_id", "technique", "reason", "revision", "catalog_sha256"}:
        raise ValueError("Supply a rule, technique, review reason, revision and catalog identity")
    rule_id, tech, reason = (body[key] for key in ("rule_id", "technique", "reason"))
    if (not all(isinstance(value, str) for value in (rule_id, tech, reason))
            or tech not in techniques or not 1 <= len(reason.strip()) <= 512):
        raise ValueError("Select a technique and enter a review reason of at most 512 characters")
    if body["catalog_sha256"] != digest:
        raise detection.ConfigConflict("ATT&CK catalog changed. Reload coverage.")
    try:
        mappings = detection._locked_json(conn, MAPPING_KEY, {})
        if conn.backend == "postgres":
            conn.execute("SELECT key FROM app_config WHERE key=? FOR SHARE", (detection.CONFIG_KEY,)).fetchone()
        config = detection.load_config(conn)
        if type(body["revision"]) is not int or body["revision"] != config["revision"]:
            raise detection.ConfigConflict("Detection configuration changed. Reload coverage.")
        rule = next((row for row in config["rules"] if row["id"] == rule_id), None)
        if rule is None:
            raise ValueError("Unknown managed rule")
        key = digest + ":" + tech + ":" + rule_id
        if key not in mappings and len(mappings) >= 2048:
            raise ValueError("Reviewed mapping limit reached")
        row = {"technique": tech, "catalog_sha256": digest, "rule_id": rule_id,
               "revision": config["revision"], "rule_sha256": rule_digest(rule),
               "origin": "admin_review", "reason": reason.strip()}
        previous = mappings.get(key)
        mappings[key] = row
        conn.execute("UPDATE app_config SET value=? WHERE key=?", (json.dumps(mappings), MAPPING_KEY))
        conn.execute("INSERT INTO audit_log(at,username,source_ip,action,target,detail) VALUES(?,?,?,?,?,?)",
                     (datetime.now(timezone.utc).isoformat(), actor, source_ip, "attack_mapping_review",
                      key, json.dumps({"previous": previous, "current": row})))
        conn.commit()
        return row
    except BaseException:
        conn.rollback()
        raise


def csv_cell(value):
    text = str(value)
    return "'" + text if text.lstrip().startswith(("=", "+", "-", "@")) or text.startswith(("\t", "\r", "\n")) else text
