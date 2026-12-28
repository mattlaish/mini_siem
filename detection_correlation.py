"""Second-layer correlation on reviewed managed rule hits and existing alerts."""
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import re
import time
import uuid

import detection
from saac import CORRELATION_MARKER as MARKER

CONFIG_KEY = "managed_correlation_policies_v1"
MAX_OBSERVATIONS = 256
MAX_POLICY_COUNT = 64
SCOPES = {"host", "source_ip", "any_ip", "log_source", "event", "process"}
ANY_IP_FIELDS = (
    "source.ip", "destination.ip", "dest.ip", "dst.ip",
    "field.srcip", "field.dstip", "field.src_ip", "field.dst_ip",
    "field.source_ip", "field.destination_ip", "field.src", "field.dst",
    "field.ip", "field.client_ip", "field.remote_ip", "field.remip",
)
MODES = {"distinct", "combination", "mixed"}


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def policies(conn):
    row = conn.execute("SELECT value FROM app_config WHERE key=?", (CONFIG_KEY,)).fetchone()
    return json.loads(row["value"]) if row else {}


def _range(value, low, high, label):
    if type(value) is not int or not low <= value <= high:
        raise ValueError(label + " is out of range")
    return value


def save(conn, body, actor, policy_id=None):
    if not isinstance(body, dict):
        raise ValueError("Supply an object")
    try:
        rows = detection._locked_json(conn, CONFIG_KEY, {})
        if policy_id:
            if policy_id not in rows:
                raise LookupError("Correlation policy unavailable")
            if set(body) != {"enabled"} or type(body["enabled"]) is not bool:
                raise ValueError("Only activation can be changed")
            row = rows[policy_id]
            if row.get("retired_at") and body["enabled"]:
                raise ValueError("Retired policies require a new identity")
            if body["enabled"]:
                config = detection.load_config(conn)
                current = {rule["id"]: digest(rule) for rule in config["rules"] if rule["enabled"]}
                if any(current.get(rule_id) != pin for rule_id, pin in row["rules"].items()):
                    raise ValueError("Review the current active rules and create a new policy")
                if not row["enabled"] and sum(p["enabled"] for p in rows.values()) >= 16:
                    raise ValueError("Active correlation policy limit reached")
                if not row["enabled"]:
                    row["enabled_at"] = datetime.now(timezone.utc).timestamp()
            if row["enabled"] and not body["enabled"]:
                row["retired_at"] = datetime.now(timezone.utc).isoformat()
            row["enabled"] = body["enabled"]
        else:
            if len(rows) >= MAX_POLICY_COUNT:
                raise ValueError("Correlation policy history limit reached")
            if set(body) != {"name", "mode", "scope", "members", "window_minutes",
                             "threshold", "cooldown_minutes", "severity"}:
                raise ValueError("Supply name, mode, scope, members, window, threshold, cooldown and severity")
            name, mode, scope = (body[key] for key in ("name", "mode", "scope"))
            if (not isinstance(name, str) or not 1 <= len(name.strip()) <= 120 or not isinstance(mode, str)
                    or not isinstance(scope, str) or mode not in MODES or scope not in SCOPES):
                raise ValueError("Invalid correlation name, mode or scope")
            if (mode == "mixed" and scope not in {"event", "process"}
                    or mode != "mixed" and scope == "event"):
                raise ValueError("Mixed correlation requires exact event or process scope; multi-event modes need broader scope")
            if body["severity"] not in detection.SEVERITIES:
                raise ValueError("Unsupported incident severity")
            window = _range(body["window_minutes"], 1, 60, "Window")
            cooldown = _range(body["cooldown_minutes"], window, 1440, "Cooldown")
            members = body["members"]
            if (not isinstance(members, dict) or not 2 <= len(members) <= 32
                    or not all(isinstance(label, str) and re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,39}", label)
                               for label in members.values())):
                raise ValueError("Choose 2–32 rules and explicit behavior families")
            families = len(set(members.values()))
            floor = _range(body["threshold"], 2, families, "Distinct behavior threshold") if mode == "distinct" else 2
            if mode != "distinct" and body["threshold"] != 2:
                raise ValueError("Only distinct policies take an explicit threshold")
            if mode == "combination" and families < 2:
                raise ValueError("Combination needs at least two behavior families")
            config = detection.load_config(conn)
            active = {rule["id"]: rule for rule in config["rules"] if rule["kind"] == "match" and rule["enabled"]
                      and (rule.get("execution") or {}).get("mode") in (None, "threshold")}
            if not members.keys() <= active.keys():
                raise ValueError("Choose enabled managed single-event or threshold rules")
            policy_id = uuid.uuid4().hex
            row = {**body, "id": policy_id, "name": name.strip(), "window_minutes": window,
                   "cooldown_minutes": cooldown, "threshold": floor, "enabled": False, "retired_at": None,
                   "rules": {key: digest(active[key]) for key in members}}
            rows[policy_id] = row
        conn.execute("UPDATE app_config SET value=? WHERE key=?", (json.dumps(rows), CONFIG_KEY))
        conn.execute("INSERT INTO audit_log(at,username,source_ip,action,target,detail) VALUES(?,?,?,?,?,?)",
                     (datetime.now(timezone.utc).isoformat(), actor, "", "managed_correlation_policy",
                      policy_id, json.dumps(row)))
        conn.commit()
        return row
    except BaseException:
        conn.rollback()
        raise


def _scope_text(value):
    if not isinstance(value, str) or not 1 <= len(value.strip()) <= 256:
        return None
    result = value.strip().casefold()
    return result if result not in {"-", "unknown", "null", "none", "n/a", "0"} else None


def _clean_ip(raw):
    if not isinstance(raw, str) or "%" in raw:
        return None
    text = raw.strip()
    if not text:
        return None
    try:
        obj = ipaddress.ip_address(text)
    except ValueError:
        return None
    if obj.is_unspecified:
        return None
    return str(obj)


def _extract_any_ips(event, fields):
    found = set()
    addr = _clean_ip(event.get("source_ip"))
    if addr:
        found.add(addr)
    if isinstance(fields, dict):
        for key in ANY_IP_FIELDS:
            val = fields.get(key)
            if isinstance(val, str):
                ip = _clean_ip(val)
                if ip:
                    found.add(ip)
    return sorted(found)[:8] or None


def _scopes(log_id, event, fields):
    source = _scope_text(event.get("_receive_source"))
    host = _scope_text(fields.get("host.name"))
    process = fields.get("process.guid")
    try:
        process = str(uuid.UUID(process)) if isinstance(process, str) else None
    except ValueError:
        process = None
    address = _clean_ip(event.get("source_ip"))
    any_ips = _extract_any_ips(event, fields)
    return {"event": [log_id], "log_source": [source] if source else None,
            "host": [source, host] if source and host else None,
            "source_ip": [address] if address else None,
            "any_ip": any_ips,
            "process": [source, host, process] if source and host and process else None}


def prepare(log_id, event, normalized, config, result):
    by_id = {rule["id"]: rule for rule in config["rules"] if rule["kind"] == "match"
             and (rule.get("execution") or {}).get("mode") in (None, "threshold")}
    hits = []
    for hit in result["findings"] + result["suppressed"]:
        rid = hit["rule_id"]
        if rid not in by_id or ("exception_id" in hit and "exclusion_id" not in hit):
            continue
        excluded = "exclusion_id" in hit
        evidence = {"rule": rid, "rule_sha256": digest(by_id[rid]), "excluded": excluded}
        if not excluded and hit.get("window_evidence_ids"):
            evidence["completed_evidence_ids"] = hit["window_evidence_ids"]
        if excluded:
            evidence.update(exclusion_id=hit["exclusion_id"], exclusion_sha256=hit["exclusion_sha256"])
        hits.append(evidence)
    if not hits:
        return None
    stamps = detection.timestamp(event.get("received_at"))
    if not stamps:
        return None
    original_time = detection.timestamp(normalized.get("event.time"))
    return {"log_id": log_id, "received": stamps.timestamp(), "scopes": _scopes(log_id, event, normalized), "hits": hits,
            "event_time": original_time.timestamp() if original_time else None,
            "input_sha256": digest([event.get("raw", ""), event.get("received_at")])}


def _assign(candidates, families, pinned):
    # Maximum event-to-family matching. One event cannot count as two families.
    occupied = {pinned[0]: pinned[1]}
    def place(family, seen):
        for ref, options in candidates.items():
            if ref == pinned[0] or ref in seen or family not in options:
                continue
            seen.add(ref)
            if ref not in occupied or place(occupied[ref], seen):
                occupied[ref] = family
                return True
        return False
    for family in sorted(families - {pinned[1]}):
        place(family, set())
    return occupied


def _choose(policy, rows, current):
    if policy["mode"] == "mixed":
        for other in rows:
            for left in current["hits"]:
                for right in other["hits"]:
                    if left["rule"] != right["rule"] and left["excluded"] != right["excluded"]:
                        return {current["log_id"]: [left], other["log_id"]: [right]} if other is not current else {
                            current["log_id"]: [left, right]}
        return {}
    family_by_rule = policy["members"]
    expected = set(family_by_rule.values())
    required = len(expected) if policy["mode"] == "combination" else policy["threshold"]
    window = policy["window_minutes"] * 60
    deadline = time.monotonic() + 1.5
    for left in rows:
        if time.monotonic() >= deadline:
            raise TimeoutError("Correlation evaluation budget exceeded")
        if left["received"] > current["received"] or current["received"] - left["received"] > window:
            continue
        together = [row for row in rows if left["received"] <= row["received"] <= left["received"] + window]
        families = {row["log_id"]: {family_by_rule[hit["rule"]] for hit in row["hits"]} for row in together}
        for family in sorted(families[current["log_id"]]):
            assigned = _assign(families, expected, (current["log_id"], family))
            if len(assigned) >= required:
                return {row["log_id"]: [next(hit for hit in row["hits"]
                                             if family_by_rule[hit["rule"]] == assigned[row["log_id"]])]
                        for row in together if row["log_id"] in assigned}
    return {}


def _audit(conn, policy, action, detail):
    conn.execute("INSERT INTO audit_log(at,username,source_ip,action,target,detail) VALUES(?,?,?,?,?,?)",
                 (datetime.now(timezone.utc).isoformat(), "managed-correlation", "", action, policy, json.dumps(detail)))


def consume(conn, envelope):
    if conn.backend == "postgres":
        conn.execute("SELECT key FROM app_config WHERE key=? FOR SHARE", (CONFIG_KEY,)).fetchone()
    for policy in policies(conn).values():
        if not policy["enabled"] or envelope["received"] < policy["enabled_at"]:
            continue
        selected_hits = [hit for hit in envelope["hits"] if policy["rules"].get(hit["rule"]) == hit["rule_sha256"]
                         and (policy["mode"] == "mixed" or not hit["excluded"])]
        if not selected_hits:
            continue
        policy_id, scope_values = policy["id"], envelope["scopes"].get(policy["scope"])
        if not scope_values:
            _audit(conn, policy_id, "correlation_missing_identity", {"log_id": envelope["log_id"]})
            continue
        scope_targets = (
            [(digest(["ip", ip]), ip) for ip in scope_values]
            if policy["scope"] == "any_ip"
            else [(digest(scope_values), "")]
        )
        key = "managed_correlation_state:" + policy_id
        state = detection._locked_json(conn, key, {"groups": {}, "watermark": 0})
        current = {k: envelope[k] for k in ("log_id", "received", "event_time", "input_sha256")}
        current["hits"] = selected_hits
        state["watermark"] = max(state["watermark"], current["received"])
        keep_after = state["watermark"] - max(7200, policy["cooldown_minutes"] * 60)
        groups = state["groups"]
        for group in list(groups):
            entry = groups[group]
            entry["rows"] = [row for row in entry["rows"] if row["received"] >= keep_after]
            if not entry["rows"] and entry["incident_at"] < keep_after:
                del groups[group]
        if current["received"] < keep_after:
            _audit(conn, policy_id, "correlation_late_outside_retention", {"log_id": current["log_id"]})
            continue
        cooldown_s = policy["cooldown_minutes"] * 60
        fired_map = state.setdefault("fired", {})
        for fp in list(fired_map):
            rec = fired_map[fp]
            if not isinstance(rec, dict) or rec.get("at", 0) < keep_after:
                del fired_map[fp]
        candidates = []
        for scope, matched_ip in scope_targets:
            if scope not in groups and len(groups) >= MAX_OBSERVATIONS:
                _audit(conn, policy_id, "correlation_scope_budget", {"log_id": current["log_id"]})
                continue
            entry = groups.setdefault(scope, {"rows": [], "incident_at": 0})
            if any(row["log_id"] == current["log_id"] for row in entry["rows"]):
                continue
            if sum(len(group["rows"]) for group in groups.values()) >= MAX_OBSERVATIONS:
                _audit(conn, policy_id, "correlation_observation_budget", {"log_id": current["log_id"]})
                continue
            entry["rows"].append(current)
            observations = sorted(entry["rows"], key=lambda row: (row["received"], row["log_id"]))
            window = policy["window_minutes"] * 60
            nearby = [row for row in observations if abs(row["received"] - current["received"]) <= window]
            try:
                selected = _choose(policy, nearby, current)
            except TimeoutError:
                selected = {}
                _audit(conn, policy_id, "correlation_evaluation_budget", {"log_id": current["log_id"]})
            incident_at = max((row["received"] for row in nearby if row["log_id"] in selected), default=0)
            if selected and incident_at - entry["incident_at"] >= cooldown_s:
                sorted_ids = sorted(selected)
                candidates.append({
                    "scope": scope,
                    "matched_ip": matched_ip,
                    "entry": entry,
                    "nearby": nearby,
                    "selected": selected,
                    "sorted_ids": sorted_ids,
                    "id_set": frozenset(sorted_ids),
                    "incident_at": incident_at,
                })
        # Deduplicate overlapping/identical evidence sets within the same consume() call
        candidates.sort(key=lambda c: (-len(c["sorted_ids"]), c["sorted_ids"]))
        emitted = []
        for cand in candidates:
            fp = digest([policy_id, cand["sorted_ids"]])
            if policy["scope"] == "any_ip":
                # If an identical evidence set was already queued in this call, merge matched_ips.
                merged_into = None
                for prev in emitted:
                    if cand["id_set"] == prev["id_set"]:
                        merged_into = prev
                        break
                    if cand["id_set"].issubset(prev["id_set"]):
                        merged_into = prev
                        break
                if merged_into is not None:
                    if cand["matched_ip"] and cand["matched_ip"] not in merged_into["matched_ips"]:
                        merged_into["matched_ips"].append(cand["matched_ip"])
                    cand["entry"]["incident_at"] = cand["incident_at"]
                    continue
                # Also skip if a previous consume() already fired this exact or superset evidence within cooldown.
                prior_hit = False
                for prev_rec in fired_map.values():
                    if cand["incident_at"] - prev_rec.get("at", 0) < cooldown_s:
                        prev_ids = frozenset(prev_rec.get("ids", ()))
                        if prev_ids and cand["id_set"].issubset(prev_ids):
                            prior_hit = True
                            break
                if prior_hit:
                    cand["entry"]["incident_at"] = cand["incident_at"]
                    continue
            cand["fp"] = fp
            cand["matched_ips"] = [cand["matched_ip"]] if cand["matched_ip"] else []
            emitted.append(cand)
        for cand in emitted:
            scope = cand["scope"]
            selected = cand["selected"]
            nearby = cand["nearby"]
            incident_at = cand["incident_at"]
            evidence = [{"log_id": row["log_id"], "input_sha256": row["input_sha256"],
                         "received": row["received"], "event_time": row["event_time"], "hits": selected[row["log_id"]]}
                        for row in nearby if row["log_id"] in selected]
            late = any(row["event_time"] is None or abs(row["received"] - row["event_time"]) > 7200 for row in evidence)
            detail = {"policy_id": policy_id, "scope": policy["scope"], "scope_sha256": scope,
                      "mode": policy["mode"], "evidence": evidence, "historical_review": late,
                      "evidence_revision": 1, "reviewed_revision": 0,
                      "identity_sha256": digest([policy_id, scope, cand["sorted_ids"]])}
            primary_ip = cand["matched_ips"][0] if cand["matched_ips"] else ""
            if primary_ip:
                detail["matched_ip"] = primary_ip
            if cand["matched_ips"]:
                detail["matched_ips"] = cand["matched_ips"]
            log_ids = set(selected)
            for hits in selected.values():
                for hit in hits:
                    log_ids.update(hit.get("completed_evidence_ids", []))
            alert_id = conn.insert_returning_id(
                "INSERT INTO alerts(created_at,rule_name,severity,source_ip,description,log_ids,ticket_status)"
                " VALUES(?,?,?,?,?,?,?)",
                (datetime.now(timezone.utc).isoformat(), "correlation:" + policy_id, policy["severity"], primary_ip,
                 policy["name"] + MARKER + json.dumps(detail), ",".join(map(str, sorted(log_ids)[:500])), "held"))
            cand["entry"]["incident_at"] = incident_at
            fired_map[cand["fp"]] = {"at": incident_at, "ids": cand["sorted_ids"]}
            _audit(conn, policy_id, "correlation_incident_created", {"alert_id": alert_id, "identity": detail["identity_sha256"]})
        conn.execute("UPDATE app_config SET value=? WHERE key=?", (json.dumps(state), key))
