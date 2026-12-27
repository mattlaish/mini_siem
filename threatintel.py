"""
mini-SIEM threat intelligence (IOC matching)
============================================
Matches incoming log events against a database of indicators of
compromise (IOCs) — malicious IPs, domains, URLs, and file hashes —
and raises an alert + records a match when a log touches one.

Design mirrors the forwarder: an in-memory index of enabled IOCs is
hot-reloaded from the `iocs` table every few seconds, so adding or
importing indicators takes effect without restarting the listener. The
match check runs in the ingest path but is a set/dict lookup (O(1) per
indicator type), so it's cheap enough to stay inline.

Supported IOC types:
    ip     — exact match against source_ip, hostname, and any IPs in the message
    domain — substring match (host or FQDN) in message/hostname
    url    — substring match in message
    hash   — md5/sha1/sha256 token match in message (hex, case-insensitive)

Matches are written to `ioc_matches` and also raise an alert through the
same Storage.insert_alert path, so they flow into correlation, the alert
feed, and AI auto-triage like any other detection.
"""

import ipaddress
import json
import re
from urllib.parse import urlsplit

import ioc_quality
import saac
import threading
import time
from datetime import datetime, timezone

IOC_TYPES = ("ip", "domain", "url", "hash")

_IPV4 = re.compile(r"(?<![\w.])(\d{1,3}(?:\.\d{1,3}){3})(?![\w.])")
_HASH = re.compile(r"\b([a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})\b")
_DOMAIN = re.compile(r"(?<![\w.-])([a-z0-9-]+(?:\.[a-z0-9-]+)+)\.?(?![\w.-])", re.IGNORECASE)


# --------------------------------------------------------------------------
# High-volume text matching helpers
# --------------------------------------------------------------------------

class MultiPatternMatcher:
    """Simple multi-pattern matcher interface used by performance paths.

    The implementation keeps matching deterministic while avoiding repeated
    caller-side scans for every pattern. Patterns are normalized as strings
    and returned when they occur as substrings of the supplied text.
    """

    def __init__(self, patterns):
        self.patterns = tuple(dict.fromkeys(str(p) for p in (patterns or []) if p))

    def find(self, text):
        value = str(text or "")
        for pattern in self.patterns:
            if pattern in value:
                yield pattern



def normalize_ioc(ioc_type: str, value: str) -> str:
    """Match the typed whole value. URL path and query remain case-sensitive."""
    if not isinstance(value, str) or not value.strip() or len(value) > 4096:
        raise ValueError("Invalid indicator value")
    value = value.strip()
    if any(ch.isspace() or ord(ch) < 32 for ch in value):
        raise ValueError("Indicator cannot contain whitespace or control characters")
    if ioc_type == "ip":
        if "%" in value:
            raise ValueError("Scope IDs are not valid IOC addresses")
        return str(ipaddress.ip_address(value))
    if ioc_type == "hash" and _HASH.fullmatch(value):
        return value.lower()
    if ioc_type == "domain":
        domain = value.removesuffix(".").encode("idna").decode("ascii").lower()
        if len(domain) <= 253 and _DOMAIN.fullmatch(domain) and all(
            re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
            for label in domain.split(".")
        ):
            return domain
    if ioc_type == "url":
        parts = urlsplit(value)
        if (parts.scheme in {"http", "https"} and parts.hostname and
                parts.username is None and parts.password is None and "\\" not in value):
            _ = parts.port  # reject invalid ports
            return parts.scheme + "://" + parts.netloc.lower() + value[len(parts.scheme) + 3 + len(parts.netloc):]
    raise ValueError(f"Invalid {ioc_type} indicator format")


def guess_type(value: str) -> str:
    try:
        normalize_ioc("ip", value)
        return "ip"
    except ValueError:
        pass
    if _HASH.fullmatch(value.strip()):
        return "hash"
    return "url" if "://" in value else "domain"


_URL_TOKEN = re.compile(r'https?://[^\s<>"\']+', re.IGNORECASE)
_IP_TOKEN = re.compile(r'(?<![\w:.])(?:[\da-fA-F]{0,4}:){2,}[\da-fA-F:.]*(?![\w:.])')


def event_candidates(event, fields):
    for label, names, kind in (
        ("source_ip", ("source_ip", "src_ip", "srcip", "src", "source.ip"), "ip"),
        ("destination_ip", ("destination_ip", "dst_ip", "dstip", "dst", "destination.ip", "destination"), "ip"),
        ("domain", ("domain", "dns.question.name", "query", "hostname"), "domain"),
        ("url", ("url", "url.full", "request_url"), "url"),
        ("file_hash", ("file_hash", "sha256", "sha1", "md5"), "hash"),
    ):
        for name in names:
            for source in (event, fields):
                value = source.get(name)
                if isinstance(value, str) and value:
                    yield kind, value, label
    message = (event.get("message") or "")[:262144]
    for match in _URL_TOKEN.finditer(message):
        value = match.group()
        yield "url", value, "message_token"
        try:
            hostname = urlsplit(value).hostname
        except ValueError:
            continue
        if hostname:
            yield "domain", hostname, "url_host"
            yield "ip", hostname, "url_host"
    without_urls = _URL_TOKEN.sub(" ", message)
    for kind, pattern in (("ip", _IPV4), ("ip", _IP_TOKEN), ("hash", _HASH), ("domain", _DOMAIN)):
        for token in pattern.findall(without_urls):
            yield kind, token, "message_token"


def publication_lock(conn):
    # Serialize the shared check-and-insert path across feed and UI writers.
    if conn.backend == "postgres":
        conn.execute("SELECT pg_advisory_xact_lock(1297302617,0)")
    elif not conn.raw.in_transaction:
        conn.execute("BEGIN IMMEDIATE")


def existing_indicator(conn, kind, key):
    # Historical URL keys lowercased the entire URL. Recheck their original value
    # and never merge distinct path/query variants based on the old index alone.
    keys = [key]
    if kind == "url":
        keys.append(key.lower().rstrip("/"))
    if kind in {"domain", "ip"}:
        keys.append(key + ".")
    from sql_helpers import placeholders
    lookup = "SELECT * FROM iocs WHERE ioc_type=? AND value_norm IN (" + placeholders(len(keys)) + ") ORDER BY id"
    rows = conn.execute(lookup, (kind, *keys))
    for row in rows:
        try:
            if normalize_ioc(kind, row["value"]) == key:
                return row
        except ValueError:
            continue
    return None


class IOCMatcher:
    """Hot-reloaded IOC index + per-event matching."""

    def __init__(self, storage, reload_interval: int = 5, background=True):
        self.storage = storage
        self.reload_interval = reload_interval
        self._lock = threading.Lock()
        self._ips = {}      # value_norm -> ioc dict
        self._domains = {}
        self._urls = {}
        self._hashes = {}
        self._count = 0
        self._stop = threading.Event()
        self._reload()
        if background:
            t = threading.Thread(target=self._loop, daemon=True)
            t.start()

    def close(self):
        self._stop.set()

    # -- reload ------------------------------------------------------------

    def _loop(self):
        while not self._stop.wait(self.reload_interval):
            try:
                self._reload()
            except Exception as exc:
                print(f"[ti] IOC reload failed: {exc}")

    def _reload(self):
        with self.storage.lock:
            rows = [dict(r) for r in self.storage.conn.execute(
                """SELECT id, ioc_type, value, value_norm, threat, source, severity
                   FROM iocs WHERE enabled = 1""").fetchall()]
        ips, domains, urls, hashes = {}, {}, {}, {}
        for r in rows:
            t = r["ioc_type"]
            try:
                key = normalize_ioc(t, r["value"])
            except ValueError:
                continue
            {"ip": ips, "domain": domains, "url": urls, "hash": hashes}[t].setdefault(key, []).append(r)
        with self._lock:
            self._ips, self._domains, self._urls, self._hashes = ips, domains, urls, hashes
            self._count = len(rows)

    def count(self):
        with self._lock:
            return self._count

    # -- matching ----------------------------------------------------------

    def check(self, event: dict, fields=None):
        with self._lock:
            if not self._count:
                return []
            indexes = {"ip": self._ips, "domain": self._domains,
                       "url": self._urls, "hash": self._hashes}
        hits = {}
        for kind, value, label in event_candidates(event, fields or {}):
            try:
                key = normalize_ioc(kind, value)
            except ValueError:
                continue
            for ioc in indexes[kind].get(key, ()):
                hit = hits.setdefault(ioc["id"], {**ioc, "matched_fields": set()})
                hit["matched_fields"].add(label)
        return [hits[key] for key in sorted(hits)]

    def process(self, log_id: int, event: dict, fields=None):
        with self.storage.lock:
            matches = self.check(event, fields)
            if not matches:
                return 0
            conn = self.storage.conn
            try:
                policy = ioc_quality.policy(ioc_quality.get(conn, ioc_quality.POLICY_KEY))
                count = sum(self._record(log_id, event, ioc, policy) for ioc in matches)
                conn.commit()
                return count
            except Exception:
                try:
                    conn.rollback()
                except Exception:
                    pass
                raise

    def _record(self, log_id, event, ioc, policy):
        conn = self.storage.conn
        sql = "SELECT enabled FROM iocs WHERE id=?"
        if conn.backend == "postgres":
            sql += " FOR UPDATE"
        current = conn.execute(sql, (ioc["id"],)).fetchone()
        if not current or not current["enabled"]:
            return 0
        quality = ioc_quality.get(conn, ioc_quality.quality_key(ioc["id"]))
        suppression = ioc_quality.get(conn, ioc_quality.suppression_key(ioc["id"]))
        at = ioc_quality.now()
        if quality.get("expires_at") and quality["expires_at"] <= at.isoformat():
            return 0
        # One match per (event, indicator). Recorded matches carry their
        # evidence; the legacy app_config key covers matches recorded by an
        # earlier release that owner setup has not moved yet.
        if conn.execute("SELECT 1 FROM ioc_matches WHERE log_id=? AND ioc_id=? AND evidence IS NOT NULL",
                        (log_id, ioc["id"])).fetchone():
            return 0
        if conn.execute("SELECT 1 FROM app_config WHERE key=?",
                        (ioc_quality.evidence_key(log_id, ioc["id"]),)).fetchone():
            return 0
        threat = ioc.get("threat") or ioc.get("source") or "IOC hit"
        reason = ioc_quality.decision(policy, suppression, ioc, quality.get("confidence"), at)
        evidence = {"ioc_id": ioc["id"], "log_id": log_id, "received_at": event.get("received_at"),
                    "matched_fields": sorted(ioc["matched_fields"]), "ioc_type": ioc["ioc_type"],
                    "severity": ioc.get("severity") or "warning", "confidence": quality.get("confidence"),
                    "provenance": quality.get("provenance", "UNKNOWN"), "tlp": quality.get("tlp"),
                    "policy": policy, "decision": reason, "alert_id": None}
        match_id = conn.insert_returning_id(
            """INSERT INTO ioc_matches(matched_at,ioc_id,ioc_type,ioc_value,threat,log_id,source_ip,hostname,message,
                                       evidence)
               VALUES (?,?,?,?,?,?,?,?,?,?)""",
            (at.isoformat(), ioc["id"], ioc["ioc_type"], ioc["value"], threat, log_id,
             event.get("source_ip"), event.get("hostname"), (event.get("message") or "")[:500],
             json.dumps(evidence, ensure_ascii=False)))
        evidence["match_id"] = match_id
        if reason == "PROMOTED":
            summary = f"IOC match ({ioc['ioc_type']}): {ioc['value']} — {threat}"
            detail = {"ioc_match_id": match_id, "matched_fields": evidence["matched_fields"],
                      "evidence_revision": 1, "reviewed_revision": 0, "occurrences": 1}
            evidence["alert_id"] = conn.insert_returning_id(
                "INSERT INTO alerts(created_at,rule_name,severity,source_ip,description,log_ids) VALUES(?,?,?,?,?,?)",
                (at.isoformat(), "threat_intel_match", evidence["severity"], event.get("source_ip") or "",
                 summary + saac.MARKER + json.dumps(detail), str(log_id)))
            # Rare (promotion is gated): record which alert the match became.
            conn.execute("UPDATE ioc_matches SET evidence=? WHERE id=?",
                         (json.dumps(evidence, ensure_ascii=False), match_id))
        return 1


# --------------------------------------------------------------------------
# Import helpers (used by the dashboard's feed importer)
# --------------------------------------------------------------------------

def parse_feed_text(text: str, default_type: str = "", default_threat: str = "",
                     source: str = "manual", severity: str = "warning"):
    """Parse pasted/uploaded indicator text into IOC rows. Accepts one
    indicator per line; lines starting with # are comments. Optional CSV
    form 'value,type,threat' is supported per line."""
    out = []
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = [p.strip() for p in line.split(",")]
        value = parts[0]
        ioc_type = (parts[1] if len(parts) > 1 and parts[1] else default_type) or guess_type(value)
        threat = (parts[2] if len(parts) > 2 and parts[2] else default_threat)
        if ioc_type not in IOC_TYPES:
            ioc_type = guess_type(value)
        try:
            key = normalize_ioc(ioc_type, value)
        except ValueError:
            continue
        out.append({
            "ioc_type": ioc_type,
            "value": value,
            "value_norm": key,
            "threat": threat,
            "source": source,
            "severity": severity,
        })
    return out
