"""Bounded provider JSON collection and database-fenced feed jobs."""

from datetime import datetime, timezone
import hashlib
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

import ioc_quality
import outbound


PROFILE = "ioc_json_profile_v1:"
JOB = "ioc_json_job_v1:"
PAGE_BYTES = 2 * 1024**2
COLLECTION_BYTES = 32 * 1024**2
TOKEN = re.compile(r"\{\{([A-Z_]+)\}\}")
PATH = re.compile(r"[a-zA-Z_][a-zA-Z_0-9]*(?:\.[a-zA-Z_][a-zA-Z_0-9]*){0,5}")
TLP = ("WHITE", "CLEAR", "GREEN", "AMBER", "AMBER+STRICT", "RED",
       "MISSING", "NON_STRING", "UNKNOWN")
TYPE_MAP = {"ipv4": "ip", "ipv6": "ip", "fqdn": "domain", "md5": "hash",
            "sha1": "hash", "sha256": "hash"}
ERRORS = {"provider": "Provider request failed.", "response": "Provider response did not match the profile.",
          "incomplete": "Pages did not satisfy the configured collection contract.",
          "limit": "Collection exceeded its configured limits.",
          "infrastructure": "Worker could not complete the database operation.",
          "interrupted": "The worker job expired before completion."}


class CollectionError(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__(ERRORS[code])


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def profile(body):
    keys = {"method", "mode", "page_start_index", "page_size", "max_pages",
            "max_records", "lookback_hours", "request", "mapping", "type_map", "fill_missing",
            "timeout_seconds", "deadline_seconds"}
    if not isinstance(body, dict) or body.keys() - keys:
        raise ValueError("Invalid JSON connector profile")
    config = {"method": "GET", "mode": "single", "page_start_index": 1, "page_size": 100,
              "max_pages": 60, "max_records": 10000, "lookback_hours": 24,
              "request": {}, "type_map": {}, "fill_missing": False,
              "timeout_seconds": 15, "deadline_seconds": 60, **body}
    if config["method"] not in ("GET", "POST") or config["mode"] not in ("single", "page", "page_live"):
        raise ValueError("Choose GET or POST and single, page or page_live")
    for key, low, high in (("page_start_index", 0, 1), ("page_size", 1, 500),
                           ("max_pages", 1, 200), ("max_records", 1, 20000),
                           ("lookback_hours", 1, 720), ("timeout_seconds", 1, 15),
                           ("deadline_seconds", 1, 60)):
        if type(config[key]) is not int or not low <= config[key] <= high:
            raise ValueError(f"{key} must be an integer between {low} and {high}")
    mapping = config.get("mapping")
    allowed_fields = {"records", "total", "type", "value", "tlp", "severity", "confidence",
                      *ioc_quality.ENRICHMENT}
    required = {"records", "type", "value", "tlp"}
    if config["mode"] == "page":
        required.add("total")
    if (not isinstance(mapping, dict) or not required <= mapping.keys() or mapping.keys() - allowed_fields
            or any(not isinstance(v, str) or len(v) > 160 or
                   (not PATH.fullmatch(v) and (key, v) != ("records", "$")) for key, v in mapping.items())):
        raise ValueError("Provide valid records, type, value, TLP and, for STRICT, total paths")
    template = config["request"]
    if not isinstance(template, dict) or len(json.dumps(template)) > 16384:
        raise ValueError("Request must be a JSON object under 16 KiB")
    if config["method"] == "GET" and any(isinstance(v, (dict, list)) for v in template.values()):
        raise ValueError("GET query parameters must be scalar")
    allowed_tokens = {"PAGE", "PAGE_SIZE", "START_TS", "END_TS"}
    fields = set()

    def validate_node(node, depth=0):
        if depth > 8:
            raise ValueError("Request template is too deeply nested")
        if isinstance(node, dict):
            for key, value in node.items():
                if "{{" in key or re.search(r"secret|password|token|authorization|api.?key", key, re.I):
                    raise ValueError("Use existing feed authentication for credentials")
                validate_node(value, depth + 1)
        elif isinstance(node, list):
            for value in node:
                validate_node(value, depth + 1)
        elif isinstance(node, str) and ("{{" in node or "}}" in node):
            match = TOKEN.fullmatch(node)
            if not match or match[1] not in allowed_tokens:
                raise ValueError("Placeholders must be whole request values")
            fields.add(match[1])

    validate_node(template)
    if config["mode"] != "single" and not {"PAGE", "PAGE_SIZE"} <= fields:
        raise ValueError("Paged profiles require PAGE and PAGE_SIZE placeholders")
    types = config["type_map"]
    if (not isinstance(types, dict) or len(types) > 40 or any(
            not 1 <= len(k) <= 80 or v not in ("ip", "domain", "url", "hash") for k, v in types.items())):
        raise ValueError("Type mapping values must be ip, domain, url or hash")
    if type(config["fill_missing"]) is not bool:
        raise ValueError("fill_missing must be true or false")
    return config


def _at(record, path):
    if path == "$":
        return record
    for part in path.split("."):
        if not isinstance(record, dict):
            return None
        record = record.get(part)
    return record


def _render(node, values):
    if isinstance(node, dict):
        return {k: _render(v, values) for k, v in node.items()}
    if isinstance(node, list):
        return [_render(v, values) for v in node]
    match = TOKEN.fullmatch(node) if isinstance(node, str) else None
    return values[match[1]] if match else node


def _request(url, headers, config, params, seconds):
    body = None
    if config["method"] == "GET":
        parts = urllib.parse.urlsplit(url)
        query = "&".join(filter(None, (parts.query, urllib.parse.urlencode(params))))
        url = parts._replace(query=query).geturl()
    else:
        body = json.dumps(params, allow_nan=False).encode()
        headers = {**headers, "Content-Type": "application/json"}
    req = urllib.request.Request(url, data=body, headers={**headers, "Accept": "application/json"},
                                 method=config["method"])
    try:
        with outbound.open_request(req, timeout=seconds, max_bytes=PAGE_BYTES, purpose="ioc_feed") as response:
            if response.status != 200:
                raise CollectionError("response")
            data = response.read()
    except urllib.error.HTTPError as exc:
        exc.close()
        raise CollectionError("provider") from None
    except (OSError, outbound.OutboundPolicyError):
        raise CollectionError("provider") from None
    try:
        return json.loads(data), len(data)
    except (ValueError, RecursionError):
        raise CollectionError("response") from None


def _map(row, mapping, types):
    if not isinstance(row, dict):
        return {}
    record = {key: _at(row, path) for key, path in mapping.items() if key not in ("records", "total")}
    for key in ioc_quality.ENRICHMENT:
        value = record.pop(key, None)
        if isinstance(value, str) and len(value) <= 256 and "\x00" not in value:
            record.setdefault("enrichment", {})[key] = value
    kind = record.get("type")
    if isinstance(kind, str):
        key = kind.strip().lower()
        record["type"] = types.get(key, TYPE_MAP.get(key, key))
    if record.get("severity") is None:
        record.pop("severity", None)
    classification = record.get("tlp")
    if isinstance(classification, str):
        record["tlp"] = classification.strip().upper().removeprefix("TLP:").strip()
    return record


def _bucket(v):
    if v is None:
        return "MISSING"
    if not isinstance(v, str):
        return "NON_STRING"
    return v if v in TLP[:6] else "UNKNOWN"


def collect(url, headers, config, *, progress=lambda counts: None, preview=False):
    """Return mapped records in memory. Status exposes only fixed counts."""
    config = profile(config)
    stop = time.monotonic() + min(config["timeout_seconds"] if preview else 60, config["deadline_seconds"])
    end = int(time.time() * 1000)
    start = end - config["lookback_hours"] * 3600_000
    types = {k.casefold(): v for k, v in config["type_map"].items()}
    strict = config["mode"] == "page"
    paged = config["mode"] != "single"
    records, seen_pages, total, wire = [], set(), None, 0
    counts = {"pages": 0, "received": 0, "tlp": dict.fromkeys(TLP, 0)}
    for offset in range(1 if preview else config["max_pages"]):
        remaining = stop - time.monotonic()
        if remaining <= 0:
            raise CollectionError("limit")
        params = _render(config["request"], {"PAGE": config["page_start_index"] + offset,
                         "PAGE_SIZE": config["page_size"], "START_TS": start, "END_TS": end})
        data, size = _request(url, headers, config, params, min(config["timeout_seconds"], remaining))
        wire += size
        page = _at(data, config["mapping"]["records"])
        total_path = config["mapping"].get("total")
        declared = _at(data, total_path) if total_path else None
        if not isinstance(page, list) or (paged and len(page) > config["page_size"]):
            raise CollectionError("response")
        if wire > COLLECTION_BYTES or counts["received"] + len(page) > config["max_records"] or time.monotonic() > stop:
            raise CollectionError("limit")
        if strict:
            if type(declared) is not int or declared < 0:
                raise CollectionError("response")
            if total is not None and total != declared:
                raise CollectionError("incomplete")
            total = declared
            if not preview and total > config["max_records"]:
                raise CollectionError("limit")
        mapped = [_map(row, config["mapping"], types) for row in page]
        if paged and mapped:
            # Compare identities independently of response order and changing hit counters.
            identity = sorted(json.dumps((row.get("type"), row.get("value")), sort_keys=True) for row in mapped)
            signature = hashlib.sha256(json.dumps(identity).encode()).digest()
            if signature in seen_pages:
                raise CollectionError("incomplete")
            seen_pages.add(signature)
        counts["pages"] += 1
        counts["received"] += len(page)
        for row in mapped:
            counts["tlp"][_bucket(row.get("tlp"))] += 1
        if preview:
            return [], {**counts, "coverage": "PREVIEW"}
        records.extend(mapped)
        progress(counts)
        if strict and counts["received"] > total:
            raise CollectionError("incomplete")
        if not paged or strict and len(records) == total or not strict and len(page) < config["page_size"]:
            coverage = {"single": "SINGLE_RESPONSE", "page": "STRICT_COMPLETE", "page_live": "LIVE_OBSERVED"}
            return records, {**counts, "coverage": coverage[config["mode"]]}
        if strict and not page:
            raise CollectionError("incomplete")
    raise CollectionError("limit")


def _lock_job(conn, fid):
    key = JOB + str(fid)
    conn.execute("INSERT INTO app_config(key,value) VALUES(?,?) ON CONFLICT(key) DO NOTHING", (key, "{}"))
    sql = "SELECT value FROM app_config WHERE key=?"
    if conn.backend == "postgres":
        sql += " FOR UPDATE"
    return json.loads(conn.execute(sql, (key,)).fetchone()["value"])


def _active(job):
    return job.get("state") in ("QUEUED", "RUNNING") and job["expires"] > time.time()


def save_profile(conn, fid, data):
    config = profile(data)
    if _active(_lock_job(conn, fid)):
        raise ValueError("Wait for the active import before changing its profile")
    if not conn.execute("SELECT id FROM ioc_feeds WHERE id=?", (fid,)).fetchone():
        raise LookupError
    ioc_quality.put(conn, PROFILE + str(fid), config)


def remove_profile(conn, fid):
    if _active(_lock_job(conn, fid)):
        raise ValueError("Wait for the active import before removing this feed")
    conn.execute("DELETE FROM app_config WHERE key IN (?,?)", (PROFILE + str(fid), JOB + str(fid)))


def enqueue(conn, fid, actor):
    current = _lock_job(conn, fid)
    if _active(current):
        return current, False
    feed = conn.execute("SELECT enabled FROM ioc_feeds WHERE id=?", (fid,)).fetchone()
    if not feed or not feed["enabled"] or not ioc_quality.get(conn, PROFILE + str(fid)):
        raise ValueError("Enable and configure a JSON feed before queuing")
    job = {"id": uuid.uuid4().hex, "state": "QUEUED", "queued_at": utc_now(),
           "expires": time.time() + 900, "actor": actor}
    ioc_quality.put(conn, JOB + str(fid), job)
    return job, True


def public_status(job):
    fields = {"id", "state", "queued_at", "started_at", "finished_at", "counts", "error", "message"}
    result = {k: v for k, v in job.items() if k in fields}
    if job.get("state") in ("QUEUED", "RUNNING") and not _active(job):
        result.update(state="FAILED", error="interrupted", message=ERRORS["interrupted"])
    return result


def run_pending(get_conn, auth_headers):
    """Claim and run at most one job per poll. Publish and finalize together."""
    from ioc_publication import publish

    conn = get_conn()
    try:
        candidates = conn.execute("SELECT key,value FROM app_config WHERE key>=? AND key<? "
                                  "ORDER BY key", (JOB, JOB + "~")).fetchall()
        conn.commit()
        for row in candidates:
            if json.loads(row["value"]).get("state") != "QUEUED":
                continue
            fid = int(row["key"][len(JOB):])
            job = _lock_job(conn, fid)
            if job.get("state") != "QUEUED" or not _active(job):
                conn.rollback()
                continue
            feed = conn.execute("SELECT * FROM ioc_feeds WHERE id=? AND enabled=1", (fid,)).fetchone()
            config = ioc_quality.get(conn, PROFILE + str(fid))
            job.update(state="RUNNING", started_at=utc_now(), expires=time.time() + 150)
            ioc_quality.put(conn, JOB + str(fid), job)
            conn.commit()
            break
        else:
            return False

        def remember(counts):
            current = _lock_job(conn, fid)
            if current.get("id") != job["id"] or not _active(current) or current.get("state") != "RUNNING":
                raise CollectionError("interrupted")
            job["counts"] = counts
            ioc_quality.put(conn, JOB + str(fid), job)
            conn.commit()

        try:
            if not feed or not config:
                raise CollectionError("interrupted")
            url, headers = auth_headers(dict(feed))
            records, counts = collect(url, headers, config, progress=remember)
            current = _lock_job(conn, fid)
            if current.get("id") != job["id"] or not _active(current):
                raise CollectionError("interrupted")
            if not conn.execute("SELECT id FROM ioc_feeds WHERE id=? AND enabled=1", (fid,)).fetchone():
                raise CollectionError("interrupted")
            published = publish(conn, feed["name"], records, fill_missing=config["fill_missing"],
                                provider="feed:" + str(fid))
            job.update(state="SUCCEEDED", finished_at=utc_now(), counts={**counts, **published})
            conn.execute("UPDATE ioc_feeds SET last_fetch_at=?,last_status=?,last_added=? WHERE id=?",
                         (utc_now(), "ok: " + counts["coverage"], published["created"], fid))
            conn.execute("INSERT INTO audit_log(at,username,source_ip,action,target,detail) VALUES(?,?,?,?,?,?)",
                         (utc_now(), job["actor"], "", "ioc_json_feed_import", str(fid), json.dumps(published)))
            ioc_quality.put(conn, JOB + str(fid), job)
            conn.commit()
        except Exception as exc:
            conn.rollback()
            error = exc.code if isinstance(exc, CollectionError) else "infrastructure"
            current = _lock_job(conn, fid)
            if current.get("id") == job["id"] and current.get("state") == "RUNNING":
                current.update(state="FAILED", finished_at=utc_now(), error=error, message=ERRORS[error])
                ioc_quality.put(conn, JOB + str(fid), current)
                conn.execute("UPDATE ioc_feeds SET last_fetch_at=?,last_status=? WHERE id=?",
                             (utc_now(), "error: " + ERRORS[error], fid))
                conn.commit()
            else:
                conn.rollback()
        return True
    finally:
        conn.close()
