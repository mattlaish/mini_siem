"""Cloudflare WAF GraphQL requests and receipt-bound window planning."""
from datetime import datetime, timedelta, timezone
import hashlib
from http.client import HTTPException
import ipaddress
import json
import re
import time
from urllib.error import HTTPError
from urllib.request import Request

import outbound

ENDPOINT = "https://api.cloudflare.com/client/v4/graphql"
SCHEME = "cloudflare_graphql"
TRANSPORT = "cloudflare-poll"
SAMPLE_LIMIT = 20
SAMPLE_MINUTES = 5
PAGE_LIMIT = 100
RUN_REQUESTS = 12
MAX_BATCH_BYTES = 400000
_FIELDS = {"datetime", "action", "clientIP", "clientRequestHTTPHost", "clientRequestHTTPMethodName",
           "clientRequestHTTPMethod", "clientRequestPath", "rayName", "ruleId", "source",
           "clientCountryName", "userAgent"}
QUERY = """
query MiniSiemWafSample($zoneTag: string, $filter: FirewallEventsAdaptiveFilter_InputObject) {
  viewer {
    zones(filter: {zoneTag: $zoneTag}) {
      firewallEventsAdaptive(filter: $filter, limit: 20, orderBy: [datetime_ASC]) {
        datetime action clientIP clientRequestHTTPHost clientRequestHTTPMethodName
        clientRequestPath rayName ruleId source clientCountryName userAgent
      }
    }
  }
}
"""


class PreviewError(ValueError):
    """Operator-safe error that does not include provider evidence."""


def _no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise PreviewError("Cloudflare returned a duplicate JSON key")
        result[key] = value
    return result


def _no_constant(_value):
    raise PreviewError("Cloudflare returned a non-finite JSON number")


def _utc_seconds(value):
    return value.isoformat(timespec="seconds").replace("+00:00", "Z")


def _event_time(record):
    value = record.get("datetime")
    if not isinstance(value, str):
        raise PreviewError("Cloudflare returned an event without a UTC timestamp")
    try:
        result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise PreviewError("Cloudflare returned an invalid event timestamp") from None
    if result.utcoffset() != timedelta(0):
        raise PreviewError("Cloudflare returned a non-UTC event timestamp")
    return result


def valid_zone(zone):
    return isinstance(zone, str) and bool(re.fullmatch(r"[a-fA-F0-9]{32}", zone))


def _fetch(zone, token, since, until, *, limit, timeout):
    if not valid_zone(zone):
        raise PreviewError("Enter a 32-character Cloudflare zone ID")
    if not isinstance(token, str) or not re.fullmatch(r"[!-~]{1,512}", token):
        raise PreviewError("Enter a valid Cloudflare Analytics Read API token")
    payload = {"query": QUERY.replace("limit: 20,", f"limit: {limit},"), "variables": {"zoneTag": zone.lower(),
              "filter": {"datetime_geq": _utc_seconds(since), "datetime_lt": _utc_seconds(until)}}}
    request = Request(ENDPOINT, data=json.dumps(payload).encode(), headers={
        "Authorization": "Bearer " + token, "Accept": "application/json", "Content-Type": "application/json"})
    try:
        with outbound.open_request(request, timeout=timeout, max_bytes=5 * 1024 * 1024) as response:
            body = json.loads(response.read(), object_pairs_hook=_no_duplicates, parse_constant=_no_constant)
    except HTTPError as exc:
        exc.close()
        raise PreviewError(f"Cloudflare returned HTTP {exc.code}") from None
    except PreviewError:
        raise
    except (OSError, ValueError, RecursionError, HTTPException):
        raise PreviewError("Cloudflare connection failed or returned invalid JSON") from None
    if not isinstance(body, dict) or body.get("errors") not in (None, []):
        raise PreviewError("Cloudflare rejected the GraphQL query")
    try:
        zones = body["data"]["viewer"]["zones"]
        if not isinstance(zones, list) or len(zones) != 1:
            raise ValueError
        rows = zones[0]["firewallEventsAdaptive"]
        if not isinstance(rows, list) or len(rows) > limit:
            raise ValueError
    except (KeyError, TypeError, ValueError):
        raise PreviewError("Cloudflare response did not match the configured zone and event list") from None
    for row in rows:
        if not isinstance(row, dict) or not since <= _event_time(row) < until:
            raise PreviewError("Cloudflare returned an event outside the requested window")
        # The fixed query selects scalar fields only.
        if row.keys() - _FIELDS or any(value is not None and not isinstance(value, str) for value in row.values()):
            raise PreviewError("Cloudflare returned an invalid scalar field")
    return rows


def client_ip(record):
    address = record.get("clientIP")
    if isinstance(address, str) and "%" not in address:
        try:
            return str(ipaddress.ip_address(address))
        except ValueError:
            pass
    return ""


def preview(zone, token, now=None):
    until = (now or datetime.now(timezone.utc)).astimezone(timezone.utc).replace(microsecond=0)
    since = until - timedelta(minutes=SAMPLE_MINUTES)
    rows = _fetch(zone, token, since, until, limit=SAMPLE_LIMIT, timeout=20)
    ip_count = sum(bool(client_ip(row)) for row in rows)
    return {"events": len(rows), "valid_client_ips": ip_count, "window_minutes": SAMPLE_MINUTES,
            "sample_limit_reached": len(rows) == SAMPLE_LIMIT}


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def digest(value):
    return hashlib.sha256(canonical(value).encode()).hexdigest()


def binding(row):
    return digest([row[key] for key in ("id", "name", "client_id", "client_secret", "events_url")])


def initial_cursor(lookback, now=None):
    origin = int(time.time() if now is None else now) - lookback
    return canonical({"origin": origin, "frontier": origin, "span": 3600, "catchup": False,
                      "saturated": 0, "lag_seconds": lookback})


def read_cursor(value):
    try:
        state = json.loads(value)
        if (set(state) == {"origin", "frontier", "span", "catchup", "saturated", "lag_seconds"}
                and type(state["catchup"]) is bool
                and all(type(state[k]) is int and state[k] >= 0 for k in state if k != "catchup")
                and state["frontier"] >= state["origin"] and 1 <= state["span"] <= 3600):
            return state
    except (ValueError, TypeError):
        pass
    raise PreviewError("Cloudflare checkpoint is invalid")


def plan(row, token, now=None):
    """Return a bounded oldest-first prefix. No I/O side effects beyond GET-equivalent GraphQL."""
    state = read_cursor(row["cursor"])
    current = int(time.time() if now is None else now)
    frontier = state["frontier"]
    if frontier >= current:
        return None
    start = frontier if state["catchup"] else max(state["origin"], frontier - 300)
    until = min(current, frontier + state["span"])
    windows = [(start, until)]
    deadline = time.monotonic() + 50
    events = {}
    saturated = []
    end, used = start, 0
    for _ in range(RUN_REQUESTS):
        timeout = min(20, deadline - time.monotonic())
        if not windows or timeout <= 0:
            break
        left, right = windows.pop()
        page = _fetch(row["client_id"], token, datetime.fromtimestamp(left, timezone.utc),
                      datetime.fromtimestamp(right, timezone.utc), limit=PAGE_LIMIT, timeout=timeout)
        if len(page) == PAGE_LIMIT and right - left > 1:
            middle = (left + right) // 2
            windows.extend(((middle, right), (left, middle)))
            continue
        new = {digest(item): item for item in page}
        new = {key: item for key, item in new.items() if key not in events}
        size = sum(len(canonical(item).encode()) + 100 for item in new.values())
        if used + size > MAX_BATCH_BYTES:
            if right - left == 1 and size > MAX_BATCH_BYTES:
                raise PreviewError("Cloudflare event volume exceeded the single-second receive limit")
            if size > MAX_BATCH_BYTES:
                middle = (left + right) // 2
                windows.extend(((middle, right), (left, middle)))
                continue
            break
        if len(page) == PAGE_LIMIT:
            saturated.append(left)
        events.update(new)
        end, used = right, used + size
    progress = end > frontier
    partial = end < until
    catchup = end < current
    if not progress:
        events.clear()
        saturated.clear()
        end = frontier
    next_state = {"origin": state["origin"], "frontier": end,
                  "span": 3600 if not catchup else (min(3600, 2 * state["span"]) if progress
                                                    else max(1, state["span"] // 2)),
                  "catchup": catchup, "saturated": state["saturated"] + len(saturated),
                  "lag_seconds": current - end}
    return {"poller_id": row["id"], "binding": binding(row), "expected": row["cursor"], "next": next_state,
            "since": start, "partial": partial, "saturated": saturated, "events": list(events.values())}


def queue_id(batch):
    return "cfbatch:" + digest([batch["poller_id"], batch["binding"], batch["expected"]])


def commit_plan(storage, record, journal_row, extract, diagnostic):
    """Listener-owned transaction for evidence, per-event receipts and checkpoint."""
    from event_work import enqueue
    from listener import parse_syslog
    from ingest_journal import source_key

    conn = storage.conn
    batch = json.loads(record["raw"], object_pairs_hook=_no_duplicates, parse_constant=_no_constant)
    if journal_row["receipt_id"] != queue_id(batch):
        raise ValueError("Cloudflare batch identity mismatch")
    query = "SELECT * FROM api_pollers WHERE id=?"
    if conn.backend == "postgres":
        query += " FOR UPDATE"
    found = conn.execute(query, (batch["poller_id"],)).fetchone()
    if not found:
        return
    row = dict(found)
    if (row["auth_scheme"] != SCHEME or not row["enabled"] or row["cursor"] != batch["expected"]
            or binding(row) != batch["binding"] or source_key(row["name"]) != journal_row["source"]):
        # A newer checkpoint, disable, key rotation or delete can invalidate
        # queued work. Its old window will be refetched if collection resumes.
        return
    old = read_cursor(row["cursor"])
    state = read_cursor(canonical(batch["next"]))
    if (state["origin"] != old["origin"] or not 0 <= state["frontier"] - old["frontier"] <= 3600
            or not old["origin"] <= batch["since"] <= old["frontier"]
            or state["saturated"] != old["saturated"] + len(batch["saturated"])):
        raise ValueError("Cloudflare checkpoint transition refused")
    stored = 0
    source = journal_row["source"]
    for item in batch["events"]:
        if not batch["since"] <= _event_time(item).timestamp() < state["frontier"]:
            raise ValueError("Cloudflare event does not belong to the committed window")
        payload_sha = digest(item)
        receipt = "cf:" + digest([row["id"], row["client_id"], payload_sha])
        existing = conn.execute("SELECT source_key,payload_sha256 FROM ingest_receipts WHERE receipt_id=?",
                                (receipt,)).fetchone()
        if existing:
            if existing["source_key"] != source or existing["payload_sha256"] != payload_sha:
                raise ValueError("Cloudflare event receipt identity mismatch")
            continue
        raw = canonical(item)
        event = parse_syslog(raw, record["source"])
        event.update(received_at=record["received_at"], _receive_source=source, format=SCHEME,
                     hostname=item.get("clientRequestHTTPHost") or "", device_timestamp=item["datetime"],
                     app_name="cloudflare-waf", message=raw, source_ip=client_ip(item) or record["source"])
        fields = extract(event)
        if item.get("action"):
            fields["event_action"] = item["action"]
        if client_ip(item):
            fields["src_ip"] = event["source_ip"]
        log_id = storage._append_log(event, fields)
        if diagnostic is not None:
            diagnostic(log_id, event, len(fields))
        enqueue(conn, log_id, event, fields)
        conn.execute("INSERT INTO ingest_receipts(receipt_id,payload_sha256,source_key,log_id,committed_at)"
                     " VALUES(?,?,?,?,?)", (receipt, payload_sha, source, log_id, record["received_at"]))
        stored += 1
    at = datetime.now(timezone.utc).isoformat()
    warnings = []
    if batch["partial"]:
        warnings.append("Partial window")
    if batch["saturated"]:
        warnings.append("Saturated seconds: " + str(len(batch["saturated"])))
    conn.execute("UPDATE api_pollers SET cursor=?,pulled_count=pulled_count+?,last_poll_at=?,last_error=? WHERE id=?",
                 (canonical(state), stored, at, "; ".join(warnings) or None, row["id"]))
    audit_events = [("POLLER_GRAPHQL_COMMITTED", {"stored": stored, "events_returned": len(batch["events"]), **state})]
    if batch["partial"]:
        audit_events.append(("POLLER_GRAPHQL_PARTIAL", {"frontier": state["frontier"]}))
    if batch["saturated"]:
        audit_events.append(("POLLER_GRAPHQL_SATURATED", {"seconds": batch["saturated"]}))
    for action, detail in audit_events:
        conn.execute("INSERT INTO audit_log(at,username,source_ip,action,target,detail) VALUES(?,?,?,?,?,?)",
                     (at, "cloudflare-poller", "", action, str(row["id"]), canonical(detail)))
