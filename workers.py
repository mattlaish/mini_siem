"""
mini-SIEM automation workers
============================
Three background loops that live in the dashboard process, all following
the same pattern as the AI triage worker (poll the DB, act, record):

  ReportScheduler — runs all playbooks over a window and saves the
      results as a report. On demand from the Correlate page, or
      automatically weekly/monthly (schedule stored in app_config).

  TicketWorker — watches for new alerts at/above a severity threshold
      and POSTs each one to your ticketing system's REST API (Jira,
      ServiceNow, Zammad, osTicket, generic webhook...) or submits metadata
      to the configured TLS mail relay. Durable intent controls retries.
      Uses a JSON body template with {{placeholders}} so it can match
      whatever shape your ticket API expects.

  FeedRefresher — re-downloads enabled IOC feeds (Threat Intel page)
      on their configured interval and imports new indicators.

  StorageHealthWatcher — PostgreSQL only: raises one alert when events
      start landing in the DEFAULT partition (no monthly partition covers
      their time), which slows searches and blocks adding that partition.

All outbound calls (tickets, feeds) use the shared bounded stdlib transport.
NOTE: tickets and feeds are OUTBOUND connections from the SIEM. That is
the point of the feature, but be deliberate about what the SIEM is
allowed to reach.
"""

import base64
import json
import threading
import time
import urllib.request
import urllib.error
import urllib.parse
import uuid
from datetime import datetime, timezone

import severity as severity_mod
import outbound
import ticket_delivery
import alert_mail


def _now():
    return datetime.now(timezone.utc).isoformat()


def _http(url, method="GET", headers=None, body=None, timeout=15, max_bytes=2000):
    """Minimal HTTP helper. Returns (status_code, response_text).
    max_bytes caps the returned text preview (default 2000 characters).
    The transport independently bounds downloads to JSON_LIMIT; None returns
    the complete feed only within FEED_LIMIT, never an unlimited download.
    """
    data = body.encode("utf-8") if isinstance(body, str) else body
    req = urllib.request.Request(url, data=data, method=method)
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with outbound.open_request(req, timeout=timeout, max_bytes=outbound.FEED_LIMIT if max_bytes is None else outbound.JSON_LIMIT) as resp:
            raw = resp.read()
            text = raw.decode("utf-8", "replace")
            return resp.status, (text if max_bytes is None else text[:max_bytes])
    except urllib.error.HTTPError as e:
        e.close()
        return e.code, "Upstream request failed"


# ==========================================================================
# Playbook reports
# ==========================================================================

def run_playbook_report(conn, window_days: int = 7, trigger: str = "manual"):
    """Run every playbook over the window; save and return the report.

    All playbooks share one paged scan of the window. Scheduled reports may
    read up to correlations.SCHEDULED_SCAN_LIMIT events, a report started from
    the page up to INTERACTIVE_SCAN_LIMIT. When the window holds more, the
    newest events are read and the summary says which part was covered.
    """
    from correlations import (INTERACTIVE_SCAN_LIMIT, PLAYBOOKS, SCHEDULED_SCAN_LIMIT,
                              run_playbook_set)

    scan_limit = SCHEDULED_SCAN_LIMIT if trigger in ("weekly", "monthly") else INTERACTIVE_SCAN_LIMIT
    outcome = run_playbook_set(conn, PLAYBOOKS, window_days * 1440, scan_limit)
    results = []
    findings = 0
    coverage = None
    for pb in PLAYBOOKS:
        entry = outcome.get(pb["id"]) or {"error": "not run"}
        r = entry.get("result") or {"error": entry.get("error")}
        hit = r.get("group_count", 0) if not entry.get("error") else 0
        cov = r.get("coverage") or entry.get("coverage")
        if cov and (coverage is None or not cov.get("complete", True)):
            coverage = cov
        findings += hit
        results.append({
            "id": pb["id"], "name": pb["name"], "category": pb.get("category", ""),
            "severity": pb.get("severity", ""), "group_count": hit,
            "groups": r.get("groups", [])[:20],
            "response_steps": pb.get("response_steps", []) if hit else [],
            "error": entry.get("error"),
            "coverage": cov,
        })

    hits = [r for r in results if r["group_count"]]
    summary = (f"{findings} finding group(s) across {len(hits)} of {len(results)} playbooks"
               if findings else f"Clean: 0 findings across {len(results)} playbooks")
    if coverage and not coverage.get("complete", True):
        summary = ("Partial — " + summary + f"; read the newest {coverage.get('scanned', 0):,} events, "
                   f"from {str(coverage.get('scanned_from') or '')[:16].replace('T', ' ')} UTC, "
                   f"not the whole {window_days}-day window")
    report_id = conn.insert_returning_id(
        """INSERT INTO reports (created_at, kind, trigger, window_days, summary, findings, results_json)
           VALUES (?,?,?,?,?,?,?)""",
        (_now(), "playbooks", trigger, window_days, summary, findings,
         json.dumps(results)))
    conn.commit()
    return {"id": report_id, "created_at": _now(), "trigger": trigger,
            "window_days": window_days, "summary": summary,
            "findings": findings, "results": results, "coverage": coverage}


def alerts_from_playbook_report(conn, report: dict) -> int:
    """Turn scheduled playbook finding groups into normal alerts.

    Manual reports stay reports.  Scheduled findings enter the same alert table
    as live detections, so existing AI triage, workflow, grouping and ticket
    dispatch apply without a parallel notification path.
    """
    import ipaddress

    if (report.get("trigger") or "") not in ("weekly", "monthly"):
        return 0
    created = 0
    report_id = report.get("id")
    for result in report.get("results") or []:
        if result.get("error") or not result.get("group_count"):
            continue
        pb_id = str(result.get("id") or "playbook")
        pb_name = str(result.get("name") or pb_id)
        severity = severity_mod.normalize(result.get("severity") or "warning")
        if not severity:
            severity = "warning"
        for group in result.get("groups") or []:
            key = str(group.get("key") or "")
            source_ip = None
            if key:
                try:
                    ipaddress.ip_address(key)
                    source_ip = key
                except ValueError:
                    pass
            log_ids = ",".join(str(x) for x in (group.get("log_ids") or []) if str(x).isdigit())
            count = group.get("count") or group.get("a_count") or group.get("distinct_count") or 1
            description = (
                f"Scheduled {report.get('trigger')} playbook finding: {pb_name}; "
                f"key={key or '-'}; count={count}; report_id={report_id}"
            )
            rule_name = f"playbook:{pb_id}"
            # Idempotency is report-scoped through the deterministic
            # description (which includes report_id/key/count). This lets the
            # scheduler heal a crash after the report commit but before alert
            # creation without duplicating already-emitted findings.
            exists = conn.execute(
                "SELECT 1 FROM alerts WHERE rule_name=? AND description=? LIMIT 1",
                (rule_name, description),
            ).fetchone()
            if exists:
                continue
            conn.execute(
                """INSERT INTO alerts
                   (created_at,rule_name,severity,source_ip,description,log_ids,ai_status,workflow_status)
                   VALUES (?,?,?,?,?,?,'pending','new')""",
                (_now(), rule_name, severity, source_ip, description, log_ids),
            )
            created += 1
    if created:
        conn.commit()
    return created


class ReportScheduler:
    """Checks hourly whether a scheduled report is due.
    app_config: report_schedule = off|weekly|monthly."""

    def __init__(self, get_conn, get_schedule, on_report=None, check_interval=3600, lease=None):
        self.get_conn = get_conn
        self.get_schedule = get_schedule       # () -> "off"|"weekly"|"monthly"
        self.on_report = on_report             # optional callback(report_dict)
        self.check_interval = check_interval
        self.lease = lease                     # optional () -> bool (leases.LeaseKeeper)
        self._stop = threading.Event()

    def start(self):
        threading.Thread(target=self._loop, daemon=True).start()
        print("[reports] scheduler started")

    def stop(self):
        self._stop.set()

    def _loop(self):
        while not self._stop.is_set():
            try:
                self._cycle()
            except Exception as exc:
                print(f"[reports] scheduler error: {exc}")
            self._stop.wait(self.check_interval)

    def _cycle(self):
        # Another process holding the lease runs the schedule instead.
        if self.lease is not None and not self.lease():
            return None
        return self.run_if_due()

    def run_if_due(self):
        schedule = (self.get_schedule() or "off").lower()
        if schedule not in ("weekly", "monthly"):
            return None
        period_days = 7 if schedule == "weekly" else 30
        conn = self.get_conn()
        try:
            row = conn.execute(
                "SELECT * FROM reports WHERE trigger=? ORDER BY id DESC LIMIT 1",
                (schedule,)).fetchone()
            if row:
                last = datetime.fromisoformat(row["created_at"])
                age_days = (datetime.now(timezone.utc) - last).total_seconds() / 86400
                if age_days < period_days:
                    # A prior process may have committed the scheduled report
                    # and exited before converting its findings to alerts.
                    # Rehydrate that report and idempotently heal the alert
                    # side instead of waiting until the next weekly/monthly
                    # report window.
                    existing_report = dict(row)
                    try:
                        existing_report["results"] = json.loads(existing_report.get("results_json") or "[]")
                    except Exception:
                        existing_report["results"] = []
                    healed = alerts_from_playbook_report(conn, existing_report)
                    if healed:
                        existing_report["alerts_created"] = healed
                        print(f"[reports] healed {healed} alert(s) from scheduled {schedule} report #{existing_report['id']}")
                        return existing_report
                    return None
            report = run_playbook_report(conn, window_days=period_days, trigger=schedule)
            report["alerts_created"] = alerts_from_playbook_report(conn, report)
            print(f"[reports] scheduled {schedule} report #{report['id']}: {report['summary']}; "
                  f"alerts={report['alerts_created']}")
            if self.on_report:
                try:
                    self.on_report(report)
                except Exception as exc:
                    print(f"[reports] on_report callback failed: {exc}")
            return report
        finally:
            conn.close()


# ==========================================================================
# Ticket dispatch
# ==========================================================================

DEFAULT_TICKET_TEMPLATE = json.dumps({
    "title": "[mini-SIEM] {{rule_name}} ({{severity}})",
    "description": "{{description}}\n\nSource: {{source_ip}}\nTime: {{created_at}}\nAlert ID: {{id}}\nRelated log IDs: {{log_ids}}\n\nAI analysis:\n{{ai_analysis}}",
    "severity": "{{severity}}",
}, indent=2)


def render_template(template: str, alert: dict) -> str:
    out = template
    for key in ("id", "created_at", "rule_name", "severity", "source_ip",
                "description", "log_ids", "ai_analysis", "handoff_summary"):
        val = str(alert.get(key) or "")
        # keep the JSON template valid: escape the value as a JSON string body
        escaped = json.dumps(val)[1:-1]
        out = out.replace("{{%s}}" % key, escaped)
    return out


class TicketWorker:
    """Sends qualifying alerts to a ticket API. get_settings() returns:
    {enabled, url, method, headers(dict), template(str), min_severity}."""

    def __init__(self, get_conn, get_settings, poll_interval=10, batch=5, max_attempts=3, lease=None):
        self.get_conn = get_conn
        self.get_settings = get_settings
        self.poll_interval = poll_interval
        self.batch = batch
        self.max_attempts = max_attempts
        self.lease = lease                     # optional () -> bool (leases.LeaseKeeper)
        self._stop = threading.Event()
        self._recover_after = 0

    def start(self):
        threading.Thread(target=self._loop, daemon=True).start()
        print("[tickets] dispatcher started")

    def stop(self):
        self._stop.set()

    def _loop(self):
        while not self._stop.is_set():
            self._stop.wait(self.poll_interval)
            if self._stop.is_set():
                break
            try:
                self._cycle()
            except Exception as exc:
                print(f"[tickets] cycle error: {exc}")

    def _cycle(self):
        # The lease limits duplicate scans. Each delivery also needs a row claim.
        if self.lease is not None and not self.lease():
            return 0
        return self.run_once()

    def run_once(self) -> int:
        st = self.get_settings()
        conn = self.get_conn()
        sent = 0
        try:
            if time.monotonic() >= self._recover_after:
                ticket_delivery.recover_expired(conn)
                self._recover_after = time.monotonic() + 60
            if not st.get("enabled") or not st.get("url"):
                return 0
            min_idx = severity_mod.index_of(st.get("min_severity") or "warning")

            def eligible(alert):
                idx = severity_mod.index_of(alert.get("severity") or "")
                return idx is not None and (min_idx is None or idx <= min_idx)

            def build_payload(alert, settings):
                return ticket_delivery.payload(alert, settings, render_template, DEFAULT_TICKET_TEMPLATE)

            rows = conn.execute(
                """SELECT id FROM alerts
                   WHERE (ticket_status IS NULL OR ticket_status IN ('','approved'))
                     AND (ticket_attempts IS NULL OR ticket_attempts < ?)
                   ORDER BY id ASC LIMIT ?""",
                (self.max_attempts, max(32, self.batch * 4))).fetchall()
            conn.rollback()
            claimed = 0
            for alert in rows:
                if claimed >= self.batch:
                    break
                alert_id = alert["id"]
                pending = ticket_delivery.start(conn, alert_id, st, build_payload, eligible, self.max_attempts)
                if pending is None:
                    continue
                claimed += 1
                intent, body = pending
                headers = {key: value for key, value in (st.get("headers") or {}).items()
                           if key.casefold() != "idempotency-key"}
                headers.setdefault("Content-Type", "application/json")
                headers["Idempotency-Key"] = intent["identity"]
                code, reference = None, ""
                try:
                    current = self.get_settings()
                    if current.get("enabled") and ticket_delivery.target(current) == intent["target"]:
                        if st.get("transport") == "smtp":
                            code, reference = alert_mail.send(st["smtp"], body, intent["identity"])
                            text = ""
                        else:
                            code, text = _http(st["url"], method=st.get("method") or "POST", headers=headers, body=body)
                    else:
                        text = ""
                    if code is not None and 200 <= code < 300 and st.get("transport") != "smtp":
                        try:
                            reply = json.loads(text)
                        except (ValueError, RecursionError):
                            reply = {}
                        if isinstance(reply, dict):
                            reference = next((str(reply[k]) for k in ("key", "id", "number", "ticket_id", "sys_id")
                                              if type(reply.get(k)) in (str, int)), "")
                except Exception:
                    # Transport failures can occur after the receiver acted.
                    code = None
                if ticket_delivery.finish(conn, alert_id, intent, code, reference, self.max_attempts):
                    sent += 1
                if code is None or code >= 429:
                    break
        finally:
            conn.close()
        return sent

    def send_test(self):
        """Send a sample payload; returns (ok, detail)."""
        st = self.get_settings()
        if not st.get("url"):
            return False, "No delivery destination configured."
        if st.get("transport") == "smtp":
            body = json.dumps({"alert_id": 0, "rule": "test_connection", "severity": "informational",
                               "created_at": _now(), "evidence_count": 0})
            try:
                code, _ = alert_mail.send(st["smtp"], body, uuid.uuid4().hex)
                return 200 <= code < 300, f"SMTP {code}"
            except Exception:
                return False, "TLS email connection failed or outcome is uncertain"
        sample = {"id": 0, "created_at": _now(), "rule_name": "test_connection",
                  "severity": "informational", "source_ip": "203.0.113.1",
                  "description": "mini-SIEM ticket API test — safe to close.",
                  "log_ids": "", "ai_analysis": ""}
        body = render_template(st.get("template") or DEFAULT_TICKET_TEMPLATE, sample)
        headers = dict(st.get("headers") or {})
        headers.setdefault("Content-Type", "application/json")
        try:
            code, text = _http(st["url"], method=st.get("method") or "POST",
                               headers=headers, body=body)
            ok = 200 <= code < 300
            return ok, f"HTTP {code}"
        except Exception:
            return False, "Delivery connection failed"


# ==========================================================================
# IOC feed refresh
# ==========================================================================

def _feed_auth(feed: dict, resolve_key_fn=None):
    """Build (url, headers) for a feed request per its auth_scheme. Covers
    the common IOC-feed auth patterns in the wild:
      none          - no auth (today's default; many CSV/plaintext feeds)
      header        - static header key, e.g. AlienVault OTX's
                      X-OTX-API-KEY, abuse.ch's Auth-Key, VirusTotal's
                      x-apikey, Recorded Future's X-RFToken
      authorization - the raw key IN the Authorization header with no
                      'Bearer' prefix (MISP's convention — NOT standard
                      OAuth, easy to get wrong by adding 'Bearer ')
      query_param   - key appended to the URL (Shodan-style, ?key=...)
      basic         - HTTP Basic auth, key as username (IBM X-Force style)
    A feed needing full OAuth2 client-credentials (e.g. CrowdStrike Falcon
    Intel) is better modeled as an API poller (Setup -> API poller
    connectors) since that flow already exists there — token endpoints and
    IOC endpoints are usually the same infrastructure per vendor.
    """
    scheme = (feed.get("auth_scheme") or "none").lower()
    url = feed["url"]
    headers = {"User-Agent": "mini-SIEM feed fetcher"}
    if scheme == "none":
        return url, headers
    key = resolve_key_fn(feed) if resolve_key_fn else ""
    if scheme == "header":
        name = feed.get("header_name") or "Authorization"
        prefix = feed.get("header_prefix") or ""
        headers[name] = f"{prefix}{key}" if prefix else key
    elif scheme == "authorization":
        headers["Authorization"] = key  # raw key, no Bearer prefix (MISP)
    elif scheme == "query_param":
        param = feed.get("query_param") or "key"
        sep = "&" if "?" in url else "?"
        url = f"{url}{sep}{urllib.parse.quote(param)}={urllib.parse.quote(key)}"
    elif scheme == "basic":
        user = feed.get("basic_user") or ""
        token = base64.b64encode(f"{user}:{key}".encode("utf-8")).decode("ascii")
        headers["Authorization"] = f"Basic {token}"
    return url, headers


def fetch_feed(conn, feed: dict, resolve_key_fn=None):
    """Download one feed URL, import new indicators. Returns dict result.
    resolve_key_fn(feed) -> plaintext API key/token, if the feed needs one
    (caller decrypts from key_encrypted — see dashboard._resolve_feed_key)."""
    import threatintel as ti
    import ioc_connector
    import ioc_quality
    if ioc_quality.get(conn, ioc_connector.PROFILE + str(feed["id"])):
        return {"ok": False, "error": "JSON feeds must run as queued imports"}
    try:
        url, headers = _feed_auth(feed, resolve_key_fn)
        # max_bytes=None: feeds can be thousands of lines; the 2000-char
        # default (meant for short webhook responses) would silently drop
        # most of the indicator list.
        code, text = _http(url, method="GET", headers=headers, max_bytes=None)
        if not (200 <= code < 300):
            raise RuntimeError(f"HTTP {code}")
    except Exception as exc:
        conn.execute("UPDATE ioc_feeds SET last_fetch_at=?, last_status=? WHERE id=?",
                     (_now(), f"error: {exc}", feed["id"]))
        conn.commit()
        return {"ok": False, "error": str(exc)}

    parsed = ti.parse_feed_text(
        text, default_type=feed.get("default_type") or "",
        default_threat=feed.get("threat") or "",
        source=feed["name"], severity=feed.get("severity") or "warning")
    added, skipped = 0, 0
    ioc_connector._lock_job(conn, feed["id"])
    if ioc_quality.get(conn, ioc_connector.PROFILE + str(feed["id"])):
        conn.rollback()
        return {"ok": False, "error": "Feed changed to JSON while the request was running"}
    ti.publication_lock(conn)
    for item in parsed:
        dup = ti.existing_indicator(conn, item["ioc_type"], item["value_norm"])
        if dup:
            skipped += 1
            continue
        conn.execute(
            """INSERT INTO iocs (ioc_type, value, value_norm, threat, source, severity, enabled, created_at)
               VALUES (?,?,?,?,?,?,1,?)""",
            (item["ioc_type"], item["value"], item["value_norm"], item["threat"],
             item["source"], item["severity"], _now()))
        added += 1
    conn.execute(
        "UPDATE ioc_feeds SET last_fetch_at=?, last_status=?, last_added=? WHERE id=?",
        (_now(), f"ok: {added} added, {skipped} duplicates", added, feed["id"]))
    conn.commit()
    return {"ok": True, "added": added, "skipped_duplicates": skipped,
            "parsed": len(parsed)}


class FeedRefresher:
    """Re-fetches enabled feeds whose refresh interval has elapsed."""

    def __init__(self, get_conn, check_interval=600, resolve_key_fn=None, lease=None):
        self.get_conn = get_conn
        self.check_interval = check_interval
        self.resolve_key_fn = resolve_key_fn
        self.lease = lease                     # optional () -> bool (leases.LeaseKeeper)
        self._stop = threading.Event()

    def start(self):
        threading.Thread(target=self._loop, daemon=True).start()
        threading.Thread(target=self._json_loop, daemon=True).start()
        print("[feeds] refresher started")

    def _json_loop(self):
        from ioc_connector import run_pending

        while not self._stop.wait(3):
            try:
                run_pending(self.get_conn, lambda feed: _feed_auth(feed, self.resolve_key_fn))
            except Exception:
                print("[feeds] JSON job worker could not read or update the database")

    def stop(self):
        self._stop.set()

    def _loop(self):
        while not self._stop.is_set():
            self._stop.wait(self.check_interval)
            if self._stop.is_set():
                break
            try:
                self._cycle()
            except Exception as exc:
                print(f"[feeds] cycle error: {exc}")

    def _cycle(self):
        if self.lease is not None and not self.lease():
            return None
        return self.run_once()

    def run_once(self):
        import ioc_connector
        import ioc_quality

        conn = self.get_conn()
        try:
            feeds = [dict(r) for r in conn.execute(
                "SELECT * FROM ioc_feeds WHERE enabled=1 AND refresh_hours > 0").fetchall()]
            for feed in feeds:
                due = True
                if feed.get("last_fetch_at"):
                    last = datetime.fromisoformat(feed["last_fetch_at"])
                    age_h = (datetime.now(timezone.utc) - last).total_seconds() / 3600
                    due = age_h >= feed["refresh_hours"]
                if due:
                    if ioc_quality.get(conn, ioc_connector.PROFILE + str(feed["id"])):
                        try:
                            ioc_connector.enqueue(conn, feed["id"], "feed-refresher")
                            conn.commit()
                        except ValueError:
                            conn.rollback()
                        continue
                    r = fetch_feed(conn, feed, resolve_key_fn=self.resolve_key_fn)
                    print(f"[feeds] refreshed '{feed['name']}': {r}")
        finally:
            conn.close()


# ==========================================================================
# Storage health (PostgreSQL DEFAULT partitions)
# ==========================================================================

DEFAULT_PARTITION_RULE = "storage_default_partition"
DEFAULT_PARTITION_STATE = "storage_default_partition_alert"


def default_partition_rows(conn):
    """Describe rows in the PostgreSQL DEFAULT partitions, or None if empty.

    Only dated field rows count: undated legacy field rows ('-infinity') are
    expected there. All checks are EXISTS or index-backed min/max, so the
    cost does not grow with the number of misplaced rows.
    """
    if getattr(conn, "backend", "sqlite") != "postgres":
        return None
    events = conn.execute(
        "SELECT min(event_time) AS first, max(event_time) AS last FROM public.security_events_default").fetchone()
    fields = False
    if conn.execute("SELECT to_regclass('public.log_fields_default') AS r").fetchone()["r"]:
        fields = bool(conn.execute(
            """SELECT EXISTS (SELECT 1 FROM public.log_fields_default
                              WHERE event_time > '-infinity'::timestamptz) AS present""").fetchone()["present"])
    if events["first"] is None and not fields:
        return None
    def iso(v):
        return v.isoformat(timespec="seconds") if hasattr(v, "isoformat") else (str(v) if v is not None else None)
    return {"events": events["first"] is not None, "first": iso(events["first"]),
            "last": iso(events["last"]), "dated_fields": fields}


def check_default_partitions(conn):
    """Raise one alert per episode of rows in the DEFAULT partitions.

    The alert id is remembered in app_config; once the partitions are empty
    again the memory is cleared, so a later episode alerts again. Returns the
    new alert id, or None.
    """
    found = default_partition_rows(conn)
    state = conn.execute("SELECT value FROM app_config WHERE key=?", (DEFAULT_PARTITION_STATE,)).fetchone()
    if found is None:
        if state:
            conn.execute("DELETE FROM app_config WHERE key=?", (DEFAULT_PARTITION_STATE,))
            conn.commit()
        return None
    if state and state["value"]:
        return None
    where = []
    if found["events"]:
        where.append(f"events dated {found['first']} to {found['last']}")
    if found["dated_fields"]:
        where.append("dated search-field rows")
    description = (
        "PostgreSQL stored " + " and ".join(where) + " in the DEFAULT partition, because no "
        "time partition covers them. Searches over those times read the whole DEFAULT "
        "partition, and the matching partition cannot be added until those rows are moved. "
        "Check the senders' clocks (future or very old timestamps), create partitions ahead "
        "with tools/postgres_event_partition_maintenance.py, then move the rows during a "
        "maintenance window (see POSTGRES_SEARCH.md). Nothing is moved or deleted automatically."
    )
    # ai_status 'skipped': an operational storage alert, not an event to triage.
    alert_id = conn.insert_returning_id(
        """INSERT INTO alerts
           (created_at,rule_name,severity,source_ip,description,log_ids,ai_status,workflow_status)
           VALUES (?,?,?,?,?,?,'skipped','new')""",
        (_now(), DEFAULT_PARTITION_RULE, "warning", None, description, ""))
    conn.execute("INSERT INTO app_config(key,value) VALUES(?,?) "
                 "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                 (DEFAULT_PARTITION_STATE, str(alert_id)))
    conn.commit()
    return alert_id


class StorageHealthWatcher:
    """Checks the PostgreSQL DEFAULT partitions every ``check_interval`` seconds."""

    def __init__(self, get_conn, check_interval=600, lease=None):
        self.get_conn = get_conn
        self.check_interval = check_interval
        self.lease = lease                     # optional () -> bool (leases.LeaseKeeper)
        self._stop = threading.Event()

    def start(self):
        threading.Thread(target=self._loop, daemon=True).start()
        print("[storage] DEFAULT-partition watcher started")

    def stop(self):
        self._stop.set()

    def _loop(self):
        while not self._stop.is_set():
            try:
                self._cycle()
            except Exception as exc:
                print(f"[storage] check error: {exc}")
            self._stop.wait(self.check_interval)

    def _cycle(self):
        if self.lease is not None and not self.lease():
            return None
        conn = self.get_conn()
        try:
            alert_id = check_default_partitions(conn)
            if alert_id:
                print(f"[storage] rows found in the DEFAULT partition; alert #{alert_id}")
            return alert_id
        finally:
            conn.close()


class ReceiptRetention:
    """SQLite: remove ingest receipts older than the replay window, daily.

    PostgreSQL deployments prune through the maintenance role's daily job
    (tools/postgres_event_partition_maintenance.py); runtime roles there
    have no DELETE on receipts.
    """

    def __init__(self, get_conn, check_interval=6 * 3600, lease=None):
        self.get_conn = get_conn
        self.check_interval = check_interval
        self.lease = lease
        self._stop = threading.Event()

    def start(self):
        threading.Thread(target=self._loop, daemon=True).start()

    def stop(self):
        self._stop.set()

    def _loop(self):
        while not self._stop.is_set():
            try:
                self._cycle()
            except Exception as exc:
                print(f"[receipts] retention error: {exc}")
            self._stop.wait(self.check_interval)

    def _cycle(self):
        if self.lease is not None and not self.lease():
            return None
        from event_work import prune_receipts
        conn = self.get_conn()
        try:
            if getattr(conn, "backend", "sqlite") != "sqlite":
                return None
            return prune_receipts(conn)
        finally:
            conn.close()

