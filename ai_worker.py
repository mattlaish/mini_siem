"""
mini-SIEM automatic triage worker
==================================
Proactively sends potential threats (alerts) to the local LLM for
analysis as they occur, instead of waiting for an analyst to request it.

Why a background worker (and not inline):
  Alerts are raised synchronously by the listener the instant a rule
  fires — that path must stay fast, because anything slow there stalls
  ingest and drops packets. An LLM call takes seconds. So triage is
  decoupled: the listener just writes the alert (ai_status='pending'),
  and THIS worker — running in the dashboard process, off the hot path —
  drains pending alerts to the LLM one at a time and stores the result.

  The alerts table is effectively a durable queue: if the LLM is down or
  disabled, alerts simply stay 'pending' and are picked up later. Failed
  calls are retried up to max_attempts, then marked 'error' so one bad
  alert can't wedge the queue.

get_settings() is supplied by the dashboard and returns:
    {"enabled": bool, "auto_triage": bool, "min_severity": str, "llm": LLMClient}
get_conn() returns a fresh db.Connection.
"""

import threading
import time
from datetime import datetime, timezone, timedelta

import ai_soc
import severity as severity_mod


class TriageWorker:
    def __init__(self, get_conn, get_settings, poll_interval=5,
                 batch=5, max_attempts=3, lease=None):
        self.get_conn = get_conn
        self.get_settings = get_settings
        self._egress_blocked_logged = False
        self.poll_interval = poll_interval
        self.batch = batch
        self.max_attempts = max_attempts
        self.lease = lease                     # optional () -> bool (leases.LeaseKeeper)
        self._thread = None
        self._stop = threading.Event()

    # -- lifecycle ---------------------------------------------------------

    def start(self):
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()
        print("[triage] auto-triage worker started")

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
                print(f"[triage] cycle error: {type(exc).__name__}: {exc}")

    def _cycle(self):
        # One process triages at a time, so an alert is never sent to the AI twice.
        if self.lease is not None and not self.lease():
            return 0
        return self.run_once()

    # -- one drain cycle (also directly callable in tests) ------------------

    def run_once(self) -> int:
        settings = self.get_settings()
        if not settings.get("enabled") or not settings.get("auto_triage"):
            return 0

        conn = self.get_conn()
        processed = 0
        try:
            # Decide from the client that would actually send the request:
            # LLMClient marks an external provider with external_mode.
            llm_check = settings.get("llm")
            external = (getattr(llm_check, "external_mode", False) is True
                        or settings.get("mode") == "external"
                        or getattr(llm_check, "mode", None) == "external")
            if external:
                approved = ai_soc.external_egress_approved(
                    conn, bool(getattr(llm_check, "api_key", "")))
                conn.commit()
                if not approved:
                    if not self._egress_blocked_logged:
                        print("[triage] external AI egress is not approved; "
                              "auto-triage is paused until it is approved on the AI page")
                        self._egress_blocked_logged = True
                    return 0
            self._egress_blocked_logged = False
            pending = conn.execute(
                """SELECT id, created_at, rule_name, severity, source_ip,
                          description, log_ids, ai_attempts
                   FROM alerts
                   WHERE (ai_status IS NULL OR ai_status = 'pending')
                     AND (ai_attempts IS NULL OR ai_attempts < ?)
                   ORDER BY id ASC LIMIT ?""",
                (self.max_attempts, self.batch)).fetchall()

            min_sev = settings.get("min_severity") or ""
            min_idx = severity_mod.index_of(min_sev) if min_sev else None
            llm = settings.get("llm")

            max_age_h = int(settings.get("max_age_hours") or 0)
            for alert in pending:
                if self._stop.is_set():
                    break
                alert_id = alert["id"]

                # skip alerts older than the configured backlog window
                if max_age_h > 0:
                    try:
                        created = datetime.fromisoformat(alert["created_at"])
                        age_h = (datetime.now(timezone.utc) - created).total_seconds() / 3600
                        if age_h > max_age_h:
                            conn.execute(
                                "UPDATE alerts SET ai_status='skipped' WHERE id=?", (alert_id,))
                            conn.commit()
                            continue
                    except (TypeError, ValueError):
                        pass

                # Respect the configured minimum severity for ordinary alerts,
                # but never suppress the dedicated NXLog warning/error trigger.
                # The trigger threshold controls *when* analysis starts; once it
                # starts, ai_soc gathers related evidence independently across all
                # products/sources and severities for the trigger IP.
                force_source_context = alert["rule_name"] == "nxlog_severity_event"
                if min_idx is not None and not force_source_context:
                    a_idx = severity_mod.index_of(alert["severity"])
                    if a_idx > min_idx:
                        conn.execute(
                            "UPDATE alerts SET ai_status='skipped' WHERE id=?", (alert_id,))
                        conn.commit()
                        continue

                # De-duplicate triage work: if an identical alert (same rule +
                # source) was already analyzed recently, copy that result
                # instead of paying for another LLM call. This is what stops a
                # 49-deep burst of the same firewall_deny_burst from costing 49
                # analyses. Only reuse when auto-grouping would consider them
                # the same (rule_name + source_ip) and the prior analysis is
                # from the last 6 hours.
                if settings.get("dedup_groups", True):
                    try:
                        twin = conn.execute(
                            """SELECT ai_analysis FROM alerts
                               WHERE rule_name = ? AND (source_ip IS ? OR source_ip = ?)
                                 AND ai_status = 'done' AND ai_analysis IS NOT NULL
                                 AND created_at >= ?
                               ORDER BY id DESC LIMIT 1""",
                            (alert["rule_name"], alert["source_ip"], alert["source_ip"],
                             (datetime.now(timezone.utc) - timedelta(hours=6)).isoformat())
                        ).fetchone()
                    except Exception:
                        twin = None
                    if twin and twin["ai_analysis"]:
                        note = ("[grouped: identical to a recently analyzed alert "
                                "from the same rule and source]\n\n") + twin["ai_analysis"]
                        conn.execute(
                            """UPDATE alerts SET ai_status='done', ai_analysis=?,
                                   ai_triaged_at=? WHERE id=?""",
                            (note, datetime.now(timezone.utc).isoformat(), alert_id))
                        conn.commit()
                        processed += 1
                        continue

                try:
                    result = ai_soc.run_progressive_triage(
                        conn,
                        alert_id,
                        llm,
                        max_tokens=int(settings.get("max_tokens") or 900),
                        system_prompt=settings.get("system_prompt"),
                        user_template=settings.get("user_template"),
                    )
                    for stage_result in result["stages"]:
                        print(
                            f"[triage] alert #{alert_id} {stage_result['stage']} "
                            f"profile={stage_result.get('profile')} "
                            f"decision={stage_result.get('decision')} "
                            f"candidates={stage_result.get('candidate_count', 0)} "
                            f"evidence={stage_result.get('evidence_count', 0)}"
                        )
                    conn.execute(
                        """UPDATE alerts
                           SET ai_status='done', ai_analysis=?, ai_triaged_at=?
                           WHERE id=?""",
                        (result["analysis"], datetime.now(timezone.utc).isoformat(), alert_id))
                    conn.commit()
                    processed += 1
                    final_stage = result["stages"][-1]["stage"] if result["stages"] else "none"
                    print(
                        f"[triage] analyzed alert #{alert_id} ({alert['rule_name']}) "
                        f"through {final_stage}"
                    )
                except Exception as exc:
                    attempts = (alert["ai_attempts"] or 0) + 1
                    status = "error" if attempts >= self.max_attempts else "pending"
                    conn.execute(
                        "UPDATE alerts SET ai_attempts=?, ai_status=?, ai_analysis=? WHERE id=?",
                        (attempts, status,
                         f"LLM/progressive triage failed ({type(exc).__name__}): {exc}", alert_id))
                    conn.commit()
                    print(f"[triage] alert #{alert_id} attempt {attempts} failed: {exc}")
                    # LLM likely unreachable — stop this cycle, retry next tick
                    break
        finally:
            conn.close()
        return processed
