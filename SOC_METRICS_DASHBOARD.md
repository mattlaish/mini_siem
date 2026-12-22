# 13.6 SOC metrics — DRAFT spec

Status: `DRAFT — awaiting owner approval` (2026-12-22). Supersedes the outline in
`soc_metrics_dashboard/`. There are no cases (ROADMAP 13.2), so all metrics are
about alerts, rules and analysts.

## Goal

Show whether alerts are handled in time and which rules are worth their noise,
from data the workflow already records.

## Prerequisite: alert outcome — implemented 2026-12-22

Implemented as specified below; see ALERT_LIFECYCLE.md. Before it, an alert was
resolved with an optional note only, so a false-positive rate could not be computed.

- **New field:** `alerts.workflow_outcome`, one of `true_positive`,
  `false_positive`, `benign`, `duplicate`, `unknown`. It is required when moving
  to `resolved`.
  - Bulk resolve takes one outcome for all alerts.
  - Reopen keeps the previous outcome in history and clears the field.
- **Recorded** in `alert_workflow_events` and the audit log. This is idempotent
  owner DDL in `ensure_alert_workflow_schema`, with no new migration number.
- **Older resolved alerts** count as `unknown` and are shown as such.

## Metrics

Windows are 7, 30 or 90 days. Times are shown as median and 90th percentile, not
averages.

| Metric | Definition |
| --- | --- |
| Alert volume | Alerts created per day, by severity and by rule |
| Open backlog | Open alerts by status, by age bucket (<1 h, <1 d, <7 d, older) and the oldest |
| Time to acknowledge | First workflow event leaving `new` minus `created_at` |
| Time to resolve | First move to `resolved` minus `created_at` |
| Outcomes | Share of resolved alerts by outcome |
| Rule effectiveness | Per rule: alerts, false-positive + benign share, share delivered to tickets, median time to resolve, last fired |
| Noisy rules | Rules with at least 20 resolved alerts in the window and a false-positive + benign share ≥ 80%, linking to the rule editor |
| Workload | Open alerts per assignee; resolved per assignee in the window |
| Coverage links | AI triage and ticket delivery figures that exist today, linked, not copied |

SAAC re-notifications (an alert reopened by new evidence) are counted
separately, so they do not distort time to resolve.

## API and UI

- **API:** `GET /api/soc/metrics?window=30d` returns one JSON document. It is
  computed on request and cached for 60 seconds per window.
- **Page:** `/soc-metrics`, for analysts and admins.
  - Site viewers do not get it, because the figures are cross-site.
  - Charts follow the existing page style; each figure links to the filtered alert queue.
- **Performance:**
  - uses `idx_alerts_created_at` and `idx_alert_workflow_events_alert`;
  - adds `idx_alert_workflow_events_at` on `alert_workflow_events(at)` for
    window scans;
  - the target is under 1 second at 100,000 alerts in the window.

**Out:**
- SLA targets and breach alerts.
- Analyst rankings or leaderboards (workload counts only).
- Case metrics.
- Exporting metrics to external systems.

## Acceptance

- Fixture tests for each definition, including reopen, bulk resolve, SAAC
  re-notification and old alerts without an outcome.
- SQLite and PostgreSQL give the same results for the same fixture.
- The resolve UI requires an outcome, in both the queue and the 13.3 workspace.

## Size

Small for the outcome field (do this first: it also improves 13.3). Medium for
the metrics page.

## Questions for the owner

1. Are the outcome values right for your team?
2. Should the noisy-rule threshold (20 alerts, 80%) be configurable?
3. Should workload show analyst names, or counts only?
