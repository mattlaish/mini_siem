# Alert Lifecycle

Status: `IMPLEMENTED_TESTING_DEFERRED`

mini-SIEM owns lightweight alert triage state. It does **not** become a full
case-management or SOAR system; external ticket/SOAR systems remain the incident
system of record when configured.

## State model

```text
new -> acknowledged -> investigating -> resolved -> closed
                         ^                |
                         |________________|

closed -> investigating   (controlled reopen)
```

Allowed shortcuts are intentionally limited by `alert_workflow.py`. A new alert
may be acknowledged, investigated, or resolved; it cannot jump directly to
closed. Resolved/closed alerts may be reopened to `investigating`.

## Durable fields

`alerts` stores:

- `workflow_status`
- `workflow_assignee`
- `workflow_updated_at`
- `workflow_updated_by`
- `workflow_resolution_note`
- `workflow_outcome`: why the alert was resolved, one of `true_positive`,
  `false_positive`, `benign`, `duplicate`, `unknown`

`workflow_resolution_note` is set only when an alert enters `resolved` or
`closed` with a note, and cleared on reopen; other notes are kept in the
workflow history only (before 2026-12-22 any note overwrote it).

The outcome is required when an alert enters `resolved` (single and bulk),
kept when it moves to `closed`, may be corrected while resolved or closed, and
is cleared on reopen. Alerts resolved before the field existed have an empty
outcome and count as unknown. Owner setup adds the columns to existing
databases (`ensure_alert_workflow_schema`); no new migration number.

`alert_workflow_events` is the append-only workflow history containing actor,
from/to state, assignee, note and outcome, so every outcome ever recorded
stays visible after a reopen. PostgreSQL uses a dialect-aware `BIGSERIAL`
identifier; SQLite uses `INTEGER PRIMARY KEY AUTOINCREMENT`.

## API and UI

- `GET /api/alerts/<id>/workflow` returns the alert plus workflow history.
- `POST /api/alerts/<id>/workflow` is analyst-protected and updates status,
  assignee, outcome and optional resolution/closure note. Resolving without an
  outcome returns 400; an outcome on a non-resolved status returns 409.
- `POST /api/alerts/workflow/bulk` takes one `outcome` for every alert when
  `status` is `resolved`.
- The Live logs & alerts table exposes workflow state and assignment controls.
- Every workflow change also emits the existing application audit event
  `alert_workflow_updated`.

## Boundary

Alert Lifecycle ends at alert triage and ticket/SOAR handoff. mini-SIEM does not
implement a separate internal case engine, approval workflow, evidence clone, or
destructive SOAR action plane in this scope.
