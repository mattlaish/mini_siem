# 13.3 Alert investigation workspace — spec

Status: `IMPLEMENTED_TESTING_DEFERRED` (2026-12-22; drafted and built the same
day). Supersedes the case-based outline in `investigation_workspace/`, which
assumed an in-product case system that ROADMAP 13.2 rules out.

## As built

- `web_blueprints/alert_workspace.py`, `templates/alert_workspace.html`,
  `static/alert_workspace.js`; "Open investigation page →" in the alert queue
  drawer. The entity/window logic is shared with `/context`
  (`web_blueprints.workflow.alert_context_data`).
- Timeline shows the first and last 25 event receipts plus a "N more events"
  line; status changes, notes, evidence merges, ticket steps and AI triage are
  never dropped (review fix, 2026-12-22).
- Timeline sources: `logs` receive times, `alert_workflow_events`, and
  `audit_log` entries targeted at the alert (`alert_correlation` evidence
  merges and `ticket_delivery_*`), plus `ai_triaged_at`. New index
  `idx_audit_target ON audit_log(target, at)` keeps that lookup per alert.
- Pivots: IP uses `gather_ip_investigation` with 0 hops; host and account use
  `gather_named_investigation`, both limited to the alert window, with 20
  events shown and a link to `/correlate` for more.
- AI: the stored triage plus "Run AI triage" (`/api/ai/triage`). The generic
  chat was not wired in, because it searches recent logs by keyword rather
  than this alert.
- Site viewers: no change needed. `auth.py` denies every route outside their
  site workspace, so the page and its APIs return 403 for them.
- Notes: a note is a workflow event with equal from and to status. The
  resolution note is now set only when entering resolved or closed, and
  cleared on reopen.
- Ticket hand-off: ticket templates accept `{{handoff_summary}}`
  (`alert_handoff.ticket_summary`): what fired and why, key fields, entities
  with analyst labels and event IDs, capped at 16,000 characters. Status, notes,
  timeline and AI analysis are left out so the payload stays identical across
  delivery retries. Correlation incidents and protected alerts still send
  metadata only. The connectors create tickets and have no comment API, so
  updating an existing ticket is not offered. The alert context helper moved
  to `alert_handoff.context` (no Flask) so the ticket worker can use it.
- Tests: tests/test_alert_workspace.py, a PostgreSQL integration test, and
  browser checks at desktop and phone width under the strict script policy.

## Goal

One page per alert where an analyst can understand it, look around it and hand
it off, without visiting four pages. It reuses existing data and functions; it
adds no evidence store and no case object.

## What exists today

| Piece | Where |
| --- | --- |
| Alert queue with detail drawer, workflow status/assignee, evidence revisions | `/security-alerts`, `static/alerts.js` |
| Entities and a ±15 min window for an alert | `GET /api/alerts/<id>/context` |
| Matched fields and linked event IDs | `GET /api/detection/alerts/<id>/evidence`, `alerts.log_ids` |
| Workflow history with notes | `alert_workflow_events` |
| IP pivots (0–4 hops), host and account evidence | `/correlate` Investigate, `ai_soc.gather_*` |
| AI triage and chat | `alerts.ai_analysis`, `/api/ai/triage`, `/api/ai/chat` |
| External ticket reference | `alerts.ticket_status`, `ticket_ref` |

## Scope

**In:**

1. **Page** `/alerts/<id>`, opened from the queue drawer ("Open workspace").
   Sections:
   - Summary: rule, severity, status, assignee, outcome (13.6), ticket reference.
   - Evidence: linked events, newest first, 50 per page, from `log_ids` (max 500).
   - Timeline: one ordered list merging evidence event times, workflow events,
     SAAC evidence revisions, AI triage time and ticket delivery.
   - Entities: the `/context` entities, each with an inline pivot (below).
   - AI: the stored triage, plus "Ask about this alert" using the existing chat.
   - Notes: add a note without changing status.
2. **Inline pivots.** For each entity, run the existing bounded Investigate
   function in the alert's window and show counts plus the first 20 events,
   with a link to the full `/correlate` view. No new query logic.
3. **Notes.** A note-only entry is a workflow event whose from and to status are
   equal. Fix today's side effect: a plain note must not overwrite
   `workflow_resolution_note`; only a move to resolved sets it.
4. **Hand-off summary.** "Copy summary" and `GET /api/alerts/<id>/summary`
   (Markdown or JSON): what fired, key fields, entities, timeline, notes, AI
   analysis, evidence IDs. For pasting into the external ticket. It carries
   IDs, not raw events.

**Out:**
- Cases grouping several alerts.
- Tasks, checklists or SLAs.
- Attachments, and copies of evidence outside `logs` or archive.
- Response actions.

## API

| Method | Path | Notes |
| --- | --- | --- |
| GET | `/alerts/<id>` | Page; same roles as `/security-alerts` |
| GET | `/api/alerts/<id>/timeline` | Merged, ordered, capped at 500 entries |
| GET | `/api/alerts/<id>/evidence-events?page=` | 50 per page from `log_ids`; archived IDs listed as "in archive" |
| GET | `/api/alerts/<id>/pivots?entity=&kind=` | Wraps the existing investigate functions, alert window only |
| POST | `/api/alerts/<id>/workflow` | Existing; note-only fix above |
| GET | `/api/alerts/<id>/summary?format=md\|json` | Hand-off text |

## Rules

- **Site viewers:** have no access, like the rest of the global alert views
  (deny by default in `auth.py`).
- **Viewers** read; analysts and admins add notes and change status (existing
  write guard).
- **Bounds:** at most 500 evidence IDs, 500 timeline entries, 5 entities, and
  pivots limited to the alert window (at most 31 days). Every query is time-bounded.
- **Strict CSP:** page script uses the nonce and `data-action`; no inline handlers.

## Acceptance

- Page and APIs on SQLite and PostgreSQL; site-viewer isolation test with two sites.
- A note-only update keeps the resolution note; resolving sets it.
- The summary contains no raw event text beyond matched field values capped at 300
  characters.
- Browser check at desktop and phone widths, with no CSP errors.

## Size

Medium: about 1 page, 4 small endpoints, and a fix to the notes code.

## Questions for the owner

1. Should "Copy summary" also offer "send to ticket" for alerts already
   delivered, adding the summary as a ticket comment where the connector
   supports it?
2. Should viewers see AI analysis text?
