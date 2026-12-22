# 13.3 Alert investigation workspace — DRAFT spec

Status: `DRAFT — awaiting owner approval` (2026-12-22). Supersedes the case-based
outline in `investigation_workspace/`, which assumed an in-product case system
that ROADMAP 13.2 rules out.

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

- **Site viewers:** every section applies the `log_sites` scope already used by
  search and alerts. Pivots must not reveal events from other sites. An alert
  outside the viewer's scope returns 404, as today.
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
