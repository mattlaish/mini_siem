# 13.2 External case handoff — boundary note

Status: `BOUNDARY` (updated 2026-12-22). mini-SIEM does not become a
case-management or SOAR product (ROADMAP 13.2). The outline in
`soc_case_management/` assumed an in-product case system and is kept for reference only.

## Division of responsibility

| mini-SIEM keeps | The external ticket system keeps |
| --- | --- |
| Raw and normalized events (evidence authority) | The incident or case record |
| Alerts, their workflow status, assignee, outcome (13.6) and notes | Grouping alerts into one incident, tasks, SLAs, approvals |
| AI analysis and the investigation views (13.3, 13.4) | Communication, response and closure records |

## What is handed over today

`workers.TicketWorker` creates one ticket per qualifying alert in Jira,
ServiceNow, Zammad, osTicket or a generic REST endpoint. The default
description carries:
- the alert description, source, time and ID;
- the related log IDs;
- the AI analysis.

The returned reference is stored in `alerts.ticket_ref`, and failures are retried.

## Planned additions (with 13.3)

- The 13.3 hand-off summary (`/api/alerts/<id>/summary`) is the text an
  analyst pastes into, or later sends to, the ticket. It carries IDs and matched
  values, never copies of raw events.
- The alert's outcome (13.6) is recorded in mini-SIEM even when the incident
  itself is closed in the external system.

No two-way synchronisation of ticket state is planned.
