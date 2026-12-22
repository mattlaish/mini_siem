# 13.4 Entity context — DRAFT spec

Status: `DRAFT — awaiting owner approval` (2026-12-22). Supersedes the outline in
`entity_context_intelligence/`. The IP-centered multi-hop expansion in
`/correlate` is already implemented and stays as it is.

## Goal

Answer "what do we know about this host / account / IP?" in one panel, from the
events already stored, without building or maintaining an entity graph.

## What exists today

- Typed columns on `security_events`: `src_ip`, `dst_ip`, `hostname`,
  `user_name`, `peer_ip`, `event_time`.
- Indexes on IP+time and hostname prefix+time, but **none on `user_name`**.
- `assets` and `identities` tables plus the `security_event_context` view exist,
  but new events leave entity references empty: the tables are unused.
- Host and account evidence lists in `ai_soc.gather_named_investigation`.

## Scope

**In.** Entity kinds: `ip`, `host`, `account`. Each profile is computed on
request for a chosen window (default 7 days, maximum 31) and shows:

| Section | ip | host | account |
| --- | --- | --- | --- |
| First / last seen in window, events per day | ✓ | ✓ | ✓ |
| Reporting sources (peer, app) | ✓ | ✓ | ✓ |
| Related alerts: open count, highest severity, newest 10 | ✓ | ✓ | ✓ |
| Seen together with | hostnames, top 10 destinations | accounts, IPs | hosts, source IPs |
| Threat-intel hits on the value | ✓ | – | – |
| Signals (below) | ✓ | ✓ | ✓ |

**Signals, not a score.** Plain facts with their evidence, for example:
- "first seen 3 h ago, none in the previous 30 days";
- "2 open critical alerts";
- "matched IOC feed X";
- "account used on 6 hosts today, usual 1".

There is no opaque risk number. A "usual" figure is the median of the same
count over the previous 30 days, computed only if the query stays within
limits; otherwise it is left out.

**Optional, needs a decision:** analyst labels per entity in a small table
`entity_labels(kind, value, label, criticality, owner, note, updated_by,
updated_at)`. Examples: "domain controller", "service account", "VIP". If this
is approved, retire the unused `assets`/`identities` writes instead of keeping
two models.

**Out:**
- Service and network-segment entities.
- CMDB or Active Directory sync.
- A stored graph and graph visualisation.
- Vulnerability data.
- Automatic risk scoring.

## Data and performance

- PostgreSQL: add `CREATE INDEX IF NOT EXISTS idx_se_user_lower_time ON
  security_events(lower(user_name), event_time DESC)`. This is idempotent owner
  DDL with no new migration number, applied by owner setup and the upgrade tool.
- SQLite: account lookups use `log_fields` (`user.name` and aliases) with smaller
  caps.
- **Every query:**
  - time-bounded, index-backed and `LIMIT`ed;
  - "seen together" lists are top-N over at most 50,000 matching events, shown
    as "at least" when the cap is hit;
  - the profile has a 5-second statement timeout on PostgreSQL;
  - a slow section is reported as incomplete rather than failing the panel.
- Field-row allow-list: use `field_rows.relation()` wherever fields are read.

## API and UI

| Method | Path |
| --- | --- |
| GET | `/api/entities/<kind>/<value>?from=&to=` |
| GET/PUT | `/api/entities/<kind>/<value>/label` (only if labels are approved) |

- **UI:** a side panel opened from any entity link: Log Search cells, the alert
  workspace (13.3) and `/correlate`.
- **AI:** the AI triage context may include the profile's signals. Redaction
  settings apply, and they are capped at 20 lines.
- **Site viewers:** profiles are built only from events in their sites.

## Acceptance

- Profiles on SQLite and PostgreSQL match for the same fixture data.
- A 50,000-event cap and a timeout each produce a marked partial result, not an error.
- Site isolation test, and an `EXPLAIN` check that the account profile uses the new index.

## Size

Medium for the profiles; small extra for labels.

## Questions for the owner

1. Do you want analyst labels (and to retire `assets`/`identities`)?
2. Default window: 7 days?
