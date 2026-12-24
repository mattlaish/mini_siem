# 13.4 Entity context — spec

Status: `IMPLEMENTED_TESTING_DEFERRED` (2026-12-22): profiles and analyst
labels. Supersedes the outline in
`entity_context_intelligence/`. The IP-centered multi-hop expansion in
`/correlate` is already implemented and stays as it is.

## As built

- `entity_context.py` (`profile`), blueprint `web_blueprints/entities.py`
  (`/entity?kind=&value=&days=`, `GET /api/entities/<kind>/<value>?from=&to=`),
  `templates/entity.html`, `static/entity.js`; "Entity Profiles" in the
  sidebar; "Profile" links on the alert investigation page; host, account and
  IP values in a profile link to their own profiles.
- PostgreSQL reads `security_events` by event time (new index
  `idx_se_user_lower_time`); SQLite reads `logs` by receipt time and account
  names from field rows (`field_rows.relation`). Both give identical profiles
  for the same data (integration test), and the account query uses the index
  (EXPLAIN check).
- Related alerts: alerts created in the window whose evidence IDs include a
  matching event or whose source equals the value (newest 20,000 scanned).
- Signals: new (no events in the 30 days before first seen; skipped when
  capped), open alerts with highest severity, threat-intelligence listing, and
  spread (latest day's distinct destinations/accounts/hosts ≥ 3 and ≥ 3× the
  window's median per day).
- Each section runs in its own transaction with a 5 s statement timeout on
  PostgreSQL; a failed section is listed as incomplete.
- Analyst labels (`entity_labels.py`, table `entity_labels`): one per entity
  (canonical IP, case-insensitive host/account) with label (≤60), importance
  low/medium/high/critical, owner (≤120) and note (≤500). Display-only: never
  changes severity or rules. Edited on the profile page by analysts and
  administrators (`PUT`/`DELETE /api/entity-labels/<kind>/<value>`, audited as
  `entity_label_changed` / `entity_label_removed`; `auth.py` write guard).
  PostgreSQL: only the dashboard role may write; all roles read.
- Labels are shown in five places: profile header (with owner and note), alert
  queue rows (`/api/alerts` → `entity_labels`), alert drawer and investigation
  page entities (`/context` → `entities[].label`), the hand-off summary (label
  and importance only), and AI triage ("ANALYST ENTITY LABELS": entity, label
  and importance only, never owner or note; lines use "; " so strict redaction
  hides the IP/host/account but keeps the label).
- `assets`/`identities` stay as they are: nothing writes them since Event
  Storage v2, and they are not dropped (no evidence is removed). Labels are the
  only analyst-maintained entity model.
- AI triage: each run builds short profiles once (`entity_context.ai_lines`)
  for up to three of the alert's entities over the 7 days before it (at most
  5,000 events each): event count, open alerts, how many hosts/accounts/IPs
  were seen with it (counted, never listed) and the signals. Lines use "; "
  and an entity prefix, so strict redaction hides the value but keeps them.
- Log Search: source, host and destination cells show the analyst label tag
  and a small profile link (`/api/logs` rows carry `entity_labels`, one lookup
  per page; owner but never note). The link does not expand the row.
- Default window 7 days (1, 7 or 31 on the page). Viewers may use it; site
  viewers are denied by `auth.py`.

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
