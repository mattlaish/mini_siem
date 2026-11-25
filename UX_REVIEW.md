# Operator experience and product language review

Latest review: 2026-11-24, Taiwan (UTC+8). Earlier reviews below are historical.

## Implementation checkpoint — 2026-11-24

All fourteen IV/OW items below are implemented after the owner's "7+7一起改"
authorization. Active source is `C:\Users\mattlai\Projects\mini_siem`. The
original observations remain as rationale; the outcomes now describe this slice.

Verification: 318 passed, 12 failed, 1 skipped across 23 selected test modules;
one legacy memory-queue crash test deselected. The 12 failures concern older
search contracts in test_log_search_logic.py (5) and test_text_search_backend.py
(7), not an all-green release result. The new operator backend/UI tests and all
15 PostgreSQL integration tests passed. See AI_HANDOFF.md for exact boundaries.

Disposable browser checks confirmed source-to-logs, literal filters, alert entity
investigations, incident time/return context, Save and next and rule draft/test
behavior. A native-confirm dialog interrupted further Settings interaction;
Settings save/restart activation still needs a complete browser round trip.
Node interaction checks cover field-specific save clearing, failed-save retention,
Health Auto and rule-test input. Syntax gates cover 186 Python, 8 static JS and
16 rendered inline scripts; placeholder and required-file gates passed.

No production/provider or Git state changed; test services have been stopped.
No new ZIP or performance rating. Main database remains at migration 45.
Collection observations are local to the shared journal, capped at 500 source
groups and 50 failed work rows and marked when partial. Rates are observed
completions; forwarding completion does not prove receipt by a remote system.
Same-named cloud connections show combined progress and cannot qualify separately.
Named host/account investigations cap evidence at 200 events. Browser credentials
are not persisted in draft storage.

## Ingest visibility follow-ups — 2026-11-24

Status: IMPLEMENTED FOR OWNER REVIEW. Initially recorded as candidates; the owner
subsequently authorized all seven. Partial browser qualification is described above.

| ID | Original gap | Implemented outcome |
| --- | --- | --- |
| IV-1 | Global collection status can show receiving while detection or forwarding is delayed. | Show independent reception, storage, detection, IOC and forwarding states, with the delayed step identified. Derive states from actual progress and freshness. |
| IV-2 | Source settings, connection results, delivery checks and processing status are spread across pages. | One source overview with last receipt, backlog, receive owner and links to its logs/checks. |
| IV-3 | Health shows retry/backlog totals without source or failed-stage detail. | Expand into affected sources/stages, redacted reason, next retry and an appropriate diagnostic action. Add backend observations as necessary. |
| IV-4 | Pending-restart comparison covers receive process/thread counts only. | Compare the complete effective settings, including detection workers, buffer and assignments; distinguish saved, running and awaiting restart. Confirm activation from the running receiver. |
| IV-5 | Source assignment requires manually entering source=worker lines. | Select observed senders/connectors and automatic or explicit ownership; show worker load and validate assignments. Preserve advanced configuration access. |
| IV-6 | Capacity measurement is CPU-only and excludes durable journal and database IO. | Separate that estimate from observed reception/storage/processing rates, backlog trend and delay. Do not imply an end-to-end EPS rating. |
| IV-7 | Health status colors and automatic-refresh behavior are inconsistent. | Recognize normal READY/RUNNING states, preserve unknown/stale meaning, make Auto govern every scheduled refresh, and show per-section freshness. |

Implemented together through collection_status.py, the workflow blueprint, local
journal progress metadata, runtime heartbeat settings/rate reports, Log sources
and the shared header/Health/Settings observations. Backend states accompany the
UI. Observed worker assignments remain unconfirmed until a matching live generation.

## Daily operator workflow candidates — 2026-11-24

Status: IMPLEMENTED FOR OWNER REVIEW. Existing smart refresh, bulk triage,
keyboard shortcuts, URL filters, rule draft guards and connector draft tests
remain the basis of the improved paths.

| ID | Original task friction | Implemented outcome |
| --- | --- | --- |
| OW-1 | Alert detail links to related IDs, while investigation and rule testing require rebuilding context. | Open an investigation with the relevant entity, anchor/window, alert reference and evidence; return to the original filtered queue and position. Extend backend time/context support where needed. |
| OW-2 | Saving a disposition reloads/reopens the same alert, including when it leaves the open queue. | Offer Save and next, a queue-position indicator, and an explicit finished state; only advance after confirmed save. Keep the draft on failure. |
| OW-3 | General field search still asks users to type field=value and remember special operators; URL bookmarks already work. | Field/operator/value controls, suggestions and readable chips, plus named reusable views with clearly defined personal/shared permissions. Preserve literal values and existing search semantics. |
| OW-4 | Search uses date inputs and investigation uses a retrospective window ending now. | Common time presets and clear absolute/relative windows; carry the same incident period across logs, investigations and evidence exports. Preserve pinned pagination and ID-based evidence access. |
| OW-5 | Rule editing has Apply to draft followed by Save changes; simulation sends config even when editorDirty, so unapplied form edits are not the tested values. | Make draft/test/saved states explicit and keep test input identical to the visible edit. Block simulation until applied, or validate and include the editor values. Provide a persistent save/test bar and readable change summary. |
| OW-6 | Rule/alert drafts have leave protection, but Settings does not register equivalent page-wide dirty guards. | Guard changed settings sections, preserve input on failed requests, show pending changes and Save/Discard consistently. Do not persist credentials in browser storage. |
| OW-7 | Cloud setup already supports draft tests, saved tests and enabling, but successful polling is not confirmation of searchable/check-completed evidence. | Continue the same workflow through first accepted event, storage and checks, then open that source's logs. Distinguish no upstream events, buffering, failure and timeout; do not promise an event will exist. |

OW-5 uses the explicit Apply-to-draft step: simulation blocks unapplied editor
changes, then tests the applied draft and labels it as saved/unsaved. OW-6 offers
the existing section save actions and a common leave/reload guard; successful
requests clear only their saved fields. OW-7 observes local progress for two
minutes without extra provider reads or cursor changes. Personal views are scoped
to the signed-in username; only admins can change shared views. Time windows stay
pinned for pagination and export; source/incident links choose receipt time.
No measured click-count or usability-study claim is made.

## Earlier product-language review (historical)

Authoritative source: `C:\Users\mattlai\Projects\mini_siem`.
This pass read/scanned all 376 safe text files present at the initial audit,
then rechecked the updated tree (377 including the new regression test).
Credentials, environment secrets, databases, Git internals, binary archives and
dependency/cache directories were excluded. This is a whole-tree wording scan
plus focused source and browser review, not qualification of every documented
feature or an assertion that every historical document describes current code.

The October 17 detection hardening and October 18 alert-queue/smart-refresh work
are retained. The main remaining experience problem was the gap between a task
an operator wants to perform and implementation-oriented labels and forms.

## Implemented in this pass

| Previous wording | Operator wording |
| --- | --- |
| Correlate | Investigations |
| Execution Windows | Approved Hours |
| Audit | Activity History |
| Setup | Settings |
| API poller connectors | Cloud log connections |
| Syslog troubleshoot | Check log delivery |
| Source field mapping | Log field mapping |
| Search field aliases | Search across log sources |
| Re-index existing logs | Update fields in earlier logs |
| SIEM data plane / Runtime health | Collected logs and alerts / Service health |
| Runtime DDL / schema readiness | Application table-structure access / database upgrade checks |
| Telemetry health | Expected log delivery |
| Support bundle | Support report |

- Shared display labels cover known rule identifiers, key evidence fields and
  service/status codes without changing their underlying values. Unknown custom
  names are preserved. Unknown/overdue states never become Healthy. Alert severity
  `error` displays as High where used as alert importance; original log levels and
  failed-request Error states are not rewritten to High.
- Weekdays and expected Windows activity use named checkboxes; saved weekday
  integers and source identifiers are unchanged. Exception editors select supported
  rules and named approved windows, rather than requiring internal IDs. Missing
  references remain visible for correction, not silently replaced.
- Internal generated references are hidden while kept in form data. Draft/save
  feedback is explicit; reloading over unsaved edits asks for confirmation.
- The sample tester shows matched rules and limitations first, with original JSON
  results available under an optional details section. It still does not persist
  events or test multi-event repeated-activity rules.
- AI connection setup stays usable while AI is off. Analysis/chat remain disabled
  until enabled; this fixes the previous instruction to configure a connection
  while the entire settings area was non-interactive. Usage remains independently
  readable and has an explicit empty state.
- Help now follows tasks: connect a source, confirm arrival, review alerts, search
  evidence, configure rules/hours and investigate related activity. It no longer
  implies every alert requires multiple events or that cloud collection guarantees
  no loss/duplicates.

## Deliberately preserved technical information

Do not rename routes, JSON fields, stored rule identifiers, request parameters,
syslog levels, provider header names, protocol names or evidence. Operators still
need exact values such as X-Tenant-ID, OAuth2, JSON, source field names and vendor
URLs when connecting a product. Advanced setup and support details may use these
terms with explanations. Engineering handoffs, code comments, migration records,
original log messages and audit evidence remain accurate rather than euphemized.

## Next experience improvements

Status 2026-10-21: items 1–5 below are implemented (see AI_HANDOFF.md, "UX_REVIEW
next improvements 1–5"). Guided setup tests a saved connector; testing an unsaved
form and a live provider qualification remain open.

1. **Guided source setup and verification.** Offer provider presets, connection
   validation, one sample event and a clear receiving/not-confirmed result in one
   workflow. The current cloud form still asks for several provider-specific fields.
2. **Role-aware progressive settings.** Separate day-to-day analyst controls from
   advanced administration; show read-only explanations before a user encounters a
   rejected save. Keep backend permission checks authoritative.
3. **Visual rule/search building.** Provide field descriptions and a searchable
   field picker, host-role choices and a time-zone picker. Exact field names and
   free-text time zones still require background knowledge today.
4. **Compact small-screen navigation.** The Settings section list occupies much of
   a narrow screen before the form. Use a compact section picker and stack long
   provider fields; preserve evidence readability and keyboard focus.
5. **Uniform recovery feedback.** Several legacy page requests still need a shared
   loading/error/retry pattern. A failed refresh must not look like an empty or
   healthy result; retain useful support detail behind an optional disclosure.

These are product workflow follow-ups, not promises that another detection
framework, SOAR or a second database is needed.

## Verification and limits

- Same-environment Windows/Python 3.12 comparison, actual Projects source:
  before 306 passed / 47 failed / 3 skipped; after 323 passed / same 47 failed /
  3 skipped. No new failing test identities. This is not a fully green suite.
- New product-language coverage: 17 passed, including labels, role-aware page
  rendering, provider option values, original evidence and calendar request schema.
- Three older static-copy assertions were updated to the new labels/wording;
  their endpoint, no-custom-filter and maintenance-privilege assertions remain.
- Syntax: 145 Python files, five static JS files and seven rendered inline JS
  blocks; 11 authenticated routes rendered. Placeholder truth gate passed.
- Before/after comparison found no missing existing template control IDs and no
  changes to explicit select-option values. Source evidence is not translated.
- Browser QA used an isolated loopback preview importing Projects source, synthetic
  events and a disposable database: weekday draft/save round trip, readable rule
  names and severity, sample-result summary, Sophos field switching, AI-off setup
  access and settings copy. Captured browser error log was empty. Small-screen
  screenshot review exposed the navigation follow-up above.
- No live PostgreSQL, Windows/NXLog/provider delivery, production browser session
  or external AI request was used. No production service, ACL or credential change,
  no Git command, and no new delivery ZIP. External validation files and backups
  remain outside application source.

Reproduce with `python -m pytest tests/test_product_language.py` and the normal
project test environment. Linux-only systemd qualification does not collect on
this Windows host. The local 47-failure baseline must not be substituted for the
different environment's historical 38-failure result in the earlier handoff.
