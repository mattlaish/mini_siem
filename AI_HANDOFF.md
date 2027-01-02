# AI Handover Prompt - mini-SIEM

## 4688 end-to-end trace tool (cloud session, branch claude/test-onxon1)

ROADMAP P14's recommended next task (real 4688 -> NXLog -> listener -> indexed
fields -> rule -> alert -> ticket) now has a guided, read-only checker:
`tools/ingest_trace_qualification.py` (`marker`, then `verify`). It finds the
event by a unique command-line marker, checks it was stored once, recognised as
Security 4688 with the marker in `process.command_line`, host/process/parent/
user indexed, reports the time-offset status (warning only), dry-runs the
configured rules with `detection.evaluate`, and with `--expect-rule` /
`--expect-ticket` checks the alert and its ticket delivery state. Results are
appended to a hash-chained evidence file (same format as
`two_host_qualification.py`, own tool name). Read credentials default to the
dashboard's under the privilege boundary. Runbook: INGEST.md, "Tracing a real
4688 event end to end".
- Local rehearsal (2027-01-01): real `listener.py` (UDP) and `dashboard.py`
  (ticket worker) on PostgreSQL 16, NXLog `im_msvistalog` + `to_json()`-shaped
  event, local HTTP ticket receiver allowed with `MINISIEM_OUTBOUND_ALLOWLIST`:
  all required checks PASS, alert 0.16 s after reception, ticket `TCK-1`. The
  warning it raised is real: NXLog's default `EventTime` has no offset, so
  approved-hours rules need a host profile timezone.
- Tests: `tests/test_ingest_trace_qualification.py` (11; events stored through
  the ingest worker's `FieldIndexer.extract` + `insert_log` path).
- Still needed on site: the same run with a real Windows host and NXLog.

## Browser check of the 2026-12-28 pages and roadmap entry (cloud session, branch claude/test-onxon1)

A headless Chromium pass (admin and analyst sessions, real log / alert /
suppressed IOC data) covered Telemetry Health, Detection Queue, Worker
Capacity, Threat Intelligence (overview, IOC search, suppressions, import
history, reputation settings and lookup), the alert page (exclusion
draft/preview for admin, hidden for analyst; reputation panel for both), the
AI page (profiles, presets, egress refusal then save), the visual rule editor
and the correlation form. 47/47 checks, no script or server errors.
It found and this change fixes:
- **Detection Queue** passed the `db_config` service uncalled, like the
  Worker Capacity bug fixed earlier, so every page reported "Live listener
  snapshot unavailable: 'function' object has no attribute 'get'" and never
  showed worker counts. Both builders now use `_current_db_config()`.
- Detection Queue and Worker Capacity used an undefined `page` class (no
  margins, no header title). They now use the app's `wrap` and `page_title`.
Follow-up: the reputation lookup and provider-settings inputs (Threat
Intelligence, alert page) now use the same styling as the forms beside them,
scoped to their panels; the result boxes used an undefined `--border` colour
(light grey in dark mode) and now use `--line`. Checked in light and dark mode.
Note for test authors: managed match rules keep their condition in
`predicate`; the supplied `test_item3` uses a `where` key, which the product
ignores (it does not affect what that test checks).
ROADMAP.md now records these features as `IMPLEMENTED_TESTING_DEFERRED` with
their remaining live gates. P11/P12 remain `PLANNED`.

## Review fixes for the 2026-12-28 source update (cloud session, branch claude/test-onxon1)

Revision 3 of the supplied source (AI profiles/Gemini/egress approval, IOC
reputation, threat-intel overview, Telemetry Health, Detection Queue, Worker
Capacity, visual rule editor, alert-to-exclusion drafts, `any_ip`, storage
tuning prompt) was committed unchanged first. Review confirmed its own fixes for
profile keys, the save-time egress check, `any_ip` duplicate incidents, analyst
reputation lookups, Worker Capacity and test isolation. Two remained:
- **Auto-triage ignored the egress approval (`ai_worker.py`)**: the worker's
  check read a `mode` setting that `dashboard._triage_settings` never provides,
  so with approval `false` the real worker still sent alerts to the external
  provider (its test passed only by supplying that setting by hand). The worker
  now decides from the client that would send (`LLMClient.external_mode`) and
  calls `ai_soc.external_egress_approved`, the same check the triage and chat
  routes use (`web_blueprints/ai.egress_allowed` delegates to it). Upgraded
  external installs with a saved key are approved once; without a key and
  without approval nothing is sent. A blocked worker logs once and leaves alerts
  pending.
- **Exclusion preview returned 500 on PostgreSQL (`web_blueprints/detection.py`)**:
  it probed a `logs.fields_json` column that does not exist; on PostgreSQL the
  failed statement aborted the request transaction. On SQLite the probe failed
  quietly, so "stored fields" were never used. The draft and preview now load
  the fields stored at ingest in one query per batch through
  `field_rows.relation()` (`log_fields`, or the JSONB view when the PostgreSQL
  allow-list leaves rows out) and re-parse `raw` only for rows with none.
  Stored values are capped at 300 characters (longer for script/command-line
  fields), so a `contains` on a very long value can differ from live detection.
- Tests: `tests/test_ai_egress_and_exclusion_preview.py` (real settings
  builder, upgrade approval, no-key fail-closed, local not gated, routes;
  stored vs re-parsed fields) and a PostgreSQL preview test with the allow-list
  on in `tests/test_postgres_integration.py`. Both fail on the supplied code.
- Owner decision kept: the installer's HDD / SSD / Skip storage prompt is
  intended; non-interactive installs use `MINISIEM_PG_STORAGE`.

## Audit patch follow-up — 2026-12-25 (cloud session, branch claude/test-onxon1)

The 2026-12-24 patch was applied unchanged (previous commit). Follow-up:
- **`process_tree.py`**: every parent/child/PID-reuse lookup now filters by
  `host.name` inside the query (SQLite: join on the host field row, using
  `idx_lf_field_value_norm` and `idx_lf_log_id`; PostgreSQL: `host.name` added to
  the `search_fields @>` match). Without it, the same PID on other Windows hosts
  filled the 20/100-row limits first, so PID reuse on the event's own host was
  missed and a later process's children were attached. A full candidate page now
  also reports `truncated`. Events without a host never match (as `_same_host`).
- **Correction to the patch notes:** `/api/logs` could not leak a connection.
  Inside a request `get_conn()` returns `_RequestConnectionProxy`, whose
  `close()` is a no-op; `teardown_appcontext` closes the real connection even when
  the route raises. The patch's try/finally is harmless and was kept. A test now
  pins the actual guarantee (teardown closes the connection after a failing
  field lookup; it fails if the teardown is removed).
- Tests added to `tests/test_bugfix_regressions.py`: other-host PID reuse,
  other-host children, connection release, and the lock release in
  `--rebind-journal` (fails on pre-patch code).
- Full suite with local PostgreSQL: 812 passed, 1 skipped.

## Review fixes for the 2026-12-27 source update (cloud session, branch claude/test-onxon1)

The supplied source was committed unchanged first; this follow-up fixes what
review found (owner asked to fix, not remove, the installer tuning):
- **SAAC duplicate suppression (`detection.py`)**: per-identity rows are now
  created and locked before they are read (`INSERT ... ON CONFLICT DO NOTHING`,
  then `SELECT ... FOR UPDATE` on PostgreSQL), restoring the serialization the
  single state row gave. The supplied version read them unlocked, so two
  ingest processes opened two alerts for one identity
  (`test_detection_config_and_concurrent_duplicate_evidence` failed). Prune
  runs only above `SAAC_MAX_IDENTITIES` (index range count), skips rows other
  transactions hold (`SKIP LOCKED`, no deadlock between pruners), and the legacy
  `detection_replay_v1` row is read without locking. Out-of-order events within
  the window joining the open alert is kept (author's intended change, tested).
- **`saac.py`**: `include_source` no longer prefers `event.provider` (the same
  Windows provider name on every host) over the sender address.
- **Installer PostgreSQL tuning** moved to `tools/postgres_write_tuning.py`
  (still on by default). Fixed: systemd mode passed psql arguments to `su`, so
  wal_compression, the config backup and the restart note silently failed;
  values could be lowered; memory ignored container/unit limits; the database
  name was pasted into SQL; container superuser assumed `postgres`. Now: only
  raises (also counts values pending restart via `pg_file_settings`), honours
  `MINISIEM_PG_CONTAINER` / `MINISIEM_PG_SUPERUSER`, reports exact changes and
  the restart command, never fails the install. Tested live against
  PostgreSQL 16 (apply, re-run is a no-op, reset). ROADMAP P11 records the
  owner decision.
- **ATT&CK catalog**: the env lines were computed after the listener unit was
  written and never added to the dashboard unit; the download now runs before
  both units and both get them.
- **Health archive gauge** read `archive.dir`/`archive.path`; it now uses
  `archive._archive_dir` (`archive.directory`).
- **`secretbox.py`**: SB2 (AES-256-GCM) only with
  `MINISIEM_SECRETBOX_FORMAT=sb2` (fails loudly without `cryptography`);
  default SB1 is readable on every host and restore target. Both still decrypt.
- **`workflow.js`**: removed the catch-all that marked every field in a panel
  clean after any successful request there.
- **`rules.py`**: stale-key sweep runs when the key set doubles or once per
  window, not on every event above 1024 keys.
- **`alert_workspace.js`**: scrolls to the process tree when opened from the
  queue's link (the panel was hidden when the browser handled the anchor).
- **Corrections to the 2026-12-25 notes below**: Linux `flock` LOCK_EX→LOCK_SH
  conversion is not atomic (comment and test name corrected; behaviour
  unchanged). On PostgreSQL the `prefix_clause` `LIKE` cannot use the
  `app_config` key index under a non-C collation; it is index-friendly on SQLite only.
- Docs: INSTALLATION.md (tuning, ATT&CK download), SECURITY.md (secret format).

## Deep ingest/journal audit merge — 2026-12-25

Merged the 2026-12-25 deep module audit fixes on top of the `claude/test-onxon1` follow-up (keeping all `process_tree.py` host-scoped query improvements and `/api/logs` teardown test intact):
- **`ingest_workers.py`**: `ProcessIngest.supervise()` joins exited children (`proc.join(timeout=0.1)`) and swaps in the fresh queue before closing `old`; `submit()` retries once on `(ValueError, OSError)` during queue swap and counts drops instead of crashing receive threads; `stats()` handles closed-queue `qsize()` errors; `_child_main()` rolls back `storage.conn` on event exception (preventing PostgreSQL `InFailedSqlTransaction` poisoning) and calls `engine.stop_monitor()` / `storage.close()` in `finally`.
- **`ingest_journal.py`**: `FileLock.share()` uses atomic POSIX `flock(LOCK_SH | LOCK_NB)` downgrade instead of `_unlock()` + `_acquire(True)` (Windows keeps unlock + lock).
- **`durable_ingest.py`**: `_worker()` guards `rollback()` so a dropped DB connection during rollback closes and resets `store = None` to reconnect cleanly.
- **`tests/test_bugfix_regressions.py`**: Added 5 Flask-free regression tests covering queue swap ordering + `join()`, `submit()` closed-queue recovery, `_child_main()` rollback/cleanup, POSIX `FileLock.share()` atomic downgrade, and `durable_ingest._worker()` broken-rollback reconnect. Updated prefix lookups in `intelligent_probe.py`, `intelligent_recovery.py`, `intelligent_search.py`, and `probe_findings.py` to use `intelligent_probe.prefix_clause()` (`key>=? AND key<?` covering-index scan on SQLite; escaped `key LIKE ? ESCAPE '\\'` on PostgreSQL) instead of `SUBSTR(key,1,?)=?`. Refreshed the 4 guarded SHA-256 entries in `dashboard-start-compat.json`.

## Core non-Probe code review fixes — 2026-12-25

- **`forwarder.py`**: Added `_stat_lock` around `pending_count` / `last_forward_at` / `last_error` updates in `send()`; updated `_flush_stats()` to subtract `pending_count` only after DB `commit()` succeeds (preventing lost counts on DB failure); guarded `re.compile(filter_pattern)` so one malformed regex does not break `_reload()` for all destinations; closed TCP socket before deleting self-loop forwarders; added IPv6 support via `socket.create_connection()` and lazy IPv6 UDP socket; added `close()` with `threading.Event` stop flag.
- **`auth.py`**: Updated `_idle_timeout_seconds(conn=None)` to wrap owned connections in `try/finally: conn.close()` and reused the session-verification DB connection in `_guard()` (cutting per-request DB checkouts in half). Refreshed `auth.py` SHA-256 in `dashboard-start-compat.json`.
- **`threatintel.py`**: Added `conn.rollback()` on exception in `IOCMatcher.process()` and added `close()` with `threading.Event` stop flag.
- **`rules.py`**: Added stale-key pruning in `ThresholdRule._hits` when `len(_hits) > 1024`; aligned `replay_threshold_rules()` out-of-order timestamp handling with `ThresholdRule.evaluate()`; cleared `changed_window = False` on rollback in `_process()`.
- **`normalize.py`**: Added `close()` with `threading.Event` stop flag to `FieldIndexer`.
- **Verification**: Added 4 Flask-free regression tests in `tests/test_bugfix_regressions.py` (35 passed, 1 deselected across regression/crash-recovery/start-guard/recovery-check; `check_placeholder_truth.py`: PASS; `security_static_scan.py`: 0 findings; `dashboard-start-compat.json`: PASS).

## Audit & bug-fix pass — 2026-12-24

Fixed five verified defects found during source audit and added Flask-free regression tests (`tests/test_bugfix_regressions.py`):
- **`process_tree.py`**: `_same_host()` now requires a non-empty `host.name` so events lacking a hostname are never linked across hosts; `_candidates()` now supports `ascending=True` so `_children()` finds the earliest PID reuse and earliest children (instead of `DESC LIMIT` + `reversed()`); `_children()` now propagates `MAX_CHILDREN` truncation into `tree()["truncated"]`.
- **`static/field_reference.js`**: Capture `panel.contains(document.activeElement)` before calling `close()` on Escape, because hiding the popover blurs focused descendants before the check runs.
- **`tools/recovery_check.py`**: `rebind_journal()` now handles a missing `journal_identity` row via upsert instead of crashing on `fetchone()[0]`, and closes already-acquired `FileLock` handles if a later lock raises `BlockingIOError`.
- **`alert_handoff.py`**: Strip whitespace around `log_ids` entries (`value.strip().isdigit()`), matching `entity_context.py` and `web_blueprints/alert_workspace.py`.
- **`dashboard.py`**: Wrap `/api/logs` field-lookup query inside `try: ... finally: conn.close()` so a query error or PostgreSQL statement timeout cannot leak the pooled connection. Start-guard proof refreshed in `dashboard-start-compat.json`.

Verification in local sandbox (Python 3.11.2, SQLite only — `flask` and PostgreSQL not installed in this environment):
- `tests/test_bugfix_regressions.py`, `tests/test_recovery_check.py`, `tests/test_dashboard_start_guard.py`: 19 passed.
- `tools/check_placeholder_truth.py`: PASS; `security_static_scan.py`: 0 findings; `dashboard-start-compat.json`: PASS; `node --check static/field_reference.js`: PASS.
- Flask/dashboard route tests (38 modules) and PostgreSQL live tests were `NOT_RUN` in this environment.

## Log Search field reference popover — 2026-12-23 (cloud session, branch claude/test-onxon1)

The user asked to merge two designs: a field reference popover feature brief
(8 tables) and a Windows logon type popover spec. Implemented generically:
- **Data:** `field_reference.py` holds the 8 tables, canonical values and a
  context per table (windows / fortigate / numeric). Optional `events` lets
  `status` mean Kerberos in 4768–4772 and NTSTATUS elsewhere.
- **Markup:** `templates/includes/field_reference.html` is one shared
  `popover="manual"` panel, server-rendered, included in index.html. The
  Jinja global and context come from web_blueprints/workflow.py.
- **Behaviour:** `static/field_reference.js` uses event delegation and opens
  on hover (not touch), focus or click. It closes 160 ms after leaving, on
  Esc, outside pointerdown, resize or page scroll. Placement goes below,
  flips above, and when neither side fits takes the roomier side with a
  capped height. It also highlights the current row, sets aria-expanded and
  aria-current, and exposes `MS.fieldRef.trigger()` for Log Search's
  fieldRow.
- **Styles:** in static/app.css (dashed outline, ? badge, solid and filled
  when active, green current row), using theme tokens for dark mode.

Deviations from the spec, found in browser testing:
- scrolls within 250 ms of opening reposition instead of closing, because
  focusing an off-screen trigger scrolls it into view;
- Esc returns focus to the trigger only when focus was in the panel,
  without reopening it.

Tests: tests/test_field_reference.py, plus 23 browser checks (including
hostile-value escaping). Not included: external KB links (spec optional).

Follow-up: extra result columns get triggers too.
- `/api/logs` adds `field_context` (field_reference.CONTEXT_FIELDS) per row
  in the existing per-page field query, only when a shown column is in
  `reference_fields()`.
- `xcells` in index.html merges the row's `extracted` and `field_context`
  values to pick each row's table.
- 9 more browser checks; start-guard proof refreshed for dashboard.py;
  802 tests passed with PostgreSQL.

## Source names, aliases and tags — 2026-12-23 (cloud session, branch claude/test-onxon1)

User request: edit source properties (name, alias names, tags) under /sources.
`source_properties.py`: one `app_config` row per source
(`source_properties_v1:<ingest_journal.source_key>`). Validation: name ≤80,
≤10 aliases, ≤10 lower-case tags. A name or alias may identify one source only.
Empty values delete the row.
Routes in web_blueprints/workflow.py: `GET /api/sources/properties` (all
non-site roles) and `PUT` (admin via the default auth write guard; audited).
Sources page: name/aliases/tags in the Source column, "Edit details" dialog
(MS.form), and a filter on all of them. Display only: no effect on receive,
storage, ownership or detection. Not yet shown in Log Search or alerts (a
possible follow-up). Tests: tests/test_source_properties.py; browser-checked
as admin and viewer.

Follow-up (same day): names shown elsewhere.
- **Log Search:** `log_source` is attached to each row (one read per page,
  `dashboard._attach_log_source_names`). The cell shows the name over the
  address. The `peer` filter also matches a name or alias
  (`_source_for_name`), keeping the literal value.
- **Alert investigation page:** `reported_by` in the summary JSON (distinct
  senders of up to 2000 evidence events, top 10, with names), included in the
  markdown hand-off. The Linked events table gained a Log source column.

Root-cause fix found on the way: the PostgreSQL view `security_event_logs`
exposed `source_ip`/`peer_ip` as `inet::text` ("192.0.2.10/32"). That broke:
- the `peer` IP filter (Sources → View logs found nothing on PostgreSQL);
- analyst labels in Log Search;
- display.

The view now uses `host()`, re-applied by owner setup. The PostgreSQL IP peer
filter compares the indexed native inet columns.
`source_properties.sender_key` also accepts a full host prefix. Start-guard
proof refreshed for dashboard.py. 796 tests passed with PostgreSQL.

## Two-host qualification runner — 2026-12-23 (cloud session, branch claude/test-onxon1)

`tools/two_host_qualification.py` + TWO_HOST_QUALIFICATION.md: guided,
observe-only runner for the B5 Probe handover (fence, reboot, import and
replay exactly once, Central revocation and exactly-once delivery, release)
and the Central restore on a second host (recovery_check verdict, services,
spool drained, archive, RTO from the operator's outage start, RPO). Per-host
evidence files are hash-chained; `summarize` requires distinct machine IDs per
role and emits a release-gate `backup_restore` entry. System access is behind
a `Host` class; tests fake it (tests/test_two_host_qualification.py).
Competing reader/writer and kill-during-import remain manual observations.
Nothing here replaces running it on two real hosts.

## D5 process tree — 2026-12-23 (cloud session, branch claude/test-onxon1)

`process_tree.py` and `/api/process-tree/<log_id>` (entities blueprint):
parent chain and children of a process-creation event on the same host, by
Sysmon GUID or 4688 PID (marked; PID reuse ends a process's ownership), with
bounds. "Process tree" panel on the alert investigation page for process
alerts. Tests: tests/test_process_tree.py (GUID tree, PID reuse and host
isolation, bounds, API roles) and a PostgreSQL test; browser-checked.
782 passed with PostgreSQL.

## Combined recovery check — 2026-12-23 (cloud session, branch claude/test-onxon1)

`tools/recovery_check.py`: read-only check of a restored Central (database,
ingest spool, archive) with a JSON verdict READY / READY_AFTER_REBIND /
BLOCKED: schema version, replay split (new vs already stored by receipt),
receipt conflicts, records older than receipt retention, listener running,
archive segment checksums, per-Probe last committed event (resend point), RPO
and per-check timings. Found while building it: a spool copied next to a new
or renamed database is refused by the listener (journal_identity); the tool's
`--rebind-journal` rebinds it under the listener locks when nothing blocks and
records `journal_rebinds`. Documented in INSTALLATION.md. Tests:
tests/test_recovery_check.py and a PostgreSQL restore-into-new-database test;
777 passed with PostgreSQL. Separate-host execution is still the E2 gate.

## B3 IOC and playbook distribution — 2026-12-23 (cloud session, branch claude/test-onxon1)

Rule packages may now carry `iocs` and `playbooks` validated exactly as the
R49 Probe's `b3_engine.validate_profile` (2026-12-12 working tree):
`probe_rule_packages.validate_iocs/validate_playbooks`. New admin export
`GET …/rule-packages/ioc-entries?ids=` turns Central IOCs into Probe entries
(stable uuid5 per IOC, canonical times; indefinite suppressions skipped).
`probe_findings` accepts `ioc` and `correlation` findings that match the
issued package (`_in_package`), per-kind decision and coverage rules from the
Probe contract, stored as `verified: false`; `detection` findings and the
correlation publication payload stay refused. Package cap stays 32 KB.
Tests in tests/test_probe_deployment_findings.py; 771 passed with
PostgreSQL. Start-guard proof refreshed for probe_findings.py,
probe_rule_packages.py and web_blueprints/probes.py.

## B3 summary-only findings — 2026-12-23 (cloud session, branch claude/test-onxon1)

Owner supplied `R49-2026-12-12-Next-Chat-Complete-Handover-NO-GO.zip`
(SHA-256 `26074466…`), a handover bundle whose source tree
(`adb47e73…`, 763 files) is one day older than the pinned `c3c08b95…` and not
the same file; 13 of 15 shared sensor_probe modules match the repo, 2 differ.
Owner chose to use it as a contract reference. `probe_findings.py` now also
accepts summary-only built-in findings (no evidence references), checked
against the issued package and stored as `verified: false`; ioc, correlation,
detection kinds and correlation publication stay refused because Central
packages carry built-in rules only. The Probe kit builder still requires the
pinned ZIP. Start-guard proof refreshed for probe_findings.py.

## Remaining roadmap extras — 2026-12-23 (cloud session, branch claude/test-onxon1)

Rebuilt after the session moved to a new machine (uncommitted work was lost);
each item committed on its own:
- Noisy-rule threshold is an administrator setting on SOC Metrics
  (`soc_metrics_noisy_v1`, audited).
- AI triage gets compact entity profiles once per run
  (`entity_context.ai_lines`: counts and signals only, redaction-safe).
- Log Search cells show analyst labels and profile links (`/api/logs` →
  `entity_labels`).
- Ticket templates accept `{{handoff_summary}}` (stable parts only;
  `alert_handoff.py`, which now also holds the alert context helper).
Tests: 769 passed with PostgreSQL 16; static scan 0 HIGH. Start-guard proof
refreshed for dashboard.py. Roadmap code items are now done; what remains is
Probe Track B (needs the R49 ZIP) and live qualification on target hosts.

## Branch review fixes — 2026-12-22 (cloud session, branch claude/test-onxon1)

Code review of the whole branch found four issues, all fixed with tests:
- PowerShell reassembly committed on every Windows event (and failed in the
  capacity benchmark); it now does nothing unless the event is a fragment.
- The alert timeline's 500-entry cap could cut status changes and notes on
  busy alerts; event receipts are now summarised (first/last 25) and history is
  never dropped.
- A reindex started within the field-policy cache lifetime after disabling the
  allow-list could clear the "rows incomplete" marker too early; the policy now
  records `saved_at` and the marker clears only for passes started after
  every cache has expired.
- `event_work.verify_privileges` (both checkers) now verifies `entity_labels`:
  everyone reads, only the dashboard writes; a widened grant is reported.

## Analyst entity labels — 2026-12-22 (cloud session, branch claude/test-onxon1)

`entity_labels` table and module: one label per IP/host/account with
importance, owner and note; display-only. Edited on the entity profile page
(analysts/admins; `auth.py` soc set gained `entities.set_label` and
`entities.delete_label`; audited). PostgreSQL boundary: dashboard role writes,
all read (tested). Shown in the profile header, alert queue rows, drawer and
investigation page entities, hand-off summary, and the AI triage prompt (label
and importance only; "; " separator survives strict redaction while the
entity value is redacted — tested). `/context` entities now carry `label`;
callers comparing whole entity dicts were updated. Start-guard proof refreshed
for auth.py, dashboard.py and db.py.

## 13.4 entity profiles — 2026-12-22 (cloud session, branch claude/test-onxon1)

`/entity` and `GET /api/entities/<kind>/<value>` for ip, host and account:
first/last seen, events per day, senders, values seen together, related
alerts, threat intelligence (IP), and plain signals (new, open alerts, threat
intel, spread). On request only, capped at 50,000 events and 20,000 alerts
scanned, 5 s per section on PostgreSQL. New `idx_se_user_lower_time`. Shared
fixture `tests/entity_fixture.py`; SQLite and PostgreSQL profiles identical;
browser-checked. Analyst labels not built (owner decision). Details in
ENTITY_CONTEXT_MODEL.md. All four 13.x items from the drafts are now done
except labels.

## 13.6 SOC metrics — 2026-12-22 (cloud session, branch claude/test-onxon1)

`/soc-metrics` and `GET /api/soc/metrics?window=7d|30d|90d` (analysts/admins,
60 s cache per window). `soc_metrics.compute` holds every definition:
volume per day/severity, open backlog by status and age (current state), time
to acknowledge/resolve (first transition, median and p90), outcomes, per-rule
effectiveness with a noisy mark (≥20 resolved with outcome, ≥80% false
positive or benign), workload per assignee, SAAC re-notifications. Shared
fixture `tests/soc_metrics_fixture.py`; PostgreSQL and SQLite results are
identical. Browser-checked in both themes. Speed at 100k alerts not measured.

## 13.3 alert investigation workspace — 2026-12-22 (cloud session, branch claude/test-onxon1)

`/alerts/<id>` (new blueprint `web_blueprints/alert_workspace.py`, template,
`static/alert_workspace.js`), opened from the alert queue drawer. APIs:
`/api/alerts/<id>/evidence-events` (50 per page, archived IDs marked),
`/timeline` (logs, workflow history, audit_log evidence merges and ticket
delivery, AI triage; new `idx_audit_target`), `/pivots` (existing bounded
investigations, alert window, only the alert's own entities), `/summary`
(Markdown/JSON hand-off, IDs and matched values only). Fixed: a plain note no
longer overwrites `workflow_resolution_note`. Site viewers are denied by
`auth.py` as for all global alert views. Alerts nav item stays highlighted on
the page. Tests: tests/test_alert_workspace.py, PostgreSQL test, browser check
(13 checks, desktop and phone). Details and deviations in INVESTIGATION_WORKSPACE.md.

## Alert outcome — 2026-12-22 (cloud session, branch claude/test-onxon1)

First step of the 13.x drafts. `alerts.workflow_outcome` and
`alert_workflow_events.outcome` (owner DDL in `ensure_alert_workflow_schema`,
no new migration number). `alert_workflow.next_outcome` is the rule: required
on entering resolved (400 otherwise; bulk takes one outcome), kept on close,
correctable while resolved/closed, cleared on reopen with history kept. UI asks
for it in the alert queue drawer and bulk bar and the dashboard's single/group
status menus (`MS.outcomeField`; `MS.form` gained `required`). Fixed: the
drawer's form CSS ignored `hidden` on labels. Tests: tests/test_alert_outcome.py,
PostgreSQL upgrade + API test, updated workflow tests and UI fakes, browser
check. Old resolved alerts keep an empty outcome (counted as unknown).

## 13.x draft specs — 2026-12-22 (cloud session, branch claude/test-onxon1)

Drafted alert-centered specs replacing the case-based stubs (no in-product
cases, per ROADMAP 13.2): INVESTIGATION_WORKSPACE.md (13.3),
ENTITY_CONTEXT_MODEL.md (13.4), SOC_METRICS_DASHBOARD.md (13.6), and a
boundary/handoff note in SOC_CASE_WORKFLOW.md (13.2). 13.5 was rule
management, done under P14. Found while drafting: alerts have no outcome
(true/false positive), so a false-positive rate is impossible today; a plain
note overwrites `workflow_resolution_note`; PostgreSQL has no index on
`security_events.user_name`. Each spec ends with owner questions. Nothing is
implemented yet.

## Field row allow-list — 2026-12-22 (cloud session, branch claude/test-onxon1)

- Measured: `log_fields` ≈ 8.6 KB/event (40 fields) vs 3.4 KB projection and
  1.3 KB raw, about two thirds of storage. Optional allow-list, off by default,
  PostgreSQL only (`field_rows.py`, app_config `field_row_policy_v1`, admin
  API `/api/field-rows`, Settings → Field storage). Writes rows only for
  listed + `CORE_FIELDS` (case-insensitive) in `normalize.write_fields`.
- Readers never assume rows: every `log_fields` reader in dashboard, ai_soc,
  correlations, attack_inventory, workflow and the rule-field picker uses
  `field_rows.relation()`, which returns `log_fields` or the new
  `event_field_values` view (from `security_events.fields`, created with the
  projection DDL, so owner setup and upgrade apply it). `reliable` (the
  intersection of kept sets ever enabled) survives disabling; a full reindex
  with the list off clears it. A damaged policy writes all rows and reads the
  copy. Details in POSTGRES_SEARCH.md.
- Tests: tests/test_field_rows.py, PostgreSQL integration test through the
  dashboard API (before/during/after, prefix/contains/exact/exclusion/sort,
  display, detail, picker, reindex). Browser check of the settings section.
  Not measured at scale: search speed on unlisted fields.

## Split PowerShell script blocks, PRAGMA helper — 2026-12-22 (cloud session, branch claude/test-onxon1)

- D5: PowerShell 4104 blocks split over several events are reassembled in the
  rules stage (`script_assembly.py`, table `script_fragments`, created by
  `event_work.schema_statements` so owner setup and the upgrade refresh apply
  it; no new migration number). Written in each event's own rules transaction,
  so a failed event rolls back its fragment. Last missing part runs managed
  rules once on the joined text; alert links all fragments; rules that matched
  a fragment and windowed rules are not raised again. PostgreSQL: advisory xact
  lock per block; ingest gets INSERT/DELETE, others SELECT only;
  `event_work.verify_privileges` (used by both checkers) verifies it. Bounds
  and expiry in DETECTION_RULE_MANAGEMENT.md. Needs real multi-part samples.
- Static scan 8 HIGH -> 0: SQLite PRAGMA tuning goes through an allow-listed
  integer helper (`db._set_int_pragma`). Start-guard proof refreshed for db.py.
- Not done, needs a decision: replacing `secretbox.py` with AES-GCM/Fernet
  means a required `cryptography` dependency, against the zero-dependency rule
  stated in secretbox.py/requirements.txt.

## IOC match evidence, strict CSP, dark-mode panels — 2026-12-22 (cloud session, branch claude/test-onxon1)

- IOC write amplification: per-hit evidence moved from `app_config` rows
  (`ioc_match_evidence_v1:<log>:<ioc>`) into `ioc_matches.evidence`. Owner
  setup (`db.ensure_ioc_match_evidence_schema`, also run by
  `tools/postgres_upgrade_existing.py`) adds the column, moves legacy rows and
  deletes them, adds a partial unique index `(log_id, ioc_id) WHERE evidence IS
  NOT NULL` and `(ioc_id, id)` for the explorer. One insert per hit (plus one
  update on alert promotion) instead of an extra config upsert; the explorer is
  a keyset scan on `ioc_id`. No new migration number.
- Strict CSP: `script-src 'self' 'nonce-…'` per request, no unsafe-inline/eval.
  All 11 inline scripts carry the nonce; the 20 inline `onclick` handlers became
  `data-action` + `MS.registerActions`. SECURITY_HARDENING.md updated;
  `tests/test_strict_csp.py` guards it. Chromium check: 13 pages load without
  CSP/script errors, converted actions work, an injected `onerror` is blocked.
- Dark mode: 18 hard-coded `background:#fff` in index/threatintel/setup/
  correlate/health/ai now use `var(--panel)` (unchanged in light mode). Closes
  both follow-ups listed under the 2026-10 UI section.
- Start-guard proof refreshed for dashboard.py and db.py — review before merge.

Validation: 703 passed, 1 skipped with PostgreSQL 16 (29 integration); static
scan 8 HIGH (pre-existing). No load benchmark.

Still open, not code-only: Probe Track B remaining B3 kinds/activation need the
owner's R49 source ZIP (not in the repo); B5/B6 and Track A managed delivery
are two-host Linux qualification; 13.3–13.6 have no spec; P11 needs the
target server. (Field-table allow-list: done later the same day, see above.)

## Test suite green — 2026-12-22 (cloud session, branch claude/test-onxon1)

All 35 failing tests resolved; see TESTING.md "Suite aligned with the source
baseline" for the per-test list. Every failure traced to work dropped by the
2026-09-10 baseline reset (5e38b53). Tests of removed features were retired;
tests whose rule still applies were rewritten against the current API; two
real gaps were fixed in code (SQLite field writes batched with executemany;
reindex batches its DELETE/INSERT per batch). Dead `_domain_suffixes` helper
removed. Result: 671 passed without PostgreSQL; 699 passed, 1 skipped (opt-in
live OpenAI) with PostgreSQL 16; static scan 8 HIGH. ROADMAP E4 wording now
names `log_sites`. P12's "clean source gates / full pytest collection" item is
met for this source; live qualification remains.

## Review fixes on schema 45 — 2026-12-21 (cloud session, branch claude/test-onxon1)

From the 2026-12-16 review of 28e706a. No new migration number; owner setup
and `tools/postgres_upgrade_existing.py` re-apply the idempotent DDL.

- Site workspace no longer scans `ingest_receipts` (no usable index, grew
  forever). New `log_sites(log_id, site_id, received_at, committed_at,
  receipt_id, payload_sha256)`, written in the Probe commit transaction,
  indexed `(site_id, log_id, received_at)`. Search is one index range scan per
  site; evidence and alert checks are primary-key lookups. Owner setup fills it
  once from earlier Probe receipts. It is also the permanent Probe proof of
  origin (PROBE.md, SITE_ACCESS.md updated).
- Receipts are kept 30 days (`event_work.RECEIPT_RETENTION_DAYS`) with an
  index on `committed_at`. PostgreSQL: SECURITY DEFINER
  `minisiem_prune_ingest_receipts`, EXECUTE for maintenance only, called by the
  daily partition maintenance job; both privilege checkers verify it. SQLite:
  Dashboard `ReceiptRetention` worker. INGEST.md states the one replay edge
  (Listener down >30 days with a committed, unacknowledged batch).
- Re-applied the 2026-11-14 fixes that were not in main: non-blocking source
  summary trigger (deadlock reproduced before, gone after), device-keyed silent
  sources with maintenance pruning, full-window playbooks with coverage, and
  stepped all-history search.
- Work queue layout unchanged on purpose: measured on PostgreSQL 16 over
  insert/three updates/delete, moving the JSON out of line (no effect below
  ~2 KB rows) or into a separate table (-38% to +21% WAL depending on size)
  gave no consistent gain. Full-page writes and index entries dominate.
- Unknown account roles now fail closed (403, session cleared) instead of
  being read as viewer. Bulk workflow skips say "is closed; cannot move to
  acknowledged" again; single changes say "Alert is new and cannot move to
  closed". Ticket confirmation uses MS.form instead of native prompt().
- Static scan back to 8 HIGH (pre-existing db.py); SQL text is built in
  variables/constants before execute(). Release proof
  `dashboard-start-compat.json` refreshed for changed protected files — review
  before merging, since it approves them for guarded Dashboard start.

Validation: full suite 35 failed / 658 passed vs 40 / 641 on 28e706a; all 35
remaining failures pre-existing, the restore/workflow/prompt/notification
tests fixed. PostgreSQL 16 integration 28 PASS (incl. a pre-existing failure
fixed: missing init_auth). No load benchmark.

## Track B5 host isolation and pending work

The pinned Intelligent kit now includes a separate Linux B5 controller and
a dedicated service example. The opt-in Central plan binds two host reports
to one capsule of never-attempted B1 work. The source is revoked at commit,
and the successor stays held until an operator releases the host fence and
resumes Central admission. The R49 runtime zipapp is byte-identical.
Schema 45 and the ATT&CK, Cloudflare and Detection/Correlation modules were
preserved. See [Probe operation and Linux acceptance](PROBE.md).

## Track B raw evidence, signed handover and full Central database recovery

B4 now has an explicit opt-in, single-event raw lane and a Linux companion
for the pinned R49 zipapp. B2 identity validates the returned bytes. Original
content is served once from process memory and excluded from persistent
page records. B5 can commit Central authority handover once two independent
controllers attest the pre-pinned source and receiver states. It revokes the
source and leaves the receiver held.

B6 now fences every restored Intelligent Probe in a new Central database
before runtime use. Existing PostgreSQL restore and the new detached SQLite
restore both preserve schema 45 and stored receipts, cancel queued or leased
jobs, and invalidate prepared handovers. The PostgreSQL path passed an actual
pg_dump and pg_restore round trip. Keep the external spool, archive, controller
trust and Probe state within the deployment recovery plan.

## Track B B6 Central repair backup

Administrators can produce an encrypted Central-state backup of an already-held
Intelligent Probe and restore missing records within the exact current hold
and generation. The per-installation recovery key stays in app_config outside
the Probe namespace. Restoration preflights every existing record under the
registry lock and commits all missing records together. Divergence, a stale
hold revision and tampering fail closed. The Probe remains held. Existing search
pruning advances the lifecycle revision when it removes retained records.
SQLite and native PostgreSQL passed the same recovery route test. Full instance
recovery and B5 operational handover remain separate. See [Probe setup](PROBE.md).

## Track B standalone runtime delivery — 2026-12-14

The portable builder packages the original R49 Intelligent Probe source
checksum as a separate Linux kit. Its 126 zipapp files retain byte parity and
pass the original R49 installer inventory validator. R49 Probe-side storage,
analytics, activation and offline lifecycle are delivered in the kit as
inactive code. No R49 Central modules are loaded by the mini-SIEM Dashboard.

Administrators can export the non-secret authority document and rule package
pin through the runtime-binding endpoint. The endpoint checks current package
integrity, reports hold and transport state and flags enabled summary-only
rules. Central finding admission still requires committed B2 evidence.
Linux real receiver, B4 raw evidence, B5 full transfer and B6 Central recovery
are open. See [Probe setup](PROBE.md).

## Track A installer and B3 finding receipt — 2026-12-14

Track A now ships the original R49 managed Linux installer, service and
dispatcher. A portable builder creates a deterministic zipapp delivery with
SHA-256 member verification and the original installer/unit pin. Real Linux
install, upgrade, rollback, uninstall and reinstall remain deployment tests.

Central accepts the R49 B3 built-in threshold summary wire with qualified
evidence references. It uses the current generation, exact rule-package pins
and existing B2 metadata, and commits an idempotent finding receipt.
External findings remain separate from Central alert lifecycle and do not
trigger central tickets or mail. Local activation and unqualified or other
finding kinds remain open.

The new finding acceptance passed against SQLite and native PostgreSQL.

## Probe B4 search, B5 Central hold and B6 recovery preflight

Schema 45 supports administrator-authorized single-source metadata search
through the R49 B4 poll/result wire. Leases cap time, scope and pagination.
Page acceptance rejects raw data and commits a digest-bound receipt. The
Central lifecycle hold cancels pending search work and blocks B exchanges.
Successor scope comparison authenticates both pinned Central checkpoints
without granting execution authority. B6 additionally stages monotonic
stateless rule rollback and preflights pinned R49 offline COPY files.

The same B4–B6 route acceptance passed with SQLite and native PostgreSQL.
The combined application regression passed 213 cases, with one POSIX-only
case skipped on the Windows host.
Full raw fetch, two-sided managed handover, physical capture fencing,
Probe-side activation and full restore remain open. See [Probe operation](PROBE.md).

## Probe A Collector source and B2 metadata — 2026-12-14

The source includes the exact R49 A Linux Collector modules with a local
systemd example and operator setup instructions. Original A enrollment and
raw batch exchange passed loopback HTTPS. The complete Linux service and
receiver still need target qualification.

The independently enabled schema 45 B2 adapter accepts canonical R49 v2
metadata from an explicitly Intelligent identity. Each grant fixes the
site, installation, generation, parser and per-source field policy. Batch
admission and duplicate checks are transactional. Replays verify the stored
entries before returning the original metadata receipt. Metadata is isolated
from raw receipts, evidence search and detection. Admin endpoints expose
bounded counts and entries. The original R49 HTTPS exchange passed capability
and metadata receipt checks over real loopback TLS.

The first B3 Central slice can publish and serve immutable, generation-bound
profiles containing enabled built-in rules. Publication is admin/CSRF
protected. Fetch verifies the shared Probe grant and the package chain.

Remaining B work includes local raw/collector runtime integration, B3 finding
sync, B4 raw evidence and real collector qualification, B5/B6 managed authority transfer
and lifecycle. Preserve the existing E4 guard. Its release proof now also
pins the Probe mode and metadata admission implementation. See [Probe setup](PROBE.md).

## E4 Dashboard rollback guard — 2026-12-14

Split systemd deployment now pins the approved site-viewer implementation to
a root-owned start policy outside the release tree. An independent launcher
validates the protected Python files before loading any application module.
The persistent drop-in overrides the legacy direct dashboard command even
when an older installer rewrites the main unit. The combined service stays
blocked. Uninstall retains the policy and drop-ins with the database.

Runtime failure exits with status 78. Incomplete source, older authorization
or an unapproved protected-file change cannot start through the launcher.
Every approved release that changes a protected file needs a refreshed
`dashboard-start-compat.json`. The source artifact builder verifies it.
Schema remains 45. A direct invocation of an old script is outside this
systemd boundary. Production still requires the Linux service rollback drill.
Local acceptance passed 229 cases, with one Linux ownership test skipped on
Windows. Four installer shell files passed Bash syntax checks. A guarded real
Dashboard on loopback preserved the site account's denial on the global log
API against a temporary schema 45 database.

## E1–E4 local acceptance and site access — 2026-12-14

Schema 45 includes a read-only Site workspace with administrator-assigned sites,
live logs, alert and evidence links, scoped CSV and sealed archive occurrences.
The authorization basis is the existing committed Probe event receipt. The
global authentication guard blocks other authenticated pages and APIs for
site viewers. An unassigned or revoked account receives no site data. New SSO
accounts can be site-only from first login. See [Site access](SITE_ACCESS.md).

Local verification exercised two assigned receipt slots, 512 synthetic Probe
events, commit-before-ACK replay and completion of the four normal check stages.
A fresh PostgreSQL restore preserved grants, registry, raw evidence and exact
batch ACKs. Original R49 enrollment and upload network functions passed actual
loopback TLS with a fixture CA. The client rejected an untrusted certificate.
Two older archive tests now verify schema 45 evidence behavior instead of
retired rollup tables or Dashboard source text.
The combined destination suite passed 205 checks, including 22 on native
PostgreSQL, with all listed ATT&CK, Cloudflare and Detection/Correlation cases.

Target hardware, full Linux collector, deployed TLS chain, live inputs and
notifications, physical recovery and E4.1 POSIX release remain target-environment
gates. Enable and verify the persistent Dashboard rollback guard before
using site viewer accounts in deployment. Existing ATT&CK, Cloudflare and
Detection/Correlation code remain in the destination regression.

## Standard Probe v1 on schema 45 — 2026-12-14

The ordinary R49 Probe wire contracts are connected to the mini-SIEM
administrator control API, audited registry, disk journal and Listener
transaction. Enroll and approve, rotate credentials, publish desired
configurations, receive heartbeats with applied revisions, and store trusted
site/Probe identity and sender-reported provenance alongside raw evidence.
The source receipt remains authoritative. The Dashboard returns a success
receipt only after the Listener commits; already journaled work can finish
after disable. See [Probe setup and operation](PROBE.md).

Acceptance passed 147 selected tests, including 21 native PostgreSQL tests.
The split Dashboard/Listener roles submitted and replayed a 256-event batch
with exactly 256 projected events, receipts and pending work rows. An isolated
pg_dump and pg_restore preserved its schema contract, Probe identity, exact
batch receipt and origin-to-raw evidence references. E1 target hardware, E2
across-host recovery, E3 live inputs and E4 POSIX qualification remain open.
Probe v1 admission is explicitly opt-in, and a real R49 device over TLS is a
separate acceptance gate. Managed Probe delivery remains open. The site viewer
scope and local verification are described above.

## Multi-source telemetry, managed windows and alert delivery

Continued schema 45. ATT&CK accepts up to four selected sources with independent
cursors, shared time and plan pins, fair one-page resume, per-source evidence
and aggregate history. Managed threshold and ordered sequence share the normal
rule transaction, preserve exact evidence IDs, and partition group identities
by collector. The existing monitor handles one absence alert per outage and
defers when the rule queue is stale.

Existing alert delivery claims and records intent in the database before network
I/O. Definitive rejection can retry under bounded policy. Uncertain delivery
requires reconciliation. The same worker supports an optional certificate-checked,
metadata-only SMTPS transport. Held correlation deliveries require a current
evidence review and explicit administrator approval. No release or live provider
claims are implied.

The compatible Probe SQLite fix is integrated. The R49 managed runtime uses
migrations 46/47. The standard schema 45 adapter above reuses existing tables.
See `EH_DESIGN_TRANSFER.md` for the remaining E1–E4 acceptance gates.

The final selected regression passed 173 cases, including 20 native PostgreSQL
cases. Synthetic relay and ticket fixtures exercised durable intent and
uncertain-delivery review. E1.1 reconciled 256 receipts and the separate
rules/IOC/forward stages. An actual pg_dump/pg_restore into a new database on
the isolated PostgreSQL host preserved schema 45 and the alert → raw evidence →
receipt chain. Whole-host failover, live provider delivery, and POSIX
installation and rollback are separate gates.

## EH transfer continuation and Probe candidate — 2026-12-13

Schema 45 remains the source baseline. Cloudflare WAF is an existing cloud
connection type. The dashboard plans bounded exclusive UTC windows and
durably queues a batch. The existing listener validates the connection binding
and commits event evidence, typed search fields, per-event receipts, detection
work, audit and the checkpoint together. Buffer acceptance alone never changes
the checkpoint. Overlap dedup is content-based. Partial coverage and saturated
seconds are observable. Cloudflare's sampled API can omit events.

ATT&CK now has explicit single-source hot telemetry analysis, durable paged
resume, history and comparable scope deltas. Gap results depend on observed
same-event fields from mapped rules. ATT&CK references remain display-only.
Managed rule exclusions and separately retryable distinct, combination and
mixed correlation use the current rules, event_work and alerts. Correlation
incidents are held from automatic ticket dispatch. A temporary rules_done=2
marks pending correlation while preserving original first-layer completion.
Upgrade listener and dashboard together and drain queued work before rollback.

The owner supplied `R49-Standard-Delivery-Masked-Lifecycle-Integrated-Complete-Source-NO-GO.zip`.
ZIP SHA-256 `c3c08b957c719e471c85ed569d3a21bc356a17e25b223191b2c4d8fd9017d628`.
CRC and all 776 manifest entries match. Keep it as a separate Probe candidate.
Its manifest still marks integrated scope partial and production NO-GO. It
does not supersede schema 45 or the three EH transfer contracts.

Remaining transfer gates include live Cloudflare tenant and throughput,
advanced MITRE applicability and multisource qualification, general managed
threshold/sequence/absence, complete protected alert/notification lifecycle,
and production Linux qualification. E1–E4 and Probe adoption follow the
transfer's independent acceptance. See `EH_DESIGN_TRANSFER.md`.

164 selected checks passed in the combined local campaign, including 19
native PostgreSQL checks and loopback provider security compatibility.
The PostgreSQL search fixture now obtains a real authenticated test session.
Official ATT&CK 20.1 resolved 706 active techniques, 479 parent links and 706
active detection strategy links. Cloudflare provider responses were fixtures.

## EH-SIEM design transfer — 2026-12-13

The three owner-supplied specifications were verified and audited against the
existing runtime. See `EH_DESIGN_TRANSFER.md` for implementation status,
compatibility constraints and acceptance requirements. Initial schema 45 slices
are pinned ATT&CK reviewed mapping, Cloudflare read-only connection preview,
bounded compound single-event rule conditions and opt-in separate alerts after
review. No Cloudflare ingestion/checkpoint,
telemetry history or second-layer incidents are enabled by these slices.
Complete the transfer before integrating earlier E1–E4 work and retain its
tests and operator behavior across future merges.
52 focused SQLite/Flask checks passed, including original IOC, detection and
SAAC behavior. WAF responses were synthetic. The official Enterprise 20.1 STIX
bundle was separately loaded and matched the appendix SHA-256. Live provider,
native PostgreSQL and release qualification are separate.

## JSON IOC feeds and Dashboard layout — 2026-12-04

- The existing feed worker handles per-feed JSON profiles with bounded GET or
  POST, a field mapping, and single response, strict page, or live page modes.
  Strict paging rejects inconsistent totals. Live paging handles a changing
  result set within configured limits. Page controls are `{{PAGE}}`,
  `{{PAGE_SIZE}}`, `{{START_TS}}` and `{{END_TS}}`. Time placeholders use Unix
  milliseconds and stay fixed during a job. `$` maps an array at the root.
- Admins can preview TLP counts and queue a fetch in Threat Intelligence. The
  worker reuses stored feed credentials and the shared outbound request policy.
  Completed runs publish explicitly CLEAR/WHITE records in one transaction.
  Failed runs leave the indicator list intact. The analyst Explorer CSV exports
  the current match page with evidence IDs and policy metadata. Raw event
  content and credentials are excluded.
- Live logs & alerts fills the main column with 24 px desktop and 16 px mobile
  padding. Browser checks at widths of 1,896 px and 390 px confirmed the gutters
  and no horizontal page overflow on the synthetic Dashboard.
- Schema 45. Focused suite: 44 passed, one deselected. Independent PostgreSQL
  tests: two passed for IOC worker claims and SAAC evidence workflow. Browser
  preview and publish used synthetic responses. A clean extraction verified 444
  source hashes and passed 15 IOC and SAAC tests. The Windows unzip check reports
  `0666` for `configure-db.py` despite `0755` in the ZIP metadata. The release
  gate still needs a POSIX verification run. Live SOCA qualification is pending.

## IOC stages 2–4 and SAAC — 2026-12-04

Owner approved IOC 2–4 and the security-first alert correlation framework.
The checked-out source is `C:\Users\mattlai\Projects\mini_siem`. Schema 45
continues. See the newer checkpoint for JSON feed support and SOCA qualification.

- IOC matcher uses per-type canonical identities, including IPv6 and
  case-sensitive HTTP URL path/query, and records all matched field roles.
  Structured fields take precedence in the evidence list while exact message
  tokens support existing sources. Invalid indicators do not enter the index.
  New match, dedup marker, policy reason and optional alert commit together
  in the durable IOC stage. Historical matches retain their original log ID
  and have unknown match-field/alert association where no metadata exists.
- Admin JSON publication accepts 1–1,000 pre-verified provider records with
  explicitly CLEAR/WHITE TLP. Bounded allowlist enrichment and confidence
  provenance support zero, unknown, invalid and conflicting scores. Opt-in
  fill is limited to matching source, exact original indicator and TLP.
  Existing manual/known scores and local suppression are preserved. The
  API and UI expose policy and per-IOC suppression independently of matching.
- Analyzer/administrator exact Explorer uses bounded recent match pages with
  a cursor to search older pages, and links to real event and alert IDs.
  Added app_config metadata rows per qualified indicator and per new IOC hit.
  Production write amplification and historical legacy URL collapse are open
  limitations. Existing collapsed URL variants are not reconstructed.
- Managed detection rules default to separate alerts. Optional correlation
  requires a named host plus distinct actor, target, session and operation
  fields. Event and wall-clock limits are anchored to the first event. A
  missing identity, full evidence page, or already resolved/closed alert
  starts a new alert. Existing broad process and stream merge expectations were
  replaced by tests for the new fail-safe behavior.
- IOC and managed alert evidence includes a revision. PostgreSQL row locks
  and SQLite writer serialization protect both the producer and review/close
  paths. High-risk evidence arriving after review reopens active work, records
  a workflow notice and triggers the dashboard/opt-in browser notification.
  The external ticket worker retains its existing delivery semantics.

Upgrade uses matching listener/dashboard/assets and the existing role grants.
App config and evidence should be backed up with the database. Open protected
alerts individually to review the currently displayed revision before resolving
or closing. No data or schema rewrite is required.

Selected tests passed on Windows (158 pass, 1 skipped) and isolated native
PostgreSQL 16 (17 pass, plus a focused three-test repeat). The concurrency
case holds the alert row during ACK and confirms that the next evidence commit
reopens the same alert with the new revision. The three updated legacy tests
exercise distinct alerts for operations whose correlation identity is unknown.
Historical archive/search failures outside these modules, production load,
notification delivery and interactive browser QA were outside this run.

The clean-extract check passed CRC, path/duplicate guards, 441 file hashes, ZIP
mode metadata, Bash/Python/JavaScript syntax, required files, placeholder truth
and IOC/SAAC smoke. The full release gate requires extracted POSIX permissions.
Windows unzip reported 0666 for the executable entrypoints instead of 0755,
so no release ZIP was promoted.

## Persistent staged source assignments — 2026-12-03

`POST /api/ingest-settings` previously rewrote the dashboard script directory's
`db-config.json`. Installed services intentionally keep that file root-owned
and read-only to the Dashboard service account. Save now stages settings in
`app_config` on the active SIEM database. The state update and audit entry
commit together through the existing ADMIN and CSRF controls. The Sources page
sends only edited mappings. Settings protects full map edits against stale form
data and preserves assignments on unrelated changes.

Both listener entry points read staged settings at startup. Legacy file
assignments remain the baseline, and saved explicit worker indexes are
preserved. Invalid worker reductions fail validation. Keep the same database
target and worker topology across restart. Existing schema 45 and runtime
grants support the change. Install the matching code and browser assets and
restart Dashboard; restart listener when ready to activate staged values.

Selected validation was 61 local and 1 isolated PostgreSQL 16 checks passed.
The native test staged as the Dashboard role and read as the ingest role.
One legacy memory-worker crash test was deselected. Production service restart
and full browser validation were outside this run.

## Corrective backport retaining schema 45 — 2026-11-29

Owner approved bringing back the selected November 29 fixes while retaining
schema 45. The source remains `C:\Users\mattlai\Projects\mini_siem`. Package
SHA-256 for provenance:
`6464e3b3bb00f4698e29c9137d54d19edca052350418a4d4046042cbf09d99bd`.

- Use `minisiem_session` for browser sessions. A same-origin dashboard API 401
  shows the sign-in link with return context, marks the display stale and stops
  further scheduled API reads. Active users must sign in again after deployment.
- Run background Log Search at most every 15 seconds, using a five-second
  PostgreSQL statement ceiling. Dashboard and listener sample the existing
  exact queue queries at 30-second intervals, three seconds per SQL statement.
  Dashboard savepoints restore the request transaction and timeout even after a
  cancelled or failed sample. Unknown data remains unknown. Source completion
  also checks that stored progress has not advanced past its sampled queue.
- Queue readers use short read-only WAL snapshots. Group ACK accounting follows
  matching durable records only, and bad identity within a batch rolls back
  the whole ACK. Repeated ACK retains newer retry state. Ingest commit and
  submission contracts stay at schema 45.
- Archive snapshot, exclusive segments, catalog conflict rollback, exact field
  identity/content, seal synchronization and after-commit eviction reporting
  ported without Hybrid modules. PostgreSQL MOVE remains available. Application
  MOVE takes an exclusive transaction advisory lock and reindex takes a shared
  lock before reading each batch. A competing reindex makes MOVE retain hot
  evidence for a later retry. SQLite uses its writer reservation. Windows
  synchronizes files and POSIX also synchronizes directories. Historical
  segments are still readable. Their MOVE preflight uses stored content and
  verifies field IDs where the original mapping exists. Missing or mismatched
  evidence is retained hot. Standard Log Search covers hot evidence, so alert
  text directs users to an administrator for moved IDs.

Validation: **84 distinct checks passed, 2 failed, 1 skipped** across selected
local and PostgreSQL runs. This includes 17 PostgreSQL 16 integration checks,
a repeated MOVE case using the restricted maintenance role, two actual
subprocess interruptions before and after commit, and SQLite sealing, collision,
stale COPY and rollback checks. The two unchanged archive tests expect obsolete
rollup tables and an old dashboard query-telemetry/archive-search interface.
The earlier 12 search-contract failures were outside this run. Browser runtime
was checked in Node. A full interactive browser and production NAS benchmark
remain unqualified.

Deploy the matching complete files and restart listener, dashboard and any
archive/reindex processes together so the MOVE lock protocol is shared. Existing
schema 45 needs no migration. The XML evidence and scratch test database are
outside source. No Git actions, production service changes or replacement return
ZIP. The schema 46–50 indexes/counters and experimental batch/scaling paths
remain outside this backport.

## Fourteen collection/operator improvements implemented — 2026-11-24

The owner's subsequent "7+7一起改" authorized all IV-1..IV-7 and OW-1..OW-7
from UX_REVIEW.md. This supersedes the recording-only status below. All source
work is in `C:\Users\mattlai\Projects\mini_siem`; no Git operations were run.

- Collection observations (`collection_status.py`, `web_blueprints/workflow.py`)
  power header, Log sources, Health and Settings. Reception, storage, detection,
  IOC and forwarding checks have independent progress, retry and freshness states.
  Source rows link to receipt-clock evidence and delivery checks. Explicit source
  assignments use observed senders and show current owners/backlogs. Config-file
  write restrictions remain authoritative.
- The journal maintains atomic accepted/stored source counters and worker
  telemetry. Runtime publishes its generation and complete effective settings;
  saved/running comparisons include buffer/path, assignments, detection workers,
  batching and UDP buffer. Unconfirmed generations cannot report settings applied.
  Recent sampled rates/backlog changes are observations, not a CPU-derived EPS
  promise. Stage completion does not prove destination delivery. Same-named cloud
  connections explicitly share observations and cannot independently qualify.
- Alert context supplies bounded evidence, entities and fixed receipt-time windows.
  IP/host/account investigations and their Log Search links retain that window.
  Alert return restores filters, selected alert, loaded rows and scroll position.
  Save and next advances only after a successful disposition save, with explicit
  end-of-queue feedback and draft retention on failure.
- Field/operator/value search supports literal exact, prefix and contains values;
  punctuation is not reinterpreted as an operator. Named personal searches use
  username-scoped app_config entries; shared mutations require admin. All writes
  require CSRF, are audited, and use the existing serialized JSON update path.
  Search shortcuts, fixed dates, pagination and exports share the selected window.
  PostgreSQL receipt-clock queries use ingested_at rather than device event_time.
- Rule simulation blocks unapplied editor changes; applied drafts, tested drafts
  and saved configuration are identified. A sticky bar summarizes changed objects.
  Settings guards track each panel, clear only successfully saved fields, retain
  failed edits and show field errors. No credential drafts enter browser storage.
  Cloud onboarding observes accepted/stored/check completion without consuming
  cursors or issuing an extra provider poll. It stops after two minutes with a
  retry action when no new event is confirmed. Health Auto governs all scheduled
  refreshes and stale observations retain their prior useful data.

Deployment: replace matching complete source/static/templates, restart listener
and dashboard, then reload browser assets. Existing migration 45/grants remain
required; no new main-database migration. Local journal observation tables/column
are initialized by normal journal startup. Preserve its full directory. No new
delivery ZIP; the historical connector return ZIP has not changed.

Validation at this checkpoint:

- 23 selected modules: **318 PASS / 12 FAIL / 1 SKIP**, one legacy ProcessIngest
  crash/restart case deselected. The operator backend (11), UI runtime (5) and
  PostgreSQL integration (15) checks passed. Durable recovery, setup/roles,
  security, alert and detection suites passed in this selected run.
- Five failures in unchanged test_log_search_logic.py require repeated `fc`
  chips and comma-separated source/host OR parameters that the current one-
  condition-per-field UI does not use. Seven in unchanged test_text_search_backend.py
  expect retired DB helpers or older FTS/trigram SQL. db.py still matches the
  pre-workflow inventory. These tests were not removed or rewritten to conceal
  failures. No exact full-suite before/after comparison was run for this slice;
  do not assert the historical suite is green or that all regressions are excluded.
- Parsed 186 maintained Python files; Node checked 8 static scripts and 16 rendered
  inline scripts across affected admin/viewer and SQLite/PostgreSQL template
  variants. Required-file and placeholder gates passed. Inventory now covers
  433 source/docs files. High-confidence credential-pattern review found only
  the pre-existing synthetic PEM fixture in test_operational_diagnostics.py.
- Disposable authenticated browser preview confirmed source/evidence navigation,
  literal filters, host/account incident investigation, return context, actual
  Save and next, and unapplied-editor/test behavior. A native-confirm dialog
  stalled further Settings interaction; no full browser Settings-save round trip
  is claimed. Node interaction tests cover selective dirty-state clearing and
  failed-save retention, and Health Auto/hidden-tab behavior.
- Isolated PostgreSQL and preview services stopped. No production state, live
  provider credential/cursor or Git state changed. No sustained-load benchmark,
  power-cut, Linux systemd or live Sophos qualification in this slice.

Next recommended work: reconcile the 12 historical search-test contracts against
the intended supported interface, then complete browser Settings-save/restart
confirmation and Linux permissions/outage/burst qualification on the deployment
host. Source observations are local-host scoped, max 500 source groups and
50 failed work rows per observation; partial results must not imply healthy.
Named investigations cap evidence at 200 events; archived alert context may
require opening the original IDs in archive-aware Log Search.

## Recorded UI/workflow follow-ups — 2026-11-24

Owner requested recording the UI findings and discussing smoother daily use.
`UX_REVIEW.md` now records ingest visibility IV-1..IV-7 and daily workflow
candidates OW-1..OW-7. These are review candidates, not implemented features;
recording does not authorize code changes. Prioritize accurate stage status,
retry details and complete running/saved-settings comparison, then alert-to-
investigation context, Save and next, and consistent rule edit/test/save input.
Preserve existing bulk triage, URL filters, smart refresh and draft connection
testing. This slice changes documentation and its source inventory only. No Git,
functional tests, browser session or production changes. Underlying status,
context and time-window behavior must accompany any future UI implementation.

## Durable receive and independent processing — 2026-11-24

User authorized implementing the four EH-SIEM concepts in mini-SIEM. Active
source remains `C:\Users\mattlai\Projects\mini_siem`. No Git operations.

- `ingest_journal.py` implements the local FULL-synchronous SQLite WAL receive
  journal. It is a transient transport buffer. Source evidence remains in the
  configured SIEM backend. `durable_ingest.py` supervises source-owned storage
  and independent event workers with kernel-held generation locks and restart
  recovery. Main listener and combined startup use it. HTTP/pollers publish to
  the shared journal and HTTP returns 202 with accepted/queued counts.
- `event_work.py` commits log rows, fields, typed projection, immutable ingest
  receipts and work together. It independently retries rules, IOC and forwarding.
  Rule/IOC database side effects and stage completion share a transaction.
  Rule buckets preserve cross-source actor counting, with PostgreSQL session
  locks preventing competing rule-counter owners across local pools/hosts.
  Live windows remain memory-only. Forwarding has at-least-once retry semantics.
- Owner migration 45 creates receipt/work tables and listener-only mutation
  grants. Installer prepares the shared spool at `/var/lib/mini-siem/ingest-spool`.
  Archive MOVE retains events awaiting processing. Settings supports source
  assignments, buffer bytes and detection workers. Health separates reception,
  storage backlog and checks awaiting completion.
- Read `INGEST.md` for startup, upgrades, backup consistency and limitations.
  The historical connector return ZIP remains a historical artifact.

Validation completed locally on 2026-11-24 (Taiwan UTC+8): 226 distinct focused
checks passed. Coverage includes 19 durable-ingest checks, detection management,
triage/UX, setup and roles, security/UI runtime, capacity/installer contracts,
PostgreSQL 16 migration/grants, receipts and cross-pool rule-owner takeover.
Both actual startup scripts accepted loopback UDP/TCP, saved receipt/evidence
and finished queued stages with live health reporting. The isolated PostgreSQL
test cluster was stopped after validation. No production services were changed.

- One symlink test was skipped because this Windows account cannot create it.
  The old `ProcessIngest` crash/restart test was excluded: it targets the legacy
  memory queue whose multiprocessing lock can be stranded when killed. Normal
  startup uses `DurableIngest`; its killed-worker recovery test passed. This is
  a focused run, not a claim that the historical full suite is all green.
- Parsed 182 maintained Python files, checked shared and rendered Settings/Health
  JavaScript for admin/viewer, validated installer shell syntax and passed the
  placeholder truth gate. The inventory contains 425 maintained source/docs
  files. Secret-pattern review found only the existing synthetic PEM fixture
  in `tests/test_operational_diagnostics.py`. Runtime journal files are rejected
  by the source-package builder. No new ZIP was produced.
- Receive time drives threshold windows and telemetry freshness during backlog
  replay. The combined startup now reports health, preserves transport-specific
  refusal behavior and refuses an overlapping receive generation as well.
- Next recommended work: Linux service/permissions and controlled database-outage
  recovery qualification, then burst/sustained-load measurement on the intended
  PostgreSQL host. Power-loss guarantees depend on storage honoring fsync; no
  power-cut or production-scale test has been performed. Forwarding can repeat
  deliveries. Keep live-window restart semantics and verified Sophos auth intact.

## PostgreSQL search and evidence storage — 2026-11-13

- Owner migration 44 removes verified duplicate message/raw columns from
  `security_events`. The `logs` table retains original evidence, stable IDs,
  and time-based archive support. The partitioned event table stores a
  `tsvector` with a GIN index. The compatibility view reads raw text by ID.
  Migration checks every old projection against its raw log and stops on
  missing or different evidence. Take a backup and use the owner upgrade
  with services stopped, followed by the standard grant refresh.
- Nine event indexes retired. CIDR searches use the existing native INET
  B-tree range. New log IDs carry the event partition key. Historical IDs
  without that key retain the previous lookup path.
- Exact OR and exclusions use normalized JSONB containment. Legacy rows use
  a field-index fallback. Top values actions use literal exact filters and
  preserve special characters across links and exports. Command and script
  fields now index up to 16,384 characters. Re-index retained logs to recover
  text previously truncated in their field index.
- Future device timestamps and timestamps more than 30 days behind receipt
  use receipt time for partition routing on new events. Original and parsed
  device times are retained. Existing event partition placement stays intact.
- Same 50,000-event PostgreSQL 16 fixture returned identical ordered IDs
  across the 11 benchmark queries. With history loaded, OR/exclusion p50
  was 14.4 → 8.3 ms and measured table/index footprint was 192.5 → 155.7 MiB.
  Production performance at 1 million events per day remains unmeasured.
- Validation: 99 focused checks passed, including migration rollback on
  conflicting evidence, PostgreSQL archive MOVE, literal and long field
  searches, privilege checks and SQLite workflows.

## PostgreSQL dashboard and ingest costs — 2026-11-13

- Home and System Health use PostgreSQL's estimated log total. The UI shows
  when the estimate is pending, and first-use guidance checks for a real row.
  The silent-source list reads `log_source_last_seen`. An insert trigger groups
  writes by source and advances the receipt timestamp at minute granularity in
  the same transaction as the raw logs, including bulk inserts. SQLite keeps
  its existing exact totals and silent-source query.
- Ingest and re-index retain the event's typed IP and user fields. They no
  longer upsert `assets` or `identities`. Existing rows and references are
  preserved, and split runtime roles no longer have entity write grants.
- PostgreSQL interactive dashboard connections have a 30-second per-statement
  limit by default. AI Chat selects log and alert evidence from the latest 24
  hours on both backends. Log Search still offers explicit older ranges.
- Owner migration 43 adds the trigger and initializes the source summary from
  the previous 14 days. Refresh split-role grants before restarting existing
  installations. See POSTGRES_SEARCH.md for the timeout setting and limits.
- Focused validation: 94 passed, including isolated PostgreSQL 16 migration,
  rollback, split-role writes and timeout recovery. No load benchmark or
  production validation. The historical return ZIP was kept as delivered.

The follow-up search and evidence-storage slice is recorded above.

## Contains guard, DEFAULT-partition alert, Top values — 2026-11-09 (cloud session)

The three small items agreed after the 1M events/day estimate:

- Contains guard (dashboard.py `_contains_recent_page`): PostgreSQL
  newest-first pages with `*text*` field filters check the newest 50,000
  events of the window first (strpos probes, no trigram join) and stop at the
  page size. Exact by construction: returned only when a full page is found
  or the window is smaller than the guard; otherwise the indexed query runs.
  Skipped for OR mode, explicit sorts, and pages beyond the guard.
- DEFAULT-partition alert (workers.py `StorageHealthWatcher`,
  `check_default_partitions`): PostgreSQL only, lease `storage-health`,
  every 10 min; one warning alert per episode (state in app_config key
  `storage_default_partition_alert`, cleared when the partitions are empty).
- Top values (templates/index.html): toolbar button and a per-field link in
  expanded events open `/api/logs/facets?field=` with the current time range;
  click filters, "not" excludes. SQLite now answers `?field=` too.
- Fixed in passing: a second chip for the same field was shown but ignored
  (one condition per field on the server); it now replaces the first, with a
  notice.

Validation: new tests (contains guard 5, storage alert + SQLite facets 4);
full suite same 38 pre-existing failures, nothing new; static scan 8 HIGH
(unchanged); tiny PostgreSQL 16 check (30 events): guarded, fallback and
unguarded paths return identical pages; DEFAULT alert raised once, cleared
when rows moved back; browser check of the panel (counts, filter, exclude,
expanded-row link, no JS errors). No scale benchmarks run (owner's request).

Still open from this session: OR+exclusion cost and all-history prefix/contains
guards. The November 13 slice removed asset/identity upserts.

## Production search measurement tool — 2026-11-08 (cloud session)

Added tools/postgres_search_measure.py (step 0 of POSTGRES_SEARCH.md):
read-only at the server via PGOPTIONS (verified: INSERT is refused),
statement/lock limits, searches through the dashboard's own query code with
values sampled from the last 24 h, pasted Log Search page URLs converted to
API filters. Tested on PostgreSQL 16 against a new-layout benchmark database
and an upgraded legacy-layout database. Waiting for the owner to run it on
production. Also fixed: a CIDR with host bits (10.1.2.3/24) made PostgreSQL
log search fail with HTTP 500 (cidr rejects host bits); it now searches the
network. Synthetic findings to confirm on production: starts-with across all
history scans every partition (4.1 s first run); OR with exclusion read 21k
blocks for 0 rows.

## PostgreSQL search slice measured — 2026-11-06 (cloud session)

Benchmarked fb51c96 with tools/postgres_search_benchmark.py on a local
PostgreSQL 16 (3,000 rows in the searched day + 60,000 over 120 days, 8
repeats), against the previous release (fd92537) with the same harness.

With history added, the previous release degraded on field searches (exact
19 ms/10,016 blocks, prefix 22 ms/13,342, OR/exclude 39 ms/21,167, CIDR
72 ms/11,363). The new layout stays flat as history grows: exact 8 ms/824,
three exact 4 ms/99, prefix 7 ms/445, OR/exclude 9 ms/1,840, CIDR 3.5 ms/58.
Serial batch ingest roughly doubled (≈310 → ≈510–600 rows/s here).
Day partitions gave no gain over month for 24 h searches at this scale and
were slower before history existed (pruning skipped on fresh partitions).

Fixed here:
- Upgrading an existing PostgreSQL database failed in owner initialization
  ("cannot change name of view column asset_hostname to search_fields"):
  security_event_context selects e.*, so it is now dropped and recreated.
  Verified: a database created by fd92537 upgrades, passes the runtime check
  and returns its old rows for all search types (fallback paths).
- Host/source/destination text filters correlated the alias lookup on each
  event's time, forcing one log_fields probe per event in the window
  (10,113 blocks vs 591 before). Now constant window bounds: 659 blocks.
- Static scan back to 8 (five fixed-fragment concatenations moved out of
  execute()); stale "41 migrations" test updated to 42.

Still open: existing installs keep an unsplit log_fields (no data migration),
so they do not get the time-split field table; "contains" with a common
substring reads every match in the window (9,959 vs 1,176 blocks before);
the DEFAULT-partition warning is a System Health notice, not an alert;
/api/logs/facets?field= has no UI; day layout not recommended for
indefinite retention (partition count).

## PostgreSQL search and storage implementation — 2026-11-06

Owner asked to implement first without testing. No test suite, PostgreSQL server,
database initialization or benchmark was run for this slice. Static syntax and
source checks only. Use the explicit Projects mini_siem root, no Git operations.

- Fresh PG field storage is time-partitioned alongside typed events; month default,
  optional fresh-install week/day, shared UTC boundaries. Legacy tables are not
  repartitioned. The maintenance function extends both trees, with no retention
  changes. System Health exposes dated DEFAULT-partition overflow.
- PG field writes are batched with event time in the raw/projection transaction;
  new projections contain normalized JSONB field arrays and omit the unnecessary
  backfill existence probe. Raw JSON, evidence and IDs stay intact.
- Typed INET/CIDR and port filters, combined exact JSONB containment, bounded
  EAV fallback/OR/negative/prefix/contains paths, field top values and limited
  DNS/URL trigrams. Search defaults to recent 24h and pins the window across
  pagination; explicit history, IDs, legacy direct API scope and SQLite remain.
- Owner migration marker 42 and updated split-role grants are required before
  PostgreSQL runtime. `pg_trgm` must be available. No production operation done.
- `POSTGRES_SEARCH.md` documents setup and limits. The optional benchmark creates
  a uniquely named database only on a marked local test server; it was not run.
  No claim of faster search or of a winning partition grain until measured.

## Workload sharing and capacity scan — 2026-11-05 (cloud session)

Requested: wire the queued ingest pipeline, add job claiming for background
workers, allow multiple ingest processes, and detect how many processes a
machine can run. See OPERATION.md "Sizing log processing and sharing
background work".

- Queued ingest (listener.py): `IngestPipeline` now has one bounded queue per
  worker thread, routed by sender (per-sender order kept); UDP drops and
  counts when full, TCP waits up to 2 s. The listener's receive threads only
  stamp arrival time and queue. SIGTERM drains up to 10 s.
- Multi-process ingest (ingest_workers.py `ProcessIngest`): spawn-started
  children each with their own Storage/RuleEngine/IOC/fields/forwarders; the
  receiver parses and routes by `rules.extract_ip(message) or source_ip`, the
  same key ThresholdRule counts by, so repeated-activity alerts are identical
  to one process (tested: 12 hits from 4 senders about one attacker = 2
  alerts). Dead children restart on a fresh queue (a killed reader can leave
  the old queue's lock held); shutdown kills children that do not exit.
- Job leases (leases.py, new `worker_leases` table): ticket, AI triage, feed
  refresh, report scheduler (one lease each) and every cloud connection
  (`poller:<id>`, shared across processes). Missing table = previous
  single-process behaviour with a warning.
- Capacity scan (capacity.py, tools/capacity_advisor.py, System Health card,
  Settings form, `GET /api/capacity`, `POST /api/capacity/benchmark`,
  `POST /api/ingest-settings`, all admin-only and audited): CPU affinity and
  cgroup v1/v2 quota, memory and container limit, load, database location,
  kernel UDP buffer ceiling and RcvbufErrors, enabled indicator count;
  optional measured process memory and CPU-only benchmark. SQLite -> one
  process. `"processes": "auto"` sizes at listener start.
- Found and fixed while testing: (1) a fresh database (SQLite or PostgreSQL)
  was baselined as fully migrated although its base `forwarders` table lacked
  `origin_mode`/`tcp_framing`, so the listener crashed at start on any new
  database; base schema fixed and `initialize()` now re-adds any recorded
  ADD COLUMN that is missing. (2) The listener never enlarged its UDP socket
  buffer; a 300-message burst lost 44 datagrams in the kernel. It now
  requests 4 MB (`udp_buffer_kb`), and 300/300 arrive in both modes.

Validation: tests/test_workers_and_capacity.py 25 PASS; full suite 523 PASS /
same 38 pre-existing failures; static scan 8 HIGH; real listener processes in
both modes (UDP burst, SIGTERM) store 300/300 with correct alerts; browser
checks of the Health card and Settings form for admin/analyst/viewer PASS
with no JS errors or permission denials. Not done: PostgreSQL multi-process
load test, multi-host lease failover on real hosts, siem.py all-in-one stays
unqueued.

## Review of the 2026-11-01 upload (ddbf4a0) — cloud session, 2026-11-01

Checked the recovery/connector upload against the October 21 work: every
October 21 feature (guided setup, role-aware Settings, pickers, recovery helpers,
bulk triage, near-miss replay, background polls) is still present. The new
database-verified sessions, default-deny write guard (analyst list matches real
endpoint names), outbound transport and connector bearer boundary were reviewed;
no regressions found in them. Fixed:

- `pytest` from the repository root collected `return/mini-siem/source/tests`,
  whose module names collide with `tests/`: 52 collection errors. Added
  `pytest.ini` (norecursedirs includes `return`).
- That exposed `integrations/sophos_poller_bundle/test_bundle.py` importing the
  application's `api_poller` instead of its own snapshot copy (passed before by
  coincidence). It now imports the snapshot copy when collected as a package and
  still works standalone inside the bundle directory.
- Draft connection test (`POST /api/pollers/test`) answered a failed provider step
  with HTTP 502, which `MS.getJSON` shows as a generic server error, hiding the
  failed step. It now returns 200 with ok=false like the saved test, and uses the
  same one-hour window (was the 24-hour first-run lookback).
- The new 15-second cloud-connection refresh did not use `MS.background`, so an
  open Settings page kept idle sessions alive; it now runs in the background and
  only while that section is open.
- `/api/logs` paging built its MAX(id) query by concatenation (safe, fixed
  names) and raised the static scan to 9 HIGH; now two fixed statements (8).

Validation: full suite 498 PASS / same 38 pre-existing failures; static scan 8
HIGH; truth gate PASS; browser pass as admin/analyst/viewer over all 11 pages:
no JS errors, no failed requests, no permission_denied entries; failed draft test
shows the failed step. Not changed: outbound concurrency cap (4, fail-fast),
connector token management (CLI only), historical `return/` package.

## Latest: connector and exact historical return recovered — 2026-10-28

Active source is only `C:/Users/mattlai/Projects/mini_siem`; always set that absolute
workdir. No Git operations are authorized, regardless of AGENTS.md. Read
`RECOVERY_2026-10-28.md`, `SECURITY_HARDENING.md` and `return/README.md` first.

The owner supplied the previously missing return ZIP from
`C:/Users/mattlai/Projects/dashboard/return/dashboard/mini-siem-return-package.zip`.
Its SHA-256 is exactly the recorded b54d5041...ae25c34, bytes 1063223, 504 entries;
all 503 listed hashes match. The missing connector, token CLI, schemas, tests and
seven return tools are now recovered as actual source; bytecode reconstruction is
no longer needed. The October 27 "missing connector/archive" item is resolved.

Selective merge restored blueprint hooks, five owner-created tables/runtime
requirements, narrow bearer-only browser/CSRF exemptions, PostgreSQL least-privilege
export-state grants and protected-table ownership checks, jsonschema dev dependency
and mirrored-source truth checks. Browser sessions/roles/SSO, outbound policy,
escaping, workflow recovery, guided setup, pickers and bulk triage remain current;
no whole-file rollback of auth/dashboard/UI/poller code. Sophos, X-Forwarded-For
trust and memory-only live windows are unchanged.

Historical ZIP and exact extracted payload restored under `return/`, unchanged.
Their source/identity/logs describe October 22, NOT the current application. Do not
deploy that old source mirror, reuse its identity as current, or run preparation
over it as if it were a safe no-op. A new consolidated delivery needs fresh identity,
fixtures, acceptance evidence and ZIP. No new package was generated in this recovery.

Current Windows baseline 446 PASS / 47 FAIL / 3 SKIP; merged 479 PASS / identical
47 failures / 3 SKIP; focused 123 PASS / 0 FAIL / 0 SKIP. Syntax: 165 maintained
Python files, five static and seven inline JS, 11 rendered pages PASS; secret
patterns/truth gate PASS. Fresh historical offline replay passes 21 pages / 26 records /
6 negatives; catalog 14 PASS, 11 transport NOT_RUN, no FAIL/BLOCKED; positive old
revision sequence PASS. Real PostgreSQL/TLS/IdP/Sophos/NXLog/systemd/load/crash and
production registration remain NOT_RUN. Full R3/G1 remains PARTIAL; keep the
historical open-gaps explicit. No source changed in Dashboard and no Git executed.

Before deployment: preserve configs, database backup, owner initialization of five
connector tables and updated PostgreSQL split-role grants, then matching full-source
deployment/restart. The recovery did not touch production DBs or issue real tokens.
Backups/reports: `C:/Users/mattlai/Documents/ChatGPT/dev project/work/mini-siem-connector-recovery-20261028`.
Next: operational-gap qualification or an explicitly requested newly versioned
consolidated delivery. Historical entries below are superseded where inconsistent.

## Latest: overwrite recovery merge — 2026-10-27

Work only in `C:/Users/mattlai/Projects/mini_siem`, with explicit absolute workdir.
The owner prohibits ALL Git operations and handles synchronization manually;
this overrides the permissive Git section in AGENTS.md. Do not use the Documents
launch cwd, Desktop copies, a transfer package or a return mirror as active source.
Use scoped approval for Projects writes rather than silently relocating work.

Read `RECOVERY_2026-10-27.md` and `SECURITY_HARDENING.md` first. The October 25–26
security/workflow changes had been overwritten; no exact full source backup was
available. This is a reconstructed, tested merge, not a byte-identical restoration.
The pre-recovery source backup and test evidence are outside source at
`C:/Users/mattlai/Documents/ChatGPT/dev project/work/mini-siem-recovery-20261027`.

Recovered: database-verified sessions and roles, SSO viewer defaults/collision
rejection, default-deny mutation permissions, shared DNS-pinned bounded outbound
transport, contextual HTML escaping and provider-error-body withholding; AI-off
draft tests/write recovery, unsaved cloud tests, honest connection status, draft
guards, older log/alert history and retained-data refresh recovery.
Preserved October 21 guided setup, saved test phase/sample results, pickers,
role-aware responsive Settings, shared helpers, bulk triage and near-miss replay.
Analysts retain configured-feed fetch and display-column changes; other provider/
extraction settings stay admin-only. User-required X-Forwarded-For trust,
memory-only live rule state and Sophos OAuth/Whoami/cursor protocol are unchanged.

Deploy complete matching source/static/templates with `outbound.py`; restart both
processes. Existing cookies require login again; internal outbound services may
need exact origin allowlisting. No schema migration or production credential
replacement. The portable Sophos snapshot/ZIP has NOT been transport-hardened.

Validation on the actual Projects root: baseline 363 PASS / 47 FAIL / 3 SKIP;
recovered 446 PASS / identical 47 failing identities / 3 SKIP. Focused 247 PASS,
four known Windows permission cases deselected only from that focused run (all
remain in the full result). Six Node UI runtime tests PASS; no full browser/live
provider/PostgreSQL/NXLog/IdP/systemd qualification claimed. Windows excludes the
Linux-only systemd collection file (`pwd`). No Git or production database writes.

Important outstanding recovery: `dashboard_connector.py`, reader-token tool,
connector schemas/tests and the complete Dashboard return package are missing.
Only compiled cache remnants survive; do not execute/deploy them as recovered
source. The old return archive is absent, so its historical hash cannot be
verified. Owner reports no backup. Next task is contract/evidence-based connector
reconstruction and fresh replay/catalog/transport/identity qualification; do not
claim the entire October 26 package is restored or reuse the old archive identity.
Historical sections below describe earlier states and are superseded where they
conflict with this entry (including the old provider-error-text and test claims).

## Operator language pass - 2026-10-18

Work directly in C:/Users/mattlai/Projects/mini_siem, using scoped approval when
this chat's Documents-based sandbox lacks write access. Do not silently move source
development. No Git operations were authorized or run for this pass.

See UX_REVIEW.md for the whole-tree wording audit, implementation and remaining UX
priorities. Reviewed all 13 templates and updated 12 plus shared UI scripts without changing
routes, database schema, provider options or raw evidence. Known identifiers/status
codes get display-only labels; unknown custom labels are preserved. Named weekday
and source checkboxes round-trip the same values. Exceptions select supported rules
and named windows. Sample tests show a readable summary plus optional original JSON.
Unsaved reloads are confirmed; generated references are hidden. AI connection setup
now works before enabling AI; analysis/chat stay disabled while AI is off.

The October 17 hardening and earlier October 18 usability work are retained. This
pass did not change pollers, normalization, rule evaluation, RBAC or ingest behavior.
Direct Projects baseline on this Windows host: 306 PASS / 47 FAIL / 3 SKIP; final:
323 PASS / identical 47 FAIL / 3 SKIP, 17 new product-language tests PASS. Three
static wording assertions updated without relaxing their security assertions.
Python 145 / static JS 5 / inline JS 7 syntax, 11 rendered routes and truth gate
PASS. Browser checks used only synthetic localhost state; no captured JS errors.
This does not reproduce the historical Linux/other-environment 38-failure result,
qualify PostgreSQL/NXLog/systemd, or resolve existing non-UX test debt.

Next UX priorities: guided provider connection/test workflow, role-aware advanced
settings, visual field/time-zone choices, compact mobile Settings navigation and
consistent request recovery. Technical values required to connect products and
support diagnostics must remain exact. Local manifest refreshed for current safe
source; original October 15 ZIP untouched, no new release/package claimed.

Continue from this context.

## Critical Architecture Rules

Do NOT mix these:

1. mini-SIEM application
2. mini-SIEM Migration Tool
3. local Debug/Diagnostic Tool

The application must remain clean.

---

## Current State

Application baseline:
`mini_siem_postgresql_upgrade_baseline_hardened.zip`

Recent ingest update:
`mini_siem_cef_parser_source_update.zip`

Completed:
- PostgreSQL schema_migrations upgrade path
- existing DB baseline protection
- fresh install migration behavior
- raw event fallback
- CEF parser addition

---

## Important Previous Mistake To Avoid

Do not convert migration scripts into application features.

`/tools` migration scripts are candidates for a separate migration tool.

---

## Next Recommended Work

1. Verify CEF parser end-to-end:
   listener -> parser -> database -> API -> UI

2. Assess local diagnostic capability:
   - runtime status
   - application logs
   - sanitized config export
   - health bundle

3. Start separate mini-SIEM Migration Tool project only after application baseline is stable.

---

## Delivery Rules

- Source baseline only for implementation deliveries.
- Documentation sync must reflect actual code changes.
- Do not claim completion without source evidence and tests.


## Phase 12.2 — Installation / Upgrade Workflow

Status: IMPLEMENTED_TESTING_DEFERRED

Added:
- fresh installation workflow
- upgrade procedure
- migration ownership
- backup requirement
- rollback policy
- service restart ordering

## Current State

Phase 12.3 Backup / Restore Readiness completed as IMPLEMENTED_TESTING_DEFERRED.


## Phase 12.4 Performance & Capacity Qualification
Status: IMPLEMENTED_TESTING_DEFERRED

## Placeholder truth baseline — 2026-09-18

The repository has undergone full placeholder truth alignment. Treat `PLACEHOLDER_TRUTH_ALIGNMENT.md` and `PLACEHOLDER_TRUTH_INVENTORY.json` as canonical alongside ROADMAP/DEVELOPMENT/TESTING. Six runtime/qualification placeholder modules, six no-op tests, and 28 migration/release scaffolds were removed from executable source and remain `PLANNED`. Do not recreate them as `.py` until real observed-state implementation and non-trivial tests exist. Run `python tools/check_placeholder_truth.py` as a source gate.

## DB index design + case-normalization fixes — 2026-10-01

Re-applied directly on `main` after an earlier full-tree upload (`d459c41 "patched"`)
reverted the merged PR #3. Both backends fixed; both designs kept.

- `dashboard.py` `_field_value_predicate`: case-fold the needle
  (`needle = str(needle).casefold()`) before comparing against the stored
  case-folded `value_norm`. Fixes a PostgreSQL alias-field search bug where a
  mixed-case host (e.g. `DC01`) returned zero rows.
- `db.py`: configurable SQLite PRAGMA tuning in `_connect_sqlite`; a
  `COLLATE NOCASE` `value_norm` index so NOCASE comparisons are index-usable;
  `_ensure_performance_indexes(conn)` (poller partial indexes, composite
  host/time CI index) called from `initialize()`; removed the never-used
  `idx_logs_severity` / `idx_lf_field_value` CREATEs.
- `event_storage_v2.py`: dropped the two dead PostgreSQL indexes
  (`idx_se_fields_gin` — no GIN query ever filters `fields`; and
  `idx_se_event_time_brin` — duplicates the `(event_time, id)` PK).
- `tests/test_event_storage_v2.py`: schema-contract test asserts the two dead
  indexes are absent.
- `tests/test_postgres_integration.py` + `.github/workflows/test.yml`
  `pytest-postgres` job: live-PostgreSQL CI (postgres:16 service) covering
  idempotent `initialize()`, the index design, and the case-fix regression.

Validation: `compileall` clean; SQLite suite 243 passed / 38 pre-existing
unrelated failures (no regressions; the restore fixed the 2 contract tests);
truth gate PASS; all 3 live-PostgreSQL integration tests pass against real PG 16.

## Web UI redesign — 2026-10-07

Reworked all 10 Flask templates onto one shell and fixed two UI bugs.

- New `templates/base.html` + `static/app.css` + `static/app.js`: left-sidebar
  nav (mobile drawer) + slim top bar, replacing the per-page horizontal nav.
  Active item derived from `request.path` (no `dashboard.py` change).
- Single palette/component system (was 10 duplicated `:root` blocks); light/dark
  theme (prefers-color-scheme + persisted manual toggle); responsive breakpoint;
  KPI grid uses `auto-fit`. a11y: skip link, `aria-current`, `aria-live` on the
  live tables, `aria-label` on placeholder-only search inputs.
- Bug fixes in `index.html`: removed the orphaned "Refresh timeline" button
  (its only handler lived in the ignored inline body of `<script src=csrf.js>`
  and called a non-existent `loadTimeline()`); logs loading row colspan 7 → 8.
- `login.html`/`change_password.html` share the palette/dark mode but stay
  standalone (no sidebar); header/inputs made theme-safe.
- No external/CDN deps; element IDs and page scripts unchanged (behavior
  preserved). pytest unchanged at 243 passed / 38 pre-existing failures.

Follow-ups (strict `script-src` CSP; hard-coded light panel backgrounds) were
done on 2026-12-22 — see the entry at the top.

## Managed detection + process execution monitoring — 2026-10-15

Status: IMPLEMENTED_TESTING_DEFERRED. This section supersedes the older statement
that rule-management UI is only a revisit item. See P14 in ROADMAP.md and
DETECTION_RULE_MANAGEMENT.md for the complete operating/deployment contract.

Implemented:
- Reused existing parser, source profiles, FieldIndexer, log_fields and Event
  Storage v2. Added provider/channel/ID-qualified 4688, Sysmon 1 and 4104 semantic
  mapping, process/parent/identity/time/script fields and raw-JSON reindex support.
- `/detection-rules`, `/execution-windows`, `/security-alerts`: built-in toggle/
  threshold tuning, data-only AND condition editor, no-side-effect process/script
  simulator, host/group calendars, overnight/holiday/one-off/exception-only windows,
  exact path/account and expiring ticketed exceptions, atomic full before/after
  audit and optimistic config revisions. Admin writes; authenticated read/simulate.
- Always-Critical web-parent shell and High (`error`) out-of-hours shell rules.
  java/httpd parents require a configured host role. Web-shell cannot be exempted.
- Bounded persistent duplicate evidence linking in existing alerts/app_config;
  same rule+config, host/PID/path/parent-PID/command and <=2s event time required.
  512 keys/5-minute receipt horizon, 500 evidence IDs/alert; raw events preserved.
- Per-host/source receipt monitoring every 15s, persisted silence latch and one
  warning per outage; stale monitor observations are unknown. Explicitly opt-in.
- AI usage UI works even with AI off. Provider/model input/cached/output token
  rates produce explicit USD estimates; unknown rates remain unpriced.
- Removed unused POST /api/correlate and POST /api/normalize. Active normalization,
  investigate and playbook paths remain. Machine API ingest now reaches its key
  verifier without browser login and preserves Windows JSON. Standalone HTTP and
  async listener ingest invoke RuleEngine after storage. Auth guard setup is
  idempotent. Existing threshold state remains in-memory by design.

Validation on Python 3.12/Windows with synthetic data:
- New tests: 29 PASS; focused detection/NXLog/routes/storage/lifecycle/CEF: 75 PASS
  before the final equivalent full-suite run.
- Same-environment baseline: 225 PASS / 47 FAIL / 3 SKIP.
- Updated: 254 PASS / same 47 FAIL / 3 SKIP; zero new failing test identities.
- Linux-only systemd_host_qualification collection excluded (`pwd` unavailable).
  Existing failures include absent performance/search implementations and POSIX
  permission/Unix execution assumptions; this slice does not claim a green suite.
- Placeholder truth PASS; Python/JS syntax checked. Browser with disposable
  synthetic data verified rule edit/save, simulation, windows, alert evidence and
  AI usage display. No browser errors observed. Computer-use verification led to
  clear saved/draft feedback and cancellation of newly created unsaved objects.

Deployment: update the complete source/templates/static set, install requirements
(tzdata added), restart listener and dashboard. No DB schema migration or new
runtime privileges. No Git operations were performed; synchronization is manual.

Remaining: actual Windows audit-policy/NXLog/network/notification E2E, PostgreSQL
independent-session dedup test (added opt-in CI coverage), deployed privilege/
systemd/load checks and site-approved calendar/exception/health configuration.
4104 fragment reassembly and a general process graph are optional future scope.
Existing source security/reliability backlog remains separate. Recommended next:
real Security 4688 -> NXLog -> SIEM -> configured ticket delivery qualification.

## Detection hardening — 2026-10-17

Four issues found reviewing the detection slice, all fixed on `main`:

1. Robustness. A stored detection config that failed validation (e.g. after an
   upgrade adds a built-in) made `RuleEngine.process` raise for every event, which
   in listener/siem/dashboard ingest also skipped IOC matching and forwarding, and
   broke the Detection Rules page. Now: `detection.migrate_config` upgrades older
   configs on load; the engine keeps its last good config on reload failure;
   `RuleEngine.process` never raises (errors counted in `engine.errors` /
   `engine.last_error`, logged, rolled back); one failed alert write no longer stops
   the event's other findings; `load_config_or_fallback` gives the UI defaults with
   the stored revision plus `load_warning` so an admin can save over it; the
   telemetry monitor skips its tick instead of pruning state; corrupt state rows are
   replaced. New exception restrictions apply on save only (`validate_config(strict=True)`)
   so tightened validation cannot make a stored config unloadable.
2. Hostnames. Profiles matched only the exact name, but domain-joined Windows reports
   the FQDN, so a short-name profile silently lost its schedule, roles, timezone and
   exceptions. `windows_events.host_matches/find_host_profile`: exact first, then
   short name vs FQDN; different FQDNs and IPs never cross-match; ambiguous short
   names resolve to none. Used by evaluation, schedules, exceptions and telemetry.
   Unprofiled Windows hosts are recorded (`detection_unprofiled_hosts_v1`) and listed
   at `GET /api/detection/unprofiled-hosts` / on /execution-windows with Add profile.
3. Web-shell rule is behaviour-based: defaults add tomcat8-11.exe and php-cgi.exe
   parents and, by default (`child_match: any`), alert on ANY child of a web server
   except legitimate ones (`excluded_children`: conhost, csc, cvtres, vbc, WerFault,
   wermgr, php-cgi, rotatelogs) and workers re-launching the parent's own binary
   (same full path). The earlier incident tool (whoami) is not special-cased; a tool
   list misses renamed/dropped/other binaries. `listed` mode keeps an explicit list;
   configs saved before child modes load as `listed` with their own list.
4. Custom rules gain `scope` (`windows` default = old behaviour, or `all`). All-events
   rules use generic fields plus extracted `field.<name>`; ingest call sites pass the
   extracted fields to the engine. Non-Windows matches aggregate into one alert per
   rule/host/source stream. Exceptions on rules they cannot apply to are rejected on
   save. Simulator accepts `{"event": {...}}` (any JSON) or `{"raw": "<syslog line>"}`
   through the live parse/extract path.

Validation: tests/test_detection_hardening.py 34 PASS (26 of them fail against the
pre-fix code); existing detection tests 29 PASS; full suite 306 PASS / same 38
pre-existing failures; live PostgreSQL integration 5 PASS plus a PostgreSQL
end-to-end detection run (stream aggregation, Tomcat9 -> whoami on an FQDN host);
truth gate PASS; static scan clean for detection files; browser check of scope
selector, raw-syslog simulation and unprofiled-host Add profile with no JS errors.

## Web UI usability pass — 2026-10-18

Found by walking the app with seeded data in a browser; all verified there.

- Smart refresh (dashboard): the 5s poll no longer redraws under the analyst. The
  log table holds while a row is expanded, the search is being edited, text is
  selected, the list is scrolled or a dialog is open; new rows are counted in a
  "N new events ↑" pill. The alerts panel holds while a group is expanded or a
  control is focused ("N new alerts ↑"). Stats keep updating. Polls never overlap
  and pause while the tab is hidden.
- One alert queue: /security-alerts (sidebar "Alerts") now lists every alert with
  filters (status default Open, severity, rule, assignee incl. me/unassigned, text),
  a detail drawer (status limited to valid transitions, assignee, note, history,
  key evidence fields, original events), j/k/Enter/a/Esc keys, filters in the URL,
  and a read-only drawer for viewers. `/api/alerts` gained optional filters
  (no params = unchanged) and `/api/alerts/rules`. The dashboard status menu only
  offers valid transitions.
- Live ingestion status on every page (`GET /api/ingest-status`: receiving /
  quiet / listener_down / no_data from last stored event + listener heartbeat),
  replacing the static "syslog listener" text; plus a first-run checklist on the
  dashboard while no event has ever been received.
- Readable events: `/api/logs` adds a display-only `summary` for Windows
  process/script events (e.g. "w3wp.exe → update.exe · <cmdline> · as <user>");
  stored messages are unchanged. Expanded rows show key fields first and tuck
  source keys that duplicate normalized values into a collapsed section.
- No native prompt()/alert(): MS.form dialog and MS.toast (static/app.js);
  confirm() kept for destructive actions. A test guards against regressions.
- Log-search filters live in the URL (bookmark/share/reload). One time format
  everywhere (local 24h, UTC on hover, relative in queues). Sidebar grouped into
  Investigate / Detection / Admin. Links follow the theme (were default blue in
  dark mode). "/" focuses search.

Validation: tests/test_ux_improvements.py 8 PASS; full suite 324 PASS / same 38
pre-existing failures (test_dashboard_live_refresh asserts literal strings of an
earlier unimplemented design — never polling alerts, a timeline button — and is
unchanged); truth gate PASS; static scan unchanged (8 pre-existing); 28 browser
checks (refresh hold + pills, dialogs/toasts, URL round-trip, queue keyboard and
drawer, viewer read-only, first-run, grouped nav, live status) PASS with no JS
errors or native dialogs.

## Triage at scale + near-miss replay — 2026-10-19

Follow-up review of the user's upload (4d2de4a): nothing from the earlier passes
was overridden. Fixed three small flaws it left, then added four UX features.

- Fixes: one alert-severity label everywhere (`MS.alertSeverity`; stored "error"
  shows as "High" on the dashboard and in the queue, too); unsaved detection drafts
  warn on navigation (`beforeunload`); the Threat Intel page title matches the
  sidebar ("Threat Intelligence"); `MS.isTyping` ignores checkboxes/buttons so
  the queue keys keep working after a click.
- Bulk triage: `POST /api/alerts/workflow/bulk` (analyst/admin, CSRF, 1–500 ids,
  status and/or assignee and/or note, one transaction). Each alert follows its
  own workflow rules: invalid moves are reported in `skipped` with a reason and
  are never forced; returns `updated`/`unchanged`/`skipped`; one
  `alert_workflow_bulk` audit entry plus per-alert workflow events. The single-alert
  endpoint shares the same helpers (`_workflow_request`, `_apply_alert_workflow`);
  its 409/404 behaviour is unchanged.
- Dashboard groups: a collapsed group (same rule + source) shows a member status
  summary ("2 new · 1 resolved") and "Mark all …" / "Assign all" act on every
  member through the bulk endpoint (before, only the newest member changed).
- Alerts queue: checkbox column, select-all, `x` key, and a bulk bar
  (Acknowledge / Investigating / Resolve… / Close… / Assign…). Selection is pruned
  to alerts still shown. Viewers get no checkboxes.
- Background tab: while a signed-in tab is hidden, a 60s background check
  (`/api/alerts?after_id=…`, new optional filter; sends X-Background-Poll) puts
  "(N)" new high/critical alerts in the tab title, and raises a desktop
  notification only if the user switched on "🔔 Notify" (opt-in,
  localStorage `mini-siem-notify`, browser permission). Title resets on return.
- "Why didn't a rule fire?": `GET /api/detection/near-misses?minutes=5..1440`
  (any signed-in user, read-only) replays the newest ≤20000 stored events through
  the three threshold rules with the saved threshold/window (disabled rules too)
  and reports fires plus the closest sources ("closest was 4 of 5"). The replay
  and the live `RuleEngine` share `rules.THRESHOLD_RULE_SPECS` and
  `detection.BUILTINS`; a test proves they agree. The replay uses received_at; the
  live counters are in-memory and reset on restart, so the two can differ across
  a restart.

Validation: tests/test_triage_and_near_miss.py 13 PASS; full suite 354 PASS /
same 38 pre-existing failures; static scan unchanged (8 pre-existing HIGH); 16
browser checks (group resolve-all, queue bulk with skips, select-all, keyboard after
a checkbox click, bar hides after an action, near-miss panel, draft guard, viewer
read-only, notify toggle, hidden-tab title + one notification, title restore) PASS
with no JS errors; earlier UX browser checks still PASS. The browser run found
and fixed one bug: `.aq-bulk{display:flex}` overrode `[hidden]`.

## UX_REVIEW next improvements 1–5 + permission gaps — 2026-10-21

Implemented the five "Next experience improvements" listed in UX_REVIEW.md, and
closed the permission gaps found while making Settings role-aware.

- Guided cloud setup (Settings → Cloud log connections): provider presets
  (Sophos Central / other OAuth2 / other API key) fill only blank fields; "Save
  and test connection" creates the connector (off by default) and runs
  `POST /api/pollers/<id>/test` (admin, CSRF, audited `poller_tested`). The test
  is a dry run through `api_poller.test_connection`: sign-in → Sophos account
  discovery → one events read over the last hour; it never advances the cursor
  or stores events, reports each step with the provider's own error text, and
  returns one sample event (≤4000 chars) to the admin only. "Turn on collection"
  follows a passing test. The table now says Off / Waiting for the first check /
  Connected · no events yet / Receiving / Not receiving instead of "Collecting
  logs" for never-checked connectors. `POST /api/pollers` now also returns `id`.
- Role-aware settings: Settings nav grouped (My account, Log collection, Search &
  fields, Integrations, Administration); new "Your account" section (role
  explanation + change password) is the landing section for non-admins.
  Admin-only sections show a read-only explanation and hide their controls, and
  their loaders are skipped for non-admins (no more 403s, and no audited
  `permission_denied` flood from System Health/AI usage left open by viewers).
  Threat Intelligence, dashboard pattern/column controls, AI queue buttons,
  report schedule and Health backup/diagnostics buttons follow the role. Global
  template flags `user_role`/`is_admin`/`can_triage` and `body[data-role]`.
- Permission gaps fixed (were callable by any signed-in user): admin —
  norm-patterns POST, norm-reindex, forwarders/<id>/test, tickets/test,
  ioc-feeds POST/PUT, reports/schedule, ai/test, ai/queue/retry, ai/queue/clear;
  analyst — norm-columns POST, iocs POST/import/PUT, ioc-feeds/<id>/fetch,
  reports/run, ai/triage. Blueprints use `_svc.require_analyst()` (new).
- Pickers: rule-condition field list with a description per field plus
  extracted field names seen in recent logs (`GET /api/detection/fields`), and an
  inline warning that blocks unsupported fields before Apply; time-zone list from
  the browser (`Intl.supportedValuesOf`) with typo warning, new hosts/windows
  default to the browser's zone (was hard-coded Asia/Taipei); host roles and the
  web-server rule's required role are choices (custom roles still allowed).
- Small screens: Settings uses a compact section picker (≤760px), forms stack to
  one column (≤560px), focus moves to the opened section heading and the page
  scrolls only if the heading is hidden by the top bar.
- Uniform recovery: `MS.getJSON` (operator message + technical detail),
  `MS.loading`, `MS.failed` (message · Retry/Sign in · Technical detail) used by
  Settings, Threat Intelligence, Investigations, Activity History, System Health
  and the dashboard. Failed timed refreshes keep the data shown and label it
  ("Refresh failed at … — showing data from …") instead of updating "Last
  updated". `MS.background(fn)` marks timed refreshes with X-Background-Poll;
  Health, Activity History, Threat Intelligence and Settings forwarding polls
  previously kept idle sessions alive.
- Also fixed: the ticket template hint rendered its {{placeholders}} empty (Jinja).

Validation: tests/test_guided_setup_and_roles.py 27 PASS (fake local provider for
the connection test); full suite 381 PASS / same 38 pre-existing failures (diffed
against the pre-change baseline in the same environment; one literal-source
assertion in test_syslog_troubleshoot updated to the generated nav); static scan
unchanged (8 HIGH); placeholder truth gate PASS; 26 browser checks (preset, test
pass/fail, turn on, load failure + retry, stale dashboard/health, background
header, field/time-zone/role pickers, 390px settings, viewer/analyst views with
zero permission_denied entries, no JS errors) PASS.

Not done / next: the connection test needs the connector saved first (the secret
is never sent back to the browser, so testing an unsaved form would need a
separate endpoint); no live Sophos tenant was used. The audit log
(/api/audit) remains readable by every signed-in role, as before.
