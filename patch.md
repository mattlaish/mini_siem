# Mini SIEM Patch Ledger

## Purpose

Latest implementation: schema 45 Track B5 host fencing and pending B1 transfer.
Owner handles Git synchronization.

Latest documentation: 2026-12-15 B5 host handover and Linux acceptance.

### 2026-12-23 · Field reference popover in Log Search

- Common Windows and FortiGate field values (logon type, NTSTATUS, Kerberos
  codes and encryption, impersonation/logon process, event IDs, IP protocol,
  FortiGate action/reason) now explain themselves: point at, tab to or click
  a value marked ? to see its reference table with the event's value
  highlighted. This works in the expanded field list and in extracted
  columns of the results table.

### 2026-12-23 · Source names, aliases and tags

- On Log sources, administrators can give each source a name, aliases and
  tags; the source filter finds sources by any of them.
- Source names also appear in Log Search and on the alert investigation page
  ("Reported by" and Linked events). Log Search can filter by a source's name
  or alias.
- Fixed on PostgreSQL: addresses showed as "192.0.2.10/32", and "View logs"
  from Log sources found nothing for network senders.

### 2026-12-23 · Two-host qualification runner

- New guided runner and runbook for the B5 Probe handover and the Central
  restore on a second host; it records per-host evidence and a summary for
  the release gate.

### 2026-12-23 · Process tree

- Process alerts show the processes that started the alerting process and
  what it started, on the same host.

### 2026-12-23 · Recovery check for a restored Central

- New `tools/recovery_check.py` checks a restored database, ingest spool and
  archive together before restart, and safely rebinds the spool when the
  database moved, instead of the spool having to be discarded.

### 2026-12-23 · IOCs and playbooks for Intelligent Probes

- Rule packages sent to a Probe can include IOCs (exported from Central's
  IOC list) and correlation playbooks. Matching Probe findings are kept as
  not verified.

### 2026-12-23 · B3 summary-only Probe findings

- Central accepts Probe findings from built-in rules that carry no per-event
  evidence, checks them against the issued rule package, and marks them not
  verified. Other finding kinds stay refused.

### 2026-12-23 · Roadmap extras

- Administrators can set when a rule counts as noisy.
- AI triage sees a short profile of the alert's IP, host and account.
- Log Search shows analyst labels and links to entity profiles.
- Ticket templates can include `{{handoff_summary}}`.

### 2026-12-22 · Analyst entity labels

- Analysts can label an IP, host or account (for example "Domain controller",
  importance critical). The label shows in the alert queue, alert details,
  investigation page, hand-off summary and AI triage.

### 2026-12-22 · Entity profiles

- Added Entity Profiles: for an IP, host or account, when it was seen, what
  it was seen with, related alerts, threat intelligence and warning signs.

### 2026-12-22 · SOC metrics page

- Added SOC Metrics: alerts per day, open backlog and age, time to
  acknowledge and resolve, outcomes, noisy rules and workload per analyst.

### 2026-12-22 · Alert investigation page

- Added one page per alert with linked events, a combined timeline, entity
  look-arounds, status and notes, AI triage and a copyable hand-off summary.
- A plain note no longer replaces the alert's resolution note.

### 2026-12-22 · Alert outcome on resolve

- Resolving an alert now records why: true positive, false positive, benign,
  duplicate or unknown. Required in single and bulk resolve, kept in history.

### 2026-12-22 · Optional field row allow-list

- Added an off-by-default PostgreSQL setting that stores per-field rows only
  for listed and core fields; every reader falls back to the JSONB copy, so
  search results stay the same.

### 2026-12-22 · Split PowerShell script blocks and PRAGMA helper

- Reassembled 4104 script blocks split across events so managed rules see the
  whole text; bounded, transactional, ingest-role only.
- Routed SQLite PRAGMA tuning through an allow-listed integer helper (static
  scan 0 HIGH).

### 2026-12-22 · IOC match evidence, strict CSP, dark-mode panels

- Stored IOC hit evidence on `ioc_matches.evidence` instead of one `app_config`
  row per hit; owner setup moves legacy rows and indexes the explorer path.
- Enforced a per-request nonce script policy with no inline handlers.
- Replaced hard-coded white panel backgrounds with the theme variable.

### 2026-12-15 · Track B5 host isolation and local pending work

- Added independent Linux controllers to stop and mask the dedicated Probe
  services, lock their raw stores and sign a shared pending-work inventory.
- Added atomic, repeatable successor import of untouched B1 work and a
  receiver-bound release permit after Central revokes the donor.
- Updated the source artifact inventory and the pinned Probe kit. The original
  R49 zipapp remains byte-identical. Two-host Linux qualification is pending.

### 2026-12-14 · Track B raw lane, handover and full database restore

- Added explicit B4 raw fetch with B2 identity checks, a non-root Linux
  companion, one-use memory download and no raw content in stored pages.
- Added B5 coordinated Central commit requiring two independent controller
  signatures. Revoke the donor and keep the receiver held.
- Applied B6 hold-and-cancel policy to PostgreSQL new-target restore and an
  added SQLite detached restore. Verified schema 45 and original B2 receipts
  after an actual native PostgreSQL backup and restore.
- Linux raw execution, controller-to-host fencing, local workload migration
  and complete deployment restore are pending operational qualification.

### 2026-12-14 · Track B B6 Central recovery

- Added encrypted backups for held Intelligent Probes and atomic restoration
  of missing Central namespace records without replacing existing records.
- Bound repair to the same registry, grant, generation and hold revision.
  Recovery preserves the hold and cannot recreate an execution lease.
- The same recovery acceptance passed on SQLite and native PostgreSQL.
  Full Central instance recovery and managed source handover remain open.

### 2026-12-14 · Track B Probe runtime package and pairing

- Built and verified a standalone 126-member R49 Intelligent Probe zipapp
  with the original installer protocol, source manifest and SHA-256 parity.
- Added administrator-only export of the exact authority, rule package pin
  and Central hold/admission status. Flags summary-only rules for review,
  keeping B2 evidence checks on Central findings.
- Live Linux activation and full B4/B5/B6 Central integration remain open.

### 2026-12-14 · Track A deployment and B3 findings

- Imported the seven original R49 Track A deployment assets. Added a portable
  deterministic builder with installer/unit pins and archive member SHA-256s.
- Connected B3 threshold finding sync to B2 evidence and pinned rule package
  revisions. SQLite and native PostgreSQL passed rejection, exact replay and
  hold behavior. Central detection and alert delivery remain separately scoped.
- Linux deployment testing, other finding kinds, B local activation and managed
  transfer/restore remain pending.

### 2026-12-14 · Probe B4–B6 Central and offline verification

- Added R49 B4 metadata search poll/result, scoped 30-second jobs, page
  validation and durable receipts.
- Added B5 Central hold/resume and pinned preflight comparison of a
  successor. The comparison grants no execution authority.
- Added B6 Central checkpoint comparison, stateless rule rollback staging,
  and read-only R49 offline COPY integrity and identity preflight.
- SQLite and PostgreSQL application routes passed. Raw evidence fetch, managed
  source and work handover, full restore, and live Probe qualification remain open.
- Combined application regression passed 213 cases with one POSIX skip.

### 2026-12-14 · Probe A Collector and B2 metadata

- Added A collector, queue, TCP framing, enrollment and control modules from
  R49, with a Linux service example and explicit setup.
- Added immutable Intelligent Probe mode and generation-bound B2 metadata
  admission, policy, inspection and durable duplicate receipt checks.
- Original R49 network functions passed HTTPS validation with the mini-SIEM
  A raw and B2 metadata feeds. Kept the E4 launch proof synchronized.
- B3 Central now exposes versioned, authority-bound built-in rule packages
  under administrator publication and per-Probe TLS fetch. Local activation
  and finding sync, B4/B5/B6 and Linux qualification remain pending.

### 2026-12-14 · Dashboard rollback guard · READY FOR OWNER REVIEW

- Put the split Dashboard launcher and pinned role implementation outside the
  replaceable application tree. Keep the systemd override and role capability
  policy when removing service units while retaining the database.
- Reject an old Dashboard entry point, an old auth module, missing scope code,
  or a release-supplied replacement proof before any application import.
  The legacy combined unit is also blocked. Runtime serves an approved release
  without inspecting or changing the database.
- Root ownership, startup and retirement of old units still need the Linux
  deployment drill. Systemd protection applies to launches through its
  installed service or the installed launcher.
- Local regression passed 229 cases, with one POSIX-only test skipped. All
  four installer shell entry points parsed under Bash. A real guarded
  Dashboard started with a schema 45 site account and denied its global API
  request.

### 2026-12-14 · Site access and local E1–E4 · READY FOR OWNER REVIEW

- Added admin assignment, audit, optional SSO default and receipt-bound
  read-only site search, alerts, evidence, CSV and sealed archive occurrences.
  Site viewers are denied access to global Dashboard pages and APIs.
- Exercised 512 synthetic events in two source slots with exact replay and
  four worker stages. A separate PostgreSQL restore preserved the grant and
  Probe evidence. The original R49 wire functions passed loopback TLS.
- Updated two stale archive assertions to check live schema 45 retention
  behavior, durable receipts and archived occurrence totals.
- Combined destination suite passed 205 checks, including 22 native PostgreSQL
  cases.
- Deployed collector, provider and relay tests, production performance,
  across-host recovery and Linux release are open. Older Dashboard versions
  require a blocked access window if rolled back with any site viewer accounts.

### 2026-12-14 · Standard Probe v1 · READY FOR OWNER REVIEW

- Ported the portable R49 wire validators only. The mini-SIEM registry persists
  hashed credentials and configuration in existing app_config, with atomic
  audit and administrator-only changes under the existing CSRF control.
- Route authenticated batches through the native journal. Commit raw evidence,
  sender and enrolled Probe provenance, immutable event receipts and normal
  post-ingest work before acknowledging durable storage to the client.
- Verification: 147 selected tests passed, including 21 native PostgreSQL
  tests and split-role replay of 256 events. An actual PostgreSQL backup/restore
  on the same isolated host preserved registry, batch receipt and evidence.
- Keep production enablement gated on live TLS/device and capacity tests.
  Site RBAC and the R49 managed control and transfer scopes remain open.

This file is the persistent implementation ledger for AI-assisted development.
It complements, but does not replace, Git history:

- `AI_HANDOFF.md` describes the current architecture, operational state,
  important design decisions, known gaps, and recommended next task.
- `patch.md` records concrete code/documentation changes, validation results,
  deployment notes, and the ordered implementation slices still pending.
- Git synchronization, staging, commits, tags, and pushes are performed by the
  repository owner, not by the AI unless the owner explicitly changes that rule.

Every AI making a material change must update this file in the same work session.
Do not record credentials, API keys, private URLs, private keys, or production
event contents here.

## Status Labels

- `PLANNED` — agreed scope; implementation has not started.
- `IN PROGRESS` — implementation started but is not fully validated.
- `READY FOR OWNER REVIEW` — implementation and local validation completed;
  Git actions remain with the owner.
- `DEPLOYED / USER VERIFIED` — owner confirms the change is running in the
  target environment.
- `DEFERRED` — intentionally postponed.
- `DESIGN / NO CHANGE` — reviewed behavior is intentional and should not be
  treated as a defect.

## Current Baseline

### Security hardening — READY FOR OWNER REVIEW

Implemented:

- Per-session CSRF tokens for authenticated state-changing browser requests.
- `X-CSRF-Token` injection for same-origin UI `fetch` calls.
- Optional exact-origin enforcement through
  `MINISIEM_ALLOWED_ORIGIN` / `MINISIEM_ALLOWED_ORIGINS`.
- Intentional CSRF exemptions for SAML ACS and API-key ingestion.
- In-memory local-login throttling:
  - 5 failures per source-IP/username pair within 5 minutes.
  - 20 failures per source IP within 10 minutes.
  - HTTP 429 with `Retry-After` when limited.
- Dynamic security coverage for CSRF and login throttling.

Validation previously completed:

- Python AST parsing: 22 files passed.
- JavaScript syntax: `static/csrf.js` passed.
- Dynamic security scan: 33 passed, 0 failed.
- Static security scan: 19 modules scanned; 12 advisory dynamic-SQL pattern
  findings remain manually reviewed with no confirmed SQL injection.

Deployment note:

- CSRF requires `dashboard.py`, `static/csrf.js`, and the updated templates to
  be deployed together.
- The allowed origin must match the browser-visible origin, not `0.0.0.0`.

### Sophos Central poller — DEPLOYED / USER VERIFIED

- The `oauth2_sophos` integration is implemented and continuously operational.
- Production evidence supplied by the owner: 4,739 real Sophos API events
  collected from 2026-08-05 through 2026-08-20.
- Preserve the verified flow unless an explicit, separately tested change is
  requested:
  1. Exchange client ID/secret for a JWT with scope `token`.
  2. Pass the JWT as a Bearer token to Sophos Whoami.
  3. Discover tenant ID and regional API host.
  4. Request path-only `/siem/v1/events` with `X-Tenant-ID`.
  5. Refresh the in-memory access token before assumed expiry.
  6. Persist the event cursor in the database.

### Live-rule state — DESIGN / NO CHANGE

- Sliding-window state for live rules is intentionally memory-only.
- Listener restart resets incomplete live-rule windows.
- Stored logs and generated alerts remain persistent.
- Historical detection across restarts belongs to database-backed correlation
  playbooks.

## Planned Implementation Slices

### Slice 0 — Repository/runtime secret hygiene — PLANNED

Scope:

- Ignore runtime DB, WAL/SHM, backups, logs, environments, and local secret
  configuration.
- Add safe `auth-config.example.json` and `db-config.example.json` templates.
- Preserve a workable first-run path when live config files do not exist.
- Add a repeatable accidental-file/high-confidence-secret check.

Acceptance:

- No real credentials or runtime databases in the publish set.
- Example configuration contains placeholders only.
- Application starts with documented defaults or copied local configuration.

### Slice 1 — HTTP API-key ingestion authentication — IMPLEMENTED_TESTING_DEFERRED (2026-10-15)

Resolved issue (historical description):

- The global browser login guard currently blocks unauthenticated
  `/api/ingest` requests before the endpoint can validate its API key.

Scope:

- Exempt only `api_ingest` from browser-session authentication.
- Retain endpoint API-key validation and CSRF exemption.
- Add tests for missing, invalid, and valid API keys without a browser session.

### Slice 2 — HTTP request size limits — PLANNED

Scope:

- Add configurable Flask request-size limit.
- Limit individual log size and text-ingest line count.
- Preserve the existing 1,000-event JSON batch limit.
- Return HTTP 413 for oversized payloads.

### Slice 3 — PostgreSQL search compatibility — PLANNED

Confirmed issue:

- Dashboard keyword search always references SQLite `logs_fts`; PostgreSQL does
  not create that virtual table.

Scope:

- Keep SQLite FTS5 behavior unchanged.
- Add PostgreSQL-safe message search, initially via parameterized `ILIKE`.
- Preserve include/exclude semantics and SQL-injection resistance.

### Slice 4 — PostgreSQL full-text/integration baseline — PLANNED

Scope:

- Validate the complete schema and dashboard against a real PostgreSQL server.
- Add PostgreSQL-native `tsvector`/GIN search if warranted by measured load.
- Record representative ingestion and search performance.

### Slice 5 — Data retention — PLANNED

Scope:

- Add disabled-by-default retention (`retention_days = 0`).
- Provide dry-run counts and batched deletion.
- Clean dependent fields/matches/FTS data without orphaning rows.
- Keep SQLite and PostgreSQL maintenance paths separate.

### Slice 6 — Poller event idempotency — PLANNED

Scope:

- Add connector-scoped external event IDs for events that provide stable IDs.
- Prevent duplicates if a poller process stops after partial ingestion but
  before cursor persistence.
- Do not alter the verified Sophos authentication, Whoami, regional routing,
  token-refresh, or cursor flow.

### Slice 7 — IOC feed download limits — PLANNED

Scope:

- Replace unlimited feed reads with bounded/chunked downloads.
- Enforce a configurable maximum response size.
- Preserve existing IOC data when a refresh is rejected or fails.

### Slice 8 — SSO least-privilege roles — PLANNED

Scope:

- Default new OAuth/SAML users to `viewer`, not `admin`.
- Load the persisted role at login.
- Retain an explicit local break-glass administrator.
- Add IdP claim/group mapping only as a separate optional step.

### Slice 9 — Outbound URL/SSRF policy — PLANNED

Scope:

- Apply connector-specific URL policy rather than blocking all private hosts.
- Preserve local Ollama and verified Sophos endpoints.
- Block unsupported schemes, link-local/cloud-metadata destinations, unsafe
  redirects, and disallowed resolved addresses.

### Slice 10 — Automated regression suite/CI — PLANNED

Scope:

- Add tests for parsing, DB initialization, authentication, CSRF, throttling,
  API-key ingestion, PostgreSQL query generation, retention, idempotency, and
  URL validation.
- Use temporary databases and synthetic data only.
- Never contact production Sophos or external providers from CI.

## Recommended Order

1. Slice 0 — repository/runtime secret hygiene.
2. Slice 1 — HTTP API-key ingestion authentication.
3. Slice 2 — request limits.
4. Slice 10 subset — regression tests for Slices 0–2.
5. Slice 3 — PostgreSQL compatibility.
6. Slice 4 — real PostgreSQL integration baseline.
7. Slices 5–7 — retention, idempotency, feed limits.
8. Slices 8–9 — optional SSO/SSRF hardening.
9. Complete Slice 10.

## Patch Entry Template

Copy this section for every material change:

```markdown
## YYYY-MM-DD — Short change title — STATUS

### Intent
- What problem or requirement this change addresses.

### Files Changed
- `path`: concise description.

### Behavior and Decisions
- Important implementation details and intentional trade-offs.

### Validation
- Exact tests/checks run and their results.

### Deployment / Migration
- Required config, schema, restart, ordering, or rollback notes.

### Remaining Work
- Follow-ups, known limitations, or `None`.
```

## 2026-08-20 — Patch ledger and AI handover process — READY FOR OWNER REVIEW

### Intent

- Establish `patch.md` as the durable implementation/change ledger requested by
  the repository owner.
- Prevent future AI sessions from treating intentional live-rule and Sophos
  behavior as defects.

### Files Changed

- `patch.md`: created baseline, planned slices, validation history, and entry
  template.
- `AGENTS.md`: requires reading and updating `patch.md`.
- `AI_HANDOFF.md`: documents the division of responsibility between the current
  state handoff and patch ledger.

### Behavior and Decisions

- No runtime behavior changed.
- No Git synchronization, staging, commit, or push was performed.

### Validation

- Documentation structure and cross-references reviewed locally.

### Deployment / Migration

- None; documentation-only change.

### Remaining Work

- Repository owner handles Git review and synchronization.

## 2026-08-21 — Handoff refresh and feature roadmap — READY FOR OWNER REVIEW

### Intent

- Record the maintainer's assessment that the platform is well tested in
  practice (manual/functional; no automated in-repo suite yet).
- Capture a Proposed Feature Roadmap of substantial, non-bug-fix next builds
  so a future session can pick one up cold.
- Reconcile this branch with the concurrent `main` update that introduced the
  `patch.md` ledger and the Sophos-poller / rule-state decisions.

### Files Changed

- `AI_HANDOFF.md`: reworded Current Status / Architecture / Known Issues to the
  well-tested framing; added the Proposed Feature Roadmap (alert triage
  lifecycle, Sigma rule ingestion, GeoIP + impossible-travel, visual analytics
  overview); refreshed Completed / In Progress / Recommended Next Step /
  Last Verified. Merged with `main` (Sophos + patch.md + rule-state content
  preserved).
- `patch.md`: this entry.
- `AGENTS.md`: taken from `main` via merge (no local edits).

### Behavior and Decisions

- No runtime behavior changed; documentation-only session.
- Well-tested status is recorded as the maintainer's assessment, not an
  independently verified claim; the Sophos poller's production run is preserved
  from `main`.
- Git commit/push/merge performed at the owner's explicit request this session.

### Validation

- Merge conflict resolved with zero remaining conflict markers; only markdown
  files involved (`AI_HANDOFF.md`, `AGENTS.md`, `patch.md`).

### Deployment / Migration

- None; documentation-only change.

### Remaining Work

- Implement a Proposed Feature Roadmap item (suggested: alert triage lifecycle).

## 2026-08-28 — Portable Sophos poller integration bundle — READY FOR OWNER REVIEW

### Intent

- Package the production-verified Sophos Central polling flow for reuse by a
  second SIEM using the same callback contract and `api_pollers` schema.
- Provide a separate integration and operational-safety guide without placing
  credentials or production data in version control.

### Files Changed

- `integrations/__init__.py`: integration-bundle namespace.
- `integrations/sophos_poller_bundle/api_poller.py`: portable poller snapshot.
- `integrations/sophos_poller_bundle/__init__.py`: exports `PollerManager`.
- `integrations/sophos_poller_bundle/schema.sqlite.sql`: matching SQLite state
  schema.
- `integrations/sophos_poller_bundle/schema.postgresql.sql`: matching
  PostgreSQL state schema.
- `integrations/sophos_poller_bundle/sophos-poller.example.json`: safe Sophos
  configuration with placeholders and no secret.
- `integrations/sophos_poller_bundle/integration_example.py`: callback adapter
  skeleton that refuses to advance the cursor until durable delivery is
  implemented.
- `integrations/sophos_poller_bundle/test_bundle.py`: offline mocked tests.
- `integrations/sophos_poller_bundle/INTEGRATION.md`: integration steps,
  callback/schema contract, and operational cautions.
- `AI_HANDOFF.md`: records the portable bundle and transfer contract.
- `patch.md`: this entry.

### Behavior and Decisions

- The production root `api_poller.py` and running mini-SIEM flow were not
  changed.
- The portable copy preserves OAuth2, Bearer Whoami, regional host discovery,
  automatic tenant header, cursor, and callback behavior.
- The portable copy uses the officially documented initial query parameter
  `from_date`; the root production copy still uses its existing established
  cursor path.
- Cursor persistence remains after successful batch ingestion. The target SIEM
  must deduplicate on `(connector, Sophos event id)` because a crash or partial
  batch failure can replay events.
- No Git operation was performed.

### Validation

- Offline mocked Sophos flow: 2 tests passed, 0 failed.
- Verified token, Bearer Whoami, regional events URL, automatic tenant header,
  cursor progression, and first-run `from_date` construction.
- Example JSON parsed successfully.
- Tests made no external HTTP requests and used no production credentials.

### Deployment / Migration

- Copy the entire `integrations/sophos_poller_bundle/` directory to the target
  SIEM and follow `INTEGRATION.md`.
- Apply one matching schema and implement all three callbacks before enabling
  the poller.
- Store the client secret outside the bundle and verify durable ingest plus
  event-ID deduplication before allowing cursor advancement.

### Remaining Work

- Implement the target SIEM's concrete `deliver_to_siem()` adapter.
- Optionally derive token refresh from the OAuth response `expires_in` and add
  exponential backoff/graceful manager shutdown in a future revision.

## 2026-08-31 — CentOS/RHEL two-service deployment hardening — IMPLEMENTED

### Intent

- Fix deployment failures observed while installing the refactored mini-SIEM
  under `/opt/mini_siem` on an SELinux-Enforcing CentOS/RHEL-family host.
- Make the documented privilege split unambiguous: only the syslog listener is
  root for TCP/UDP 514; the Waitress dashboard and API pollers run as a normal
  user.

### Files Changed

- `install-services.sh`: prefer project `.venv` Python, validate Flask+Waitress,
  repair stale `/opt` `user_home_t` labels with `restorecon`, improve startup
  verification/troubleshooting output, retain shared SQLite group semantics.
- `README.md`: make the two-service installer the recommended production path;
  document CentOS/RHEL SELinux `203/EXEC` diagnosis; document SQLite whole-file
  migration including poller/app-config state; mark combined service legacy.
- `AI_HANDOFF.md`: record the deployment behavior and troubleshooting lesson.
- all `*.sh`: normalized to Unix LF line endings to prevent `/usr/bin/env:
  bash\\r: No such file or directory` after Linux deployment.

### Behavior and Decisions

- Core SIEM runtime behavior, poller flow, rule state, database schema, routes,
  and detection logic are unchanged.
- The installer does not disable SELinux and does not set global Python
  capabilities. Under `/opt` it repairs only a detected stale `user_home_t`
  label using the platform's default `restorecon` policy.
- The installer still runs `listener.py` as root because it binds port 514,
  while `dashboard.py` runs as the selected non-root account.

### Validation

- `bash -n` passed for every shell script after LF normalization.
- Installer static inspection confirms project `.venv` preference, Flask +
  Waitress import check, SELinux Enforcing/user_home_t detection, `restorecon`
  path, two generated systemd units, and post-install port/status guidance.
- No live systemd/SELinux service launch was performed in the packaging
  environment; the fix is based on the captured CentOS/RHEL deployment failure
  (`status=203/EXEC`, `/opt/mini_siem` labeled `user_home_t`) and subsequent
  successful relabel to `usr_t`.

### Deployment / Migration

- Recommended install: `python3 -m venv .venv`, install `requirements.txt`, then
  `sudo ./install-services.sh <dashboard-user>`.
- Existing SQLite installations migrate by carrying the complete cleanly-closed
  `siem.db`; do not migrate poller/app-config tables separately and do not
  blindly copy stale `-wal`/`-shm` files.

## 2026-08-31 — Dedicated `siem` service account — IMPLEMENTED

### Intent

- Remove the production service dependency on a maintainer/login account such
  as `matt`.
- Make the privilege model deterministic: only the syslog listener is root;
  the Waitress dashboard and API pollers always run as a dedicated non-login
  service account.

### Files Changed

- `install-services.sh`: automatically creates/validates `minisiem` plus the
  non-login system account `siem`; removes the username/UID installer argument;
  runs the dashboard unit as `siem:minisiem`; creates `/var/lib/mini-siem` as
  the service home; adds preflight execution/write checks; narrows shared write
  setup to the project root and runtime SQLite/config/backup state rather than
  recursively making the code/venv group-writable.
- `README.md`: documents the dedicated service-account model and changes the
  canonical install command to `sudo ./install-services.sh`.
- `AI_HANDOFF.md`: records the new deployment identity and preflight behavior.

### Behavior and Decisions

- `mini-siem-listener`: `User=root`, `Group=minisiem`, TCP/UDP 514.
- `mini-siem-dashboard`: `User=siem`, `Group=minisiem`, Waitress 8080 plus API
  pollers.
- `siem` is a system account with `nologin` (or `/bin/false` fallback), not an
  interactive user. Existing interactive accounts named `siem` are rejected
  rather than silently repurposed.
- `uninstall` removes the systemd units but intentionally leaves the database,
  shared group, and service account untouched to avoid destructive identity or
  data changes.
- Core SIEM routes, detection behavior, poller flow, and DB schema are unchanged.

### Validation

- `bash -n` passes for every shell script; all `*.sh` files are Unix LF with no
  CRLF line endings.
- `python3 -m compileall -q .` passes.
- `security_static_scan.py` reports 0 findings (HIGH=0, MED=0, LOW=0, INFO=0).
- Installer static checks confirm no `DASH_USER`/`SUDO_USER` dependency remains,
  the dashboard unit uses `User=siem`, the listener remains `User=root`, and
  service-account execution/write preflights run before unit installation.
- Full live `useradd`/systemd/SELinux execution remains environment-dependent;
  the installer preserves the previously added CentOS/RHEL `restorecon` logic.

## 2026-09-01 — Warning-triggered AI source context — SUPERSEDED by corrected trigger/related contract below

- Generic severity alerts now trigger on `warning`, `error`, `critical`, `alert`, and `emergency` events.
- The generated alert preserves the triggering event's actual normalized severity instead of labeling every severity-triggered alert as `critical`.
- `notice` and `informational` events do not trigger LLM triage by themselves; when the same `source_ip` has a warning-or-higher alert, existing AI context gathering includes the source's recent events regardless of severity (up to `MAX_CONTEXT_EVENTS`, currently 40).
- Restored the protected Sophos SIEM v1 first-request query parameter to `from_date`; the regression test remains unchanged.
- GitHub Actions token permissions are explicitly read-only (`contents: read`).

## 2026-09-01 — AI source-context trigger bypasses ordinary minimum severity — SUPERSEDED by corrected trigger/related contract below
- `high_severity_event` warning-or-higher source-context alerts now bypass `ai_auto_triage_min_severity`.
- Setting the UI threshold to `error` or `critical` no longer suppresses a warning source-context incident; the LLM still receives same-source notice/informational events as evidence.
- The minimum-severity setting still applies to ordinary/non-source-context alerts.


## 2026-09-01 — Corrected NXLog trigger / cross-source related evidence contract

### Intent
- Separate *what starts an investigation* from *what evidence the LLM receives*.
- Make NXLog Windows warning/error events useful triggers without making firewall warning/error inherit the same trigger policy.
- Once an alert is legitimately triggered, correlate the trigger IP across source and destination roles and across products.

### Files Changed
- `rules.py`: adds narrow `NxlogSeverityRule`; restores the generic non-NXLog severity trigger to its original `critical`/`alert`/`emergency` boundary and prevents duplicate generic firing for NXLog Windows JSON.
- `ai_worker.py`: only the dedicated `nxlog_severity_event` bypasses the ordinary AI minimum-severity setting.
- `ai_soc.py`: resolves an investigation IP and gathers bounded cross-source related evidence from `source_ip`, `destination`, `peer_ip`, and indexed source/destination fields such as Sophos `endpoint_ip`; no related-evidence severity filter is applied.
- `listener.py`: explicitly maps Windows EventID 4738 to `notice`.
- `tests/test_warning_ai_context.py`: regression coverage for trigger separation and cross-source/source+destination related evidence.
- `templates/ai.html`, `README.md`, `AI_HANDOFF.md`: document the corrected contract.

### Behavior
- NXLog Windows `warning` and above -> `nxlog_severity_event` trigger.
- NXLog `notice`/`informational` -> no standalone trigger, but eligible as related evidence.
- Firewall `warning`/`error` -> no NXLog trigger. Existing firewall rules remain unchanged; the original generic non-NXLog critical/alert/emergency trigger remains.
- Related evidence after a trigger may include NXLog, firewall, Sophos/API, and other logs, including cases where the trigger IP is the destination rather than the source.
- `ai_auto_triage_min_severity=error|critical` does not suppress an NXLog warning trigger; it continues to apply to ordinary alerts.

### Validation
- Dedicated trigger/related regression suite: 10 passed.
- Core DB/SQL/Sophos plus trigger/related tests: 18 passed.
- `python3 -m compileall -q .`: passed.
- `security_static_scan.py`: 0 findings.
- Full pytest collection is blocked in the packaging environment because Flask is not installed; CI installs `requirements-dev.txt` and runs the full suite.

## 2026-09-01 — Scheduled playbook alert/ticket behavior documented — DOCUMENTATION ONLY

### Scope
- Documentation-only correction; no runtime code, schema, worker, alert, AI, or ticket behavior changed.
- `README.md` and `AI_HANDOFF.md` now distinguish the current implementation from the intended playbook automation contract.

### Current Runtime Behavior
- Scheduled playbook runs persist findings as reports.
- `ReportScheduler` is currently started without an `on_report` callback.
- Therefore scheduled findings do not currently create alerts.
- Because no alert is created, the ticket worker has nothing to dispatch for that scheduled finding.
- LLM triage is not required for ticket creation; the ticket worker consumes qualifying rows from the `alerts` table directly.

### Intended Future Contract
- Scheduled playbook finding -> alert.
- The playbook-generated alert should skip LLM triage by default.
- The alert should still flow to the existing ticket worker and create a ticket when it meets the configured ticket minimum severity.
- This contract remains **planned/not implemented** until the scheduler is explicitly wired to create the alert.


## 2026-09-01 — Progressive related-investigation profiles documented — DOCUMENTATION ONLY (HISTORICAL; SUPERSEDED)

### Scope

- Added `DEVELOPMENT.md`, `OPERATION.md`, and `PRODUCT.md` as canonical design/operations/product documentation.
- Updated `README.md` navigation and `AI_HANDOFF.md` handoff state.
- No Python, shell, schema, service, rule, AI worker, playbook, ticket, or runtime behavior changed.

### Planned Contract

- Trigger policy remains source-specific and separate from related-evidence retrieval.
- Related evidence remains cross-source, cross-severity, and source/destination/entity aware.
- Investigation runs Short first and calls the LLM with Short evidence only.
- Medium is retrieved/called only when Short finds no suspicious/relevant evidence or reports insufficient evidence.
- Long is retrieved/called only when Medium also finds no suspicious/relevant evidence or remains insufficient.
- Expansion stops as soon as suspicious/relevant evidence is found.
- Medium is generally about 3x the Short investigation scope; Long is generally about 10x, with investigation-specific asymmetric defaults.
- Long-profile evidence must be deduplicated/aggregated before LLM submission.

### Runtime Status at the time of this documentation-only entry

- At this point in history, the Short -> Medium -> Long state machine was not yet implemented.
- This status is superseded by the later **Progressive AI investigation profiles implemented** entry below.

## 2026-09-01 — Progressive AI investigation profiles implemented

Runtime change (not documentation-only): added `investigation_profiles.py`; replaced generic latest-N AI related retrieval with profile-bounded Short/Medium/Long retrieval; added application-controlled LLM decisions (`SUSPICIOUS`, `NO_SUSPICIOUS`, `INSUFFICIENT`); added sequential escalation and stop rules; added Long repeated-pattern reduction/summaries; preserved NXLog/firewall trigger separation and cross-source related evidence. Added regression tests for profile classification, time-window expansion, escalation sequencing, missing-marker fail-open behavior, and Long reduction. Manual `/api/ai/triage` and background auto-triage now share the same state-machine implementation. Verification: 30 non-Flask tests passed, `compileall` passed, static security scan 0 findings, shell syntax/LF checks passed; Flask-dependent route/import tests could not be collected in the packaging environment because Flask was unavailable and pip had no network access.


## 2026-09-01 — Progressive AI investigation runtime hardened

### Runtime behavior
- Short is always the first LLM investigation stage.
- `SUSPICIOUS` stops widening immediately.
- `NO_SUSPICIOUS` or `INSUFFICIENT` widens Short -> Medium -> Long sequentially; Long is terminal.
- Missing/invalid decision markers fail open as `INSUFFICIENT` so the investigation widens rather than stopping prematurely.
- Profile windows are investigation-specific and centered on linked trigger-event time when available, with `alert.created_at` as fallback.
- Related evidence remains cross-source, cross-severity, and source/destination/peer/indexed-endpoint aware.
- Long collapses repeated exact event shapes to representative first/closest/last rows and adds bounded pattern summaries.
- Existing NXLog warning+ trigger behavior and independent firewall trigger behavior are preserved.

### Validation
- Progressive/NXLog/related/profile regression: 21 passed.
- Additional DB/SQL/Sophos tests that do not import Flask pass; Flask-dependent full collection is not runnable in this packaging environment because Flask is absent.
- `python -m compileall -q .`: passed.
- `python security_static_scan.py`: 0 findings.

## 2026-09-11 — Fix fresh-DB init crash and broken log-search test fixture — READY FOR OWNER REVIEW

### Intent

- Restore a working fresh-database bootstrap (a new install could not initialize
  its schema) and unblock the log-search regression test.
- Scope was limited to concrete, shipped-code defects; four in-progress feature
  areas (ingest perf pipeline, FTS text search, evidence archive, timeline/
  live-refresh UI) were intentionally left untouched to avoid colliding with
  active development. Their tests remain red pending implementation.

### Files Changed

- `db.py`:
  - `ensure_schema_baseline` now records every already-applied migration via a
    per-row `conn.execute` loop. The previous `conn.executemany(...)` call was a
    silent no-op: the `Connection` wrapper exposes `execute()` but not
    `executemany()`, so the call raised `AttributeError`, which the surrounding
    bare `except Exception:` swallowed. As a result a fresh SQLite database
    recorded no baseline, replayed all migrations, and crashed on the first
    `ALTER TABLE alerts ADD COLUMN ai_status` (already present in the base
    schema): `sqlite3.OperationalError: duplicate column name: ai_status`.
  - Added `fts5_available(conn)` helper (detects the SQLite FTS5 compile option;
    always False on postgres; probe errors degrade to False).
- `tests/test_log_search_logic.py`: the id=4 seed row supplied 9 values for a
  10-column `INSERT` (missing `app_name`), raising
  `sqlite3.ProgrammingError: Incorrect number of bindings supplied`. Added the
  missing value.

### Behavior and Decisions

- Fresh-DB initialization is fixed and idempotent (verified by initializing a
  new database twice with no error).
- No runtime behavior changed beyond correct schema bootstrap; the missing
  migration baseline previously only "worked" on databases that predated the
  duplicated columns.

### Validation

- Fresh `db.initialize()` on a new SQLite path (run twice): OK.
- Core test suite (excluding the four unimplemented-feature areas): 42 passed.
- `python -m compileall -q .`: passed.
- `python security_static_scan.py`: 0 findings (25 files).
- `import dashboard, siem, archive, maintenance`: OK.

### Deployment / Migration

- None. Existing databases already carrying the columns are unaffected; the fix
  only corrects the fresh-install path.

### Remaining Work

- CI (`pytest -q`) stays red until the four in-progress features land:
  ingest perf pipeline (`Storage.insert_log(fields=...)`, configurable
  `busy_timeout`, `IngestPipeline`), FTS text search (`db.text_search_*`,
  dashboard FTS-availability gating and OR-mode search), evidence archive
  (`archive` registration), and the timeline/live-refresh template markup.

## 2026-09-11 — Migration-safe admin bootstrap + PostgreSQL-aware installer — READY FOR OWNER REVIEW

### Intent

- Protect an existing admin identity during a SQLite -> PostgreSQL migration.
- Stop the class of deploy failure where a code pull adds a dependency
  (e.g. `waitress`) or switches backend but the service environment is not
  re-provisioned, causing the dashboard to crash-loop or silently fall back to
  SQLite.

### Files Changed

- `db.py`: `ensure_admin_bootstrap_safe()` was dead code and, as written, used a
  raw psycopg2 cursor (`conn.cursor()`/`%s`) the `Connection` wrapper does not
  provide. Rewritten to be backend-portable via `conn.execute` (`?` -> `%s`),
  returning whether the bootstrap admin exists; never modifies data.
- `auth.py`: `seed_default_admin()` now calls `ensure_admin_bootstrap_safe()`
  first and skips seeding when an admin already exists, so a migrated admin's
  real credentials/`must_change_password` flag are never overwritten by the
  admin/admin re-seed. Empty-table behavior is unchanged.
- `tests/test_admin_bootstrap.py` (new): verifies default admin is seeded
  (forced password change) on an empty DB, and that an existing admin is
  preserved untouched.
- `install-services.sh`: detects the configured backend from `db-config.json`;
  when PostgreSQL, provisions `psycopg2-binary` (an optional driver not in
  requirements.txt) and includes it in the venv import health checks; verifies
  the service account actually resolves the postgres backend (readable
  `db-config.json`) and fails loudly instead of silently using SQLite; sets
  `db-config.json`/`auth-config.json` to `640` (group-readable, not
  world-readable) since they carry secrets.
- `OPERATION.md`: added an "Upgrading a deployed instance" section — after any
  `git pull`, re-run `install-services.sh` before restarting; documents the
  psycopg2/`db-config.json` readability requirements and the SQLite-fallback
  symptom.

### Behavior and Decisions

- The dashboard `waitress` crash on the owner's host was root-caused to a venv
  that was not re-provisioned after the pull (not the installer). Re-running
  `install-services.sh` fixes it; the installer is now also postgres-aware.
- The separate config-tracking issue (`db-config.json`/`auth-config.json`
  committed to git, so a pull overwrote the host's postgres config) was left as
  operator-managed for now, per owner decision.

### Validation

- `bash -n install-services.sh`: OK.
- New admin-bootstrap tests: 2 passed. Core suite (excluding the four
  in-progress feature areas): 44 passed.
- `python -m compileall -q .`: passed. `security_static_scan.py`: 0 findings.
- Fresh SQLite `db.initialize()`: OK.

### Deployment / Migration

- On the host: after pulling, run `sudo ./install-services.sh`; for postgres,
  ensure `db-config.json` is readable by the service account (installer now
  enforces `640` and fails if the backend does not resolve).

### Remaining Work

- CI (`pytest -q`) remains red pending the four in-progress feature areas
  (ingest perf pipeline, FTS text search, evidence archive, timeline UI).

## 2026-10-15 — Managed detection / process execution monitoring — IMPLEMENTED_TESTING_DEFERRED

### Intent

Deliver the requested rule management, AI usage UI, dead-route cleanup and Windows
process monitoring without duplicating normalization/storage/alert infrastructure.
ROADMAP.md P14 records D1-D8 slices; DETECTION_RULE_MANAGEMENT.md is the operating
contract. The historical optional rule-UX status is superseded.

### Files Changed

- Added `windows_events.py`, `detection.py`, `detection_runtime.py`, `ai_usage.py`.
- Added `web_blueprints/detection.py`, `templates/detection.html`,
  `static/detection.js`, `static/ai_usage.js`.
- Updated listener/rules/normalization/typed projection, standalone dashboard and
  combined entry point; base/AI/main templates, auth guard and requirements.
- Added 29 synthetic tests in `tests/test_detection_management.py` and an opt-in
  PostgreSQL concurrent duplicate-evidence test.
- Updated roadmap, README, both AI handoff documents, TESTING and this ledger.

### Behavior and Decisions

- Provider+channel+ID-qualified 4688, Sysmon 1 and 4104 semantic fields, unchanged
  original JSON, host-timezone resolution and explicit unknown/clock-skew state.
- Built-in toggles/threshold tuning and safe field-match CRUD/simulation; saved
  config reloads within five seconds. Threshold counters remain memory-only.
- Always-Critical Web Server Spawning Shell; scoped Java/httpd role; High (`error`)
  Out-of-Hours only for configured calendars. Exception-only calendars prevent a
  backup approval from approving every shell on the host.
- Expiring rule-specific exceptions require exact paths/account, command pattern,
  host/group/window and ticket; actual saving admin is approver. Full before/after
  audit commits atomically with revisioned configuration.
- Bounded persisted duplicate evidence linking and source-specific telemetry
  silence alerts use existing alerts/app_config. Existing AI/ticket dispatch and
  lifecycle apply; duplicate delivery does not create a second ticket.
- AI usage remains readable with AI off. USD amounts are current-rate estimates;
  unknown models/providers remain unpriced. No pricing is invented.
- Removed unused POST /api/correlate and POST /api/normalize; active normalization
  endpoints remain. Fixed the browser-guard conflict for API-key ingest (Slice 1),
  retained Windows JSON, and wired rules into standalone HTTP/async ingest paths.

### Validation

- New coverage: 29 PASS. Focused detection/NXLog/routes/typed-storage/lifecycle/CEF:
  75 PASS. Full comparable Windows run: baseline 225 PASS / 47 FAIL / 3 SKIP;
  updated 254 PASS / same 47 FAIL / 3 SKIP; zero newly failing identities.
- Linux-only systemd qualification cannot collect on Windows (`pwd`). Existing
  POSIX/platform assumptions and performance/search debt remain visible.
- Placeholder truth PASS, Python/JavaScript syntax checked; browser edit/save,
  simulation, calendars, original evidence and AI usage surface verified using a
  separate synthetic localhost preview. Browser error log was empty.
- Live PostgreSQL concurrent-session coverage added but NOT_RUN locally. Windows
  event generation/NXLog/network/real destination notification remain deferred.

### Deployment / Remaining Work

Install updated requirements (`tzdata`), copy the complete source/static/templates
set, then restart listener and dashboard. No schema DDL, second DB or added runtime
privileges. Source package is a development handoff, not a release-qualified build.
No Git operations were run; owner handles synchronization.

Next: live 4688 -> NXLog -> SIEM -> configured notification E2E, PostgreSQL locking
and deployed privilege/load checks. Script reassembly and general process graph
are optional extensions. Request limits, outbound URL policy, SSO roles, IOC size
limits, Sophos event idempotency and other pre-existing backlog remain separate.

## 2026-10-18 - Operator language and task-focused usability

Status: IMPLEMENTED_TESTING_DEFERRED; local UI checks complete, not a release gate.

- Worked directly in C:/Users/mattlai/Projects/mini_siem with scoped approval;
  no Git, alternate active source tree, production DB, credential or ACL change.
- Whole-tree safe-text audit: 376 initial files, excluding credentials, databases,
  archives and Git/cache internals. Reviewed all 13 templates; updated 12 and four
  shared scripts. UI routes, option values, identifiers and original evidence stay
  unchanged; operator labels replace implementation-oriented explanations.
- Added weekday/source choices, exception rule/window selectors, readable sample
  results with optional JSON, unsaved-reload confirmation and shared display labels.
  Fixed hidden reference labels and AI-off connection settings accessibility.
- AI remains off until explicitly enabled; enabling connection editing does not
  start external requests. Original log severity remains exact; alert error displays
  as High without changing stored data or treating failed AI requests as High.
- New tests/test_product_language.py: 17 PASS. Three existing literal-copy assertions
  updated to the new text; their security and endpoint contracts remain intact.
- Direct Projects Windows/Python 3.12 baseline 306 PASS / 47 FAIL / 3 SKIP; final
  323 PASS / identical 47 FAIL / 3 SKIP. No new failing identities. Linux-only
  systemd host qualification excluded; PostgreSQL/provider/NXLog E2E NOT_RUN.
- Python syntax 145, static JS 5, rendered inline JS 7, authenticated page render
  11 and placeholder truth gate PASS. Existing IDs and explicit option values
  preserved. Browser QA used only disposable localhost synthetic data; no captured
  browser errors. Validation XML, reports and backups remain outside source.
- Added UX_REVIEW.md with remaining priorities: guided connection setup, role-aware
  advanced settings, field/time-zone pickers, compact mobile navigation and uniform
  request recovery. README and AI_HANDOFF updated; local source manifest refreshed.
  Original October 15 ZIP unchanged; no new archive or production acceptance claim.

## 2026-10-21 - Guided connections, role-aware settings, pickers, recovery

Status: READY FOR OWNER REVIEW.

- UX_REVIEW items 1–5: guided cloud connection setup with a dry-run connection
  test (`POST /api/pollers/<id>/test`), role-aware grouped Settings with a "Your
  account" section, field/time-zone/host-role pickers (`GET /api/detection/fields`),
  compact small-screen Settings navigation, shared request recovery
  (`MS.getJSON`/`MS.failed`/`MS.background`) and honest stale-refresh labels.
- Permission fixes on 17 previously unguarded change endpoints (10 admin, 7 analyst).
- Validation: 27 new tests PASS; full suite 381 PASS / same 38 pre-existing
  failures; static scan 8 HIGH unchanged; 26 browser checks PASS. No schema change.

## 2026-10-27 — Recovery after local source overwrite

Status: CORE RECOVERY READY FOR OWNER REVIEW; missing connector/package recovery
remains open. Not a release qualification or byte-identical October 26 restore.

- Used only C:/Users/mattlai/Projects/mini_siem as active source. Before editing,
  copied 381 safe source/document files to the Documents recovery evidence area
  (`work/mini-siem-recovery-20261027/before`). No Git operations, production DB
  writes, credentials, provider cursors, deployment or permissions were changed.
- Reconstructed database-verified session stamps and roles; revoke old/deleted/
  credential-changed cookies, fail closed on DB failure, default protected writes
  to admin with explicit SOC/self-service/read-only exceptions, default new SSO
  users to viewer and reject cross-source username collisions.
- Added shared outbound.py: exact-origin internal allowlist, all-DNS-answer
  checks, literal-address pinning with original TLS hostname, metadata/redirect/
  proxy rejection, body/deadline/concurrency limits. Applied to application
  pollers, tickets, feeds and AI, preserving Sophos OAuth/Whoami/cursor behavior.
- Restored escaping/delegated controls for extracted fields and account names,
  and withheld provider HTTP error bodies while preserving status/phase evidence.
- Recovered seven workflow areas: AI-off draft test/failed-save handling,
  unsaved cloud connection tests, honest cloud delivery state, detection/alert
  draft guards and pending-save protection, stable older-log history, older-alert
  history, and retained-data refresh/help-link recovery. Preserved guided setup,
  role-aware Settings, pickers, bulk triage, near-miss replay and shared helpers.
- Preserved intentional X-Forwarded-For trust, memory-only live rule counters,
  analyst configured-feed fetch/display-column changes, existing API array
  contracts and stored original evidence. No schema migration.
- Current Windows baseline 363 PASS / 47 FAIL / 3 SKIP; recovered full suite
  446 PASS / identical 47 FAIL / 3 SKIP. Focused 247 PASS with four known Windows
  permission cases deselected only from that run; all remain in full results.
  Six Node UI runtime tests PASS; syntax/render/truth/credential-pattern checks
  recorded outside source. Systemd collection excluded on Windows (`pwd`).
- Real browser/provider/IdP/PostgreSQL/NXLog/Linux/systemd qualification NOT_RUN.
  The 47 pre-existing search/performance/platform failures are not fixed or hidden.
- Added SECURITY_HARDENING.md and RECOVERY_2026-10-27.md; synchronized README and
  AI_HANDOFF. Warned that the portable Sophos snapshot/ZIP is not the hardened
  application; it was not regenerated or silently modified as another source.
- No complete October 22–26 source backup is available (owner confirmed). The
  Dashboard reader connector, reader-token tool, schemas/tests and return package
  remain missing; compiled cache remnants are evidence only. Do not claim the
  historical archive is unchanged or reuse its hash. Next: reconstruct that
  connector from its contract/evidence and rerun all relevant qualification cases.
- Deploy the complete matching Python/static/template set including outbound.py,
  then restart listener/dashboard. Expect re-login and explicitly allow only
  required internal service origins. Owner remains responsible for Git sync.

## 2026-10-28 — Dashboard connector and exact return-package recovery

Status: READY FOR OWNER REVIEW; local compatibility complete, live qualification
NOT_RUN. Resolves the missing connector/archive item recorded October 27.

- Owner supplied the exact 1063223-byte ZIP with historical SHA-256
  b54d5041d30ba646b188a7a917d502aa6f674b4e25540007d1d456c84ae25c34.
  CRC, path/symlink/duplicate/size checks and 503 member hashes pass.
- Backed up 389 safe source/doc files before selectively restoring connector,
  owner CLI, schemas, original tests and seven return tools. Active source stays
  C:/Users/mattlai/Projects/mini_siem; no Git, Dashboard source mutation, production
  DB/credential writes, real tokens or provider requests.
- Merged five-table owner schema/runtime checks, blueprint registration, fixed
  bearer-only endpoint exemptions, restricted PostgreSQL state grants and protected
  connector-table ownership checks. Restored jsonschema dev dependency and strict
  truth checking of delivered source mirrors. No runtime DDL/root privileges added.
- Preserved October 27 session/role/SSO/outbound/XSS/workflow fixes and October 21
  guided setup/pickers/bulk triage. No application-wide rollback from the old ZIP.
  Sophos flow, X-Forwarded-For trust and intentional memory-only rules unchanged.
- Current baseline 446 PASS / 47 FAIL / 3 SKIP; merged 479 PASS / identical 47 FAIL /
  3 SKIP, checked by failing identity. Current connector/security/workflow/schema/
  package tests: 123 PASS / 0 FAIL / 0 SKIP. Syntax 165 maintained Python / five
  static JS / seven inline JS and 11 page renders PASS; truth/secret-pattern checks
  PASS. 377 unaffected pre-merge files remain byte-identical; reports outside source.
- Historical replay 21 pages / 26 records / 6 negatives PASS; 14 stage-aware cases
  PASS, no FAIL/BLOCKED; old-revision positive PASS. Eleven central transport cases
  remain NOT_RUN. No real TLS/PostgreSQL/NXLog/IdP/systemd/load/crash qualification.
- Restored original ZIP/payload under return/ unchanged; its source, identity,
  catalog/log claims stay historical, not relabeled as the current application.
  No new consolidated package produced. Added return/README.md and a ZIP checksum
  sidecar; synchronized current recovery/security/README/AI handoff documentation.
- Owner deployment requires a database backup, owner initialization of the five
  tables and updated PostgreSQL grants before matching full-source restart. Full
  R3/G1 remains PARTIAL: keep deadline/cancel/concurrency/crash/retention and native
  single-authority/observed-asset limitations explicit. Next is operational-gap
  qualification or a separately requested, versioned consolidated return.

## 2026-11-05 - Workload sharing and capacity scan

Status: READY FOR OWNER REVIEW.

- Queued listener ingest with per-sender ordering and counted drops; optional
  multi-process ingest routed by the repeated-activity key; job leases
  (`worker_leases`) for AI triage, tickets, feeds, reports and per-connection
  pollers; machine capacity scan with recommendation (CLI, System Health,
  Settings). New files: leases.py, capacity.py, ingest_workers.py,
  tools/capacity_advisor.py.
- Fixes: fresh databases missing forwarders.origin_mode/tcp_framing (listener
  crashed on start); UDP receive buffer enlarged (kernel drops on bursts).
- Deployment: owner schema initialization creates worker_leases; rerun the
  PostgreSQL privilege tool; restart listener and dashboard.
- Validation: 25 new tests PASS; full suite 523 PASS / same 38 pre-existing
  failures; static scan 8 HIGH unchanged.

## 2026-11-06 — PostgreSQL search and storage

Status: implemented in source; PostgreSQL and performance validation deferred
at the owner's request. No Git, tests, database startup or schema execution.

- New PG field tables partition by the event clock alongside typed events; UTC
  month default, fresh week/day option. Existing layouts are preserved. Owner
  maintenance pre-creates partitions; System Health flags dated overflow.
- Batch field writes, persist normalized JSONB without replacing raw evidence,
  combine exact AND searches, use typed IP/CIDR/port routes and retain legacy,
  OR, negative and prefix behavior. Add targeted prefix, DNS/URL trigram, and
  typed indexes; expose time-bounded field counts/top values.
- PostgreSQL browser/paged search defaults to 24h with stable appended pages,
  explicit history and unrestricted evidence IDs. Raw PK supplies the snapshot
  watermark. Direct legacy API scope and SQLite storage behavior stay compatible.
- Added optional guarded synthetic benchmark for future month/week/day
  comparison. No baseline or speedup asserted. Owner setup needs `pg_trgm`,
  migration marker 42 and refreshed PostgreSQL grants before runtime.
- Synchronized README, AI handoff, Event Storage v2 and POSTGRES_SEARCH.md.
  Historical connector return artifact is unchanged and was not rebuilt.

## 2026-11-13 — PostgreSQL dashboard and ingest costs

Status: READY FOR OWNER REVIEW.

- Home and System Health use a PostgreSQL estimate for the overall log count
  and a source summary for silent sources. Migration 43 backfills the summary
  from recent logs and maintains it transactionally on new inserts, coalescing
  observations to one stored timestamp per source per minute.
- Ingest and re-index write typed event context without upserting assets or
  identities. Existing entity rows and references stay available. Refresh the
  split-role grants as part of the owner upgrade before restarting services.
- PostgreSQL interactive dashboard statements default to a 30-second timeout.
  AI Chat searches the last 24 hours of evidence on PostgreSQL and SQLite.
- Focused regression: 94 PASS, including disposable PostgreSQL 16 and SQLite.
  Throughput and search latency at production scale are unmeasured.
- The follow-up below addresses the remaining search and storage items.

## 2026-11-13 — PostgreSQL search and evidence storage

Status: READY FOR OWNER REVIEW.

- Migration 44 replaces duplicate projection text with indexed search terms
  after comparing it to the authoritative `logs` rows. Keep the raw evidence
  table and its time-based archive workflow. Remove nine redundant or unused
  projection indexes. New evidence IDs look up their event partition directly.
- Route exact OR/exclusions through normalized JSONB, preserve the historical
  field fallback, and send Top values selections as literal filters. Keep up
  to 16,384 characters for command and script fields and bound PostgreSQL's
  field index keys independently of the stored text.
- Clamp future device times and clocks over 30 days behind to receipt time
  for new projections and legacy backfill. Keep the original and parsed
  timestamp. Existing projection partitions are preserved.
- PostgreSQL 16 benchmark used 10,000 recent plus 40,000 historical synthetic
  events. All 11 search result lists agreed. OR/exclusion p50 14.4 → 8.3 ms,
  sampled storage 192.5 → 155.7 MiB, and serial batch ingest 471 → 700 events/s
  during the historical load. Production-scale measurements remain pending.
- Focused regression: 99 PASS. Checked fresh setup, retryable owner migration,
  original evidence after archive MOVE, long/literal filters and role boundaries.

## 2026-11-24 — Durable reception, source ownership and queued checks

Status: READY FOR OWNER REVIEW. Active source:
`C:\Users\mattlai\Projects\mini_siem`. Authorized by the owner's request to
implement the four EH-SIEM ingest concepts. No Git operations or production changes.

- Add a FULL-synchronous local SQLite WAL receive journal, immutable submission
  IDs/checksums, byte-limited acceptance and per-source FIFO receive ownership.
  Settings supports explicit source assignments, buffer limits and event workers.
  Failed sources retain their input and retry while other sources continue.
- Commit evidence, fields, typed projection, immutable ingest receipts and work
  in one main-database transaction. A replay after COMMIT but before journal ACK
  uses the receipt to avoid another insert. This does not deduplicate independent
  submissions of the same log. Receipt rows remain after evidence archive MOVE.
- Independently retry rule, IOC and forwarding stages. Rule/IOC effects commit
  with their completion marker. Failed rules cannot suppress IOC or forwarding.
  Route live counters by actor across input sources; PostgreSQL advisory ownership
  prevents competing pools from fragmenting those counters. Preserve intentional
  memory-only live windows. Forwarding remains at least once.
- Supervise receive/event workers, restart dead children and prevent overlapping
  generations with kernel locks. Both startup entrypoints use the new path,
  including TCP refusal behavior and health reporting. HTTP ingestion returns
  202 after local acceptance; a standalone dashboard needs its listener consumer.
  Archive eviction retains evidence awaiting work completion. Threshold windows
  and telemetry freshness use original receipt time during backlog processing.
- Owner migration 45 and refreshed split-role grants are required for PostgreSQL.
  Service installation prepares the group-shared local spool. Preserve that
  directory on upgrade and back it up consistently with the main database.
  API authentication/poller scheduling still depend on the main database even
  though syslog can continue buffering during its outage. See INGEST.md.
- Validation: 226 distinct focused tests PASS, one Windows symlink SKIP and one
  legacy memory-queue crash test excluded. Includes PostgreSQL 16 owner upgrade,
  runtime roles, counter-owner takeover, ambiguous commits, batch rollback,
  actual worker kill/restart, and actual UDP/TCP through both startup scripts.
  Re-ran artifact guards after covering lock/stop files inside spool directories.
  AST parsed 182 maintained Python files; shared/inline JavaScript and installer
  shell syntax passed; placeholder truth gate passed. The single secret-pattern
  hit is an existing synthetic PEM test string. Historical return ZIP unchanged.
- Updated README, AI handoff, installation/operation guidance and source inventory.
  Isolated PostgreSQL test server stopped. No new return package, commit or push.
  Linux service behavior, power-cut recovery and production burst/sustained
  throughput remain unqualified. Next: qualify these on the intended host.

## 2026-11-24 — Record UI visibility and daily workflow candidates

Status: DOCUMENTATION ONLY; candidates awaiting prioritization/implementation
authorization. Owner asked to record the seven visibility findings, then asked
about smoother operator workflows.

- UX_REVIEW.md records IV-1..IV-7: stage status, source overview, retry detail,
  saved/running config, source assignment picker, real processing rates and
  consistent Health colors/refresh. Suggested first group: IV-1/3/4/7.
- Separately record OW-1..OW-7: investigation context, Save and next, visual
  field search/reusable views, consistent incident time windows, rule edit/test/
  save consistency, Settings drafts and onboarding through confirmed evidence.
  Preserve existing related features; these are improvements, not a claim that
  smart refresh, bulk actions, URL filters or draft tests are missing.
- Updated AI handoff and source inventory. Verified documentation and inventory
  against current files; no application code, tests, browser or production state
  changed. No Git operations and no new delivery archive.

## 2026-11-24 — Implement all fourteen collection/operator improvements

Status: READY FOR OWNER REVIEW, with known historical search-test failures and
the qualification limits below. Owner authorized "7+7一起改"; this supersedes the
recording-only status above. Source: `C:\Users\mattlai\Projects\mini_siem`.

- IV-1/2/3: independent collection stages, one Log sources overview, bounded
  source/check retry detail and evidence/diagnostic links. Add read-only local
  observations bound to the configured database, cached for five seconds.
- IV-4/5: publish actual runtime generation/effective settings, compare every
  processing setting with saved configuration, and select receive ownership
  from observed sources with current worker/backlog details. Unconfirmed/stale
  observations cannot report applied settings. Read-only config remains read-only.
- IV-6/7: sample real receipt/storage/check counters and backlog changes; separate
  latest completion delays and CPU-only estimates. Health Auto covers every
  scheduled refresh, retains observations on failure and shows section freshness.
- OW-1/2: carry alert entity, receipt-time incident window, evidence/sample and
  return context into IP/host/account investigation and rule testing. Restore
  filtered queue position. Save and next advances after confirmed save only.
- OW-3/4: visual literal field/operator/value search, personal/shared named views,
  shared-write admin checks, audited/CSRF-protected mutations and serialized JSON
  updates. Pin incident periods for searches/investigations/exports; allow an
  explicit event/received-time basis on PostgreSQL, preserving SQLite behavior.
- OW-5/6: keep rule change summary/save/test controls visible, block unapplied
  editor simulation, label tested draft state. Protect Settings drafts and clear
  only fields from successful requests; failed saves retain data and field errors.
  No credentials or Settings drafts are persisted in browser storage.
- OW-7: continue enabled-cloud setup through new receipt, storage and completed
  checks. No upstream data, failures and timeout remain distinct. This observer
  does not poll providers or consume cursors. Same-named connectors explicitly
  show combined progress; give them distinct names for separate qualification.

Validation:

- 23 selected modules, 331 collected checks: **318 PASS / 12 FAIL / 1 SKIP**.
  One additional legacy in-memory ProcessIngest crash case deselected. New
  operator backend (11), Node interaction (5), existing workflow interaction (4),
  PostgreSQL integration (15), durable recovery (19), security, roles, detection
  and alert checks passed. Reports are outside application source in
  `C:\Users\mattlai\Documents\ChatGPT\dev project\work\mini-siem-ui-20261124\final-reports`.
- Five failures are older repeated-field/concept-OR contracts in unchanged
  test_log_search_logic.py. Seven are retired text-search helpers/SQL contracts
  in unchanged test_text_search_backend.py. db.py matches the previous inventory.
  No tests were deleted to hide failures; no exact full-suite before/after
  baseline was run for this slice. Reconcile the supported search contract next.
- Parsed 186 maintained Python files, checked 8 static JavaScript files and
  16 rendered inline scripts across affected role/backend variants. Required-file
  and placeholder truth checks passed. High-confidence secret review found only
  the existing synthetic PEM fixture. Historical connector ZIP hash unchanged.
- Authenticated disposable browser preview exercised source/evidence navigation,
  literal search, host/account incident windows, return context, committed Save
  and next and rule editor/test semantics. Native-confirm interaction stalled
  later Settings QA; no complete browser Settings-save/restart result claimed.
  Node checks cover selective save clearing, failed-save retention and Auto.

Deployment/limits:

- Deploy matching complete source/static/templates, restart listener and dashboard,
  then reload browser assets. Keep config, credentials, database and journal.
  Journal progress/runtime metadata initializes automatically; no main migration
  beyond 45 or role-grant change in this follow-up. Inventory: 433 files.
- Source observations local-host scoped, at most 500 groups/50 failed work rows.
  Named investigations expose newest 200 matching events and mark capped results.
  Archive context remains bounded; original IDs use archive-aware Log Search.
  Forwarding checks never claim a remote destination acknowledgement.
- Temporary preview/PostgreSQL services stopped. No production/provider state,
  Git action, new ZIP, load benchmark, power-loss or Linux-service qualification.
  Next: resolve historical search-test contracts and finish browser Settings,
  service-permissions/outage and burst qualification on the intended host.

## 2026-11-29 — Schema 45 corrective backport

Implemented with owner approval to retain schema 45.

- Isolate the login cookie and pause same-origin dashboard API refreshes after a
  confirmed 401. Keep the return location in the sign-in link.
- Limit background log polling and PostgreSQL query duration. Sample expensive
  work statistics instead of running exact aggregations on every request and
  heartbeat. Expose sampling times and prevent stale completion confirmation.
- Read the journal through a read-only snapshot. Validate ACK source, receipt,
  checksum and size before counting removals. Retain retry state on replay.
- Seal archive files before cataloging, take one evidence snapshot, retain field
  identities, reject catalog conflicts and verify evidence before MOVE. Guard
  reindex and MOVE with the same transaction lock protocol. Preserve PostgreSQL
  MOVE with the existing maintenance role. Sync files on Windows and file plus
  directory entries on POSIX.

Selected verification was 84 distinct PASS, 2 FAIL, 1 SKIP, including 17 native
PostgreSQL 16 integration checks. A focused repeat confirmed MOVE with the
restricted maintenance role. The two failures remain in the unmodified
`tests/test_evidence_archive_phase6.py` and reference obsolete rollups and a
missing query-telemetry/archive-search contract. Previous search failures and
the full browser/service/production load qualification were outside this run.
Update matching files and restart all consumers together. Schema remains 45
with the existing grants, and the historical connector archive is preserved.

## 2026-12-03 — Persist staged receive assignments

- Dashboard Save writes to the active database instead of the root-owned config
  file. ADMIN and CSRF checks remain enforced. State and audit persist atomically.
- Both listener entry points load the staged configuration on startup. Keep
  legacy pins, apply only explicitly changed Sources mappings, and refuse
  worker reductions that would invalidate a pin. Reject stale full-map edits.
- Schema 45 and existing PostgreSQL grants are sufficient. Verified 61 selected
  local checks and one native PostgreSQL role check. The legacy memory-worker
  crash test was deselected. No Git or production access.

## 2026-12-04 — IOC stages 2–4 and SAAC

- Canonical exact IOC matching, transactional match and alert references,
  provider confidence and enrichment, admin alert policy and expiring
  suppression, plus an exact lookup and investigation UI.
- Per-rule opt-in, first-event bounded and identity-complete correlation for
  managed detections. Separate alerts when identity is uncertain. Evidence
  revisions protect acknowledge, resolve and close under concurrent writes.
  Reopened high-risk evidence is visible through durable workflow notices.
- Schema 45. Provider JSON publication accepts explicitly CLEAR/WHITE records.
  Live SOCA collection and pagination remain outside this slice. See the handoff
  for validation results and release boundaries.

## 2026-12-04 — JSON IOC feeds, Explorer CSV and Dashboard width

- Added configurable JSON feed profiles with bounded retrieval, restricted TLP
  preview, persisted job status, and atomic CLEAR/WHITE publication. Reused the
  shared publisher for manual imports and provider jobs. Left schema at 45.
- Added current-page Explorer CSV for analyst and admin users with evidence IDs,
  provenance and policy decisions. Raw events and secrets are excluded.
- Expanded the Live logs & alerts page to available width. The browser confirmed
  24 px desktop and 16 px mobile side padding at 1,896 px and 390 px respectively.
- Verified 44 focused checks and two PostgreSQL checks. One existing worker
  restart test was deselected. The browser verified preview and publication
  against synthetic records. Live SOCA credentials and the full deployment gate
  still require qualification.

## 2026-12-13 — EH-SIEM design transfer, initial slices

- Added a hash-pinned ATT&CK mapping view with reviewed revision/digest, drift
  status, audit and CSV. Catalog installation and telemetry analysis remain open.
- Added a fixed, bounded Cloudflare WAF GraphQL draft connection check. Live
  collection requires the listener-owned receipt/checkpoint contract.
- Added an opt-in SAAC rule setting that keeps reviewed alerts unchanged and
  creates a separate alert for subsequent evidence. Existing alert policy remains
  compatible. No schema change.
- The existing managed rules and simulator accept bounded compound condition JSON
  for custom single-event rules. Existing basic conditions keep their behavior.
- The functional difference matrix, remaining slices and future merge checks
  are tracked in `EH_DESIGN_TRANSFER.md`.

## 2026-12-13 — Receipt-bound cloud ingest and detection continuation

- Existing Cloudflare connection now uses a bounded GraphQL window planner.
  The listener atomically records evidence, work, per-event receipts and the
  committed checkpoint. Replays keep the same receipt and evidence identity.
- Added manual-scope ATT&CK analysis, immutable completed history hashes,
  bounded source/time keyset resume, comparable scope deltas and same-event
  field evidence. The UI distinguishes partial, expired and current evidence.
- Added managed rule exclusions and distinct, combination and mixed incident
  correlation. Existing event_work retains second-layer retry work and first-layer
  alerts commit independently. New incidents remain held for ticket delivery.
- Registered the new owner-supplied Probe standard-delivery ZIP as a separate
  candidate. All 776 hashes match. Its Production NO-GO status remains.
- Combined validation passed 164 selected tests, including 19 native PostgreSQL
  tests. Covered Cloudflare rollback/replay/search, source analysis resume,
  independent correlation retry and legacy connector/IOC behavior.

## Multi-source ATT&CK, managed windows and alert delivery

- Up to four exact sources per pinned scan, paged independently, with
  source-specific gaps and a combined immutable history digest.
- Durable managed threshold, ordered two-step sequence and expected-source
  absence. Reused the detector, alert lifecycle and source health monitor.
- Added durable ticket/mail intent and receiver reconciliation to the existing
  delivery worker. SMTP is an optional host-configured TLS transport.
  Held correlation delivery requires evidence review and explicit approval.
- Adopted the compatible Probe initialization fix for new SQLite and nested
  defaults. Kept schema 45, Cloudflare custody and existing source/alert flows.
- Validated 173 selected tests, a 256-event native receipt drill and native
  pg_dump/pg_restore evidence parity. Probe runtime dependencies on schema
  46/47, live delivery and the Linux deployment acceptance remain pending.

## 2026-12-21 — Review fixes on schema 45

Status: READY FOR OWNER REVIEW (branch `claude/test-onxon1`).

- Site workspace reads new `log_sites` (indexed, permanent Probe provenance)
  instead of scanning receipts; receipts kept 30 days and pruned daily.
- Re-applied source-summary deadlock fix, device-keyed silent sources,
  full-window playbooks and stepped all-history search.
- Unknown roles fail closed; workflow skip wording restored; ticket
  confirmation dialog; static scan back to 8 HIGH.
- Owner upgrade re-applies the idempotent DDL; no new migration number.
  Refresh split-role grants. Review the refreshed `dashboard-start-compat.json`.

