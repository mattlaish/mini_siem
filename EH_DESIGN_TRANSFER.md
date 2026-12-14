# EH-SIEM design transfer to mini-SIEM

2026-12-13 · Schema 45 · Source implementation in progress

The three specifications are the Markdown files in
`EH-SIEM-Design-Transfer-2026-12-13.zip`. Their SHA-256 entries match the
detached list in the ZIP. Their EH-SIEM evidence describes the source system.
Mini-SIEM records its own acceptance results.

## Source audit and gap matrix

| Specification | Reuse in mini-SIEM | Implemented in this slice | Open gap |
| --- | --- | --- | --- |
| ATT&CK catalog and mapping | Managed rule config revision, app_config, admin role, CSRF, audit and navigation | Offline pinned Enterprise STIX technique projection, exact rule revision plus canonical digest, admin review, drift/disabled and unmapped status, protected CSV | Formal catalog deployment and relationship validation for tactics, strategies, analytics and data components; tactic layout, historical rule links and additional reviewed mapping origins |
| ATT&CK telemetry and gaps | Existing hot logs, fields, source inventory, approved config, normalizer, search and evidence IDs | One to four explicitly selected sources share a fixed receive-time scope. Each has its own durable keyset cursor, evidence and gap output. Completed per-source hashes bind the combined history. | Site-specific applicability review, broader formal load and historical validation |
| Cloudflare GraphQL | Cloud log connection UI/API, restricted HTTPS transport, poller manager/lease, encrypted secret, journal, receipt/work and indexed JSON ingestion | Disabled-by-default saved WAF adapter, old-first bounded catch-up, fixed scope, atomic listener checkpoint/receipt/evidence transaction, canonical IP and read-only preview | Owner-approved live provider qualification, broader lifecycle testing, manual forced poll and trusted historical display |
| Managed Detection | Existing rules, all-event field match, Windows normalized fields, simulator, schedules/maintenance exceptions, durable rules stage | Bounded condition trees, audited rule exclusions, durable threshold and ordered two-step sequence, plus explicit source/host absence on the existing health monitor; completed windows preserve original evidence IDs. | Broader live source, out-of-order and load qualification; existing configuration history remains the revision authority |
| SAAC | Existing identity policy, row lock, evidence revisions, alert API and notifications | Per-rule choice to open a separate alert after review; original review/reopen behavior retained for existing settings | Exact approved high-risk classifications including membership batch, source identity and time buckets, completed evidence sets, stronger review binding and lifecycle/notification race qualification |
| Multi-detection incidents | Existing correlation helpers, investigation UI, alerts, event_work, ticket worker and audit | Durable second-layer distinct/combination/mixed policies on managed single-event matches and explicit exclusions; held incidents and evidence links | Completed-threshold input, shared revisions and independent deployed load/late-arrival qualification, optional approved delivery |
| Notification and HLP | Existing workflow, browser notices, TicketWorker and retry | Durable intent/claim before I/O, accepted/rejected/uncertain lifecycle, metadata-only SMTPS option, bounded retry, operator reconciliation and exact evidence review before approving held correlation delivery. | Live SMTP/ticket receivers and independently signed HLP integration |

## Implementation roadmap

| Slice | Work and acceptance |
| --- | --- |
| T1.1 Catalog and reviewed mapping | Validate a pinned official STIX file and its relationships. Reject bad hash, duplicate keys/IDs, revoked objects and invented parent/child credit. Test enabled, disabled, drifted, unchanged digest, multiple tactics and CSV formula input. The initial mapping path is available. The attachment supplies no catalog bytes. A whole-config revision edit conservatively requires renewed review even if an individual rule digest is unchanged. |
| T1.2 Source inventory | Add analyst/admin POST analysis and resume. Bind source identity, hot-retention policy, catalog and rule plan to an immutable window. Use receive time plus unique ID cursor, bounded rows/sources/deadline and DB timeout. GET loads existing results only. Persist progress in the existing database using small scope-specific checkpoints; qualify size and retention before deciding whether the existing metadata table suffices. |
| T1.3 History and gaps | Store only completed snapshots as history and distinguish historical/partial/expired/unavailable. Count same-event prerequisites and exact predicate witnesses separately. Review rules and correlation configurations without replaying the full log store. Add expiring audited not-applicable reviews and diagnostics. References remain read-only. Suggestions require human review and remain disabled drafts. |
| T2.1 Test-only provider path | Keep the preview separate from collection. Verify five-minute window, malformed or semantic errors, IPv6, sample cap, credential redaction, admin/CSRF and no ingest/checkpoint changes. Validate provider contract with an approved Analytics Read token before enabling live polling. |
| T2.2 Live window and custody | Reuse the poller scheduler and encrypted bearer storage. Bind the checkpoint to zone/query semantics, fix the initial origin and use half-open windows. Split full windows oldest first into seconds. Record saturated seconds, contiguous partial commits, lag, and adaptive catch-up. Do not advance after malformed/auth/resource failures that leave no accepted prefix. Add stable canonical event digests and a durable listener-owned batch commit path. Commit evidence, receipts, work, checkpoint and success audit together, or require an equivalent reviewed durable protocol before claiming spec parity. The current dashboard journal enqueue proves queued input only. Retain listener-only mutation privileges. Test stale claim, reconfiguration and secret rotation, duplicates, failure, lost response and restart on both DB backends. |
| T2.3 Normalization and search | Canonicalize client IPv4/IPv6 during existing JSON ingest and index it for source search. Preserve selected original evidence and provenance. Test both HTTP method shapes, alias conflicts and masking. Historical summary fallback needs trusted provenance and a display-only badge. Leave historical raw evidence intact. Verify Sophos auth/cursor behavior separately. |
| T3.1 Managed rules and exclusions | Extend the one rule registry/evaluator with bounded typed all/any/not and shared UI/JSON compilation. Add lifecycle/revision contracts and scoped single, threshold, two-step sequence and expected-source absence using existing state/worker interfaces. Bound timers and identity keys. Admin rule exclusions use the same predicate, immutable approvals/expiry and audit; invalid exclusions fail open to alerting. Keep approved maintenance exceptions separate. Dry Run stays bounded and side-effect free. |
| T3.2 Protected alert policy | Reuse SAAC for approved high-risk rules. Apply exact source/host/actor/target/session/operation and revision constraints, or emit separately when identity is uncertain. Use a conservative group window and evidence cap. Test new alerts after review, stale acknowledgements/close, duplicate replay and native DB races. The new-only option is available for existing managed grouping. |
| T3.3 Multi-detection correlation | Produce durable normal/excluded envelopes from successful first-layer work. Independent bounded consumption on existing workers. Distinct and combination require separate evidence events, mixed requires same exact event or stable process identity. Respect completed threshold semantics, late-event windows, budget and incident cooldown. Persist idempotent evidence and incident references. A correlation failure leaves the original alert committed. |
| T3.4 Delivery and combined acceptance | Reuse configured notice/ticket authority. Test durable receipt and retry without claiming exactly-once SMTP delivery. Optional HLP starts held and requires approval. Exercise admin/analyst/viewer, CSRF, negative scope, concurrency, load, backup restore, Linux package and browser workflow on mini-SIEM. |

## Merge and release protection

- E1–E4 enterprise work follows this transfer and must preserve the three
  integration contracts. Merge by behavior against the active source tree.
  Preserve existing endpoints, settings, audit and evidence, including IOC and Sophos.
- Run `tests/test_eh_design_transfer.py` plus the detection, IOC/SAAC, dashboard
  and poller regressions after merges. Expand this checkpoint with receipt,
  telemetry resume and incident tests as the remaining slices land.
- An E1–E4 package cannot replace a protected implementation or remove its tests
  as a conflict resolution. A deliberate behavior change requires explicit owner
  approval, a compatibility plan and fresh destination-side regression evidence.
- Rebuild the source inventory and verify the clean-extracted artifact. Preserve
  the POSIX permission/installer gate and production qualifications already open.

## Initial slice operation

- Point the dashboard environment at the approved local Enterprise STIX bundle
  with `MINISIEM_ATTACK_CATALOG`, `MINISIEM_ATTACK_VERSION` and
  `MINISIEM_ATTACK_SHA256`. The page is under Detection → ATT&CK Coverage.
  Save a reviewed mapping by choosing an existing rule and entering the technique
  ID and review reason. Rule revision or catalog changes require renewed review.
- The official Enterprise 20.1 STIX file was verified from an isolated directory.
  SHA-256 `539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5`
  matches the design pin. The loader reported 706 active techniques, including
  479 sub-techniques. The source package keeps the catalog external.
  [MITRE STIX releases](https://github.com/mitre-attack/attack-stix-data/blob/master/index.md)
- Settings → Cloud log connections → Test a Cloudflare WAF connection performs
  one bounded read using the draft zone and token. An empty successful sample
  verifies the request contract only. A full sample indicates the preview cap.
- Detection Rules → Edit rule → Advanced condition tree accepts JSON for managed
  single-event rules. Blank selects existing basic conditions. Apply to draft,
  test using the existing simulator and save through the existing rule lifecycle.
  An unavailable field never becomes a match through a negated comparison.
- A managed rule with a configured grouping window can select Create a separate
  alert after review. The existing lifecycle protects evidence revisions.

## Continued operation and release status

- In Cloud log connections, choose Cloudflare WAF, enter the zone ID and an
  Analytics Read token, save disabled, run Test, then turn on. The first
  successful listener transaction starts from the saved origin. Window bisection
  handles full pages up to the request budget. A full one-second response marks
  a possible provider gap. Dashboards show the committed frontier and saturation.
- Cloudflare uses a deterministic receipt per poller/zone/full selected
  response object and a separate deterministic buffered batch identity.
  A changed or disabled connection invalidates stale queued work. Re-enable
  refetches the uncommitted window. Counts in Cloud connections are committed
  events; the shared receive journal counts buffer entries, so a WAF batch
  is one entry.
- Start and resume ATT&CK analysis as an analyst or admin. A resume processes
  up to 64 events and the saved scope stops after 50 pages. Expired, partial,
  changed-plan and long-field evidence is separately reported. The window is
  bounded by received time and an ID high-water mark, rather than a single
  transaction spanning all pages. Runtime rule observations are never replayed
  into alert state by analysis.
- Detection Correlation allows admins to save a disabled policy, activate it
  and retire it. Reviewed rule definitions are pinned at creation. A second-layer
  failure can retry independently of committed first-layer alerts. Incidents
  use existing alert/evidence storage with the automatic ticket status held.
- Preserve `rules_done=2` while pending correlation: the receive worker still
  uses schema 45 columns, and MOVE must retain work until its stages finish.
  Drain pending work before rolling back to a listener unaware of this state.
- The current Probe candidate is the owner-supplied
  `R49-Standard-Delivery-Masked-Lifecycle-Integrated-Complete-Source-NO-GO.zip`.
  CRC and 776 exact manifest entries verified. Source adoption remains behind
  native acceptance of the EH transfer and a schema 45 dependency review.

## Managed windows and alert delivery

- In an existing custom rule, set execution JSON below the rule predicate.
  Use `{"mode":"threshold","seconds":300,"count":5,"group_fields":["source.ip"]}`
  for repeated receipt-time matches. Use
  `{"mode":"sequence","seconds":300,"group_fields":["host.name"],"then":{"field":"field.action","op":"eq","value":"deny"}}`
  for an ordered second step. The selected rule has the first step. Both
  window modes require an exact collector source and grouping identity.
  Use `{"mode":"absence","seconds":600,"targets":[{"source":"collector-1","host":"server-1"}]}`
  to expect the rule's predicate from a source and optional exact hostname.
  Absence latches once per outage and a later receipt clears the latch.
  The monitor defers when old rule work is pending.
- In ATT&CK Coverage enter up to four source names on separate lines. The same
  bounds and catalog/rule pins apply across the group. Each resume advances
  one page for the least advanced source. Group completion requires every source
  to finish. Negative findings from incomplete or past windows are withheld.
- Alert Delivery shows database-backed ticket states and distinguishes explicit
  rejection from unknown delivery. Unknown outcomes require receiver verification
  before recording a reference. Approval of a held correlation incident requires
  review of its current evidence revision. Existing general HTTP templates
  continue to work. Protected windows, protected SAAC and correlation send metadata.
- For the optional SMTPS transport set the dashboard service environment
  `MINISIEM_ALERT_DELIVERY_TRANSPORT=smtp`, `MINISIEM_ALERT_SMTP_HOST`,
  `MINISIEM_ALERT_SMTP_FROM` and `MINISIEM_ALERT_SMTP_TO`. Optional
  `MINISIEM_ALERT_SMTP_USER` and `MINISIEM_ALERT_SMTP_PASSWORD` must be set
  together. The same existing delivery enable setting controls dispatch.
  The mail relay requires TLS on port 465 and the existing outbound allowlist
  for an internal relay. It receives metadata and a stable Message-ID.
  SMTP acceptance indicates relay acceptance. Verify mailbox delivery separately.

## Probe compatibility and enterprise handoff

- The integrated Probe source remains the audited comparison baseline with
  all 776 manifest hashes matching. Its central migrations 46/47 install
  the sensor registry, raw provenance and control-plane state. The destination's
  standard Probe adapter now uses the existing schema 45 registry storage,
  receipts and Listener workflow. [Probe setup](PROBE.md) describes the
  supported wire operations and the opt-in TLS boundary.
- Adopted the schema 45-compatible SQLite initialization and nested
  archive/maintenance default merges from the Probe comparison. Fresh SQLite
  uses incremental auto-vacuum before WAL; an existing database keeps its mode.
- E1.1 starts with receipt reconciliation on an isolated PostgreSQL fixture.
  E1.2 still needs the intended deployment hardware and representative burst
  profile and concurrent operator searches. E2 restore/failover, E3 live
  source and relay qualification, and E4 Linux packaging remain independent
  acceptance gates. None may replace or remove the three EH behavior contracts.
- E1.1 fixture result: 256 submitted, accepted and recorded receipts; rules,
  IOC and forward stages each completed 256. Replayed one batch before journal
  ACK. Drain was 9.054 s, batch-commit p95 251.942 ms and typed-query p95
  1.392 ms. Two source assignments and two worker instances ran in one process.
  This workload contains no configured managed correlation policy or external
  deliveries.
- E2.2 local backup/restore sanity passed using an actual PostgreSQL custom
  archive and a fresh target database on the isolated host. An alert's
  exact raw event and committed receipt survived restore, with schema 45.
  This is short same-host evidence; the complete multi-resource restore and
  site RPO/RTO remain open.
- Combined destination qualification passed 173 selected checks, including
  20 native PostgreSQL tests before Probe integration. The Probe suite and
  selected destination regression then passed 147 checks, including 21 native
  PostgreSQL cases. The new split-role drill reconciled 256 Probe events,
  and the E2 restore preserved the Probe registry and receipt evidence.
