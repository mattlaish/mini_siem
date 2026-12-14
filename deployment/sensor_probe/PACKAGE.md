# R3 — Safe State Migration current checkpoint (2026-12-09)

**PARTIAL_SOURCE_COMPLETION / IMPLEMENTED_TESTING_DEFERRED (R3 scope) / Production NO-GO.** Parent exact R2 source SHA-256 `d4cd8279367702fd88e121acf31243c29a66e71dd00f0aee10e239448f0d6e77`. User-approved implementation-first sequencing: Track A source completion, then Track B source implementation, then Code Review and formal qualification. No installation, deployment, dependency installation or formal qualification this turn.

- R3 changes only the managed installer runtime, plus tests, a historical R1 test-only Application fixture, and status/manifest updates. Probe runtime application remains byte-identical to R2 (`a7395fd1de75cabddfa0da246d3053033412fd05e13f54fb3e6b56621c5b24cc`). Reviewed R1 application: `bb8c55f1c28560aca2731e4a6da9344b0fda08ed9f9f5a3c2ca06e659939a711`.
- Exact reviewed full application member fingerprints permit only the R1/R2 changed-state-module pair; independently supplied whole archive SHA pins, private layout, persistent mask, writer/control locks, and real current-state compatibility checkers remain required. Unreviewed changed state contracts refuse. Ordinary unchanged-state compatibility remains as before.
- R1 schema 1/2 -> R2 is code-only; lazy schema 3 transition remains an existing atomic rejection-evidence transaction. Reverse R1 cutover is permitted only while both readers validate the actual current state. Schema 3, including rejection-only evidence, refuses R1 even before quarantine. No stale DB restore, evidence deletion, forced version change, fake ACK or data rewind. Compatible schema 3 readers may roll back. Reinstall checks both reviewed readers where required. Archive preserves incompatible old bytes without executing the old reader on current state. R1 uninstall summary no longer requires unavailable schema-3 symbols.
- 13 added development cases use real historical R1/R2 application checkers, scratch SQLite and file cutovers. Source selected regression: 254 PASS / 16 SKIP / 0 FAIL, 183 warnings, exit 0. Root-only metadata tests skipped under nonroot; explicit selection exclusions remain. Independent clean-extract result recorded in detached report. Original R2 comparison and failed runner retained; not nine distinct security defects. Scratch service/account/mask fixtures and synthetic ACK do not qualify actual native lifecycle. Fixture R1 pyz is test-only, not runtime payload.
- Original 74 slices: 53 functional source anchors inventoried, eight historical design/baseline slices, one pending ADR closeout, twelve formal qualification slices deferred. Trace identifies source locations, not exhaustive correctness or implementation closure. No additional definite implementation defect corrected outside this bounded migration scope. Prior Phase 4 Policy B and R1 hardening preserved. Final Track A source completeness not conclusively established; no automatic Track B entry. Remaining boundaries include operator-controlled independent witness freshness and exclusion of uncooperative writers, observed-only UDP loss accounting, bounded quarantine visibility and original approval-dependent scope. Do not add out-of-scope features or re-run blocked native probes merely to advance progress.
- Central schema 47; Probe schemas 1/2/3; protocol v1; `LIVE_UPLOAD_QUALIFIED=False`; `scope_complete=false`; `full_regression_green=false`; `release_eligible=false`; 63 original formal cases NOT_PASS, 12 ADRs pending (Policy B approval is not blanket ADR approval); Track B NOT_STARTED. All historical evidence and exact original formal case register retained. Formal tests deferred, not waived.

The following original material is preserved as historical context; earlier checkpoint claims are not current release decisions.

---

## Current development checkpoint — SP-08.12 local lifecycle / Phase 8 evidence review (2026-12-09 Taipei)

**PARTIAL_LOCAL_LIFECYCLE_ACCEPTANCE / FORMAL NOT_PASS / Production NO-GO.** Sole exact parent SP-08.11 SHA-256 `bf7a486c7851ccfaea943d0665cd238ba0b8bf29947c299923810bfe50d9422e`. Authorized bounded local lifecycle tests and Phase 8 evidence review only. 185 selected existing tests PASS on exact parent: Probe upgrade, rollback, residual lifecycle, closure, uninstall, Central upgrade recovery state contracts and fresh resume. Exact historical old/new application pins verified; actual disposable cross-UID file cutover and rollback, synthetic ACK retirement, new pending event and control sequence progress, exact latest state byte/inode/UID/GID/mode preservation; fixed path/account/systemctl/checker bindings substituted, no real service or account mutation. Initial fixture assertion mistook internal upgrade function return for CLI receipt; corrected detached fixture only; retained failed log. No reproduced product defect, no product/test/config/installer/unit changes. Exact clean-extract results in detached evidence. History audit verified 8 handover archives, 775 handover manifest entries, all eleven Phase 8 source manifests (6711 entries), eleven evidence manifests (1099 entries), 49 Phase 8 detached checksum entries, CRC/path checks and existing XML inventory; not new historical test executions or full recursive audit of all embedded evidence subarchives. No production permission, no full regression, no native install, no actual Central mixed-version migration/rollback or integrated Central journal preservation. All 63 original formal cases remain NOT_PASS. See `sensor_probe/PHASE8_FORMAL_OPEN_REGISTER.md` and `sensor_probe/TRACK_A_SP0812_LOCAL_LIFECYCLE_ACCEPTANCE.md`. Original 74 Track A slices, 63 formal cases, Track B B0–B7 NOT_STARTED, 12 pending ADRs, permanent rejection and thresholds unresolved, all original safety/deferred gates preserved. Phase 4/5/6/7/8 formal exits NOT_PASS. Schema 47, LIVE_UPLOAD_QUALIFIED=False, scope_complete=false, full_regression_green=false, release_eligible=false, formal new PASS=0. No repeated known environment probes, dependency install, production DB or deployment, service/account/network/disk configuration or Git changes. No automatic Track A acceptance/freeze or Track B entry. Earlier checkpoints preserved as historical.

### Current Phase 8 disposition (12/12 locally addressed, 0/12 formal passed)

| Original slice | Current state | Remaining formal boundary |
|---|---|---|
| `SP-08.1` | BLOCKED_ENVIRONMENT | Full supported regression/native HTTP; historical FAIL and collection errors remain |
| `SP-08.2` | PARTIAL_LOCAL_MEASUREMENT | Target EPS/burst/loss accounting and approved thresholds |
| `SP-08.3` | PARTIAL_LOCAL_MEASUREMENT | Native multi-Probe concurrency, storage backlog and fairness |
| `SP-08.4` | PARTIAL_LOCAL_RECOVERY | Real WAN and autonomous recovery |
| `SP-08.5` | PARTIAL_LOCAL_DB_RECOVERY | Native DB/service failure and recovery |
| `SP-08.6` | PARTIAL_LOCAL_CRASH_RECOVERY | Reboot, physical ENOSPC, power loss, target durability |
| `SP-08.7` | PARTIAL_LOCAL_REPLAY_CONFLICT | Native HTTP/PG replay, downstream exactly-once |
| `SP-08.8` | PARTIAL_LOCAL_TLS_CREDENTIAL_SECURITY | Native CA/proxy/browser/auth, CRL/OCSP, full secret scan |
| `SP-08.9` | PARTIAL_LOCAL_MULTI_SITE | Native UI/HTTP/PG and downstream restore |
| `SP-08.10` | BLOCKED_ENVIRONMENT | Disposable native PostgreSQL role/migration/ACL |
| `SP-08.11` | PARTIAL_LOCAL_SOAK_QUEUE_DRAIN | Actual 24h/72h, threshold approval, downstream drain |
| `SP-08.12` | PARTIAL_LOCAL_LIFECYCLE_ACCEPTANCE | Native installer, upgrade/rollback, Central journal preservation, formal acceptance |

Track B remains NOT_STARTED. No next implementation slice is authorized. Continue only a separately authorized native qualification/closure campaign when the requisite environment is available; no repeated blocked probes and no waiver. Retain original historical roadmap below verbatim.

---

## Current development checkpoint — SP-08.11 bounded local soak / queue drain (2026-12-09 Taipei)

**PARTIAL_LOCAL_SOAK_QUEUE_DRAIN / FORMAL NOT_PASS / Production NO-GO.** Sole exact parent SP-08.10 SHA-256 `3d80ff7947239fd1b19a258f250dd9fe597a3063231b715fdba2e74703a6ff4f`. Exact parent bounded workload PASS: 2400 synthetic events through actual loopback UDP Collector.udp, single-writer Queue, real TLS subprocess upload, isolated HTTP adapter calling authenticated_accept, Journal/Ledger, SQLite Storage and event_work enqueue. 60 paced cycles of 40 events, 30 seconds target; nominal 10s steady/10s pre-admission TLS disconnect/10s live recovery, 20 failed uploads, exact Pending Batch retained/replayed; 800 new events during recovery, first both queues empty while live input continues after 2.28s. 2400 logs/receipts/event_work, raw-to-event-ID exact parity, three SQLite integrity checks, no missing or duplicate accepted event, 24 selected existing pytest PASS, two deselected (Flask gate and separate TLS control-job fixture). Two prior detached harness assertion failures retained: raw_text field name and resolved count semantics (resolved=event_count, not boolean); no reproduced product defect or runtime change. See detached exact-final clean-extract evidence for independent rerun. Measurements include process RSS/CPU/FD/thread samples, scratch/WAL bytes and /proc I/O counters; parent process only, not subprocess peaks; serialized harness cadence, not autonomous scheduler or capacity benchmark. Event Work is enqueued, not consumed; no Detection/Alert/Notification exactly-once or downstream latency qualification. No formal numeric threshold approved; short 30s is not 24h/72h, both NOT_RUN. PostgreSQL SP-08.10 and SP-08.1 BLOCKED_ENVIRONMENT unchanged, no repeated environment probes, no installs or production connection. SP-08.2–08.9 prior PARTIAL states unchanged. SP-08.11 PARTIAL, SP-08.12 NOT_STARTED (upgrade/rollback/production acceptance needs separate authorization; native gates remain). Original 74 Track A slices, 63 formal cases, Track B B0–B7 NOT_STARTED, 12 pending ADRs, unresolved permanent rejection policy, thresholds and all deferred gates preserved. Schema 47, LIVE_UPLOAD_QUALIFIED=False, scope_complete=false, full_regression_green=false, release_eligible=false, formal new PASS=0. No production install/deployment, service/network/account/disk/Git change. See `sensor_probe/TRACK_A_SP0811_LOCAL_SOAK_QUEUE_DRAIN.md`. Earlier checkpoint bytes below remain historical.

---

## Current development checkpoint — SP-08.10 PostgreSQL role / migration (2026-12-09 Taipei)

**BLOCKED_ENVIRONMENT / NATIVE NOT_RUN / FORMAL NOT_PASS / Production NO-GO.** Exact sole parent SP-08.9 SHA-256 `15fee44f2efb7b95e3a2b36ddb1b3f0bc18ce249a6d68cda3802024ae5584eaf`. Authorized local contract tests only; exact parent 46 existing tests PASS (0 FAIL/ERROR/SKIP), no new tests or reproduced product defect. Nonprivileged nobody, private scratch HOME/TMPDIR, stripped environment, no-new-privs and detached Python audit guard rejects network and subprocess calls; not OS sandbox. Local test doubles and SQL/source contracts cover bootstrap preflight, split credentials, runtime no-DDL and pending-migration fail-closed, legacy conversion cutover, backup manifest/restore orchestration, projection/search SQL and target CONNECT ACL; one real SQLite schema47 repeated initialization and Direct compatibility test. Native PG not attempted: postgres/psql/initdb/pg_ctl/pg_dump/pg_restore missing, pg_config bindir absent, psycopg/psycopg2 absent, no authorized independent disposable instance. 28 native test function definitions inventoried NOT_RUN, not collected node count. Native owner migration/idempotence, effective privileges, role denial, S-014/S-015, C-009, F-016 and all formal cases remain NOT_PASS. No actual PG connection, SQL execution against server, production database use, dependency install, role/ACL change, system/service/network/disk/account/Git/deployment changes. Documentation-only derivative; final clean-extract evidence detached. Prior checkpoints and full historical evidence retained. SP-08.1 BLOCKED_ENVIRONMENT; SP-08.2–08.9 prior PARTIAL states unchanged; SP-08.10 BLOCKED_ENVIRONMENT (local contract PASS); SP-08.11–12 NOT_STARTED. Next original SP-08.11 24h/72h soak and queue drain only with separate authorization, bounded local measurement distinct from formal soak; do not repeat blocked native PG checks without changed environment. Original 74 Track A slices, 63 formal cases, 8 Track B phases (NOT_STARTED), 12 pending ADRs, unresolved A/B permanent rejection policy, unapproved telemetry thresholds, Phase7 bounded closure, all deferred gates remain. Schema 47, LIVE_UPLOAD_QUALIFIED=False, scope_complete=false, full_regression_green=false, release_eligible=false, formal new PASS=0. See `sensor_probe/TRACK_A_SP0810_POSTGRESQL_CONTRACT.md`. Earlier checkpoint bytes below remain historical.

---

## Current development checkpoint — SP-08.9 Multi-Site identity / search / assignment (2026-12-09 Taipei)

**PARTIAL_LOCAL_MULTI_SITE / formal NOT_PASS / Production NO-GO.** Sole exact SP-08.8 parent SHA-256 `2f00f1d034b95639bee66ea47a1e140577870ff0131d6ad02159708aff19e045`. Authorized isolated local qualification only. Exact parent 79 selected PASS (66 existing + 13 detached), one known missing-Flask case deselected, zero FAIL/ERROR/SKIP, 198 existing datetime deprecation warnings. Preliminary root run and repeated unprivileged run both passed; final clean-extract evidence detached. No reproduced product defect; no runtime, existing test, config, installer or Unit changes. Real scratch SQLite: overlapping IPv4 and IPv6, identical Batch/Event IDs and payload across three independent Probe namespaces (two Sites), Direct Syslog NULL provenance, Site/Probe/origin/peer filters including IPv6 normalization, actor versus observed peer, cross-Site mismatch empty result, five body identity forgery cases atomically refused, Probe peer change preserves original stored receipt and Site identity, staged assignment persistence/reload/worker selection/legacy Direct pin/removal/stale form/invalid worker refusal, explicit coverage wrong-Site and nonowner refusal/immutable ownership, preexisting overlap cannot be silently assigned, COPY archive with two Sites and Direct event preserves hot/cold projection and restores one or both missing Probe rows exactly, inputs pinned and unchanged, reconcile stored=2. Existing real three-thread DurableIngest multi-Site test, extracted dashboard query/paging, saved view validation, scoped threshold/SAAC, multi-segment offline recovery and PG query/controlled orchestration cases included. No automatic owner transfer, failover, raw cross-Probe dedup, online restore, MOVE for Probe evidence or new permissions. Existing archive fixtures clear event_work to model resolved work; no claim of downstream effect execution. Direct authenticated_accept and extracted query functions not native HTTP/browser. C-001–004/C-006–008/C-010/S-004/S-005 have local evidence only; C-005 native HTTP and C-009 native PostgreSQL NOT_RUN. All formal cases retain NOT_PASS; no qualification promotion. SP-08.1 BLOCKED_ENVIRONMENT; SP-08.2/08.3 PARTIAL_LOCAL_MEASUREMENT (3930 UDP drops/ancillary zero and 11328 Journal backlog retained); SP-08.4 PARTIAL_LOCAL_RECOVERY; SP-08.5 PARTIAL_LOCAL_DB_RECOVERY; SP-08.6 PARTIAL_LOCAL_CRASH_RECOVERY; SP-08.7 PARTIAL_LOCAL_REPLAY_CONFLICT; SP-08.8 PARTIAL_LOCAL_TLS_CREDENTIAL_SECURITY; SP-08.9 PARTIAL_LOCAL_MULTI_SITE; SP-08.10–12 and Track B NOT_STARTED. Original 74 Track A slices, 63 formal cases, eight Track B phases, 12 pending ADRs, unresolved A/B permanent rejection policy, unapproved telemetry thresholds, Phase 7 bounded FUNCTIONALLY_CLOSED, prior native gates and all deferred items preserved. Schema 47, LIVE_UPLOAD_QUALIFIED=False, scope_complete=false, full_regression_green=false, release_eligible=false, formal new PASS=0. No production service/network/account/disk/DB/dependency/Git/installation changes. Next SP-08.10 PostgreSQL role/migration only with separate authorization and an independent disposable instance; no production PG or new dependency installation. See `sensor_probe/TRACK_A_SP089_LOCAL_MULTI_SITE.md`. All previous checkpoint bytes below retained as history (older status tables are historical where inconsistent).

---

## Current development checkpoint — SP-08.8 local TLS / Authentication / Credential Rotation / Revocation (2026-12-09 Taipei)

**PARTIAL_LOCAL_TLS_CREDENTIAL_SECURITY / formal NOT_PASS / Production NO-GO.** Sole exact SP-08.7 parent SHA-256 `4c601f717d608d076ef4dd1fdec5065edae44664a54d94c702313c07c46fde29`. User authorized bounded isolated local qualification only. Parent final 80 selected PASS (45 existing + 35 detached), three known Flask cases deselected, zero final FAIL/ERROR/SKIP; 207 existing datetime deprecation warnings. Initial harness run 61 PASS/15 FAIL: generated test certificates lacked strict AKI/SKI extensions and upload worker intentionally normalizes SSL exceptions. Fixed detached fixture only, retained sanitized original logs/XML; intermediate 76 PASS, then four additional cases. No product code, existing test, config, installer or Unit changes. Actual loopback TLS Enrollment/Control/Upload: unknown CA, wrong SAN hostname, expired and future leaf refusal (12 cases, no HTTP handler, no new Journal row); TLS1.2 and 1.3 valid negotiated by all three clients; four invalid origins. Four register/confirm before/after response-loss boundaries recovered same durable candidate using reconstructed ControlLoop; two injected local persist failures before enrollment write / candidate clear recovered same replacement. No new credential issuance, old credential revoked after confirm; 900s replacement expiry boundary refused, still-valid old credential remains active. Three offline disable/revoke/site-disable cases: prior accepted Event stored, unacknowledged pending Event retained, subsequent attempts denied. Pending/replacement/revoked credentials cannot upload. Two controlled concurrent admissions before disable/revoke commit retained accepted evidence; post-commit replay denied. Rotation switch exact pending batch replay returned same original receipt, one Log. Scoped logical Central sensor-table plaintext scan and Inventory/Audit redaction passed; not full log/support-bundle or physical storage scan. Existing enrollment replay, cross-Probe identity, policy/expiry/rollback and TLS tests retained. Direct authenticated_accept/loopback stdlib adapter bypasses native routing only for isolated testing; LIVE_UPLOAD_QUALIFIED never toggled. No genuine native Flask/Waitress HTTP, PostgreSQL, browser auth/CSRF, deployed CA/proxy, certificate revocation infrastructure, actual power loss, full regression or formal qualification. F-005–008/F-017/F-018, S-001–007/S-012/S-016–018, R-008 remain formal NOT_PASS (partial evidence only). SP-08.1 BLOCKED_ENVIRONMENT; SP-08.2/08.3 PARTIAL_LOCAL_MEASUREMENT (3930 UDP drops/ancillary zero and 11328 Journal backlog retained); SP-08.4 PARTIAL_LOCAL_RECOVERY; SP-08.5 PARTIAL_LOCAL_DB_RECOVERY; SP-08.6 PARTIAL_LOCAL_CRASH_RECOVERY (actual reboot/physical ENOSPC/power-loss NOT_RUN); SP-08.7 PARTIAL_LOCAL_REPLAY_CONFLICT; SP-08.8 PARTIAL_LOCAL_TLS_CREDENTIAL_SECURITY; SP-08.9–12 and Track B NOT_STARTED. Original 74 Track A slices, 63 formal cases, eight Track B phases, 12 pending ADRs, A/B permanent rejection policy unresolved, telemetry thresholds unapproved, Phase 7 bounded FUNCTIONALLY_CLOSED retained. Schema 47, LIVE_UPLOAD_QUALIFIED=False, scope_complete=false, full_regression_green=false, release_eligible=false, formal new PASS=0. No production service/network/account/disk/DB/dependency/Git/installation changes. Next SP-08.9 Multi-Site identity/search/assignment only after separate authorization. See `sensor_probe/TRACK_A_SP088_LOCAL_TLS_CREDENTIAL_SECURITY.md`. Earlier checkpoints below remain historical, not deleted or promoted. Candidate clean-extract results in detached evidence.

---

## Current development checkpoint — SP-08.7 local Duplicate / Replay / Conflict (2026-12-09 Taipei)

**PARTIAL_LOCAL_REPLAY_CONFLICT / formal NOT_PASS / Production NO-GO.** Sole exact SP-08.6 parent SHA-256 `41eebe92d7d758ff28be1074fad1643ce3a6c859c155a7c4874a98702073d738`. User authorized bounded isolated local qualification only. Exact parent: 99 selected PASS (81 existing + 18 detached cases), one known Flask case deselected, zero FAIL/ERROR/SKIP. Existing product code/tests/config/installer/Units unchanged; no confirmed defect reproduced. New cases: five content fields (raw, received_at, sender IP/port, transport), each in pending and stored state, late conflict following new event; three same-batch payload hash variations (order/time/raw), identical replay before/after drain; eight synchronized distinct-batch admissions for same Event ID (one 202, seven 409 pending conflicts), then eight successful stored replays (one original receipt, seven duplicate-only batches); mixed pending/new atomic refusal, stored/new acceptance and duplicate-only; cross-Probe credential mismatch 403 and legacy isolated per-Probe identity namespace; replay after application commit before Journal ACK without re-extraction; malformed duplicate event ID 400. Snapshot equality over seven Journal/Ledger tables and three application tables on selected rejected/replayed calls; 34 synthetic events across 18 independent datasets, all final Queue/Journal backlogs zero, exact probe/event/raw and log/receipt/work counts, SQLite integrity OK. Direct authenticated_accept uses return/rejection status codes, not native HTTP; existing selected loopback TLS tests included. Duplicate-only fresh batches get their own receipts; original same-batch replay returns original receipt and evolving stored flag. No global raw dedup, no new ownership policy, no permanent rejection auto-split/re-ID/drop. See detached final clean-extract results. F-011–014, F-020, S-004, R-004, R-011 remain formal NOT_PASS. No actual native HTTP/PostgreSQL, deployment, downstream full detection/alert side effects, full regression or formal qualification. SP-08.1 BLOCKED_ENVIRONMENT; SP-08.2/08.3 PARTIAL_LOCAL_MEASUREMENT (3930 UDP drops/ancillary zero and 11328 Journal backlog retained); SP-08.4 PARTIAL_LOCAL_RECOVERY; SP-08.5 PARTIAL_LOCAL_DB_RECOVERY; SP-08.6 PARTIAL_LOCAL_CRASH_RECOVERY (actual reboot/physical ENOSPC/power-loss NOT_RUN); SP-08.7 PARTIAL_LOCAL_REPLAY_CONFLICT; SP-08.8–12 and Track B NOT_STARTED. Original 74 Track A slices, 63 formal cases, eight Track B phases, 12 pending ADRs, A/B permanent rejection policy unresolved, telemetry thresholds unapproved, Phase 7 bounded FUNCTIONALLY_CLOSED retained. Schema 47, LIVE_UPLOAD_QUALIFIED=False, scope_complete=false, full_regression_green=false, release_eligible=false, formal new PASS=0. No production service/network/account/disk/DB/dependency/Git/installation changes. Next SP-08.8 TLS/auth/rotation/revocation only after separate authorization. See `sensor_probe/TRACK_A_SP087_LOCAL_REPLAY_CONFLICT.md`. Earlier checkpoints below remain historical, not deleted or promoted.

---

## Current development checkpoint — SP-08.6 local Probe Crash Recovery (2026-12-09 Taipei)

**PARTIAL_LOCAL_CRASH_RECOVERY / formal NOT_PASS / Production NO-GO.** Sole exact parent SP-08.5 SHA-256 `d1819104d669092b0640783a5ebc24164f88f6b24a5b59d97c51913a511ce64d`. User authorized bounded isolated local tests only. SP-08.5 parent campaign: 69 PASS, 1 known Flask case deselected, 0 FAIL/ERROR/SKIP. Includes both previously deferred Central store/receipt process-kill cases, actual Probe Collector SIGKILL/restart, writer lock, logical row/byte refusal, real TCP capacity refusal, injected disk watermark/budget refusal, real SQLite SQLITE_FULL from max_page_count (not physical ENOSPC), and five detached owned-child SIGKILL scenarios: persisted pending batch reopen, before/after retirement COMMIT, before/after Queue.append COMMIT. Existing code/fixtures retained. Five detached scenarios reconcile 13 synthetic events with original pending batch hash, committed Event IDs, exact retained Queue rows, no duplicate receipts/work, zero final Queue/Journal backlog. Before append COMMIT the interrupted uncommitted event is not durable and is explicitly submitted again by fixture; no claim of retaining uncommitted input. Before retire COMMIT the original accepted batch is replayed and original receipt returned; after retire COMMIT only tail remains. Actual child death at a controlled trace boundary is not physical power loss or a reboot; direct authenticated_accept fixture is not native HTTP. Exact candidate clean-extract results are in detached evidence. No reproduced product defect; no product code, test definitions, config, Unit or installer changes. R-003/R-005/R-006/R-009 remain formal NOT_PASS; no native process/service/reboot/physical ENOSPC/power-loss qualification. SP-08.1 BLOCKED_ENVIRONMENT; SP-08.2/08.3 PARTIAL_LOCAL_MEASUREMENT (3930 UDP drops/ancillary zero and 11328 Journal backlog preserved); SP-08.4 PARTIAL_LOCAL_RECOVERY; SP-08.5 PARTIAL_LOCAL_DB_RECOVERY, R-007 formal NOT_PASS. SP-08.7–12 and Track B NOT_STARTED; Phase 7 bounded FUNCTIONALLY_CLOSED, no nonessential Installer expansion. Original 74 slices/63 cases/8 Track B phases/12 pending ADRs and unresolved A/B rejection/telemetry thresholds preserved. Schema 47, LIVE_UPLOAD_QUALIFIED=False, scope_complete=false, full_regression_green=false, release_eligible=false, formal new PASS=0, Production NO-GO. No production service/account/network/disk/DB/Git/dependency changes or installation. Next original slice SP-08.7 Duplicate/replay/conflict only with separate user authorization. See `sensor_probe/TRACK_A_SP086_LOCAL_CRASH_RECOVERY.md`; previous checkpoint text is historical, not deleted.

---

## Current development checkpoint — SP-08.5 local Central Outage & DB Outage (2026-12-09 Taipei)

User authorized bounded local recovery tests only. Sole parent SP-08.4 exact source SHA-256 `fa431563679b581ab80739e54ddae602b2881b5609ce2986171f5b32695f5261`. Retain SP-08.1 BLOCKED_ENVIRONMENT and isolated environment review; SP-08.2 PARTIAL_LOCAL_MEASUREMENT (166/4096 UDP persisted, 3930 socket drops, ancillary counter zero); SP-08.3 PARTIAL_LOCAL_MEASUREMENT (4 Probe 1694.59 ACK EPS vs 331.21 stored EPS, 11328 Journal backlog); SP-08.4 PARTIAL_LOCAL_RECOVERY (six prior TLS network-fault observations). Original evidence remains intact. SP-08.5 uses existing Registry, Queue, TLS fixture, Journal/Ledger, Storage transaction and source retry records: controlled endpoint stop/reopen with retained accepted backlog, real scratch SQLite competing writer lock causing Registry unavailable and failed storage, and actual TEMP receipt-insert trigger forcing transaction rollback on the second processed event. Detached driver uses the existing worker failure/acknowledge ordering, actual retry wait and Journal reopen. The parent observations reconciled 832 events per scenario; 256 already ACKed events were recovered without retransmitting their batch. See detached candidate evidence for exact new run. No autonomous service/process restart or PostgreSQL qualification claim. Fixture maps SQLite lock error to generic 503 consistent with source blueprint; no real Flask dispatch. No product code, configuration, Unit or test definitions changed. Phase 7 approved bounded functional closure retained. SP-08.5 PARTIAL_LOCAL_DB_RECOVERY, formal NOT_PASS; SP-08.6–12 and Track B NOT_STARTED. Original 74 slices, 63 cases, 12 pending ADRs retained; schema 47, LIVE_UPLOAD_QUALIFIED=False, scope_complete=false, full_regression_green=false, release_eligible=false, formal new PASS=0, Production NO-GO. No thresholds, production DB access, host changes, installation, dependency changes or deployment. See `sensor_probe/TRACK_A_SP085_LOCAL_CENTRAL_DB_RECOVERY.md`; earlier checkpoints below are historical where inconsistent.

---

## Current development checkpoint — SP-08.4 local Network Interruption & Recovery (2026-12-09 Taipei)

User authorized bounded local recovery tests only. Sole parent SP-08.3 exact source SHA-256 `5ae1113d6b205dc4090d959ab0b3559b4f784b7124d46f0818bb1ed4bdc24c8a`. SP-08.1 remains BLOCKED_ENVIRONMENT; retain raw qualification and environment review without rerunning blocked tests. SP-08.2 PARTIAL_LOCAL_MEASUREMENT: UDP burst 166/4096 persisted, 3930 socket drops with ancillary counter zero. SP-08.3 PARTIAL_LOCAL_MEASUREMENT: 4-Probe candidate 1694.59 ACK-retired EPS vs 331.21 stored EPS, 11328 pending Journal events drained after uploads stopped. Preserve previous evidence without claiming formal PASS. SP-08.4 uses detached adaptation of existing TLS fixture, real independent SQLite Queue, transport, Registry, Journal/Ledger, Storage. Controlled listener closure/rebind, lost response after durable acceptance, truncated response after acceptance with Central drain before replay; persistent batch reconstructed after local Queue close/reopen; actual retry_delay wait and complete backlog drain. See detached actual evidence for results. Not real WAN, automatic ControlLoop scheduling, native HTTP deployment or crash/power-loss qualification. No product code/config/tests/Unit changes. Phase 7 approved bounded functional closure retained. SP-08.4 partial local recovery evidence, formal NOT_PASS; SP-08.5–12 and Track B NOT_STARTED. Original 74 slices, 63 cases, 12 pending ADRs retained; schema 47, LIVE_UPLOAD_QUALIFIED=False, scope_complete=false, full_regression_green=false, release_eligible=false, formal new PASS=0, Production NO-GO. No thresholds, host changes, installations, dependency changes or deployment. See `sensor_probe/TRACK_A_SP084_LOCAL_NETWORK_RECOVERY.md`; earlier checkpoints below are historical where inconsistent.

---

## Current development checkpoint — SP-08.3 local Multiple Probe Concurrency (2026-12-09 Taipei)

User authorized bounded local measurements only. Sole parent SP-08.2 exact source SHA-256 `b3a579a893d6205f4ab9ef5343da97715c5f11922b2d935380449b4feda89234`. SP-08.1 remains BLOCKED_ENVIRONMENT; preserve isolated environment review without rerunning blocked tests. SP-08.2 PARTIAL_LOCAL_MEASUREMENT: UDP burst 166/4096 persisted, 3930 socket drops with ancillary counter zero; retain original evidence. SP-08.3 uses detached adaptation of existing matched TLS benchmark, real Registry, independent Queue/transport workers, shared SQLite Journal/Ledger and one existing Storage drain consumer. Exploratory 1/2/4 equal-offer workloads are not capacity thresholds. See detached execution evidence for actual results, failures and reconciliation. No product code, tests, config or Unit changes. Phase 7 functional closure and approved responsibility contract retained. SP-08.3 formal gate NOT_PASS; SP-08.4–12 and Track B NOT_STARTED. Original 74 slices, 63 cases, 12 pending ADRs preserved; schema 47, LIVE_UPLOAD_QUALIFIED=False, scope_complete=false, full_regression_green=false, release_eligible=false, formal new PASS=0, Production NO-GO. No native qualification, installation, dependency changes or deployment. See `sensor_probe/TRACK_A_SP083_LOCAL_CONCURRENCY.md`; older checkpoint sections below are historical where inconsistent.

---

## Current development checkpoint — SP-08.2 local EPS / burst measurement (2026-12-09 Taipei)

User authorized bounded local measurement only. Sole parent SP-08.1 exact source SHA-256 `ef440086ff4600c73ffa37d307371d7b37924fe094e36c288d5df522b5f43dc1`. SP-08.1 remains BLOCKED_ENVIRONMENT; detached isolated test environment review retained, not rerun. SP-08.2 uses existing Central benchmark runner and historical matched TLS/SQLite fixture plus a detached local driver for existing Collector/Queue; see detached actual evidence for execution results and limits. No numeric production acceptance thresholds approved. No native target OS/database/network qualification or live upload activation; no product code/test definition/config/Unit changes in this documentation-only derivative. Phase 7 approved functional closure and responsibility contract retained. SP-08.2 formal gate NOT_PASS, SP-08.3–12 and Track B NOT_STARTED. Original 74 slices, 63 cases, 12 pending ADRs preserved; schema 47, LIVE_UPLOAD_QUALIFIED=False, scope_complete=false, full_regression_green=false, release_eligible=false, formal new PASS=0, Production NO-GO. No installation, dependency changes or deployment. See `sensor_probe/TRACK_A_SP082_LOCAL_EPS_BURST.md`; older checkpoint sections below are historical where inconsistent.

---

## Current development checkpoint — SP-08.1 Source-level Qualification (2026-12-09 Taipei)

Phase 8 SP-08.1 source-level functional regression/API contract work started by explicit user authorization; no native installation/deployment authorization. Sole parent Phase 7 Final Functional Closure SHA-256 `0eb33c2d590c6bf38b70be029c286f7915de3e83bd3e8a74bbc33d1b77592901`. Exact parent campaign attempted all 117 top-level test modules individually; reconciled unique actual test cases: 1170 PASS, 3 FAIL (missing Flask), 18 SKIP, plus 20 module collection errors (missing Flask/Werkzeug) and one PostgreSQL module collection skip (missing psycopg2). Among 42 dedicated Probe modules: 838 PASS, 16 SKIP, 0 FAIL/ERROR. Initial package preflight refused an unsafe scratch HOME ancestor; corrected test environment only, 20/20 retry PASS. 36 initially root-skipped fence cases passed on reviewed scratch-only privileged retry. No product defect established by these observations; no product code, test definition, config, Unit, privilege, schema or protocol change. This documentation-only derivative's actual results are detached and must not be inferred from parent counts. SP-08.1 remains partial/blocked by dependencies and native gates; no formal PASS. Phase 7 approved bounded functional closure and installer/operator contract retained, no nonessential installer expansion. Formal Phase 4/5/6/7/8 exits NOT_PASS; SP-08.2–12 NOT_STARTED as formal campaigns, Track B NOT_STARTED. Original 74 slices, 63 formal qualification cases, 12 pending ADRs preserved. Schema 47, LIVE_UPLOAD_QUALIFIED=False, scope_complete=false, full_regression_green=false, release_eligible=false, formal new PASS=0, Production NO-GO. See `sensor_probe/TRACK_A_SP081_SOURCE_QUALIFICATION.md` and detached evidence. Previous checkpoint sections below are historical where inconsistent.

---

## Current development checkpoint — Phase 7 Final Functional Closure (2026-12-09 Taipei)

User approved final responsibility contract: Installer owns artifact integrity, security validation, fixed managed paths and lifecycle integration; operator owns actual Configuration, CA trust, Enrollment, Capability Profile and native systemd operations. Stop adding nonessential installer automation. Phase 7 bounded source scope is FUNCTIONALLY_CLOSED / IMPLEMENTED_TESTING_DEFERRED (8/8); P7-F01/F02 corrected; P7-O01/O02/O03 and OBS-01–04 disposition accepted within this scope. This closes the known source-functional scope only, not formal Phase 7 exit. See `sensor_probe/TRACK_A_PHASE7_FINAL_FUNCTIONAL_CLOSURE.md`. Unknown partial/custom deployments HOLD; no auto-repair, purge, service activation, or trust expansion. Exact parent Deployment Contract source and its historical actual evidence remain authoritative for the unchanged runtime; documentation-only derivative does not inherit test PASS as new results. Formal Phase 4/5/6/7 exits remain NOT_PASS; Phase 8 and Track B NOT_STARTED; original 74 slices/63 qualification cases and 12 pending ADRs preserved. Schema 47, LIVE_UPLOAD_QUALIFIED=False, scope_complete=false (overall product), full_regression_green=false, release_eligible=false, formal new PASS=0, Production NO-GO. Native installation and qualification remain deferred; no authorization to install, activate or enter Track B. Earlier checkpoint sections below are historical where inconsistent.

---

## Current P7-O03 — minimal deployment contract correction (development only)

Fixed managed path approved: `--check/--install --managed` must specify exactly `/opt/mini-siem-probe` as `--destination-dir`. No alternate managed paths; the separate nonmanaged development mode is retained. Before creating any account or publishing code, the fresh managed entry refuses existing state root, physical mask, fixed vendor Unit (even an exact Unit or dangling symlink), retained-code evidence, or active application. Never remove these to force a fresh installation; use the applicable existing lifecycle operation or HOLD for review. No service-manager state is inferred from file presence.

Ordered operator procedure, **only after separate future deployment approval**:

1. Prepare a trusted root-managed application directory using ordinary administration. Verify installer/package and `.pyz` against independently trusted pins.
2. Use existing `--check --managed --payload mini-siem-probe.pyz --sha256 <trusted-pyz-sha256> --destination-dir /opt/mini-siem-probe`; then use `--install` only when authorized. Explicit `--reuse-service-account` is required for a validated existing account. No automatic adoption of unknown partial state.
3. Use metadata-only `--check-layout --managed --reuse-service-account` (no application pin). To create missing directories, use `--prepare-layout --managed --reuse-service-account --installed-sha256 <trusted-active-pyz-sha256>`. This requires existing safe pinned code and the existing application-directory flock; it will not create state directories before code publication. Retry with the exact pin for known safe partial layout; never reinitialize or remove state. It does not inspect private data contents or claim readiness.
4. Use `config.managed.example.json` as the managed starting template; set site listeners and limits as appropriate and retain fixed queue path `/var/lib/mini-siem-probe/queue`. Keep `config.example.json` unchanged for development. Supply root-managed `config.json`, literal `service.env` and optional trusted CA under the existing owner/mode contract. Existing collector validation and explicit Queue/Enrollment commands apply; no new generator or automatic trust/credential creation.
5. Use the already implemented persistent-mask and exact pinned Unit preparation workflow; review effective Unit/Drop-in and actual capability requirements. Native systemd actions and installation qualification are separately authorized and deferred. Do not use Unit staging as readiness evidence.

Fixed path scope approved; broader final operator-versus-automation scope approval still pending. No new framework, slice, state format or service behavior. Production NO-GO. Prior sections below are historical where inconsistent.

---

## Current P7-O03 — exact Vendor Unit preparation (development only)

This is file-only preparation, not service readiness or approval to install. After fresh code publication (before state root creation), use existing layout preparation with the trusted active application pin, then supply site config, literal service.env and optional trusted CA under documented permissions. For a known partial setup, verify the actual existing application and identity against trusted pins; resume missing safe directories using existing `--prepare-layout`; never use fresh install over existing code or delete retained state. For a preserved initialized deployment use explicit `--reinstall`, not fresh install. Existing collector init and enrollment CLIs are explicit operator actions only for confirmed fresh state. The optional low-port drop-in remains operator selected against the actual threshold; never grant extra capability automatically.

After separate future deployment authorization, and once the fixed layout metadata and root-managed config files exist, the operator establishes the persistent physical mask and verifies the unit is stopped/job-free (including systemd manager state). The same Installer can then check or stage the exact shipped Vendor Unit:

```sh
python3 -I -S -B install_probe.py --check-unit --managed --reuse-service-account \
  --installed-sha256 <verified-active-pyz-sha256> \
  --unit-payload mini-siem-probe.service --unit-sha256 <verified-shipped-unit-sha256>
```

Use `--prepare-unit` only with explicit authorization. Writes only the exact pinned `/usr/lib/systemd/system/mini-siem-probe.service` root:root 0644, no replacement, via existing atomic publication/fsync. Matching existing Unit is verified and synced, not rewritten; incomplete/foreign/custom/multi-link unit refuses. Retain physical `/etc/systemd/system/mini-siem-probe.service -> /dev/null`, drop-ins and all state. `--check-unit` does not publish. Layout/config metadata and environment syntax/fingerprint are checked; this does not parse config contents, validate queue/credential, attest effective systemd configuration or guarantee service startup. Private locks are not created or acquired for Unit-only publication; the service remains masked and root must exclude manual launchers and concurrent lifecycle/config operations. No daemon-reload, enable, unmask, start, stop, or native qualification. Operator owns actual service manager changes after separate approval, effective Unit/override inspection and runtime preflight. Unknown partial installation and custom Units remain HOLD rather than auto-repaired. P7-O03 scope review executed; bounded Unit publication implemented; native/installation/full regression remain deferred. Production NO-GO. Prior sections below historical where inconsistent.

---

## Current Phase 7 residual lifecycle integration — development only

The fixed managed deployment path cannot use the unmanaged development mode. Fresh managed code publication precedes layout preparation and refuses an existing state root (even empty), persistent mask, or retained code. Existing state must not be deleted to bypass the guard. Partial or custom provisioning is still outside the approved automatic lifecycle scope. No operation below installs a Unit or starts a service.

### P7-O01 — state-adopting reinstall

Future authorized use only, with the fixed deployment path, complete initialized private state, cleanly stopped persistent physical mask, and existing account and dual locks. Obtain the trusted exact former application from the previous delivery/evidence and its separately verified SHA-256. The reference is operator-attested, not proof of former execution or a signature. Both candidate and reference archives are verified; the seven state/contract modules must be identical. The candidate itself must return the existing read-only compatibility receipt under the dedicated UID. A known legacy reference is permitted but the candidate must support the checker. Same-byte reinstall is allowed. No overwrite, automatic fallback or data migration. `--check-reinstall` may stage temporary code but does not publish active code. Use `--reinstall` only when separately authorized. The mask, all retained code, configuration and private state remain intact. The operator must separately arrange exact Unit placement and qualification.

```sh
python3 -I -S -B install_probe.py --check-reinstall --managed --reuse-service-account \
  --payload <candidate-pyz> --sha256 <candidate-sha256> \
  --reference-payload <former-pyz> --reference-sha256 <former-sha256>
```

### P7-O02 — explicit retained-code archive before subsequent upgrade

Future authorized use only. Verify active and each fixed retained code pin from trusted artifacts. `--check-archive-retained` inspects without archiving. `--archive-retained` copies fixed `mini-siem-probe.previous.pyz` and optional `mini-siem-probe.rollback-from.pyz` into independent root-owned, 0640 role/digest-named `retained-*.pyz` files in the existing app directory. Exact matching existing archive is reused without overwrite; partial/foreign files refuse. The archive file and directory are fsynced and inventory checked before removing only the verified original slot. Check/apply hold the existing mask, account/layout, application flock and dual state locks, check current configuration and the active application's read-only compatibility receipt. A newly reinstalled compatible active may differ from both retained versions; the archive is byte preservation, not a chronological audit or historical rollback attestation. If active is the exact known legacy app without checker, require the retained source with all runtime modules identical; if no retained source exists (complete pre-cutover interruption), explicit `--payload` and `--sha256` designate a compatible candidate used only for the read-only checker. All runtime modules must match the legacy app; no candidate cutover occurs. Other active applications must use their own checker. The archive is not automatic upgrade approval or arbitrary historical rollback admission.

```sh
python3 -I -S -B install_probe.py --check-archive-retained --managed --reuse-service-account \
  --installed-sha256 <active-sha256> --previous-sha256 <previous-sha256> \
  --rollback-from-sha256 <rollback-source-sha256-if-present>
```

Omit `--rollback-from-sha256` only when the fixed rollback source is absent and no such slot is being archived. Apply via `--archive-retained` only after explicit approval. A retry with same exact pins can finish verified partial disposition or observe already archived bytes. Existing code-only upgrade still refuses occupied fixed slots and validates the next candidate normally. Archived bytes are retained indefinitely in this scope; no purge, count-based retention, automatic deletion or automatic service operation. Equal bytes for the same role reuse the same archive; archive names do not record occurrence counts or timestamps. Full/partial write failures may leave an untrusted archive requiring review; no blind repair. Native and power-loss qualification remain open. Root and manual launchers must be excluded as in existing offline lifecycle contract.

P7-O01/O02 bounded product source implemented; P7-O03 OPEN_SCOPE. Phase 7 formal exit NOT_PASS. Schema 47, LIVE_UPLOAD_QUALIFIED=False, Production NO-GO. Previous sections below historical where inconsistent.

---

## Current Phase 7 integrated functional review (development only)

SP-07.6/07.7 now use the same physical persistent mask verification as SP-07.8: in addition to stopped/masked systemctl state require the root-owned `/etc/systemd/system/mini-siem-probe.service` symlink to `/dev/null`. Use the exact shipped vendor Unit at `/usr/lib/systemd/system/mini-siem-probe.service` for this candidate; reserve the local path for the mask, not a second copy of the Unit. Optional drop-in remains under `/etc/systemd/system/mini-siem-probe.service.d/`. Existing custom local Units require explicit review, never automatic relocation. Do not perform these actions on a host until installation is approved.

Phase 7 review executed, functional closure PARTIAL_WITH_CORRECTION: 8/8 bounded source implementations, but safe data-adopting reinstallation and retained-code disposition for a further upgrade remain open. `--install` is fresh-code publication, not approved adoption of preserved data after uninstall. Never delete Queue, credential or retained code to bypass these gaps. Manual provisioning and native qualification remain outstanding. Phase 7 formal exit NOT_PASS; Phase 8/Track B NOT_STARTED. Schema 47, LIVE_UPLOAD_QUALIFIED=False, Production NO-GO. Earlier checkpoints below historical where inconsistent.

---

## Current SP-07.8 — bounded safe uninstall (development only)

User-approved Existing Implementation Reuse & Deployment Integration. SP-07.8 extends the existing Probe installer for explicit pinned offline safe uninstall of initialized, cleanly stopped managed deployments. Reuse account/layout validation, application-directory flock, persistent mask and dual existing state locks; require a physical root-owned /etc systemd mask. Read-only queue summary under the dedicated UID reuses existing Queue and pending-prefix validators; counts are observations, not delivery receipts. Remove only pinned active application and, when present and explicitly pinned, exact shipped vendor unit in /usr/lib/systemd/system. Preserve mask, configuration/CA/environment, queue/credential/control/LKG/locks, account, retained code, drop-ins, enablement links and all unrelated files. No purge, restart, daemon reload, Central mutation or state restoration. Missing/unsafe/partial state fails closed; active code already absent is observation only (queue UNKNOWN), never a delivery claim. Phase 7 has 8/8 bounded source implementations; integrated closure review pending, formal exit NOT_PASS. Original 74 slices/63 cases preserved; 12 ADRs and permanent rejection/telemetry policies pending. Schema 47, LIVE_UPLOAD_QUALIFIED=False, scope_complete=false, full_regression_green=false, release_eligible=false, Production NO-GO. Phase 8 and Track B NOT_STARTED. Exact revision test evidence is detached; prior status/test results below are historical. Installation and native qualification deferred, not waived.

See `sensor_probe/TRACK_A_PHASE7_UNINSTALL_INTEGRATION_STATUS.md` in complete source for exact operation prerequisites and refusal cases. The existing installer exposes `--check-uninstall` / `--uninstall`, with explicit `--managed --reuse-service-account --installed-sha256` and optional exact shipped `--unit-sha256` for a vendor unit. No purge or automatic service operation. Keep persistent `/etc/systemd/system/mini-siem-probe.service -> /dev/null`. No live usage approved. Prior package documentation below is historical where inconsistent.

---

# Current SP-07.7 — code-only rollback (development / NO-GO)

The existing installer adds explicit root-only offline rollback preflight and
cutover using current-state validation and existing locks. The two pins are
from trusted artifacts, NOT inferred from files on the host. Example for
future separately authorized use only:

```
python3 -I -S -B install_probe.py --check-rollback --managed --reuse-service-account \
    --installed-sha256 <verified-upgrade-source-pyz-sha256> \
    --previous-sha256 <verified-previous-pyz-sha256>
```

Use `--rollback` instead of `--check-rollback` only after explicit approval.
Both require a stopped persistently masked, job-free unit, safe fixed layout
and the existing control and writer locks. No payload/destination override.
The source pin remains the same on retry, even after previous becomes active.
Exact SP-07.4/07.5 pyz predates the compatibility checker: it may be restored
only when all runtime modules match the current app byte-for-byte and current
state validation succeeds. Other targets must also pass their own checker.
Never restore older data, retire events, reset identity, change credentials or
start services. Retain `mini-siem-probe.previous.pyz` and independent
`mini-siem-probe.rollback-from.pyz`; no automatic deletion or overwrite.
`PREVIOUS_ACTIVE_*_NO_CUTOVER` is an observed file state only, not a readiness
or historical phase receipt. Incomplete or unknown files require explicit
review, including possible leftover staging files. Retained versions block
new upgrades pending reviewed disposition. See the source status document
`sensor_probe/TRACK_A_PHASE7_ROLLBACK_INTEGRATION_STATUS.md` for limitations.
Earlier package sections below are historical where superseded by this update.

# Standalone Linux Probe development package — SP-07.1–07.4 / NO-GO

Linux Python 3.10+ standard library (sqlite3, fcntl, ssl). This is a development
package, not a Central installer, production release, or approval to deploy.
Live upload remains blocked. Phase 7 uses Existing Implementation Reuse &
Deployment Integration. SP-07.4 integrates private layout preparation and managed service metadata validation; actual installation and native qualification remain deferred.

Build from complete source: `python3 -B tools/build_probe_package.py --output probe.zip`.
Verify the outer ZIP SHA-256 against the separately delivered digest before
extracting into a trusted private directory. Verify `sha256sum -c SHA256SUMS.txt`.
Hashes establish integrity, not authenticity; use a trusted delivery channel.

## Managed deployment preflight (future authorized use only)

```
python3 -I -S -B install_probe.py --check --managed --payload mini-siem-probe.pyz \
    --sha256 <verified-payload-sha256> --destination-dir /opt/mini-siem-probe
```

Managed preflight requires root. The destination must already exist, with real
root-owned, non-group/world-writable, other-traversable ancestors; a destination
with a default POSIX ACL is refused. No directory is created. Preflight checks
payload and absent target before account inspection. The candidate reserves
`minisiem-probe` as its dedicated local user and private primary group, with
non-login shell and no home (`/nonexistent`). It never grants Central groups,
Agent `systemd-journal`, sudo, DB roles, or supplementary groups. Existing
accounts/groups are refused by default. `--reuse-service-account` is an explicit
operator decision after provenance inspection; only an existing matching local
identity with locked password/group password, no group administrators, no
shared UID/GID or other groups (as visible to local/NSS checks) is accepted.
Incomplete user/group pairs, remote-only identities, interactive or root users,
existing reserved home, and conflicting group memberships are refused. Existing
users/groups are not modified. Hosts using non-local identities or lacking
shadow-utils/local passwd/group/shadow/gshadow support require a different
qualified deployment contract. Preflight does not prove native installability.

Only after explicit future installation authorization, `--install --managed`
uses the same validation, creates the absent dedicated system user/private group
with local `useradd` if needed, revalidates the identity, and publishes the pyz
using the existing no-replacement atomic publication path (root:dedicated group,
0640). No fallback to a different account or unmanaged mode is attempted. A
failure can leave a newly created account/group, code or temporary code file.
Do not retry blindly, automatically repair/delete identities, or reset state.
Inspect actual state; a complete known account may be explicitly reused after
review if code is still absent. An existing code target is always refused;
this is not an upgrade or automated interrupted-install recovery mechanism.

The managed Unit uses the explicit managed dispatcher. The following is a diagnostic example only:

```
python3 -I -S -B /opt/mini-siem-probe/mini-siem-probe.pyz --managed collector --help
```

Run as the dedicated account; dispatcher checks real/effective UID/GID, shell,
home, and actual/configured supplementary groups before delegating. This is
not a privilege drop or a replacement for OS permissions/systemd. It does not
read privileged shadow data at runtime; account provisioning checks those.

The original non-root code-only development mode (`--check`/`--install` without
`--managed`, 0644 publication, no account changes; CLI without `--managed`)
remains unchanged and is not the managed service deployment path. All modes
explicitly delegate to existing collector/enrollment/control CLIs, e.g.
`collector validate --config /absolute/config.json`. No implicit initialization.
Do not put credentials, queue or mutable state inside the package. The existing code operation still publishes only code; the separate SP-07.4 layout action below prepares directories only. No operation installs, enables or starts a Unit, initializes queue/credentials, writes configuration contents, modifies firewall or changes Central. Central Proxy integration is SP-07.5; offline code upgrade is SP-07.6 below. Rollback and uninstall remain SP-07.7–07.8. Native installation and actual OS isolation qualification are deferred until product implementation is complete.

## SP-07.3 managed service integration (source-only, future authorized deployment)

The package includes `mini-siem-probe.service`, `service.env.example` and optional
`10-low-port.conf`. These are verified by the outer SHA-256 list. Unit placement
is deliberately manual at this checkpoint: the existing code installer is unchanged.
Do not install, enable or start the service before remaining product work and
installation authorization. For the current managed lifecycle contract the vendor Unit location is
`/usr/lib/systemd/system/mini-siem-probe.service`; the optional drop-in belongs at
`/etc/systemd/system/mini-siem-probe.service.d/10-low-port.conf`, only if needed.

Fixed candidate contract: `/usr/bin/python3` must be Python 3.10+, the code is
`/opt/mini-siem-probe/mini-siem-probe.pyz`; root-managed configuration is
`/etc/mini-siem-probe/config.json` and `service.env` (only PROBE_CENTRAL and optional
PROBE_CA_FILE, no secret values). Adapt the existing config example's queue_dir
to `/var/lib/mini-siem-probe/queue` for this managed service. The separate control
state directory is `/var/lib/mini-siem-probe/control`. Both must already exist,
be private and owned by the dedicated identity, with explicitly initialized queue
and enrollment as required by existing runtime. No automatic mkdir/chown on service startup, queue initialization, credential generation or enrollment. The explicit SP-07.4 layout operation below creates missing directories only. Service config/code/unit/env/CA and ancestors must be trusted
and not writable by service users; use root-managed file permissions.
`PROBE_CA_FILE` is empty/unset for system trust or exactly
`/etc/mini-siem-probe/ca.pem` for an explicitly provisioned private CA.
The service mode reuses Config.load, HTTPS origin validation and the existing
ControlLoop CLI (one collector, not two). It refuses other managed queue paths,
invalid origin, arbitrary CA path, extra arguments or unmanaged invocation.

The base unit drops ALL capability sets, uses NoNewPrivileges, the existing
Central sandbox directives, PrivateDevices, strict system protection, 0077
umask, two narrow persistent ReadWritePaths, control-group shutdown and bounded
restart attempts (guard refusal exit 2 is not restarted). PrivateTmp and kernel
pseudo-filesystem exceptions mean this is not a claim of only two writable paths
in the entire namespace. No supplementary groups, privileged pre/post command,
file capabilities, setuid or sudo. Optional low-port drop-in grants only
CAP_NET_BIND_SERVICE in bounding and ambient sets. The service dispatcher reads
Linux's actual net.ipv4.ip_unprivileged_port_start in its namespace and the
configured local listener ceiling (remote policy can only choose a subset).
It checks CapInh/Prm/Eff/Bnd/Amb and NoNewPrivs; each capability set must exactly
match the required mask (zero or only bind-service). Port 514 does not necessarily
need a capability on hosts with threshold 0. Missing/unreadable status, malformed
threshold or wrong capability profile fails closed. Never change sysctl to make
this unit work. Do not change local config or port threshold while the service is
running; stop and re-evaluate profile first. This guard does not attest all systemd
sandbox enforcement, continuous capability state, or exclusive invocation by PID 1.
Native service/low-port/IPv6/SELinux/ACL/shutdown/upgrade/recovery remain NOT_RUN.

## SP-07.4 private Queue & Credential layout (future authorized deployment only)

After explicit managed code installation and verification of the dedicated local
account, the same installer offers two separate actions:

```
python3 -I -S -B install_probe.py --check-layout --managed --reuse-service-account
python3 -I -S -B install_probe.py --prepare-layout --managed --reuse-service-account \
  --installed-sha256 <verified-active-pyz-sha256>
```

No payload or destination arguments are accepted for these two actions. The
metadata-only check accepts no digest; mutating preparation requires the trusted
active `.pyz` SHA-256 (not the enclosing ZIP hash). Both
require root and a separately established, explicitly reused SP-07.2 identity;
neither creates, modifies or deletes a user/group. Authenticate the installer
bytes against the independently delivered package SHA-256 before use. The first
action is read-only metadata inspection: missing paths are reported as MISSING;
exit 0 means no detected unsafe existing layout, not service readiness. The second
performs that complete check, takes the existing app directory lock, verifies the
pinned installed application and identity, then creates missing
directories exclusively with fixed ownership and mode. It never replaces,
chowns/chmods or recursively traverses an existing private directory. Unsafe
existing paths, symlinks, wrong ownership/modes and POSIX ACLs on managed bases
or private directories are refused. Trusted root-owned, non-writable and
other-traversable ancestors are required, using the existing installer path guard.
Default ACL on the immediate provisioning parent is refused. Partial creation can
remain after failure; inspect rather than automatically repair or delete it.

| Path | Owner/group | Mode |
|---|---|---|
| /etc/mini-siem-probe | root:root | 0755 |
| /var/lib/mini-siem-probe | root:root | 0755 |
| /var/lib/mini-siem-probe/queue | minisiem-probe:minisiem-probe | 0700 |
| /var/lib/mini-siem-probe/control | minisiem-probe:minisiem-probe | 0700 |
| /etc/mini-siem-probe/config.json | root:minisiem-probe | 0640 |
| /etc/mini-siem-probe/service.env | root:minisiem-probe | 0640 |
| /etc/mini-siem-probe/ca.pem (optional) | root:minisiem-probe | 0640 |

The three configuration files are provisioned explicitly by the administrator;
this operation never generates or overwrites them. Existing ones are inspected
by metadata only, require ordinary single-link files, exact ownership/mode and
no access ACL. No credential/token belongs in config or service.env. The root
administrator is trusted, including the systemd EnvironmentFile and Unit; the
service guard cannot validate an EnvironmentFile before systemd consumes it.
For an authorized fresh deployment only, provision validated config and optional
CA, then use the existing explicit non-root collector init and enrollment CLIs
as the dedicated identity. Never initialize an existing or uncertain queue or
regenerate an existing credential. Layout preparation does not inspect the
contents of state files, validate a Queue database, prove enrollment or perform
network requests. It can succeed with missing config, Queue DB or credentials.

The managed service dispatcher now validates root-managed bases and trusted
ancestors, config/env/selected CA metadata and exact private directory ownership,
mode and ACL constraints before Config.load. It calls the existing secure_dir()
for both private directories and delegates to existing Config, ControlLoop,
queue accounting and enrollment validators; it does not create or rewrite state.
Existing queue and credential file validators remain the authority for their own
contents, links and modes. Managed service path guard does not restrict the
separate development/administrative collector/enrollment/control CLIs. It is a
startup check, not continuous integrity attestation. Unit placement remains
manual pending authorized deployment integration. No state migrations, schema
changes, account creation, installed Unit, service start or live upload.
Filesystem fixtures, mocked path/identity boundary and unprivileged regression
are development evidence, not native installation or SELinux/ACL qualification.

## SP-07.6 offline in-place code upgrade (development only; not installation-approved)

Use the existing isolated Installer. `--check-upgrade` or `--upgrade` must be combined with `--managed --reuse-service-account --payload <new-pyz> --sha256 <new-pyz-sha256> --installed-sha256 <current-pyz-sha256>`. Both digests are application `.pyz` digests, not enclosing ZIP digests. No `--destination-dir`: fixed managed service deployment only. Administrator must ensure the actual Unit is persistently masked, inactive/dead, job-free, MainPID/ControlPID zero, all cooperating processes stopped, and no other manual launches or lifecycle/config changes. Unit placement directly under `/etc/systemd/system` may require a separately reviewed mask procedure; no automatic Unit relocation. The installer queries systemd only; no service action. Existing private `control.lock` and `writer.lock` must exist and be free; no SQLite sidecars. No initialization or automatic recovery. Existing root-owned settings, literal `PROBE_CENTRAL` and optional `PROBE_CA_FILE` environment, CA, account and state metadata must be safe. The compatibility stage uses a temporary root-owned app file even for check; removes it on normal exit. Candidate runs as the dedicated UID/GID, reuses existing validators including SQLite quick_check/accounting, origin/identity and pending batch hash. No connection to Central, writable SQLite or migration. Only code-only changes with unchanged config/queue/enrollment/control/transport and corresponding contract module bytes accepted. General code semantics, target service/Unit/drop-in/Capability compatibility and mixed-version behavior remain operator review and deferred qualification; no arbitrary schema migration.

`--upgrade` retains independently written and verified `mini-siem-probe.previous.pyz`, atomically replaces the installed application, fsyncs, verifies the new digest, leaves service masked and stopped. No existing previous app overwrite, no automatic rollback or restart. If interrupted or fsync fails, inspect both actual digests and retain any partial artifacts; do not force restart or delete evidence. Subsequent upgrade blocked until previous-code lifecycle review. Never restore a stale Queue backup or re-enroll to roll back code. SP-07.7 implements recovery/rollback integration; SP-07.8 safe uninstall remains. Production NO-GO; formal installation/upgrade/rollback NOT_RUN.
