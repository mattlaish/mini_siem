# Sensor Probe A and B on schema 45

Track A accepts the ordinary R49 Collector Probe v1 registration, control
messages and raw event batches. The mini-SIEM source includes its Linux
Collector modules. Track B connects the R49 Intelligent metadata v2 transport
to a separate Central store. Both reuse the registered Probe identity and
control boundary. The Central database remains on migration 45.

## Connect a Probe

1. Serve the Dashboard over verified HTTPS. On an isolated loopback reverse
   proxy, set MINISIEM_SENSOR_TRUST_LOOPBACK_PROXY=1 on the Dashboard and have
   the proxy replace X-Mini-SIEM-Probe-TLS with https and
   X-Mini-SIEM-Probe-Peer with the actual socket client address. On administrative
   requests the same proxy sets X-Forwarded-Proto to https. Restrict direct
   backend access to the trusted proxy.
2. Start the Dashboard with MINISIEM_PROBE_V1_ENABLED=1 when accepting a
   standard Probe. The machine endpoints are off by default. Use the same
   configured receive journal and database target for Dashboard and Listener.
3. With an administrator session and its usual CSRF token, POST name and
   optional description to /api/sensor-probes/sites. POST site_id and name
   to /api/sensor-probes/probes. POST to
   /api/sensor-probes/probes/<probe_id>/issue to request a single-use token
   valid for 15 minutes. Deliver it only to the intended Probe.
4. Configure the ordinary Probe to enroll against this HTTPS origin. It keeps
   its secret locally and sends only the verifier. The administrator approves
   the pending request at /api/sensor-probes/probes/<probe_id>/approve.
5. Review /api/sensor-probes for registered identities and recent heartbeats.
   GET and POST /api/sensor-probes/probes/<probe_id>/config read and publish
   desired settings. A publish supplies expected_revision and config. Config
   contains listeners (protocol, bind_address, port), max_events and
   max_queue_bytes. The Probe reports the applied revision and checksum.
6. Use the same administrative Probe path with disable, enable, revoke, reset
   or authorize-rotation as appropriate. A disabled Probe cannot fetch settings
   or submit new batches. A revoked Probe needs a new registration. Rotation
   switches credentials only after the replacement proves possession.

## Evidence and delivery

- The Listener records the original syslog body, enrolled site and Probe, trusted
  HTTPS peer, and the origin sender address, port, transport and timestamps as
  reported by that Probe. Searchable provenance uses probe.* fields. For proof of
  origin, use the event's `log_sites` row: it binds the raw log ID to the site,
  the receipt key and the content hash, and is kept after receipts are pruned. Extracted
  fields in arbitrary raw logs are not authentication or authorization evidence.
- Each batch holds up to 256 events, with an 8 MiB wire limit and 1 MiB per event.
  Polling while pending returns retryable HTTP 503. The success response is sent
  after the Listener has committed the evidence, event receipts, work and batch
  response in one transaction. A retry with the same identifiers is safe.
- IDs are scoped to the enrolled Probe and bound to the original content.
  Changing the content behind a reused event or batch ID returns HTTP 409.
  Same-content event replays are acknowledged without creating a second log.
- A batch already admitted to the local journal can finish committing after a
  Probe is disabled. Secure the journal and database backups as evidence stores.
- Treat sender metadata as a claim from the registered Probe. The site
  workspace authorizes evidence with its committed receipt. See
  [Site access](SITE_ACCESS.md).

Browser control is available through the documented Dashboard API. The
original R49 enrollment and upload network functions have passed over loopback
TLS. Full standalone collector deployment, load, two-host recovery and POSIX
release remain open.

## Run Track A on a Linux Probe

Build the original R49 Linux installer payload with
`python tools/build_probe_package.py --output mini-siem-probe.zip`. The ZIP
contains the original managed installer, service and configuration templates,
the Probe zipapp, and SHA-256 sums. The installer retains its explicit
install, upgrade, rollback, uninstall and reinstall checks. See
[the bundled R49 installer instructions](deployment/sensor_probe/PACKAGE.md).
The manual setup below is also supported for standalone source testing.

Install the `sensor_probe` package from this source on the Probe host under
`/opt/mini-siem-probe`, with the code readable by a dedicated non-root
`minisiem-probe` account. Create separate 0700 directories owned by that
account for the queue and the control state. Copy `config.example.json` to
`/etc/mini-siem-probe/collector.json`, set `queue_dir` to the private queue
directory, and use ports above 1023. The example listens on loopback; set the
intended listener bind address to receive from an external log source.

Run from `/opt/mini-siem-probe` as the dedicated account. Validate and
initialize the queue, then use the interactive enrollment command. The
one-time token is entered at the prompt.

```bash
python3 -m sensor_probe validate --config /etc/mini-siem-probe/collector.json
python3 -m sensor_probe init --config /etc/mini-siem-probe/collector.json
python3 -m sensor_probe.enrollment enroll --central https://siem.example.com \
  --state-dir /var/lib/mini-siem-probe/control --ca-file /etc/mini-siem-probe/central-ca.pem
```

After approving the Probe, configure `service.env` and adapt the
`mini-siem-probe.service.example` unit to these paths. The service runs
`sensor_probe.control`, which keeps the collector, heartbeat, settings and
upload on their existing control paths. Qualify the sample service on the
target host before relying on it.

## Connect Track B metadata

1. Create a separate Probe record with `mode="intelligent"`. Enroll and approve
   it with the same HTTPS identity lifecycle. An existing collector identity
   keeps its original mode. An Intelligent identity cannot upload A raw batches.
2. Set `MINISIEM_PROBE_B_METADATA_ENABLED=1` in the Dashboard alongside the
   existing `MINISIEM_PROBE_V1_ENABLED=1` switch. Both are required for B.
3. With an administrator session and CSRF token, PUT
   `/api/sensor-probes/probes/<probe_id>/metadata-policy` with `version=2`,
   `installation_id`, `generation`, `policy_revision`, and `policy`. The
   policy maps canonical source IPs to an approved `fields` array and an
   `event_codes` array. Use the exact values from the B Probe's v2 outbox.
   An optional R49 `parser_profile` is also pinned. A changed authority
   requires a new coordinated enrollment.
4. Use the R49 Intelligent runtime's standard metadata exchange. It calls
   `GET /api/v1/intelligent-probes/metadata/capability` and
   `POST /api/v1/intelligent-probes/metadata`. Central validates the canonical
   wire body, Probe, site, generation, parser and per-source policy, then
   commits the accepted projections and B2 receipt in one transaction.
   It checks matching evidence again before replaying the original receipt.
5. Read `/api/sensor-probes/probes/<probe_id>/metadata` for receipt and entry
   counts, and append `/entries` for paged metadata inspection. The Central
   adapter holds up to 5,000 event projections and 1,500 batch receipts per
   enrollment. Capacity exhaustion holds new work without deleting receipts.

The B2 receipt retires only the metadata delivery attempt. B raw storage and
retention stay at the Probe. B2 metadata is available to administrators via
the metadata API and does not enter the Central raw log or detection queue.
The two B2 routes have passed with the original R49 HTTPS exchange against a
local mini-SIEM instance.

## Build and pair the Track B Probe kit

Build the standalone R49 Linux runtime using
`python tools/build_intelligent_probe.py --source <R49-source.zip> --output <Track-B-kit.zip>`.
The builder requires the reviewed source SHA-256 and verifies each file against
its manifest. The ZIP contains the original Intelligent installer, support
installer, Linux zipapp, operating guide and SHA-256 sums. The 126 application
members include the original local raw store, scheduler, rule activation,
outbox and lifecycle tools. The package runs on the Probe host. The Central
application keeps its existing database and detection code.

After publishing a reviewed rule package, use the administrator-only
`GET /api/sensor-probes/probes/<probe_id>/runtime-binding` endpoint to obtain
the exact non-secret `authority` document and rule package SHA-256. Save the
`authority` object as the Probe's private authority JSON, preserve the same
origin and source policy, and provision the Probe's credentials through the
existing enrollment flow. The R49 operating guide describes Linux staging and
the explicit local rule fetch and activation steps. The output separately
reports whether Central admission is open and lists enabled rules that
produce summaries without per-event evidence. Disable those rules in a
Central-bound finding profile to prevent an evidence rejection in the outbox.

The kit is delivered as inactive code. The native Linux receiver, local
activation and sustained end-to-end lifecycle still require qualification.

## Publish B3 rule packages

An administrator can publish a reviewed profile through
`PUT /api/sensor-probes/probes/<probe_id>/rule-packages`. Supply
`expected_revision` (zero for the first package), `central` (the exact HTTPS
origin configured at the Intelligent Probe), and the R49 `LOCAL_B` `profile`.
The profile is bound to the same site, Probe, generation and source policy as
B2. It uses the schema 45 detection configuration validator and accepts enabled
built-in rules only, with empty hosts, schedules and exceptions. Central rule
windows, per-rule exclusions and SAAC are unavailable through this endpoint.

IOCs and playbooks (2026-12-23) follow the R49 Probe package contract:
- `iocs`: up to 1,024 entries `{id, kind, value, severity, confidence,
  expires_at, suppressed_until}`; `id` is a UUID, `kind` one of ip, domain,
  url, hash, `value` already normalized, times canonical UTC microseconds
  (`…Z`). `GET /api/sensor-probes/probes/<probe_id>/rule-packages/ioc-entries?ids=1,2,3`
  exports Central IOCs in this format with a stable UUID per IOC, their
  confidence, expiry and timed suppression; disabled IOCs and IOCs suppressed
  with no end date are listed as skipped.
- `playbooks`: up to 16 sorted IDs from Central's correlation playbooks.
- The whole package must stay within 32 KB, roughly 100 IOCs; the Probe
  allows more, but its download limit for the pinned version is unconfirmed.

Central returns the package revision, authority hash and package hash. The
Intelligent Probe reads a specific package over
`POST /api/v1/intelligent-probes/rules/fetch`. Each new package must be based on
the latest Central revision and advance its detection revision. The Probe
checks the package hash and controls local activation. A fetch grants no
execution authority and does not publish or acknowledge any finding.

## Receive B3 findings

The B3 machine endpoint `POST /api/v1/intelligent-probes/alerts/summary`
accepts qualified built-in threshold reports. The package and every evidence
reference must match the registered Probe generation and metadata already
accepted through B2. A missing B2 reference holds the batch. Exact replay
returns the original receipt. Administrator inspection is available at
`GET /api/sensor-probes/probes/<probe_id>/findings`.

Summary-only findings (2026-12-23) are also accepted: a built-in
rule without per-event references, such as a non-threshold rule
(`summary_only_rules` in the runtime binding) or a threshold rule whose count
meets its threshold. They must match the package Central issued (rule,
severity, sources, revisions), but their events cannot be checked, so the
findings list marks them `"verified": false`. Evidence-bound findings show
`"verified": true`.

`ioc` findings must name an IOC UUID from the package at its severity (any
R49 decision, e.g. SUPPRESSED, is kept); `correlation` findings must name a
playbook from the package at its preset severity, with coverage
`OBSERVED_SNAPSHOT_NOT_COMPLETE_HISTORY` and decision PROMOTED or
HISTORY_UNVERIFIED (`new_source_ips` only the latter). Both are kept as
`"verified": false`. Refused: `detection` findings (packages never enable
non-built-in rules), evidence references on anything but built-in threshold
findings, and the correlation publication payload. The summary
contract was taken from the 2026-12-12 R49 Probe working tree
(`R49-E01-E02-Closure-Offline-Replica-Working-Tree-Complete-Source-NO-GO.zip`,
SHA-256 `adb47e73…`) because the pinned 2026-12-13 source (`c3c08b95…`) was not
available; re-check against it when it is found.

These findings stay in the Probe namespace and never become Central alerts.
Probe-side activation and analytics are shipped in the Linux kit and remain
unqualified against this Central deployment.

## B4 metadata search

Administrators can POST a search to
`/api/sensor-probes/probes/<probe_id>/search` with `origin` and `query`.
The query has `start`, `end`, `event_id` (or null) and a dictionary of
allowed projection predicates. Use the pinned authority and a single
allowed origin per job. The interval is capped at 24 hours and the dispatch
lease expires at the job's 30-second deadline. The original R49 machine
poll and result paths are `/api/v1/intelligent-probes/search/poll` and
`/api/v1/intelligent-probes/search/result`. Each accepted page gets its own
durable receipt. The same exact page can be replayed within the deadline.

GET the search with its job ID and optional zero-based `page`. Rows are
bounded by scope, field policy, page sequence and snapshot. Coverage describes
what the Probe observed.
A Probe can retain up to 32 jobs. The administrative
`/search-history/prune` endpoint removes jobs older than seven days while held.

### Retrieve one raw event

Enable `MINISIEM_PROBE_B_RAW_ENABLED=1` alongside the two existing Probe
switches. An administrator can POST a known B2 `event_id` and
`projection_revision` to `/api/sensor-probes/probes/<probe_id>/raw-fetch`.
The Linux companion `probe_raw_fetch_worker.py` in the Track B kit uses
the pinned R49 zipapp and its read-only raw store. Run it as the Probe
account with `python3 -I -S -B`. Provide the zipapp and its SHA-256, the
local state and authority JSON, the credential directory and the CA file.
The raw lane uses its own machine poll and result paths.

POST the resulting job ID to `/raw-fetch/<job_id>/download` under the same
Probe as the requesting administrator. Central verifies the raw byte length,
hash, sender and enrolled Probe content identity. The reply is available
once, in memory and within the job deadline. The durable receipt and
redacted result survive. Raw content is excluded from the database and
backups. This route supports a single B2 event reference.

## B5 Central hold and successor check

POST `/api/sensor-probes/probes/<probe_id>/intelligent-lifecycle`
with `action` (`hold` or `resume`) and the current `expected_revision`.
The metadata status endpoint shows the current lifecycle revision and hold.
Hold cancels queued and leased searches and blocks new Central metadata,
rule fetches and search exchanges for that Probe. Resume uses the same
generation. Inspect both held endpoints with
`/intelligent-successor/check` and their pinned checkpoint digests to compare
Central site, generation and source policy. This comparison grants no
capture or execution authority.

### Commit the Central handover

Set `MINISIEM_PROBE_HANDOVER_KEYS_FILE` to a private, absolute trust file
outside the application tree. Its JSON is keyed by independent controller
UUID, with `probe_id`, `installation_id` and a 64-hex-character HMAC key
per controller. Enroll separate controllers for the two Probe hosts.
The controllers must use separate keys and sign only after they verify
their host's actual stop state.

Prepare a held source and held successor with
`POST /api/sensor-probes/probes/<source_id>/intelligent-handover/prepare`
and `receiver_id`. Central pins both checkpoints and locks their resume
operations for ten minutes. Each controller signs the exact canonical
statement containing `controller_id`, `handover_sha256`, `side`,
`probe_id`, `installation_id`, `generation`, `checkpoint_sha256` and
`capture_state`. Use `STOPPED_AND_DRAINED` for the source and
`STOPPED_AND_READY` for the receiver. Signatures are lowercase hex
HMAC-SHA256 over the canonical UTF-8 JSON without the `signature` member.

POST the plan digest and both signed reports to
`/intelligent-handover/commit`. Central revalidates both checkpoints,
revokes source admission and leaves the receiver held. A verified operator
must resume the receiver explicitly.

### Isolate both hosts and move pending B1 work

The Intelligent kit includes `mini-siem-b5-controller.pyz` and an example
vendor unit for the dedicated non-root `mini-siem-intelligent.service`.
Install the unit in the system vendor directory and verify its paths against
the host deployment. This mode requires a dedicated Probe service account,
a private mode-0700 raw store and no other service writing that store.
Use the R49 default B1 parser profile and a separately enrolled successor.
Finish and confirm delivery of already processed B2/B3 records before
placing both Probes on hold.

1. Prepare with `receiver_id` and `transfer_local_work: true`. Save the
   returned `plan` object as a private JSON file on each host.
2. On each host, use a root-owned mode-0700 controller directory and a
   mode-0600 controller JSON with absolute `state` and `guard_dir` paths,
   `controller_id`, `probe_id`, `installation_id` and its own hex `key`
   from the Central trust configuration. Keep the key outside the ZIP.
3. Run `sudo python3 -I mini-siem-b5-controller.pyz --config /absolute/controller.json source --plan /absolute/plan.json --capsule /private/guard/capsule.json --report /private/guard/source.json`.
   The controller persistently masks and stops the dedicated unit, takes the
   R49 reader and writer locks, restricts raw-store directory access, and
   exports a private capsule plus a signed report.
4. Transfer the capsule over an approved encrypted channel. Run the same
   command on the successor with `receiver`, `--sha256 <source work_sha256>`,
   and a distinct receiver report path. Both output paths must be under that
   host's private controller directory. The successor verifies the source
   allowlist and imports the capsule in one transaction. Replaying the exact
   capsule while held does not duplicate rows.
5. Commit with `handover_sha256`, `source_report` and `receiver_report`.
   Central checks that the two signatures bind the same capsule hash and
   record count, revokes the source, and returns a `host_release_permit` for
   the successor. Save the permit privately. Run
   `sudo python3 -I mini-siem-b5-controller.pyz --config /absolute/controller.json release --permit /absolute/permit.json`
   on the successor. This removes its host fence. Resume Central admission
   and start the successor service explicitly. The source stays masked.

The capsule holds up to 256 never-attempted, unheld B1 events and at most
32 MiB including encoding. Original event IDs, timestamps and raw bytes
are preserved. The receiver recomputes the content digest under its own
Probe identity. Processed records, outbox receipts, B3 windows and queued
B4 requests stay with their existing owners. Expiry leaves a physical fence
in place. Confirm Central authority and the local controller journal before
operator-led recovery after expiry.

Linux acceptance remains open. Use two enrolled hosts to verify systemd
masking across reboot, a competing reader or writer, interruption during
receiver import and release, Central commit and explicit resume, and
end-to-end delivery of the transferred records exactly once.
[TWO_HOST_QUALIFICATION.md](TWO_HOST_QUALIFICATION.md) and
`tools/two_host_qualification.py` guide this and record the evidence.

## B6 recovery checks

POST `/api/sensor-probes/probes/<probe_id>/intelligent-checkpoint` for a held
Probe to obtain a digest inventory of Central metadata, packages and search
state. The same endpoint can compare a prior digest using `?sha256=`.
`/rule-packages/rollback` accepts `target_revision`, `target_sha256` and
`current_sha256` to publish an inactive successor revision for stateless
profiles. Stateful built-in rollback and source changes are rejected.

The portable `python3 -m sensor_probe.b6_verify --backup <absolute-copy-path>
--sha256 <manifest-pin>` command preflights an existing R49 offline COPY.
It checks the pinned inventory, file bytes, SQLite integrity and generation
identity. Run it on a sealed offline copy. Creating or activating a restored
Probe, validating every analytics activation/epoch relation and installing the
R49 lifecycle tooling remain outside this preflight.

### Back up and repair Central state

While an Intelligent Probe is held, an administrator can POST
`/api/sensor-probes/probes/<probe_id>/intelligent-recovery/seal`. Save the
returned backup and SHA-256 together. The encrypted backup includes the
Probe's Central metadata, receipts, rule packages, findings and terminal
search records. The same Central database must retain its recovery key, Probe
registry, grant and hold revision.

POST the `backup`, `sha256` and `expected_revision` to
`/api/sensor-probes/probes/<probe_id>/intelligent-recovery/restore`.
Only missing records from the same held Probe and generation are restored.
Existing conflicts or later lifecycle changes reject the restore transaction.
The Probe stays held after recovery. The subset backup is capped at 16 MiB.
Use the existing full database backup and restore workflow for loss of the
registry, recovery key or complete Central database. For PostgreSQL, the
existing verified restore into a new database holds all restored Intelligent
Probes and cancels old jobs before returning. For SQLite, use
`python tools/restore_sqlite_central.py --source <backup.db> --target <new.db>
--sha256 <backup-pin>` to publish a detached target with the same hold policy.
The restore preserves committed receipts and invalidates prepared handovers.
Restore the external spool, archive, trust files and Probe stores separately
before allowing live traffic.
