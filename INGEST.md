# Receiving, storing and checking logs

Incoming syslog, HTTP API events and cloud-poller events use a local receive
journal. Receive workers save events to the configured SIEM database. Separate
workers consume the database queue for rules, IOC matching and forwarding.

## What an acknowledgement means

The receive journal is a local SQLite WAL file with synchronous FULL commits.
It contains waiting input, its receive time, sender identity and checksum.
The SIEM's configured SQLite or PostgreSQL database continues to hold searchable
evidence. Journal space is reused after acknowledged rows are removed.

The HTTP log endpoint now returns HTTP 202 with `accepted`, `queued` and
`ingested: 0`. Acceptance confirms local persistence. Search and alerts become
available after the queued stages run. A failed request includes the accepted
prefix count. A sender that retries that prefix can create new events.

Syslog reception can continue buffering while the main database is unavailable.
HTTP API authentication and poller scheduling still require the database. UDP
delivery before journal acceptance depends on the sender, network and kernel
receive buffer. A full local buffer refuses new input. TCP waits up to two
seconds for space and closes the connection on refusal.

## Source ownership and receipts

Each sender address or cloud-connector name has one receive owner. The default
assignment is deterministic. Settings can assign individual sources explicitly.
Network relays sharing a sender address share that receive owner.

Each source batch contains at most 64 events by default, with an 8 MiB payload
bound. One database transaction
writes raw logs, extracted fields, PostgreSQL projections, immutable receipt
IDs and pending event work. The local journal removes those inputs after the
transaction commits. Re-entry after a crash or a lost COMMIT response checks
the original receipt ID and checksum, so that journal entry is stored once.
Each newly received submission gets a new receipt ID. This does not deduplicate
independent retransmissions or repeated API/poller deliveries.

Receipt rows stay in the main database for 30 days, long enough to stop any
journal re-entry or lost-acknowledgement replay from being stored twice. Daily
maintenance then removes them (PostgreSQL: the maintenance role through
`minisiem_prune_ingest_receipts`; SQLite: the Dashboard's retention job).
A Listener left down for more than 30 days with a committed but unacknowledged
batch could store that batch again. Probe provenance does not depend on
receipts: `log_sites` keeps each Probe event's site, receipt key and content
hash permanently. Failed source batches remain in the journal and retry
with bounded backoff, while other sources can continue. Checksum conflicts also
retain their input for inspection. The code never discards a failed batch.

## Detection, IOC and forwarding

Rule work is assigned by the existing repeated-activity key, which uses the
address in the event message and falls back to the event source. Events from
different devices about the same attacker therefore reach the same counter.
PostgreSQL session locks maintain one rule-counter owner for each bucket across
receive pools sharing a database. Another worker can take over after that
connection ends. Live partial windows remain memory-only and reset on restart.
Threshold windows use receive time, so draining an old backlog does not combine
hours of activity into a false burst.
Telemetry freshness also uses original receive time; processing an old event
does not make a silent source appear newly active.

Rule and IOC database effects commit with their own stage completion marker.
Failures retry the stage. Other stages continue independently. The forwarding
stage retries failed sends. Remote delivery can repeat after a partial fan-out
or a lost completion response, since ordinary syslog provides no transaction
shared with this database. Completed event-work rows are deleted after all
three stages finish. The original logs and ingest receipts remain.

Archive MOVE retains the hot evidence while event work is pending. A source
failure, a detection retry or a forwarding outage can therefore increase
waiting work and hot storage. System Health shows both backlogs separately.

## Settings and startup

Dashboard administrators stage processing settings in the SIEM database, under
`app_config.listener_ingest_staged_v1`. The Save API commits the staged settings
and audit entry together. The listener reads the row at startup and overlays
staged values on its file settings. Both services must point to the same SIEM
database. File settings supply the initial mapping on existing installations.

On Log sources, saving changes only the sources you edited. Choosing Automatic
for a source explicitly removes its pin. If a proposed worker count excludes an
existing pin, saving is refused. Changing other sections leaves the pins intact.
Restart the listener to activate staged settings. Network ports and spool paths
remain file or service settings. If startup cannot load the database settings,
the listener stops rather than using a potentially different assignment map.

Settings → Receive device logs → Processing received logs controls receive
processes, threads, detection workers, buffer size and source assignments.
Worker numbers in the screen start at 1. Restart the log collection service
after saving. In one-process mode the stages use separate threads and database
connections. Multi-process mode uses separate spawned child processes.

Advanced `db-config.json` example for PostgreSQL follows. Assignment indexes in
the file start at zero.

```json
"ingest": {
  "processes": 2,
  "threads": 2,
  "detection_workers": 2,
  "batch_size": 64,
  "spool_max_bytes": 4294967296,
  "source_assignments": {
    "192.0.2.10": 0,
    "sophos-central": 1
  }
}
```

The byte limit counts waiting UTF-8 payloads. Allow additional disk space for
indexes, WAL, free pages and filesystem overhead. `queue_size` remains available
for older in-memory helper callers. The durable listener uses the byte limit.

Installed services share `/var/lib/mini-siem/ingest-spool` through
`MINISIEM_INGEST_SPOOL`. The installer prepares a setgid directory for the
listener and dashboard service accounts. Manual SQLite startup defaults to a
sibling directory such as `siem.ingest`. Manual PostgreSQL startup defaults to
`ingest-spool` beside database config. An explicit `ingest.spool_directory` can
choose a local directory. The environment setting takes precedence. Listener,
dashboard and pollers on one host must point to the same journal.

Keep the journal on local disk and preserve its full directory across upgrades.
Stop services before moving it or changing its path. Kernel-held generation
locks prevent a successor pool from processing while old consumers remain.
Shutdown finishes active transactions and leaves queued input for restart.
The combined `siem.py` entry point uses the same pipeline. A standalone
Dashboard publishes API and poller input for the listener to consume.

## Upgrading and recovery

Migration 45 creates `ingest_receipts` and `event_work` on both backends.
Owner setup also creates `log_sites` (Probe event site and provenance), the
receipt time index and the receipt pruner, and fills `log_sites` once from
earlier Probe receipts. These need no new migration number; re-run the owner
upgrade and the split-role grant refresh.
Use the existing owner upgrade workflow for PostgreSQL, refresh split-role
grants, and re-run service installation before restarting the new source.
Only the listener identity can append receipts, append `log_sites` rows and
mutate event work.
Dashboard and maintenance identities can read those tables. SQLite setup
creates the tables through its normal initializer.

Back up both the main database and the local receive journal. For a consistent
recovery point, stop receive producers and the listener, then use SQLite's
backup API for `receive.sqlite3` and the normal SIEM database backup procedure.
Copying only an open SQLite main file omits its WAL. Restore matching database
and journal backups. Preserve existing receipt IDs and retained input when
investigating a retry or restoring interrupted work.

System Health → Processing capacity shows receive backlog, oldest waiting age,
buffer bytes, sources awaiting retry, pending checks and worker liveness.
The header shows when received events are waiting to be saved.

## Following a source through collection

Open **Log sources** for independent reception, saving, detection, IOC and
forwarding-check progress. Source rows include last receipt, pending input,
receive owner and retry information, with links to logs and appropriate checks.
The source log link selects its original sender/connection name and received
time for the recent 24-hour window. Changing an assignment saves configuration;
restart collection and confirm the displayed running owner before relying on it.

### Source names, aliases and tags

Administrators can use **Edit details** on a source row to give the source:
- a **name** (up to 80 characters), shown in bold above its address;
- up to 10 **aliases** (other names it is known by, such as a hostname or
  FQDN);
- up to 10 **tags** (lower-case; letters, digits, spaces and `. _ : / -`).

The source filter matches the address, name, aliases and tags. A name or alias
belongs to one source only (case-insensitive), so two sources cannot share
one; tags may repeat. Clearing all three removes the record. Everyone who can
open Log sources sees the details. Saving is administrator-only and recorded
in the audit log (`source_properties_changed` / `source_properties_cleared`).

Where the name appears:
- **Log Search:** the Log source column shows the name above the address;
  hover for aliases and tags. A log-source filter (the `peer` link from Log
  sources) also accepts a name or alias, for example `/?peer=fw01`. The literal
  value always matches too, so a connection with that name is never hidden.
- **Alert investigation page:** "Reported by" lists the devices or
  connections that sent the alert's evidence, with names, and Linked events
  has a Log source column. The copied hand-off summary includes the
  "Reported by" line.

The alert list's Source stays the event's network source (often the remote
address), which is not a log source.

The details only describe a source. They never change how its logs are
received, stored, owned or detected. They are stored per source in
`app_config` (`source_properties_v1:<source>`), keyed like the Sources list:
the sender IP address, or the connection name in lower case.

Settings and Health compare complete saved and running processing settings using
the live listener generation. An absent/stale listener or a different/unreadable
journal shows unconfirmed observations. The journal is opened read-only for these
views, bound to the configured database and never repaired by a page refresh.
Each view is cached for five seconds. Observations cover this host's shared
journal, at most 500 source groups and 50 failed work rows (each row can have
several failed stages). Partial results are identified and cannot prove global
completion. Source history starts with this metadata; old already-drained
sources appear when they submit again.

Rates use sampled accepted/stored and completed-stage counters. Two samples are
needed; a new generation/reset must establish a new baseline. Delay is from the
latest completed events, not a percentile or a forecast for waiting work. A
completed forwarding check may have no configured destination, and never implies
a remote syslog acknowledgement. CPU-only capacity estimates stay separate.

Cloud connection confirmation waits up to two minutes for a newly received event
to be saved and all its source's checks to complete. A quiet provider can yield
no events. Pending older work can delay confirmation. Same-named connections
share a source/owner, so use distinct names to qualify each separately.

This workflow follow-up automatically adds local journal progress/runtime
metadata and a telemetry column at startup; no main-database migration beyond
45. Deploy all matching files and restart both services, then reload the browser.
Keep database configuration, credentials, journal and retained evidence intact.

Production sustained throughput, power-loss recovery and Linux systemd drain
under load still require qualification on the intended hardware.

### Schema 45 corrective update

Queue reads use a short read-only WAL snapshot. Acknowledgements match sequence,
receipt, checksum, source and byte size. A mismatched retained record rolls back
the ACK batch. A replay of an already removed batch leaves totals and newer retry
state intact. Stored counters change only for rows actually acknowledged.

On PostgreSQL the dashboard and listener sample expensive pending-work queries
at 30-second intervals per process, with a three-second maximum SQL statement
timeout for the samples. Source completion remains unconfirmed if its stored
count has moved ahead of the work sample. The journal rates use fresh local
observations and keep their existing cadence.

Archive COPY captures hot evidence and fields in one transaction snapshot.
New segments preserve original field IDs, normalization and duplicates. Sealed
files use exclusive filenames and catalog conflicts roll back. MOVE compares
the current hot copy and the sealed archive before deleting, reports deletion
only after commit, and coordinates with the reindex path. Older segments remain
readable. MOVE from an older segment requires a matching manifest file and
matching stored content, and checks field IDs only when the segment contains the
original mapping. A mismatch keeps hot evidence for review.

Use an operator-controlled filesystem for the archive. The process syncs the
segment and manifest files. POSIX also syncs directory entries. The Windows
implementation syncs the files and has no directory-sync guarantee. Local
process-crash tests do not establish hardware power-loss durability.

Local validation on 2026-11-24 covered PostgreSQL 16 migration/permissions,
exclusive rule ownership and takeover, killed receive workers, ambiguous COMMIT
responses, stage rollback/isolation, byte limits, API acceptance and real UDP/TCP
input through `listener.py` and `siem.py --no-dashboard`. These checks do not
establish a production EPS rating.

## Tracing a real 4688 event end to end

`tools/ingest_trace_qualification.py` checks the whole path for one real
Windows process-creation event: Windows → NXLog → listener → stored event and
indexed fields → detection rules → alert → ticket destination. It only reads
the database and appends results to a hash-chained evidence file.

Before you start, on the Windows host: Advanced Audit Policy "Audit Process
Creation" = Success, and "Include command line in process creation events" =
Enabled (Administrative Templates → System → Audit Process Creation). NXLog
must forward Security 4688 (the shipped `wef/nxlog.conf` does).

1. On the mini-SIEM host, get a marker:

   ```bash
   ./.venv/bin/python3 tools/ingest_trace_qualification.py marker
   ```

   It prints a marker such as `MSIEM-TRACE-092CE5F230`, the Windows command and
   an optional temporary rule.
2. For the alert and ticket stages, add the printed rule under Detection Rules
   (Advanced condition tree). It matches any command line containing
   `MSIEM-TRACE-`, at severity `warning`, so it reaches the default ticket
   threshold. Skip this to check only reception and indexing.
3. On the Windows host, run the printed command, for example
   `cmd.exe /c echo MSIEM-TRACE-092CE5F230`.
4. On the mini-SIEM host:

   ```bash
   ./.venv/bin/python3 tools/ingest_trace_qualification.py verify --config db-config.json \
       --marker MSIEM-TRACE-092CE5F230 --evidence trace-4688.json \
       --expect-rule qualification_trace --expect-ticket
   ```

   It waits up to 120 seconds (`--wait`) and prints one line per check:

   | Check | A failure usually means |
   | --- | --- |
   | received and stored | NXLog is not sending, wrong listener address/port, firewall, or command-line auditing is off |
   | stored exactly once | the event was sent twice (two NXLog routes, or the command was run twice): use a new marker each run |
   | recognised as Security 4688 | the event is not reaching the Windows parser (check `SourceName`/`Channel` in the raw event) |
   | command line / host / process and parent indexed | a field is missing from the NXLog output |
   | event time carries a UTC offset (warning only) | NXLog's default `EventTime` has no offset; time-based rules (approved hours) need a host profile with a timezone under Approved Hours |
   | rule matches / alert raised | the rule is missing, disabled, or excluded; the output lists the rules that did match |
   | ticket created | see the printed status: `skipped` (below the ticket minimum severity), `error` (destination rejected it), `review` |

5. Afterwards, disable the temporary rule. Keep `trace-4688.json` as evidence.
   Exit code 0 means every required check passed; 2 means at least one failed.

With the PostgreSQL privilege boundary on, the tool uses the dashboard's read
credentials (`db-dashboard-credentials.json`) unless `--db-credentials` is given.
The default ticket template includes the detection evidence, so the ticket will
contain the test command line.

A local rehearsal on 2027-01-01 ran this against real `listener.py` and
`dashboard.py` processes on PostgreSQL 16, with an NXLog-shaped `im_msvistalog`
JSON event sent over UDP and a local HTTP ticket receiver: every required check
passed (alert 0.16 s after reception, ticket created). It does not replace the
run with a real Windows host and NXLog.
