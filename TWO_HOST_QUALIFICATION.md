# Two-host qualification runbook

`tools/two_host_qualification.py` guides the two acceptance tests that need two
real Linux hosts and records machine-readable evidence. It only observes and
records. You perform the actions: controller commands, backup, restore and
reboot. The one exception is a single `systemctl start` attempt on a masked
unit, which systemd must refuse.

Each host keeps its own evidence file. Every step adds its checks with the
host's name, machine ID and boot ID, chained by hash so later edits are
detected. At the end, `summarize` merges the files, checks that each role ran
on a different machine, and writes the result.

Run every command from the mini-SIEM directory on the host named, with the
project's Python (`./.venv/bin/python3`). On Probe hosts, use the Intelligent
kit's directory and Python instead.

## Scenario 1: B5 Probe handover (source host S, receiver host R, Central C)

Prerequisites are in [PROBE.md](PROBE.md), "Isolate both hosts and move
pending B1 work". `STATE` is the Probe state directory and `USER` its service
account.

| # | Host | Action | Record |
|---|------|--------|--------|
| 1 | S, R | Nothing yet | `tools/two_host_qualification.py host-snapshot --evidence s.json --role source --state STATE` (R: `--evidence r.json --role receiver`) |
| 2 | S then R | Run the controller `source`, transfer the capsule, run `receiver` (PROBE.md steps 1–4) | `b5-verify-fence --evidence s.json --role source --state STATE --service-user USER` (and R) |
| 3 | S | `sudo reboot` | After boot: `b5-verify-reboot --evidence s.json` |
| 4 | R | Nothing | `b5-verify-import --evidence r.json --state STATE --capsule CAPSULE` |
| 5 | R | Run the controller `receiver` command again with the same capsule (replay) | `b5-verify-import --evidence r.json --state STATE --capsule CAPSULE --after-replay` |
| 6 | C, R | Commit on Central, run `release` on R, resume admission, start the service, let it deliver | — |
| 7 | C | Nothing | `b5-verify-central --evidence c.json --config db-config.json --capsule CAPSULE --source-probe S_ID --receiver-probe R_ID` |
| 8 | R | Nothing | `b5-verify-release --evidence r.json` |

What each step checks:
- **Fence:** the unit is masked to `/dev/null`, not running, systemd refuses
  to start it, and the service account cannot write its store.
- **Reboot:** the boot ID changed and the fence held.
- **Import, twice:** every transferred event is in the receiver store, once.
- **Central:** the source is revoked, the receiver active and not held, and
  each transferred event arrived exactly once.
- **Release:** the receiver service runs again.

Still to observe and note by hand (not automated): a competing reader or
writer started during the fence, and an interruption (kill) during the
receiver import or release, followed by a rerun of steps 4–8.

## Scenario 2: Central restore on a second host (A and B)

| # | Host | Action | Record |
|---|------|--------|--------|
| 1 | A | Nothing yet | `tools/two_host_qualification.py restore-snapshot --evidence a.json --config db-config.json` |
| 2 | A | Take the backup: `tools/postgres_backup_restore.py backup …` (or copy the SQLite database), and copy the ingest spool and archive directories. Note the time the outage starts. | — |
| 3 | B | Restore the database, put the spool and archive in place, run `tools/recovery_check.py` (with `--rebind-journal` if asked), start the services, wait for the spool to drain | — |
| 4 | B | Nothing | `restore-verify --evidence b.json --config db-config.json --outage-started 2026-12-23T10:00:00+00:00` |

`restore-verify` passes when:
- the recovery check says READY;
- the listener and dashboard are running;
- the spool has drained;
- the archive verifies.

It records the RTO (time since `--outage-started`) and the newest recovered
event. `summarize` marks the scenario failed if the restored database is
missing events the backup host had.

## Summarize

Copy the evidence files to one place and run:

```bash
./.venv/bin/python3 tools/two_host_qualification.py summarize \
  --evidence s.json --evidence r.json --evidence c.json \
  --evidence a.json --evidence b.json --output two-host-result.json
```

The result includes:
- **Per scenario:** PASS, FAIL or NOT_RUN, with missing or failed steps and the
  machine IDs per role;
- **Restore figures:** RTO and RPO;
- **Release gate:** a `qualification_domains.backup_restore` entry in its
  format.

Keep the evidence files with the release record. They are what the
qualification claims rest on.
