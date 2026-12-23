#!/usr/bin/env python3
"""Guided two-host qualification: B5 Probe handover and Central restore.

Run each step on the host it names; every step appends its checks to that
host's evidence file (JSON, hash-chained so later edits are detectable). The
operator performs the actions (controller commands, backup, restore, reboot)
following the printed instructions; this tool only observes and records, except
for one deliberate start attempt on a masked unit, which systemd must refuse.

Scenarios and steps (run in order; see PROBE.md and INSTALLATION.md):

  b5      host-snapshot (source, receiver) -> controller source/receiver ->
          b5-verify-fence (both) -> reboot source -> b5-verify-reboot (source) ->
          replay receiver import -> b5-verify-import (receiver, twice: once with
          --after-replay) -> Central commit, release, resume ->
          b5-verify-central (on Central) -> b5-verify-release (receiver)
  restore restore-snapshot (host A, before backup) -> backup on A, restore on B ->
          restore-verify (host B, after services start and the spool drains)

Then: summarize --evidence A.json --evidence B.json [...] --output result.json
checks that the roles ran on different machines, that every required step
passed, and writes scenario results plus a release-gate ``backup_restore``
domain entry.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

TOOL = "two_host_qualification"
UNIT = "mini-siem-intelligent.service"
CENTRAL_UNITS = ("mini-siem-listener.service", "mini-siem-dashboard.service")
REQUIRED = {
    "b5": [("source", "host-snapshot"), ("receiver", "host-snapshot"), ("source", "b5-verify-fence"),
           ("receiver", "b5-verify-fence"), ("source", "b5-verify-reboot"), ("receiver", "b5-verify-import"),
           ("receiver", "b5-verify-import-replay"), ("central", "b5-verify-central"),
           ("receiver", "b5-verify-release")],
    "restore": [("central-a", "restore-snapshot"), ("central-b", "restore-verify")],
}
DISTINCT = {"b5": ("source", "receiver"), "restore": ("central-a", "central-b")}


def now():
    return datetime.now(timezone.utc)


class Host:
    """System access, kept in one place so tests can substitute it."""

    def read(self, path):
        try:
            return Path(path).read_text(encoding="utf-8").strip()
        except OSError:
            return ""

    def identity(self):
        return {"hostname": os.uname().nodename, "machine_id": self.read("/etc/machine-id"),
                "boot_id": self.read("/proc/sys/kernel/random/boot_id")}

    def run(self, *cmd):
        result = subprocess.run(list(cmd), capture_output=True, text=True, timeout=30)
        return result.returncode, (result.stdout + result.stderr).strip()

    def unit(self, name):
        _, enabled = self.run("systemctl", "is-enabled", name)
        _, active = self.run("systemctl", "is-active", name)
        mask = Path("/etc/systemd/system") / name
        return {"enabled": enabled.splitlines()[0] if enabled else "", "active": active.splitlines()[0] if active else "",
                "mask_to_dev_null": mask.is_symlink() and os.readlink(mask) == "/dev/null"}

    def start_refused(self, name):
        code, output = self.run("systemctl", "start", name)
        return code != 0, output[-300:]

    def user_can_write(self, user, path):
        code, _ = self.run("runuser", "-u", user, "--", "test", "-w", str(path))
        return code == 0

    def stat(self, path):
        info = Path(path).lstat()
        return {"mode": oct(info.st_mode & 0o7777), "uid": info.st_uid, "gid": info.st_gid}


def check(name, ok, detail=None, required=True):
    return {"name": name, "ok": bool(ok), "required": required, "detail": detail}


def _load(path):
    path = Path(path)
    if not path.exists():
        return {"tool": TOOL, "version": 1, "steps": []}
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("tool") != TOOL:
        raise SystemExit(f"{path} is not a {TOOL} evidence file")
    return data


def _digest(step):
    return hashlib.sha256(json.dumps(step, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def record(evidence, scenario, role, step, host, checks, extra=None):
    """Append one step to the host's evidence file and return it."""
    data = _load(evidence)
    entry = {"scenario": scenario, "role": role, "step": step, "at": now().isoformat(),
             "host": host.identity(), "checks": checks,
             "status": "PASS" if all(c["ok"] for c in checks if c["required"]) else "FAIL",
             "previous_sha256": _digest(data["steps"][-1]) if data["steps"] else None, **(extra or {})}
    data["steps"].append(entry)
    tmp = Path(str(evidence) + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, evidence)
    return entry


# ---------------------------------------------------------------- B5 Probe handover

def host_snapshot(host, unit, state):
    info = host.unit(unit)
    st = host.stat(state)
    return [check("unit is not masked before the handover", not info["mask_to_dev_null"] and info["enabled"] != "masked", info),
            check("state directory is private (0700) and not root-owned", st["mode"] == "0o700" and st["uid"] != 0, st)], \
        {"unit_state": info}


def verify_fence(host, unit, state, service_user):
    info = host.unit(unit)
    refused, output = host.start_refused(unit)
    return [check("unit masked to /dev/null", info["mask_to_dev_null"] and info["enabled"] == "masked", info),
            check("unit is not running", info["active"] in ("inactive", "failed"), info["active"]),
            check("systemd refuses to start the masked unit", refused, output),
            check("service account cannot write the Probe store", not host.user_can_write(service_user, state),
                  {"user": service_user, "path": str(state)})], {}


def verify_reboot(host, unit, evidence):
    before = [s for s in _load(evidence)["steps"] if s["step"] in ("host-snapshot", "b5-verify-fence")]
    info = host.unit(unit)
    current = host.identity()["boot_id"]
    old = before[-1]["host"]["boot_id"] if before else None
    return [check("an earlier step on this host was recorded", bool(before)),
            check("the host rebooted since then (boot ID changed)", bool(old) and current != old,
                  {"before": old, "now": current}),
            check("unit still masked after reboot", info["mask_to_dev_null"] and info["enabled"] == "masked", info),
            check("unit still not running after reboot", info["active"] in ("inactive", "failed"), info["active"])], {}


def capsule_ids(path):
    capsule = json.loads(Path(path).read_text(encoding="utf-8"))
    if capsule.get("kind") != "intelligent_b1_pending_transfer_v1":
        raise SystemExit("Not a B5 pending-work capsule")
    return [row["event"]["event_id"] for row in capsule["entries"]]


def verify_import(state, capsule):
    ids = capsule_ids(capsule)
    raw = sqlite3.connect((Path(state) / "intelligent.sqlite3").as_uri() + "?mode=ro", uri=True)
    try:
        counts = {}
        for offset in range(0, len(ids), 500):
            chunk = ids[offset:offset + 500]
            sql = ("SELECT event_id, COUNT(*) FROM raw_event WHERE event_id IN ("
                   + ",".join("?" for _ in chunk) + ") GROUP BY event_id")       # placeholders only
            counts.update(dict(raw.execute(sql, chunk).fetchall()))
    finally:
        raw.close()
    missing = [i for i in ids if counts.get(i, 0) == 0]
    doubled = [i for i in ids if counts.get(i, 0) > 1]
    return [check("capsule holds events", bool(ids), len(ids)),
            check("every transferred event is in the receiver store", not missing, missing[:20]),
            check("no transferred event is stored twice", not doubled, doubled[:20])], {"events": len(ids)}


def verify_central(config, capsule, source_probe, receiver_probe):
    import db
    from intelligent_probe import prefix
    from probe_registry import state
    ids = capsule_ids(capsule)
    conn = db.connect(config)
    try:
        probes = state(conn)["probes"]
        source, receiver = probes.get(source_probe, {}), probes.get(receiver_probe, {})
        counts = {}
        for probe in (source_probe, receiver_probe):
            base = prefix(probe) + "identity:"
            for event_id in ids:
                row = conn.execute("SELECT COUNT(*) AS n FROM app_config WHERE key=?", (base + event_id,)).fetchone()
                counts[event_id] = counts.get(event_id, 0) + row["n"]
    finally:
        conn.close()
    missing = [i for i in ids if counts[i] == 0]
    doubled = [i for i in ids if counts[i] > 1]
    return [check("source Probe is revoked", source.get("status") == "REVOKED", source.get("status")),
            check("receiver Probe is active and not held",
                  receiver.get("status") == "ACTIVE" and receiver.get("intelligent_hold") is None,
                  {"status": receiver.get("status"), "held": receiver.get("intelligent_hold") is not None}),
            check("every transferred event reached Central", not missing, missing[:20]),
            check("each transferred event reached Central exactly once", not doubled, doubled[:20])], \
        {"events": len(ids)}


def verify_release(host, unit):
    info = host.unit(unit)
    return [check("unit is no longer masked", not info["mask_to_dev_null"] and info["enabled"] != "masked", info),
            check("unit is running", info["active"] == "active", info["active"])], {}


# ---------------------------------------------------------------- Central restore on a second host

def restore_snapshot(config):
    import db
    import ingest_journal
    conn = db.connect(config)
    try:
        newest = conn.execute("SELECT MAX(received_at) AS v FROM logs").fetchone()["v"]
        logs = conn.execute("SELECT COUNT(*) AS n FROM logs").fetchone()["n"]
    finally:
        conn.close()
    spool = ingest_journal.status_from_disk(config) or {}
    return [check("database has events to protect", logs > 0, logs)], \
        {"snapshot": {"logs": logs, "newest_received_at": newest, "spool_queued": spool.get("queued"),
                      "taken_at": now().isoformat()}}


def restore_verify(host, config, outage_started, units=CENTRAL_UNITS):
    from tools import recovery_check
    report = recovery_check.run(config)
    states = {u: host.unit(u)["active"] for u in units}
    started = datetime.fromisoformat(outage_started.replace("Z", "+00:00"))
    if started.tzinfo is None:
        raise SystemExit("--outage-started needs a time zone, e.g. 2026-12-23T10:00:00+00:00")
    checks = [check("recovery check verdict is READY", report["verdict"] == "READY", report["verdict"]),
              check("services are running", all(s == "active" for s in states.values()), states),
              check("ingest spool has drained", (report["journal"].get("queued") or 0) == 0,
                    report["journal"].get("queued")),
              check("archive segments verify", not report["archive"]["failed"], report["archive"]["failed"])]
    return checks, {"recovery": {"verdict": report["verdict"], "rpo": report["rpo"], "probes": report["probes"],
                                 "durations_ms": report["durations_ms"]},
                    "rto_seconds": round((now() - started).total_seconds(), 1)}


# ---------------------------------------------------------------- summary

def summarize(paths):
    steps, problems = [], []
    for path in paths:
        data = _load(path)
        previous = None
        for step in data["steps"]:
            if step.get("previous_sha256") != previous:
                problems.append(f"{path}: evidence chain broken at {step['step']} ({step['at']})")
            previous = _digest(step)
            steps.append(step)
    result = {"tool": TOOL, "summarized_at": now().isoformat(), "scenarios": {}, "problems": problems}
    for scenario, required in REQUIRED.items():
        mine = [s for s in steps if s["scenario"] == scenario]
        if not mine:
            result["scenarios"][scenario] = {"status": "NOT_RUN"}
            continue
        missing, failed = [], []
        for role, name in required:
            hits = [s for s in mine if s["role"] == role and s["step"] == name]
            if not hits:
                missing.append(f"{role}:{name}")
            elif hits[-1]["status"] != "PASS":
                failed.append(f"{role}:{name}")
        a, b = DISTINCT[scenario]
        machines = {role: {s["host"]["machine_id"] for s in mine if s["role"] == role} for role in (a, b)}
        distinct = all(len(m) == 1 for m in machines.values()) and machines[a] != machines[b]
        entry = {"status": "PASS" if not (missing or failed or problems) and distinct else "FAIL",
                 "missing_steps": missing, "failed_steps": failed, "distinct_hosts": distinct,
                 "machines": {k: sorted(v) for k, v in machines.items()}}
        if scenario == "restore":
            snap = next((s for s in mine if s["step"] == "restore-snapshot"), {}).get("snapshot", {})
            verify = next((s for s in reversed(mine) if s["step"] == "restore-verify"), {})
            newest = (verify.get("recovery") or {}).get("rpo", {}).get("newest_recoverable")
            entry.update(rto_seconds=verify.get("rto_seconds"),
                         backup_newest_event=snap.get("newest_received_at"), restored_newest_event=newest,
                         rpo_events_lost=bool(snap.get("newest_received_at") and newest
                                              and newest < snap["newest_received_at"]))
            if entry["rpo_events_lost"]:
                entry["status"] = "FAIL"
        result["scenarios"][scenario] = entry
    restore = result["scenarios"]["restore"]
    detail = (f"Two-host restore: RTO {restore.get('rto_seconds')} s, newest restored event "
              f"{restore.get('restored_newest_event')}" if restore["status"] == "PASS"
              else "Two-host restore " + restore["status"].lower().replace("_", " "))
    # Release-gate format (release_engineering/release_gate.py): PASS, FAIL or NOT_RUN.
    result["qualification_domains"] = {"backup_restore": {"status": restore["status"], "detail": detail}}
    return result


# ---------------------------------------------------------------- command line

def main(argv=None, host=None):
    host = host or Host()
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="command", required=True)

    def add(name, *args):
        p = sub.add_parser(name)
        if name != "summarize":
            p.add_argument("--evidence", required=True, help="This host's evidence file")
        for a in args:
            a(p)
        return p

    unit = lambda p: p.add_argument("--unit", default=UNIT)
    state = lambda p: p.add_argument("--state", required=True, help="Probe state directory")
    role = lambda p: p.add_argument("--role", required=True, choices=("source", "receiver"))
    capsule = lambda p: p.add_argument("--capsule", required=True)
    config = lambda p: p.add_argument("--config", default="db-config.json")
    add("host-snapshot", role, unit, state)
    add("b5-verify-fence", role, unit, state, lambda p: p.add_argument("--service-user", required=True))
    add("b5-verify-reboot", unit)
    add("b5-verify-import", state, capsule, lambda p: p.add_argument("--after-replay", action="store_true"))
    add("b5-verify-central", config, capsule, lambda p: p.add_argument("--source-probe", required=True),
        lambda p: p.add_argument("--receiver-probe", required=True))
    add("b5-verify-release", unit)
    add("restore-snapshot", config)
    add("restore-verify", config, lambda p: p.add_argument("--outage-started", required=True))
    s = add("summarize")
    s.add_argument("--evidence", action="append", required=True)
    s.add_argument("--output", required=True)
    args = ap.parse_args(argv)

    if args.command == "summarize":
        result = summarize(args.evidence)
        Path(args.output).write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0 if all(v["status"] in ("PASS", "NOT_RUN") for v in result["scenarios"].values()) else 2

    def load_config():
        import db
        return db.load_config(args.config)

    if args.command == "host-snapshot":
        checks, extra = host_snapshot(host, args.unit, Path(args.state))
        entry = record(args.evidence, "b5", args.role, "host-snapshot", host, checks, extra)
    elif args.command == "b5-verify-fence":
        checks, extra = verify_fence(host, args.unit, Path(args.state), args.service_user)
        entry = record(args.evidence, "b5", args.role, "b5-verify-fence", host, checks, extra)
    elif args.command == "b5-verify-reboot":
        checks, extra = verify_reboot(host, args.unit, args.evidence)
        entry = record(args.evidence, "b5", "source", "b5-verify-reboot", host, checks, extra)
    elif args.command == "b5-verify-import":
        checks, extra = verify_import(args.state, args.capsule)
        name = "b5-verify-import-replay" if args.after_replay else "b5-verify-import"
        entry = record(args.evidence, "b5", "receiver", name, host, checks, extra)
    elif args.command == "b5-verify-central":
        checks, extra = verify_central(load_config(), args.capsule, args.source_probe, args.receiver_probe)
        entry = record(args.evidence, "b5", "central", "b5-verify-central", host, checks, extra)
    elif args.command == "b5-verify-release":
        checks, extra = verify_release(host, args.unit)
        entry = record(args.evidence, "b5", "receiver", "b5-verify-release", host, checks, extra)
    elif args.command == "restore-snapshot":
        checks, extra = restore_snapshot(load_config())
        entry = record(args.evidence, "restore", "central-a", "restore-snapshot", host, checks, extra)
    else:
        checks, extra = restore_verify(host, load_config(), args.outage_started)
        entry = record(args.evidence, "restore", "central-b", "restore-verify", host, checks, extra)
    for c in entry["checks"]:
        print(("PASS " if c["ok"] else "FAIL ") + c["name"])
    print(f"{entry['step']}: {entry['status']} (recorded in {args.evidence})")
    return 0 if entry["status"] == "PASS" else 2


if __name__ == "__main__":
    raise SystemExit(main())
