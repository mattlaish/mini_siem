#!/usr/bin/env python3
"""Fence a dedicated Intelligent service and transfer unprocessed B1 work offline."""
import argparse
from contextlib import contextmanager
import hashlib
import hmac
import json
import os
from pathlib import Path
import shutil
import sqlite3
import stat
import subprocess
import sys

from sensor_probe import b2_contract as metadata, handover_work as work, transport_contract as wire

UNIT = "mini-siem-intelligent.service"
SYSTEMCTL = "/usr/bin/systemctl"
MASK = Path("/etc/systemd/system") / UNIT
DB = "intelligent.sqlite3"


def canonical_path(path):
    if not path.is_absolute() or path.resolve() != path or path == path.parent:
        raise ValueError("Canonical absolute path required")
    return path


def load(path, limit):
    canonical_path(path)
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077 or info.st_nlink != 1:
        raise ValueError("Private regular file required")
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("Input file exceeds limit")
    return json.loads(raw)


def save(path, document, replace=False):
    canonical_path(path.parent)
    raw = wire.canonical(document)
    if path.exists() and not replace:
        if load(path, len(raw)) != document:
            raise ValueError("Conflicting existing transfer artifact")
        return
    import tempfile

    fd, name = tempfile.mkstemp(prefix=".b5-", dir=path.parent)
    temp = Path(name)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        if replace:
            os.replace(temp, path)
        else:
            os.link(temp, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        temp.unlink(missing_ok=True)


def systemctl(*args):
    return subprocess.run([SYSTEMCTL, *args, UNIT], check=True, capture_output=True, text=True,
                          timeout=45).stdout


def masked():
    return MASK.is_symlink() and os.readlink(MASK) == "/dev/null"


def stopped():
    values = dict(line.split("=", 1) for line in systemctl(
        "show", "-p", "ActiveState", "-p", "MainPID", "-p", "ControlPID", "-p", "ControlGroup"
    ).splitlines())
    if values.get("ActiveState") not in ("inactive", "failed") or any(
        values.get(name) != "0" for name in ("MainPID", "ControlPID")
    ):
        raise ValueError("Probe service is still running")
    # The service example uses KillMode=control-group. Check the surviving
    # cgroup too when the kernel exposes a unified cgroup hierarchy.
    root = Path("/sys/fs/cgroup")
    group = values.get("ControlGroup", "").lstrip("/")
    if group:
        parent = (root / group).resolve()
        if not parent.is_relative_to(root):
            raise ValueError("Unexpected systemd cgroup")
        for members in parent.rglob("cgroup.procs"):
            if members.read_text(encoding="ascii").strip():
                raise ValueError("Probe cgroup still contains tasks")


@contextmanager
def lock(path, uid=None, gid=None):
    import fcntl

    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_mode & 0o077:
            raise ValueError("Unsafe Probe lock")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if uid is not None and (info.st_uid, info.st_gid) != (uid, gid):
            if info.st_uid != 0 or info.st_size:
                raise ValueError("Unexpected Probe lock owner")
            os.fchown(fd, uid, gid)
        yield
    finally:
        os.close(fd)


def check_plan(plan, side, config):
    from datetime import datetime, timezone

    if (plan.get("kind") != "intelligent_central_handover_v1" or plan.get("local_work") is not True
            or side not in ("source", "receiver")):
        raise ValueError("Expected a local-work handover plan")
    if not all(config[name] == plan[side][name] for name in ("probe_id", "installation_id")):
        raise ValueError("Controller does not own the selected Probe")
    if datetime.fromisoformat(plan["expires_at"].replace("Z", "+00:00")) <= datetime.now(timezone.utc):
        raise ValueError("Handover plan expired")


def fence(state, journal, plan_sha, side):
    info = state.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid == 0:
        raise ValueError("Expected a dedicated non-root Probe state directory")
    recorded = load(journal, 8192) if journal.exists() else None
    if recorded and recorded["status"] != "RELEASED":
        if (recorded["handover_sha256"], recorded["side"], recorded["state"]) != (plan_sha, side, str(state)):
            raise ValueError("Another host fence is active")
        if (info.st_uid, info.st_gid) != (recorded["uid"], recorded["gid"]) or recorded["status"] == "RELEASE_AUTHORIZED":
            raise ValueError("Probe state ownership or release status changed")
        record = recorded
    else:
        if stat.S_IMODE(info.st_mode) != 0o700:
            raise ValueError("Expected private Probe directory mode 0700")
        if masked():
            raise ValueError("Service was masked before this handover")
        import pwd

        unit = dict(line.split("=", 1) for line in systemctl("show", "-p", "User", "-p", "FragmentPath").splitlines())
        if (unit.get("User") != pwd.getpwuid(info.st_uid).pw_name
                or not unit.get("FragmentPath", "").startswith(("/usr/lib/systemd/system/", "/lib/systemd/system/"))):
            raise ValueError("Expected the dedicated non-root Probe vendor service")
        record = {"status": "FENCING", "handover_sha256": plan_sha, "side": side, "state": str(state),
                  "uid": info.st_uid, "gid": info.st_gid, "mode": 0o700}
        save(journal, record, replace=True)
    systemctl("mask", "--now")
    if not masked():
        raise ValueError("Persistent systemd mask was not installed")
    stopped()
    return record


def seal_report(config, plan, side, journal, capsule, key):
    statement = {"controller_id": config["controller_id"], "handover_sha256": wire.sha(plan), "side": side,
                 "capture_state": "STOPPED_AND_PENDING_EXPORTED" if side == "source" else "STOPPED_AND_PENDING_IMPORTED",
                 **{k: v for k, v in plan[side].items() if k != "held_at"},
                 "fence_sha256": wire.sha(journal), "work_sha256": wire.sha(capsule),
                 "work_count": len(capsule["entries"])}
    statement["signature"] = hmac.new(key, wire.canonical(statement), hashlib.sha256).hexdigest()
    return statement


def handle(config, plan, side, capsule_path, pin, report_path):
    check_plan(plan, side, config)
    key = bytes.fromhex(metadata.hexhash(config["key"]))
    state = canonical_path(Path(config["state"]))
    guard = canonical_path(Path(config["guard_dir"]))
    artifacts = (canonical_path(capsule_path), canonical_path(report_path))
    if (guard.is_relative_to(state) or capsule_path == report_path
            or any(path.parent != guard or path.name in ("active.json", "controller.lock") for path in artifacts)):
        raise ValueError("Use separate capsule and report files in the private controller directory")
    journal = guard / "active.json"
    with lock(guard / "controller.lock"):
        record = fence(state, journal, wire.sha(plan), side)
        with lock(state / "writer.lock", record["uid"], record["gid"]), lock(state / "reader.lock", record["uid"], record["gid"]):
            state.chmod(0)
            stopped()
            database = state / DB
            info = database.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_uid != record["uid"] or info.st_nlink != 1 or info.st_mode & 0o077:
                raise ValueError("Unexpected Probe SQLite file")
            if side == "receiver" and shutil.disk_usage(state).free < 64 * 1024**2 + work.MAX_BYTES:
                raise ValueError("Insufficient receiver disk headroom")
            conn = sqlite3.connect(database.as_uri() + ("?mode=ro" if side == "source" else "?mode=rw"), uri=True)
            try:
                conn.row_factory = sqlite3.Row
                conn.execute("PRAGMA trusted_schema=OFF")
                conn.execute("PRAGMA foreign_keys=ON")
                if side == "source":
                    conn.execute("PRAGMA query_only=ON")
                    capsule = work.export_pending(conn, plan)
                    save(capsule_path, capsule)
                else:
                    capsule = load(capsule_path, work.MAX_BYTES)
                    # Use a transient rollback journal on this stopped host;
                    # the managed writer restores WAL on launch.
                    conn.execute("PRAGMA journal_mode=DELETE")
                    work.install_pending(conn, plan, capsule, pin)
            finally:
                conn.close()
            record.update(status="FENCED", work_sha256=wire.sha(capsule), work_count=len(capsule["entries"]))
            save(journal, record, replace=True)
            save(report_path, seal_report(config, plan, side, record, capsule, key))


def release(config, permit):
    key = bytes.fromhex(metadata.hexhash(config["key"]))
    state = canonical_path(Path(config["state"]))
    guard = canonical_path(Path(config["guard_dir"]))
    with lock(guard / "controller.lock"):
        journal = guard / "active.json"
        rec = load(journal, 8192)
        unsigned = {name: value for name, value in permit.items() if name != "signature"}
        expect = hmac.new(key, wire.canonical(unsigned), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expect, metadata.hexhash(permit["signature"])):
            raise ValueError("Invalid Central release signature")
        if (permit.get("kind") != "intelligent_receiver_host_release_v1"
                or permit.get("execution_authorized") is not False or rec["side"] != "receiver"
                or (permit["receiver_id"], permit["installation_id"], permit["controller_id"])
                != (config["probe_id"], config["installation_id"], config["controller_id"])
                or any(permit[k] != rec[k] for k in ("handover_sha256", "work_sha256", "work_count"))):
            raise ValueError("Release permit does not bind to receiver")
        if rec["status"] == "RELEASED":
            if rec["release_sha256"] != wire.sha(permit):
                raise ValueError("Conflicting release receipt")
            return
        info = state.lstat()
        if (rec["state"] != str(state) or not stat.S_ISDIR(info.st_mode)
                or (info.st_uid, info.st_gid) != (rec["uid"], rec["gid"])):
            raise ValueError("Receiver fence state changed")
        if rec["status"] == "FENCED":
            if permit["fence_sha256"] != wire.sha(rec) or not masked():
                raise ValueError("Receiver fence state changed")
            rec.update(status="RELEASE_AUTHORIZED", release_sha256=wire.sha(permit))
            save(journal, rec, replace=True)
        elif rec["status"] != "RELEASE_AUTHORIZED" or rec["release_sha256"] != wire.sha(permit):
            raise ValueError("Receiver fence state changed")
        with lock(state / "writer.lock", rec["uid"], rec["gid"]), lock(state / "reader.lock", rec["uid"], rec["gid"]):
            stopped()
            state.chmod(rec["mode"])
            try:
                if masked():
                    systemctl("unmask")
            except BaseException:
                state.chmod(0)
                raise
            rec["status"] = "RELEASED"
            save(journal, rec, replace=True)
    # Operator separately resumes Central admission and starts the service.


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--config", type=Path, required=True)
    sub = cli.add_subparsers(dest="action", required=True)
    for side in ("source", "receiver"):
        action = sub.add_parser(side)
        action.add_argument("--plan", type=Path, required=True)
        action.add_argument("--capsule", type=Path, required=True)
        action.add_argument("--report", type=Path, required=True)
        if side == "receiver":
            action.add_argument("--sha256", required=True)
    unlock = sub.add_parser("release")
    unlock.add_argument("--permit", type=Path, required=True)
    args = cli.parse_args()
    try:
        if sys.platform != "linux" or os.geteuid() != 0 or not sys.flags.isolated:
            raise ValueError("Run as root on Linux with python3 -I")
        if args.config.lstat().st_uid != 0:
            raise ValueError("Controller config must be owned by root")
        config = load(args.config, 8192)
        guard = canonical_path(Path(config["guard_dir"]))
        info = guard.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
            raise ValueError("Expected private root-owned controller directory")
        wire.uid(config["controller_id"])
        if args.action == "release":
            release(config, load(args.permit, 8192))
        else:
            handle(config, load(args.plan, 16384), args.action, args.capsule,
                   getattr(args, "sha256", None), args.report)
        print("B5 host operation complete")
        return 0
    except (OSError, ValueError, KeyError, TypeError, sqlite3.Error, subprocess.SubprocessError) as exc:
        print(f"B5 host operation refused ({type(exc).__name__})", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
