#!/usr/bin/env python3
"""Persistent Dashboard launch policy, independent of the application release."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile


CAPABILITY = "site-viewer-v1"
EXIT_CONFIG = 78
RELEASE_PROOF = "dashboard-start-compat.json"
PROTECTED = (
    "auth.py", "dashboard.py", "db.py", "intelligent_probe.py", "intelligent_recovery.py",
    "intelligent_handover.py", "intelligent_raw.py",
    "intelligent_search.py", "probe_delivery.py",
    "probe_findings.py", "probe_registry.py", "probe_rule_packages.py", "sensor_probe/b1_parser.py", "sensor_probe/b2_contract.py",
    "sensor_probe/b4_contract.py", "sensor_probe/config.py", "sensor_probe/transport_contract.py", "site_access.py",
    "web_blueprints/probes.py", "web_blueprints/site_access.py", "web_blueprints/users.py",
)
GUARD = Path("/usr/local/libexec/mini-siem-dashboard-guard.py")
POLICY = Path("/etc/mini-siem/dashboard-start.json")
SYSTEMD = Path("/etc/systemd/system")
SPLIT = Path("mini-siem-dashboard.service.d/20-site-viewer-compat.conf")
LEGACY = Path("mini-siem.service.d/20-site-viewer-compat.conf")
CACHE_PREFIX = Path("/etc/mini-siem/dashboard-source-only")


class Refused(Exception):
    """The launcher must exit before any application import."""


def read_object(path):
    try:
        data = json.loads(path.read_bytes())
    except (OSError, ValueError) as exc:
        raise Refused(f"Cannot read {path.name}") from exc
    if not isinstance(data, dict):
        raise Refused(f"Invalid {path.name}")
    return data


def source_hash(path):
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def verify_release(root, proof):
    files = proof.get("files")
    if (proof.get("capability") != CAPABILITY or not isinstance(files, dict)
            or set(files) != set(PROTECTED)):
        raise Refused("Release has no valid site viewer compatibility proof")
    for relative in PROTECTED:
        p = root / relative
        want = files[relative]
        try:
            if (not isinstance(want, str) or not re.fullmatch(r"[a-f0-9]{64}", want)
                    or not p.resolve(strict=True).is_relative_to(root)
                    or source_hash(p) != want):
                raise Refused(f"Unapproved Dashboard release file: {relative}")
        except (OSError, RuntimeError) as exc:
            raise Refused(f"Dashboard release file unavailable: {relative}") from exc


def absolute(value):
    if not isinstance(value, str) or not Path(value).is_absolute():
        raise Refused("Dashboard start policy requires absolute paths")
    return Path(value)


def create_policy(root, interpreter, arguments):
    root = root.resolve(strict=True)
    proof = read_object(root / RELEASE_PROOF)
    verify_release(root, proof)
    return {"version": 1, "root": str(root), "interpreter": str(interpreter),
            "arguments": arguments, "release": proof}


def pinned_command(policy):
    if policy.get("version") != 1:
        raise Refused("Unsupported Dashboard start policy")
    root = absolute(policy.get("root"))
    # The deployment may replace a tree at this location. A redirected tree
    # must match a freshly approved policy, even if a symlink happens to work.
    if root != root.resolve(strict=True):
        raise Refused("Dashboard release directory changed")
    interpreter = absolute(policy.get("interpreter"))
    arguments = policy.get("arguments")
    proof = policy.get("release")
    if (not isinstance(arguments, list) or any(not isinstance(v, str) or "\x00" in v for v in arguments)
            or not isinstance(proof, dict) or not interpreter.is_file()):
        raise Refused("Invalid Dashboard start policy")
    verify_release(root, proof)
    # Source hashes must match what Python loads. Use an empty root-owned
    # cache location and prevent bytecode generation in the release tree.
    if CACHE_PREFIX.exists() or CACHE_PREFIX.is_symlink():
        raise Refused("Dashboard source-only cache path must be empty")
    command = [str(interpreter), "-E", "-B", "-X", f"pycache_prefix={CACHE_PREFIX}",
               str(root / "dashboard.py"), *arguments]
    return root, command


def deploy_file(dest, content, mode=0o644):
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix="." + dest.name, dir=dest.parent)
    temp = Path(temp_name)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(content)
            stream.flush()
            temp.chmod(mode)
            os.fsync(stream.fileno())
        os.replace(temp, dest)
        if os.name == "posix":
            # Persist the file rename and a potentially new drop-in directory.
            for directory in (dest.parent, dest.parent.parent):
                directory_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(directory_fd)
                finally:
                    os.close(directory_fd)
    finally:
        temp.unlink(missing_ok=True)


def service_overrides(system_python):
    # No release-tree path appears in a drop-in. An older package can replace
    # the base unit or application tree without removing this launch boundary.
    if not re.fullmatch(r"/[A-Za-z0-9_./+-]+", str(system_python)):
        raise Refused("System Python path is not safe for a systemd unit")
    split = ("[Service]\nExecStart=\n"
             f"ExecStart={system_python} -I {GUARD.as_posix()} launch --policy {POLICY.as_posix()}\n"
             f"RestartPreventExitStatus={EXIT_CONFIG}\n")
    legacy = ("[Service]\n# Use the guarded mini-siem-dashboard split service.\nExecStart=\n"
              f"ExecStart={system_python} -I {GUARD.as_posix()} refuse-legacy\n"
              f"RestartPreventExitStatus={EXIT_CONFIG}\n")
    return {SPLIT: split.encode(), LEGACY: legacy.encode()}


def install(root, interpreter, system_python, dashboard_args):
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        raise Refused("Installing Dashboard rollback protection requires root on Linux")
    interpreter = absolute(interpreter)
    system_python = absolute(system_python)
    if not system_python.is_file() or system_python.resolve().is_relative_to(root.resolve()):
        raise Refused("Guard requires a system Python outside the release tree")
    policy = create_policy(root, interpreter, dashboard_args)
    pinned_command(policy)
    overrides = service_overrides(system_python)
    deploy_file(GUARD, Path(__file__).read_bytes(), 0o755)
    deploy_file(POLICY, (json.dumps(policy, sort_keys=True) + "\n").encode())
    for relative, content in overrides.items():
        deploy_file(SYSTEMD / relative, content)


def load_policy(path):
    if os.name == "posix":
        p = path.lstat()
        if not stat.S_ISREG(p.st_mode) or p.st_uid != 0 or p.st_mode & 0o022:
            raise Refused("Dashboard start policy must be protected and owned by root")
        for parent in path.absolute().parents:
            directory = parent.lstat()
            if not stat.S_ISDIR(directory.st_mode) or directory.st_uid != 0 or directory.st_mode & 0o022:
                raise Refused("Dashboard start policy directory must be protected and owned by root")
    return read_object(path)


def launch(path):
    root, command = pinned_command(load_policy(path))
    if os.name == "nt":
        return subprocess.run(command, cwd=root, check=False).returncode
    os.chdir(root)
    os.execv(command[0], command)


def main(argv=None):
    cli = argparse.ArgumentParser(description=__doc__)
    commands = cli.add_subparsers(dest="action", required=True)
    setup = commands.add_parser("install")
    setup.add_argument("--root", type=Path, required=True)
    setup.add_argument("--interpreter", required=True)
    setup.add_argument("--system-python", required=True)
    setup.add_argument("dashboard_args", nargs=argparse.REMAINDER)
    run = commands.add_parser("launch")
    run.add_argument("--policy", type=Path, default=POLICY)
    commands.add_parser("refuse-legacy")
    args = cli.parse_args(argv)
    try:
        if args.action == "install":
            install(args.root, args.interpreter, args.system_python,
                    args.dashboard_args[1:] if args.dashboard_args[:1] == ["--"] else args.dashboard_args)
        elif args.action == "launch":
            return launch(args.policy)
        else:
            raise Refused("The legacy combined service cannot serve site viewer accounts. Use mini-siem-dashboard.")
        return 0
    except (Refused, OSError, RuntimeError) as exc:
        # Do not print launch arguments, configuration contents or credentials.
        detail = str(exc) if isinstance(exc, Refused) else type(exc).__name__
        print(f"Dashboard startup refused: {detail}", file=sys.stderr)
        return EXIT_CONFIG


if __name__ == "__main__":
    sys.exit(main())
