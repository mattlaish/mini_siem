#!/usr/bin/env python3
"""Raise PostgreSQL write-path settings for the server holding mini-SIEM's database.

Called by install-services.sh after a PostgreSQL install or upgrade (disable
with MINISIEM_PG_TUNE=0); it can also be run by hand. Behaviour:

* Finds the server that holds the configured database: the Docker container
  named by --container (MINISIEM_PG_CONTAINER), else a running container
  whose image name contains "postgres" and that has the database, else a
  running local ``postgresql*`` systemd unit that has it.
* Sizes targets from the smaller of host RAM and the container/unit memory
  limit (same tiers as before: 4 GB / 2 GB / 1 GB / 512 MB shared_buffers).
* Only raises: a setting already at or above its target, or a
  wal_compression that is already on, is left alone, so an administrator's
  larger values are never reduced.
* Backs up postgresql.auto.conf, applies with ALTER SYSTEM, reloads, and
  reports which settings still need a PostgreSQL restart. It never restarts
  the server: other applications may share it.

These settings apply to the whole PostgreSQL server, not only to
mini-SIEM's database. Trade-offs: more memory, up to max_wal_size of WAL on
disk, and a longer crash recovery after an unclean stop.

    python3 tools/postgres_write_tuning.py --db-config db-config.json          # show what would change
    python3 tools/postgres_write_tuning.py --db-config db-config.json --apply
"""

import argparse
import json
import re
import shutil
import subprocess
import sys
from datetime import datetime
from pathlib import Path

GIB = 1024 ** 3
UNIT_BYTES = {"B": 1, "kB": 1024, "8kB": 8192, "16kB": 16384, "32kB": 32768, "MB": 1024 ** 2,
              "GB": GIB, "TB": 1024 ** 4}
MEMORY_SETTINGS = ("shared_buffers", "wal_buffers", "max_wal_size", "min_wal_size")
STORAGE_SETTINGS = ("random_page_cost", "effective_io_concurrency")
STORAGE_PROFILES = {
    "hdd": {"random_page_cost": "3.0", "effective_io_concurrency": "4"},
    "ssd": {"random_page_cost": "1.1", "effective_io_concurrency": "200"},
}
SETTINGS = MEMORY_SETTINGS + ("checkpoint_timeout", "wal_compression")
CHECKPOINT_TIMEOUT_SECONDS = 1800
# (minimum GiB of usable memory, shared_buffers, wal_buffers, max_wal_size)
TIERS = ((30, "4GB", "64MB", "8GB"), (12, "2GB", "32MB", "8GB"), (6, "1GB", "16MB", "4GB"),
         (0, "512MB", "16MB", "2GB"))
DBNAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.$-]{0,62}\Z")


def parse_size(text):
    """'2GB' / '512MB' / '16kB' -> bytes."""
    match = re.fullmatch(r"\s*(\d+)\s*(B|kB|MB|GB|TB)\s*", str(text))
    if not match:
        raise ValueError(f"not a PostgreSQL size: {text!r}")
    return int(match.group(1)) * UNIT_BYTES[match.group(2)]


def targets(memory_bytes):
    gib = memory_bytes / GIB
    for minimum, shared, wal, max_wal in TIERS:
        if gib >= minimum:
            return {"shared_buffers": shared, "wal_buffers": wal, "max_wal_size": max_wal,
                    "min_wal_size": "1GB", "checkpoint_timeout": "30min"}
    raise AssertionError("unreachable")


def _current_bytes(row):
    """Running value, or the pending config-file value if that is larger."""
    unit = row.get("unit") or "B"
    if unit not in UNIT_BYTES:
        raise ValueError(f"unexpected unit {unit!r} for {row['name']}")
    running = int(row["setting"]) * UNIT_BYTES[unit]
    pending = row.get("file_setting")
    if pending:
        try:
            pending_bytes = parse_size(pending)
        except ValueError:                   # a bare number is in the setting's unit
            pending_bytes = int(pending) * UNIT_BYTES[unit] if str(pending).strip().isdigit() else 0
        running = max(running, pending_bytes)
    return running


def _compression_choice(enumvals):
    values = set(enumvals or ())
    for choice in ("lz4", "pglz"):
        if choice in values:
            return choice
    return "on"                                  # PostgreSQL 14 and older: boolean


def plan(current, memory_bytes, storage_profile=None):
    """Changes needed to reach the targets without lowering memory/WAL settings.

    ``current`` maps setting name -> pg_settings row (setting, unit, enumvals).
    When ``storage_profile`` is ``"hdd"`` or ``"ssd"``, ``random_page_cost`` and
    ``effective_io_concurrency`` are aligned to that storage class (so a wrong
    SSD value on an HDD is corrected instead of kept).
    Returns {"changes": [{name, from, to}], "kept": [{name, value, reason}]}.
    """
    if storage_profile is not None and storage_profile not in STORAGE_PROFILES:
        raise ValueError(f"unknown storage profile: {storage_profile!r}")
    goal = targets(memory_bytes)
    changes, kept = [], []
    for name in MEMORY_SETTINGS:
        row = current[name]
        have, want = _current_bytes(row), parse_size(goal[name])
        shown = _display_bytes(have)
        if have < want:
            changes.append({"name": name, "from": shown, "to": goal[name]})
        else:
            kept.append({"name": name, "value": shown, "reason": "already at or above " + goal[name]})
    row = current["checkpoint_timeout"]
    seconds = int(row["setting"]) * (60 if row.get("unit") == "min" else 1)
    if seconds < CHECKPOINT_TIMEOUT_SECONDS:
        changes.append({"name": "checkpoint_timeout", "from": f"{seconds}s", "to": goal["checkpoint_timeout"]})
    else:
        kept.append({"name": "checkpoint_timeout", "value": f"{seconds}s", "reason": "already at or above 30min"})
    row = current["wal_compression"]
    if row["setting"] == "off":
        changes.append({"name": "wal_compression", "from": "off", "to": _compression_choice(row.get("enumvals"))})
    else:
        kept.append({"name": "wal_compression", "value": row["setting"], "reason": "already enabled"})
    if storage_profile:
        for name, want in STORAGE_PROFILES[storage_profile].items():
            row = current.get(name)
            if not row:
                continue
            have = str(row.get("file_setting") or row["setting"])
            try:
                matches = float(have) == float(want)
            except ValueError:
                matches = have == want
            if not matches:
                changes.append({"name": name, "from": have, "to": want})
            else:
                kept.append({"name": name, "value": have, "reason": f"already matched {storage_profile} profile"})
    return {"targets": goal, "changes": changes, "kept": kept}


def _display_bytes(value):
    for unit in ("TB", "GB", "MB", "kB"):
        size = UNIT_BYTES[unit]
        if value >= size and value % size == 0:
            return f"{value // size}{unit}"
    return f"{value}B"


def _literal(text):
    return "'" + str(text).replace("'", "''") + "'"


class Server:
    """One PostgreSQL server reached through psql as its superuser."""

    def __init__(self, mode, name, command, restart_hint, memory_limit=None, data_copy=None):
        self.mode, self.name, self.command = mode, name, command
        self.restart_hint, self.memory_limit, self._data_copy = restart_hint, memory_limit, data_copy

    def psql(self, sql):
        done = subprocess.run(self.command + ["-X", "-q", "-t", "-A", "-F", "\t", "-v", "ON_ERROR_STOP=1",
                                              "-d", "postgres", "-f", "-"],
                              input=sql, capture_output=True, text=True, timeout=120, cwd="/")
        if done.returncode != 0:
            raise RuntimeError((done.stderr or done.stdout or "psql failed").strip().splitlines()[-1])
        return [line.split("\t") for line in done.stdout.splitlines() if line.strip()]

    def has_database(self, dbname):
        try:
            return bool(self.psql("SELECT 1 FROM pg_database WHERE datname = " + _literal(dbname) + ";"))
        except (RuntimeError, OSError, subprocess.SubprocessError):
            return False

    def settings(self, include_storage=False):
        wanted = SETTINGS + (STORAGE_SETTINGS if include_storage else ())
        names = ",".join(_literal(n) for n in wanted)
        rows = self.psql("SELECT name, setting, coalesce(unit,''), coalesce(array_to_string(enumvals, ','), ''), "
                         "pending_restart FROM pg_settings WHERE name IN (" + names + ");")
        current = {r[0]: {"name": r[0], "setting": r[1], "unit": r[2] or None,
                          "enumvals": r[3].split(",") if r[3] else None, "pending_restart": r[4] == "t"}
                   for r in rows}
        # Values written to the config files but waiting for a restart: the last
        # entry wins, as in PostgreSQL. Without this a second run before the
        # restart would see the old running value and apply again. Such entries
        # carry a (translated) "could not be applied" error, so the error column
        # is not filtered; values that do not parse are ignored by plan().
        for name, value in self.psql("SELECT name, setting FROM pg_file_settings WHERE name IN (" + names + ") "
                                     "ORDER BY seqno;"):
            if name in current:
                current[name]["file_setting"] = value
        return current

    def backup_auto_conf(self):
        data_dir = self.psql("SHOW data_directory;")[0][0]
        source = data_dir.rstrip("/") + "/postgresql.auto.conf"
        target = source + ".bak." + datetime.now().strftime("%Y%m%d_%H%M%S")
        self._data_copy(source, target)
        return target


def _run(argv, timeout=30):
    try:
        done = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, cwd="/")
    except (OSError, subprocess.SubprocessError):
        return None
    return done.stdout if done.returncode == 0 else None


def _int_or_none(text):
    text = (text or "").strip()
    return int(text) if text.isdigit() and int(text) > 0 else None


def docker_server(container, superuser=None):
    if not superuser:
        env = _run(["docker", "exec", container, "printenv", "POSTGRES_USER"]) or ""
        superuser = env.strip() or "postgres"
    limit = _int_or_none(_run(["docker", "inspect", "-f", "{{.HostConfig.Memory}}", container]))

    def copy(source, target):
        done = subprocess.run(["docker", "exec", container, "sh", "-c", 'cp -a "$1" "$2"', "sh", source, target],
                              capture_output=True, text=True, timeout=60)
        if done.returncode != 0:
            raise RuntimeError("backup failed: " + (done.stderr or "").strip())

    return Server("docker", container, ["docker", "exec", "-i", container, "psql", "-U", superuser],
                  f"docker restart -t 120 {container}", limit, copy)


def local_server(unit, host=None, port=None):
    command = ["runuser", "-u", "postgres", "--", "psql"] if shutil.which("runuser") else ["psql", "-U", "postgres"]
    if host:
        command += ["-h", host]
    if port:
        command += ["-p", str(port)]
    limit = None
    if unit:
        limit = _int_or_none((_run(["systemctl", "show", "-p", "MemoryMax", "--value", unit]) or "").strip())

    def copy(source, target):
        shutil.copy2(source, target)

    hint = f"systemctl restart {unit}" if unit else "restart PostgreSQL"
    return Server("systemd" if unit else "local", unit or f"{host or 'socket'}:{port or 5432}",
                  command, hint, limit, copy)


def find_server(dbname, container=None, superuser=None):
    if container:
        server = docker_server(container, superuser)
        if not server.has_database(dbname):
            raise RuntimeError(f"container {container!r} does not hold database {dbname!r}")
        return server
    listing = _run(["docker", "ps", "--format", "{{.Names}}\t{{.Image}}"]) if shutil.which("docker") else None
    for line in (listing or "").splitlines():
        name, _, image = line.partition("\t")
        if name and "postgres" in image.lower():
            server = docker_server(name, superuser)
            if server.has_database(dbname):
                return server
    units = _run(["systemctl", "list-units", "--type=service", "--state=running", "--no-legend", "--plain"]) \
        if shutil.which("systemctl") else None
    for line in (units or "").splitlines():
        unit = line.split()[0] if line.split() else ""
        if unit.startswith("postgresql"):
            server = local_server(unit)
            if server.has_database(dbname):
                return server
    return None


def host_memory():
    for line in Path("/proc/meminfo").read_text().splitlines():
        if line.startswith("MemTotal:"):
            return int(line.split()[1]) * 1024
    raise RuntimeError("MemTotal not found")


def run(server, *, apply=False, memory_bytes=None, storage_profile=None):
    memory = memory_bytes or host_memory()
    if server.memory_limit:
        memory = min(memory, server.memory_limit)
    include_storage = storage_profile is not None
    current = server.settings(include_storage=include_storage) if include_storage else server.settings()
    missing = [n for n in SETTINGS if n not in current]
    if missing:
        raise RuntimeError("settings not reported by this server: " + ", ".join(missing))
    result = {"server": {"mode": server.mode, "name": server.name}, "memory_bytes": memory,
              "storage_profile": storage_profile,
              **plan(current, memory, storage_profile=storage_profile),
              "applied": False, "backup": None, "pending_restart": [],
              "restart_command": None}
    if not apply or not result["changes"]:
        return result
    result["backup"] = server.backup_auto_conf()
    server.psql("".join(f"ALTER SYSTEM SET {c['name']} = {_literal(c['to'])};\n" for c in result["changes"])
                + "SELECT pg_reload_conf();\n")
    result["applied"] = True
    after = server.settings(include_storage=include_storage) if include_storage else server.settings()
    tracked = SETTINGS + (STORAGE_SETTINGS if include_storage else ())
    result["pending_restart"] = sorted(n for n in tracked if after.get(n, {}).get("pending_restart"))
    if result["pending_restart"]:
        result["restart_command"] = server.restart_hint
    return result


def summary(result):
    server = f"{result['server']['mode']}:{result['server']['name']}"
    lines = []
    if not result["changes"]:
        lines.append(f"PostgreSQL write tuning ({server}): nothing to raise.")
    else:
        verb = "applied" if result["applied"] else "planned (run with --apply)"
        changed = ", ".join(f"{c['name']} {c['from']} -> {c['to']}" for c in result["changes"])
        lines.append(f"PostgreSQL write tuning {verb} ({server}, {result['memory_bytes'] // GIB} GiB usable): {changed}")
    if result["kept"]:
        lines.append("Left unchanged: " + ", ".join(f"{k['name']}={k['value']}" for k in result["kept"]))
    if result["backup"]:
        lines.append("Previous postgresql.auto.conf saved as " + result["backup"])
    if result["pending_restart"]:
        lines.append("NOTE: " + ", ".join(result["pending_restart"]) + " take effect after a PostgreSQL restart "
                     "(this also restarts other applications using it): " + result["restart_command"])
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--db-config", required=True, help="mini-SIEM db-config.json (postgres.dbname)")
    parser.add_argument("--container", help="Docker container running PostgreSQL (default: detect)")
    parser.add_argument("--superuser", help="PostgreSQL superuser inside the container "
                                            "(default: its POSTGRES_USER, else postgres)")
    parser.add_argument("--host", help="connect to a local server at this host/socket directory instead of detecting")
    parser.add_argument("--port", type=int, help="port for --host")
    parser.add_argument("--storage", choices=("hdd", "ssd"),
                        help="storage class for random_page_cost/effective_io_concurrency (hdd or ssd)")
    parser.add_argument("--memory-bytes", type=int, help=argparse.SUPPRESS)
    parser.add_argument("--apply", action="store_true", help="apply the plan (default: show it)")
    parser.add_argument("--json", action="store_true", help="print the result as JSON")
    args = parser.parse_args(argv)
    try:
        config = json.loads(Path(args.db_config).read_text(encoding="utf-8"))
        dbname = (config.get("postgres") or {}).get("dbname") or ""
        if not DBNAME.match(dbname):
            raise RuntimeError(f"db-config has no usable postgres.dbname ({dbname!r})")
        server = local_server(None, args.host, args.port) if args.host else \
            find_server(dbname, args.container, args.superuser)
        if server is None:
            print(f"NOTE: no local PostgreSQL holding {dbname!r} was found; write tuning skipped.")
            return 0
        result = run(server, apply=args.apply, memory_bytes=args.memory_bytes, storage_profile=args.storage)
    except (RuntimeError, ValueError, OSError, subprocess.SubprocessError) as exc:
        print(f"WARNING: PostgreSQL write tuning skipped: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2) if args.json else summary(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
