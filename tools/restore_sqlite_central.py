#!/usr/bin/env python3
"""Restore a verified SQLite Central backup into a new, inactive target."""
import argparse
import json
import os
from pathlib import Path
import shutil
import sqlite3
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from backup_restore import sha256_file, sqlite_integrity_check, validate_backup
from central_restore_fence import fence_restored_central
from db import Connection


def restore(source, destination, expected_sha256):
    source = source.resolve(strict=True)
    if destination.is_symlink() or destination.exists() or not destination.parent.is_dir():
        raise ValueError("Restore requires a new detached target path")
    destination = destination.resolve()
    if source == destination or not source.is_file() or not validate_backup(source, expected_sha256):
        raise ValueError("SQLite backup SHA-256 mismatch")
    if any(Path(str(source) + suffix).exists() for suffix in ("-wal", "-shm", "-journal")):
        raise ValueError("Use a sealed SQLite backup without sidecars")
    fd, name = tempfile.mkstemp(prefix=".central-restore-", dir=destination.parent)
    temp = Path(name)
    try:
        with os.fdopen(fd, "wb") as output, source.open("rb") as reader:
            shutil.copyfileobj(reader, output)
            output.flush()
            os.fsync(output.fileno())
        if not validate_backup(temp, expected_sha256):
            raise ValueError("Copied SQLite backup checksum mismatch")
        raw = sqlite3.connect(temp)
        try:
            raw.row_factory = sqlite3.Row
            raw.execute("PRAGMA journal_mode=DELETE")
            result = fence_restored_central(Connection(raw, "sqlite"), expected_sha256)
        finally:
            raw.close()
        if not sqlite_integrity_check(temp)[0]:
            raise ValueError("Restored SQLite integrity check failed")
        # Publish atomically without replacing an existing destination.
        if os.name == "nt":
            # Windows rename fails when the destination already exists.
            os.rename(temp, destination)
        else:
            os.link(temp, destination)
        return {"target": str(destination), "sha256": sha256_file(destination),
                "intelligent_recovery": result, "status": "RESTORED_OFFLINE"}
    finally:
        temp.unlink(missing_ok=True)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--source", type=Path, required=True)
    cli.add_argument("--target", type=Path, required=True)
    cli.add_argument("--sha256", required=True)
    args = cli.parse_args()
    try:
        print(json.dumps(restore(args.source, args.target, args.sha256), sort_keys=True))
    except (OSError, ValueError, sqlite3.Error, RuntimeError) as exc:
        print(f"Restore refused: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
