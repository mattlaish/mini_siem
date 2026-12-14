"""Read-only preflight for a pinned R49 Intelligent Probe B6 offline copy."""
import argparse
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import stat

from . import b2_contract as metadata, transport_contract as wire

IDENTITY = ("installation_id", "site_id", "probe_id", "generation", "policy_revision")
APPLICATION = {"raw.sqlite3": 0x53494231, "outbox.sqlite3": 0x53494232, "rules.sqlite3": 0x53494235}
ANALYTICS_APP = 0x53494234
MAX_FILE = 128 * 1024**2
MAX_TOTAL = 512 * 1024**2
MANIFEST = "manifest.json"


def private(path, is_directory=False):
    entry = path.lstat()
    valid_type = stat.S_ISDIR(entry.st_mode) if is_directory else stat.S_ISREG(entry.st_mode)
    if not valid_type or (not is_directory and entry.st_nlink != 1):
        raise ValueError("Unexpected backup file type")
    if os.name == "posix" and (entry.st_mode & 0o077 or entry.st_uid != os.geteuid()):
        raise ValueError("Backup copy must be private and owned by the caller")
    return entry


def sha_file(path):
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def database_identity(path, expected_id, binding_id, authority_pin):
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True)) as conn:
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA query_only=ON")
        conn.execute("PRAGMA trusted_schema=OFF")
        if (conn.execute("PRAGMA application_id").fetchone()[0] != expected_id
                or conn.execute("PRAGMA quick_check").fetchone()[0] != "ok"
                or conn.execute("PRAGMA foreign_key_check").fetchone() is not None):
            raise ValueError("Offline backup SQLite integrity failure")
        if path.name == "raw.sqlite3":
            raw = conn.execute("SELECT * FROM instance WHERE id=1").fetchone()
            if not raw or raw["restored_from"] is not None or any(raw[k] != v for k, v in binding_id.items()):
                raise ValueError("Raw copy identity mismatch")
            return
        if conn.execute("PRAGMA user_version").fetchone()[0] != 1:
            raise ValueError("Unknown backup sidecar version")
        state = conn.execute("SELECT body,digest FROM binding WHERE id=1").fetchone()
        if not state:
            raise ValueError("Missing backup sidecar binding")
        binding = metadata.decode(state["body"], lambda _: None, 512 * 1024)
        if (wire.sha(binding) != state["digest"]
                or any(binding[k] != v for k, v in binding_id.items())):
            raise ValueError("Backup sidecar identity mismatch")
        if path.name in ("outbox.sqlite3", "rules.sqlite3"):
            authority = {k: binding[k] for k in (*IDENTITY, "central", "policy")}
            if wire.sha(authority) != authority_pin:
                raise ValueError("Backup sidecar authority mismatch")


def verify(path, pin):
    metadata.hexhash(pin)
    path = Path(path)
    if not path.is_absolute() or path.resolve() != path or path == path.parent:
        raise ValueError("Use a canonical offline backup directory")
    private(path, is_directory=True)
    manifest = path / MANIFEST
    private(manifest)
    with manifest.open("rb") as handle:
        raw = handle.read(32769)
    if len(raw) > 32768 or hashlib.sha256(raw).hexdigest() != pin:
        raise ValueError("Offline manifest pin mismatch")
    doc = metadata.decode(raw, lambda _: None, 32768)
    wire.fields(doc, ("kind", "identity", "authority_sha256", "epochs", "files", "activation"))
    if doc["kind"] != "B6_OFFLINE_COPY_V1" or doc["activation"] != "NOT_AUTHORIZED":
        raise ValueError("Unexpected offline copy contract")
    identity = doc["identity"]
    wire.fields(identity, IDENTITY)
    for field in IDENTITY[:-1]:
        wire.uid(identity[field])
    metadata.integer(identity["policy_revision"], 1, 2**31 - 1)
    metadata.hexhash(doc["authority_sha256"])
    epochs = doc["epochs"]
    if (not isinstance(epochs, list) or len(epochs) > 8 or any(type(v) is not int for v in epochs)
            or epochs != list(range(1, len(epochs) + 1))):
        raise ValueError("Invalid epoch inventory")
    expected = [*APPLICATION, *(f"epoch-{rev}.sqlite3" for rev in epochs)]
    inventory = doc["files"]
    if (not isinstance(inventory, list) or len(inventory) != len(expected)
            or {entry.name for entry in path.iterdir()} != {MANIFEST, *expected}):
        raise ValueError("Offline backup inventory mismatch")
    total = 0
    for name, item in zip(expected, inventory):
        wire.fields(item, ("name", "bytes", "sha256"))
        if item["name"] != name:
            raise ValueError("Unexpected offline member")
        size = metadata.integer(item["bytes"], 1, MAX_FILE)
        checksum = metadata.hexhash(item["sha256"])
        total += size
        if total > MAX_TOTAL:
            raise ValueError("Offline backup exceeds limits")
        member = path / name
        if private(member).st_size != size or sha_file(member) != checksum:
            raise ValueError("Offline backup member pin mismatch")
        database_identity(member, APPLICATION.get(name, ANALYTICS_APP), identity, doc["authority_sha256"])
    return {"status": "COPY_PREFLIGHT_PASSED", "members": len(expected), "execution_authorized": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--backup", type=Path, required=True)
    parser.add_argument("--sha256", required=True)
    args = parser.parse_args()
    try:
        print(json.dumps(verify(args.backup, args.sha256), sort_keys=True))
        return 0
    except (OSError, sqlite3.Error, ValueError, TypeError, KeyError, IndexError, RuntimeError) as exc:
        print("Offline backup rejected (" + type(exc).__name__ + ")")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
