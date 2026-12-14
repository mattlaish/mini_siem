#!/usr/bin/env python3
"""One-shot Linux worker for the explicit Track B raw-evidence lane."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import sys
from urllib.parse import urlsplit

POLL = "/api/v1/intelligent-probes/search/raw/poll"
RESULT = "/api/v1/intelligent-probes/search/raw/result"


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    for field in ("app", "state", "authority", "credential-dir", "ca-file"):
        cli.add_argument("--" + field, type=Path, required=True)
    cli.add_argument("--app-sha256", required=True)
    args = cli.parse_args()
    try:
        if sys.platform != "linux" or os.geteuid() == 0 or not sys.flags.isolated or not sys.flags.no_site or not sys.flags.dont_write_bytecode:
            raise ValueError("Run with non-root Linux python3 -I -S -B")
        if (not args.app.is_absolute() or args.app.resolve() != args.app
                or args.app.stat().st_size > 4 * 1024**2):
            raise ValueError("Use a pinned, canonical R49 zipapp")
        with args.app.open("rb") as handle:
            if hashlib.file_digest(handle, "sha256").hexdigest() != args.app_sha256:
                raise ValueError("R49 zipapp pin mismatch")
        sys.path.insert(0, str(args.app))
        from sensor_probe import b3_sync_contract as binding, b4_contract as wire
        from sensor_probe import b4_probe, transport_contract
        from sensor_probe.b1_store import private_file, reader
        from sensor_probe.b2_transport import _https_exchange
        from sensor_probe.enrollment import candidate

        private_file(args.authority)
        with args.authority.open("rb") as stream:
            data = stream.read(65537)
        if len(data) > 65536:
            raise ValueError("Authority exceeds worker limit")
        authority = binding.authority(json.loads(data))
        # The read-only raw job below rechecks the same identity and generation.
        with reader(args.state) as state:
            b4_probe.state(state, authority)
        central = urlsplit(authority["central"])
        secret = candidate(args.credential_dir, authority["central"])

        def validate_poll(payload):
            transport_contract.fields(payload, ("lease",))
            if payload["lease"] is not None:
                wire.lease(payload["lease"], authority)
                if (payload["lease"]["job"]["action"] != "raw.fetch"
                        or payload["lease"]["job"]["query"]["finding_id"] is not None):
                    raise ValueError("Unexpected raw lease")

        code, doc, _ = _https_exchange(
            central, secret, POLL, {"kind": "intelligent_search_poll_v1", "version": 1,
                                    "authority_sha256": transport_contract.sha(authority)},
            cafile=str(args.ca_file), validator=validate_poll, response_limit=16384,
        )
        if code != 200:
            print("HELD")
            return 1
        if doc["lease"] is None:
            print("IDLE")
            return 0
        result = b4_probe._execute(args.state, authority, doc["lease"])
        code, _, _ = _https_exchange(central, secret, RESULT, result, cafile=str(args.ca_file),
                                     validator=lambda receipt: wire.ack(receipt, result), response_limit=8192)
        print("ACKNOWLEDGED" if code == 200 else "HELD")
        return 0 if code == 200 else 1
    except (OSError, ValueError, TypeError, KeyError, ImportError) as exc:
        print(f"Raw Probe worker refused ({type(exc).__name__})", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
