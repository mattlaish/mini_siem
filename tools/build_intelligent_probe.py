#!/usr/bin/env python3
"""Build the independent R49 Intelligent Probe kit from its pinned source ZIP."""
import argparse
import ast
import hashlib
import json
from pathlib import Path, PurePosixPath
import stat
import sys
import zipfile

if __package__:
    from .build_probe_package import archive
else:
    from build_probe_package import archive

REFERENCE_SHA256 = "c3c08b957c719e471c85ed569d3a21bc356a17e25b223191b2c4d8fd9017d628"
DEPLOYMENT = "deployment/sensor_probe/"
MAX_PAYLOAD = 4 * 1024 * 1024
EXPECTED_SOURCE_MEMBERS = 776
INSTALLER = "intelligent_install.py"
ENTRY = "intelligent_entry.py"
APP = "mini-siem-intelligent.pyz"


def source_inventory(bundle):
    entries = bundle.infolist()
    if len(entries) != EXPECTED_SOURCE_MEMBERS + 1 or len({info.filename for info in entries}) != len(entries):
        raise ValueError("Unexpected R49 ZIP inventory")
    manifest = json.loads(bundle.read("ARTIFACT_MANIFEST.json"))
    records = manifest["files"]
    index = {item["path"]: item for item in records}
    if (len(records) != EXPECTED_SOURCE_MEMBERS or len(index) != len(records)
            or set(index) != set(bundle.namelist()) - {"ARTIFACT_MANIFEST.json"}):
        raise ValueError("Unexpected pinned source manifest")
    return index


def read_member(bundle, index, name):
    path = PurePosixPath(name)
    if path.is_absolute() or ".." in path.parts or "\\" in name:
        raise ValueError("Unsafe R49 source path")
    info = bundle.getinfo(name)
    expected = index[name]
    if (stat.S_IFMT(info.external_attr >> 16) != stat.S_IFREG or info.flag_bits & 1
            or info.file_size != expected["size"] or not 1 <= info.file_size <= MAX_PAYLOAD):
        raise ValueError("Unsafe or mismatched R49 source member")
    data = bundle.read(info)
    if hashlib.sha256(data).hexdigest() != expected["sha256"]:
        raise ValueError("R49 source member checksum mismatch")
    return data


def modules(installer):
    groups = {}
    for node in ast.parse(installer).body:
        if not isinstance(node, ast.Assign) or len(node.targets) != 1 or not isinstance(node.targets[0], ast.Name):
            continue
        name = node.targets[0].id
        if name not in ("MODULES", "ROOT_MODULES"):
            continue
        value = node.value
        if not (isinstance(value, ast.Call) and isinstance(value.func, ast.Name) and value.func.id == "tuple"
                and len(value.args) == 1 and not value.keywords):
            raise ValueError("Unexpected module inventory declaration")
        split = value.args[0]
        if not (isinstance(split, ast.Call) and isinstance(split.func, ast.Attribute) and split.func.attr == "split"
                and not split.args and not split.keywords):
            raise ValueError("Unexpected module inventory declaration")
        text = ast.literal_eval(split.func.value)
        group = text.split() if isinstance(text, str) else []
        if not group or any(not entry.isidentifier() for entry in group) or len(set(group)) != len(group):
            raise ValueError("Invalid module name in Probe inventory")
        groups[name] = group
    if set(groups) != {"MODULES", "ROOT_MODULES"}:
        raise ValueError("Missing R49 module inventory")
    return groups


def build(source):
    with source.open("rb") as stream:
        source_sha = hashlib.file_digest(stream, "sha256").hexdigest()
        if source_sha != REFERENCE_SHA256:
            raise ValueError("R49 source ZIP SHA-256 does not match the reviewed reference")
        stream.seek(0)
        with zipfile.ZipFile(stream) as bundle:
            index = source_inventory(bundle)
            installer = read_member(bundle, index, DEPLOYMENT + INSTALLER)
            groups = modules(installer)
            payload = {"__main__.py": read_member(bundle, index, DEPLOYMENT + ENTRY)}
            paths = ["sensor_probe/" + module + ".py" for module in groups["MODULES"]]
            paths.extend(module + ".py" for module in groups["ROOT_MODULES"])
            for path in paths:
                payload[path] = read_member(bundle, index, path)
            if sum(map(len, payload.values())) > MAX_PAYLOAD:
                raise ValueError("Intelligent Probe exceeds its installer limits")
            for name, body in payload.items():
                ast.parse(body, filename=name)
            files = {APP: archive(payload), INSTALLER: installer}
            for name in ("install_probe.py", "INTELLIGENT.md"):
                files[name] = read_member(bundle, index, DEPLOYMENT + name)
    if len(files[APP]) > MAX_PAYLOAD:
        raise ValueError("Intelligent application archive too large")
    provenance = {
        "reference_sha256": source_sha,
        "application_sha256": hashlib.sha256(files[APP]).hexdigest(),
        "application_members": len(payload), "activation": "NOT_AUTHORIZED",
        "scope": "Separate R49 Intelligent Probe host",
    }
    files["PROVENANCE.json"] = (json.dumps(provenance, sort_keys=True, indent=2) + "\n").encode("utf-8")
    files["probe_raw_fetch_worker.py"] = Path(__file__).with_name("probe_raw_fetch_worker.py").read_bytes()
    root = Path(__file__).resolve().parents[1]
    controller = {
        "__main__.py": (root / "tools/probe_b5_host.py").read_bytes(),
        "sensor_probe/handover_work.py": (root / "sensor_probe/handover_work.py").read_bytes(),
    }
    for name in ("__init__", "config", "b1_parser", "b2_contract", "transport_contract"):
        module = "sensor_probe/" + name + ".py"
        controller[module] = payload[module]
    for name, source_code in controller.items():
        ast.parse(source_code, filename=name)
    files["mini-siem-b5-controller.pyz"] = archive(controller)
    files["mini-siem-intelligent.service.example"] = (
        root / "sensor_probe/mini-siem-intelligent.service.example"
    ).read_bytes()
    files["SHA256SUMS.txt"] = "".join(f"{hashlib.sha256(data).hexdigest()}  {name}\n"
                                     for name, data in sorted(files.items())).encode("ascii")
    return archive(files), provenance


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        payload, info = build(args.source)
        with args.output.open("xb") as out:
            out.write(payload)
    except (OSError, zipfile.BadZipFile, ValueError, TypeError, KeyError, SyntaxError) as exc:
        print(f"Intelligent Probe package refused: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(info, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
