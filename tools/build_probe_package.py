#!/usr/bin/env python3
"""Build the original R49 Track A layout without importing Linux installer code."""
import argparse
import ast
import hashlib
import io
from pathlib import Path
import stat
import zipfile

ROOT = Path(__file__).resolve().parents[1]
DEPLOYMENT = Path("deployment/sensor_probe")
PAYLOAD_FILES = ("install_probe.py", "config.managed.example.json", "mini-siem-probe.service",
                 "10-low-port.conf", "service.env.example", "PACKAGE.md")


def read(root, path):
    target = root / path
    if not target.is_file() or target.is_symlink() or not target.resolve().is_relative_to(root):
        raise ValueError("Missing or unsafe Probe source member")
    return target.read_bytes()


def archive(files):
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as bundle:
        for name, data in sorted(files.items()):
            item = zipfile.ZipInfo(name, (2026, 1, 1, 0, 0, 0))
            item.create_system = 3
            item.external_attr = (stat.S_IFREG | 0o644) << 16
            bundle.writestr(item, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
    return output.getvalue()


def build(root):
    root = root.resolve()
    files = {name: read(root, DEPLOYMENT / name) for name in PAYLOAD_FILES}
    installer = ast.parse(files["install_probe.py"])
    declared = {}
    for node in installer.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            name = node.targets[0].id
            if name in ("APP_NAME", "MODULES", "SHIPPED_UNIT_SHA256"):
                declared[name] = ast.literal_eval(node.value)
    if (declared.get("APP_NAME") != "mini-siem-probe.pyz"
            or hashlib.sha256(files["mini-siem-probe.service"]).hexdigest() != declared.get("SHIPPED_UNIT_SHA256")):
        raise ValueError("Probe installer and service unit do not match")
    modules = declared.get("MODULES")
    if not isinstance(modules, tuple) or not modules or len(set(modules)) != len(modules):
        raise ValueError("Invalid Probe module inventory")
    app = {"__main__.py": read(root, DEPLOYMENT / "probe_entry.py")}
    for name in modules:
        if not isinstance(name, str) or not name.isidentifier():
            raise ValueError("Invalid Probe module name")
        path = f"sensor_probe/{name}.py"
        app[path] = read(root, path)
    for path, data in app.items():
        ast.parse(data, filename=path)
    files["mini-siem-probe.pyz"] = archive(app)
    files["README.md"] = files.pop("PACKAGE.md")
    files["config.example.json"] = read(root, "sensor_probe/config.example.json")
    files["SHA256SUMS.txt"] = "".join(f"{hashlib.sha256(data).hexdigest()}  {name}\n"
                                     for name, data in sorted(files.items())).encode("ascii")
    return archive(files)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    data = build(ROOT)
    with args.output.open("xb") as out:
        out.write(data)
    print(hashlib.sha256(data).hexdigest(), args.output.name)


if __name__ == "__main__":
    main()
