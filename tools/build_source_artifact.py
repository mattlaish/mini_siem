#!/usr/bin/env python3
"""Build and independently verify a complete mini-SIEM source ZIP.

The package is part of the production surface.  This builder rejects delivery
junk and runtime secrets, writes a per-file SHA-256 manifest, builds the ZIP,
extracts it into a clean temporary directory, and verifies archive safety,
syntax, required files, critical file sizes/shebangs, and source-to-extracted
byte parity.
"""

from __future__ import annotations

import argparse
import ast
import datetime as dt
import fnmatch
import hashlib
import json
import os
from pathlib import Path, PureWindowsPath
import shutil
import stat
import subprocess
import sys
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]

PROHIBITED_DIRS = {".git", "__pycache__", ".pytest_cache"}
PROHIBITED_SUFFIXES = {".pyc", ".pyo"}
RUNTIME_SECRET_PATTERNS = (
    "db-config.json",
    "ai-secret-master.key",
    "db-listener-credentials.json",
    "db-dashboard-credentials.json",
    "db-maintenance-credentials.json",
    ".env",
    ".env.*",
    "*.db",
    "*.db-wal",
    "*.db-shm",
    "*.sqlite3",
    "*.sqlite3-wal",
    "*.sqlite3-shm",
    "*.ingest/*",
    "ingest-spool/*",
)
REQUIRED_FILES = {
    "README.md": 100,
    "DEVELOPMENT.md": 100,
    "AI_HANDOVER.md": 100,
    "ROADMAP.md": 100,
    "TESTING.md": 100,
    "SECURITY.md": 100,
    "DEPLOYMENT.md": 100,
    "db.py": 1000,
    "listener.py": 100,
    "ingest_journal.py": 1000,
    "ingest_settings_store.py": 1000,
    "event_work.py": 1000,
    "script_assembly.py": 1000,
    "field_rows.py": 1000,
    "durable_ingest.py": 1000,
    "collection_status.py": 1000,
    "ioc_quality.py": 1000,
    "ioc_connector.py": 1000,
    "attack_coverage.py": 1000,
    "attack_inventory.py": 1000,
    "cloudflare_poller.py": 1000,
    "probe_registry.py": 1000,
    "PROBE.md": 1000,
    "SITE_ACCESS.md": 1000,
    "dashboard-start-compat.json": 500,
    "tools/dashboard_start_guard.py": 1000,
    "tests/test_dashboard_start_guard.py": 1000,
    "site_access.py": 1000,
    "web_blueprints/site_access.py": 1000,
    "templates/site_access.html": 500,
    "templates/site_workspace.html": 500,
    "tests/test_site_access.py": 1000,
    "probe_delivery.py": 1000,
    "intelligent_probe.py": 1000,
    "intelligent_search.py": 1000,
    "intelligent_recovery.py": 1000,
    "intelligent_handover.py": 1000,
    "sensor_probe/handover_work.py": 1000,
    "sensor_probe/mini-siem-intelligent.service.example": 500,
    "tools/probe_b5_host.py": 1000,
    "tests/test_probe_host_handover.py": 1000,
    "intelligent_raw.py": 1000,
    "central_restore_fence.py": 1000,
    "tools/probe_raw_fetch_worker.py": 1000,
    "tools/restore_sqlite_central.py": 1000,
    "tests/test_intelligent_full_transfer.py": 1000,
    "tests/test_intelligent_recovery.py": 1000,
    "sensor_probe/b4_contract.py": 1000,
    "sensor_probe/b6_verify.py": 1000,
    "tests/test_probe_b46.py": 1000,
    "probe_rule_packages.py": 1000,
    "probe_findings.py": 1000,
    "tools/build_probe_package.py": 1000,
    "tools/build_intelligent_probe.py": 1000,
    "tests/test_probe_deployment_findings.py": 1000,
    "deployment/sensor_probe/install_probe.py": 1000,
    "deployment/sensor_probe/probe_entry.py": 1000,
    "deployment/sensor_probe/mini-siem-probe.service": 500,
    "deployment/sensor_probe/config.managed.example.json": 100,
    "deployment/sensor_probe/service.env.example": 20,
    "deployment/sensor_probe/10-low-port.conf": 20,
    "deployment/sensor_probe/PACKAGE.md": 500,
    "web_blueprints/probes.py": 1000,
    "sensor_probe/__init__.py": 50,
    "sensor_probe/control_contract.py": 1000,
    "sensor_probe/transport_contract.py": 1000,
    "sensor_probe/telemetry.py": 1000,
    "sensor_probe/__main__.py": 1000,
    "sensor_probe/b1_parser.py": 1000,
    "sensor_probe/b2_contract.py": 1000,
    "sensor_probe/collector.py": 1000,
    "sensor_probe/config.py": 1000,
    "sensor_probe/config.example.json": 100,
    "sensor_probe/control.py": 1000,
    "sensor_probe/enrollment.py": 1000,
    "sensor_probe/framing.py": 1000,
    "sensor_probe/queue.py": 1000,
    "sensor_probe/transport.py": 1000,
    "sensor_probe/mini-siem-probe.service.example": 500,
    "sensor_probe/service.env.example": 30,
    "tests/test_probe_ab.py": 1000,
    "tests/test_probe_v1.py": 1000,
    "detection_predicate.py": 1000,
    "detection_windows.py": 1000,
    "ticket_delivery.py": 1000,
    "alert_mail.py": 1000,
    "templates/ticket_delivery.html": 500,
    "detection_correlation.py": 1000,
    "templates/detection_correlations.html": 500,
    "templates/attack_coverage.html": 500,
    "EH_DESIGN_TRANSFER.md": 1000,
    "tests/test_eh_design_transfer.py": 1000,
    "tests/test_eh_transfer_native.py": 1000,
    "tests/test_eh_windows_delivery.py": 1000,
    "ioc_publication.py": 1000,
    "saac.py": 1000,
    "static/ioc-explorer.js": 1000,
    "telemetry_sampling.py": 1000,
    "web_blueprints/workflow.py": 1000,
    "web_blueprints/alert_workspace.py": 1000,
    "templates/alert_workspace.html": 1000,
    "static/alert_workspace.js": 1000,
    "soc_metrics.py": 1000,
    "web_blueprints/soc_metrics.py": 1000,
    "templates/soc_metrics.html": 1000,
    "static/soc_metrics.js": 1000,
    "entity_context.py": 1000,
    "entity_labels.py": 1000,
    "alert_handoff.py": 1000,
    "tools/recovery_check.py": 1000,
    "process_tree.py": 1000,
    "tools/two_host_qualification.py": 1000,
    "source_properties.py": 1000,
    "tools/postgres_write_tuning.py": 1000,
    "field_reference.py": 1000,
    "static/field_reference.js": 1000,
    "templates/includes/field_reference.html": 500,
    "TWO_HOST_QUALIFICATION.md": 1000,
    "web_blueprints/entities.py": 1000,
    "templates/entity.html": 1000,
    "static/entity.js": 1000,
    "static/workflow.js": 1000,
    "static/sources.js": 1000,
    "static/log_workflow.js": 1000,
    "templates/sources.html": 1000,
    "dashboard.py": 100,
    "configure-db.py": 500,
    "install-services.sh": 1000,
    "fresh-install.sh": 1000,
    "upgrade-existing.sh": 2000,
    "backup_restore.py": 1000,
    "handover/BACKUP_RECOVERY_GUIDE.md": 500,
    "tools/postgres_bootstrap.py": 1000,
    "tools/fresh_install_state.py": 1000,
    "tools/upgrade_cutover_state.py": 1000,
    "alert_workflow.py": 500,
    "workers.py": 1000,
    "tools/postgres_privilege_boundary.py": 1000,
    "event_storage_v2.py": 1000,
    "EVENT_STORAGE_V2.md": 1000,
    "tools/postgres_event_storage_v2.py": 1000,
    "tools/postgres_upgrade_existing.py": 1000,
    "tools/postgres_legacy_split_migration.py": 1000,
    "tools/postgres_backup_restore.py": 1000,
    "performance_runtime_v2/qualification_runner.py": 1000,
    "release_engineering/release_gate.py": 1000,
    "release_engineering/artifact_provenance.py": 500,
    "tools/postgres_event_partition_maintenance.py": 1000,
}
SHEBANG_FILES = (
    "configure-db.py",
    "install-service.sh",
    "install-services.sh",
    "db-maintenance.sh",
    "fresh-install.sh",
    "upgrade-existing.sh",
    "tools/postgres_bootstrap.py",
    "tools/fresh_install_state.py",
    "tools/dashboard_start_guard.py",
    "tools/build_probe_package.py",
    "tools/build_intelligent_probe.py",
    "deployment/sensor_probe/install_probe.py",
    "tools/upgrade_cutover_state.py",
    "tools/postgres_privilege_boundary.py",
    "tools/postgres_event_storage_v2.py",
    "tools/postgres_upgrade_existing.py",
    "tools/postgres_legacy_split_migration.py",
    "tools/postgres_backup_restore.py",
    "performance_runtime_v2/qualification_runner.py",
    "release_engineering/release_gate.py",
    "release_engineering/artifact_provenance.py",
    "tools/postgres_event_partition_maintenance.py",
    "tools/postgres_phase4_validation.py",
    "tools/postgres_privilege_check.py",
)
EXECUTABLE_FILES = frozenset(SHEBANG_FILES)
MANIFEST = "ARTIFACT_MANIFEST.json"


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _matches_runtime_secret(rel: str) -> bool:
    name = Path(rel).name
    # Match directories too: lock/stop files reveal runtime state even when
    # their basenames do not have a SQLite suffix.
    return (any(part == "ingest-spool" or part.endswith(".ingest") for part in Path(rel).parts[:-1])
            or any(fnmatch.fnmatch(name, pat) or fnmatch.fnmatch(rel, pat)
                   for pat in RUNTIME_SECRET_PATTERNS))


def _zip_info_for_path(path: Path, rel: str) -> zipfile.ZipInfo:
    info = zipfile.ZipInfo.from_file(path, arcname=rel)
    info.create_system = 3  # Unix; required for permission bits in external_attr.
    perms = 0o755 if rel in EXECUTABLE_FILES else stat.S_IMODE(path.stat().st_mode)
    info.external_attr = ((stat.S_IFREG | perms) << 16)
    return info


def collect_files(root: Path, *, output: Path | None = None) -> list[Path]:
    files: list[Path] = []
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root)
        parts = set(rel.parts)
        if parts & PROHIBITED_DIRS:
            raise RuntimeError(f"prohibited delivery directory present: {rel}")
        if path.is_symlink():
            raise RuntimeError(f"symlink not allowed in source delivery: {rel}")
        if not path.is_file():
            continue
        if output and path.resolve() == output.resolve():
            continue
        if path.suffix.lower() in PROHIBITED_SUFFIXES:
            raise RuntimeError(f"prohibited compiled Python file present: {rel}")
        rel_s = rel.as_posix()
        if _matches_runtime_secret(rel_s):
            raise RuntimeError(f"runtime secret/state file must not be packaged: {rel_s}")
        files.append(path)
    return files


def file_map(root: Path, files: list[Path], *, skip_manifest: bool = False) -> list[dict]:
    records = []
    for path in files:
        rel = path.relative_to(root).as_posix()
        if skip_manifest and rel == MANIFEST:
            continue
        records.append({"path": rel, "size": path.stat().st_size, "sha256": sha256(path)})
    return records


def validate_required(root: Path) -> None:
    if __package__:
        from . import dashboard_start_guard as guard
    else:
        import dashboard_start_guard as guard

    for rel, min_size in REQUIRED_FILES.items():
        path = root / rel
        if not path.is_file():
            raise RuntimeError(f"required file missing: {rel}")
        if path.stat().st_size < min_size:
            raise RuntimeError(f"critical file unexpectedly small: {rel} ({path.stat().st_size} bytes)")
    for rel in SHEBANG_FILES:
        first = (root / rel).read_bytes().splitlines()[0] if (root / rel).stat().st_size else b""
        if not first.startswith(b"#!"):
            raise RuntimeError(f"script missing shebang: {rel}")
    guard.verify_release(root.resolve(), guard.read_object(root / guard.RELEASE_PROOF))


def validate_python_syntax(root: Path) -> int:
    count = 0
    for path in sorted(root.rglob("*.py")):
        if set(path.relative_to(root).parts) & PROHIBITED_DIRS:
            continue
        ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        count += 1
    return count


def validate_shell_syntax(root: Path) -> int:
    bash = shutil.which("bash")
    if not bash:
        return 0
    count = 0
    for path in sorted(root.rglob("*.sh")):
        subprocess.run([bash, "-n", str(path)], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        count += 1
    return count


def validate_js_syntax(root: Path) -> int:
    node = shutil.which("node")
    if not node:
        return 0
    count = 0
    for path in sorted(root.rglob("*.js")):
        subprocess.run([node, "--check", str(path)], check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        count += 1
    return count


def validate_placeholder_truth(root: Path) -> None:
    gate = root / "tools" / "check_placeholder_truth.py"
    if not gate.is_file():
        raise RuntimeError("placeholder truth gate missing: tools/check_placeholder_truth.py")
    subprocess.run(
        [sys.executable, str(gate)], cwd=str(root), check=True,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )


def write_manifest(root: Path, *, artifact_name: str, parent: str, status: str,
                   scope: list[str], validation: dict) -> dict:
    existing = root / MANIFEST
    if existing.exists():
        existing.unlink()
    files = collect_files(root)
    records = file_map(root, files)
    manifest = {
        "artifact": artifact_name,
        "generated_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "parent": parent,
        "status": status,
        "scope": scope,
        "validation": validation,
        "manifest_hash_scope": f"all packaged files except {MANIFEST} itself",
        "file_count_excluding_manifest": len(records),
        "files": records,
    }
    existing.write_text(json.dumps(manifest, indent=2, sort_keys=False) + "\n", encoding="utf-8")
    return manifest


def safe_extract_and_verify(zip_path: Path, source_root: Path) -> dict:
    with zipfile.ZipFile(zip_path) as zf:
        bad_crc = zf.testzip()
        if bad_crc:
            raise RuntimeError(f"ZIP CRC failure: {bad_crc}")
        seen = set()
        for info in zf.infolist():
            name = info.filename
            parts = name.rstrip("/").split("/")
            if "\\" in name or PureWindowsPath(name).drive or any(part in ("", ".", "..") for part in parts):
                raise RuntimeError(f"ZIP path traversal entry: {name}")
            canonical = name.rstrip("/").casefold()
            if canonical in seen:
                raise RuntimeError(f"Duplicate ZIP path: {name}")
            seen.add(canonical)
            mode = (info.external_attr >> 16) & 0o170000
            if mode == 0o120000:
                raise RuntimeError(f"ZIP symlink entry is not allowed: {name}")
            if name in EXECUTABLE_FILES:
                perms = (info.external_attr >> 16) & 0o777
                if perms != 0o755:
                    raise RuntimeError(
                        f"ZIP executable mode mismatch for {name}: expected 0755, got {perms:04o}"
                    )

        with tempfile.TemporaryDirectory(prefix="mini-siem-artifact-") as td:
            dest = Path(td) / "extract"
            dest.mkdir()
            zf.extractall(dest)
            validate_required(dest)
            py_count = validate_python_syntax(dest)
            sh_count = validate_shell_syntax(dest)
            js_count = validate_js_syntax(dest)
            validate_placeholder_truth(dest)
            extracted = collect_files(dest)
            source = collect_files(source_root, output=zip_path)
            src_map = {r["path"]: (r["size"], r["sha256"]) for r in file_map(source_root, source)}
            out_map = {r["path"]: (r["size"], r["sha256"]) for r in file_map(dest, extracted)}
            if src_map != out_map:
                missing = sorted(set(src_map) - set(out_map))
                extra = sorted(set(out_map) - set(src_map))
                changed = sorted(k for k in set(src_map) & set(out_map) if src_map[k] != out_map[k])
                raise RuntimeError(
                    f"source/extracted parity mismatch: missing={missing[:10]} extra={extra[:10]} changed={changed[:10]}"
                )

            unzip = shutil.which("unzip")
            if not unzip:
                raise RuntimeError("standard unzip is required to verify executable-mode preservation")
            unzip_dest = Path(td) / "unzip-extract"
            unzip_dest.mkdir()
            subprocess.run(
                [unzip, "-qq", str(zip_path), "-d", str(unzip_dest)],
                check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            for rel in sorted(EXECUTABLE_FILES):
                path = unzip_dest / rel
                if not path.is_file():
                    raise RuntimeError(f"standard unzip missing executable entrypoint: {rel}")
                perms = stat.S_IMODE(path.stat().st_mode)
                if perms != 0o755:
                    raise RuntimeError(
                        f"standard unzip executable mode mismatch for {rel}: expected 0755, got {perms:04o}"
                    )
            return {
                "zip_crc": "PASS",
                "path_traversal": "PASS",
                "symlink_check": "PASS",
                "zip_executable_modes": "PASS",
                "standard_unzip_executable_modes": "PASS",
                "required_files": "PASS",
                "source_extracted_sha256_parity": "PASS",
                "python_syntax_files": py_count,
                "shell_syntax_files": sh_count,
                "javascript_syntax_files": js_count,
                "placeholder_truth_gate": "PASS",
                "extracted_file_count": len(out_map),
            }


def build(root: Path, output: Path, *, parent: str, status: str,
          scope: list[str], validation: dict) -> dict:
    root = root.resolve()
    output = output.resolve()
    # Cleanup is explicit and narrow: only generated test/bytecode caches.
    for dirname in ("__pycache__", ".pytest_cache"):
        for p in list(root.rglob(dirname)):
            if p.is_dir():
                shutil.rmtree(p)
    for suffix in ("*.pyc", "*.pyo"):
        for p in root.rglob(suffix):
            p.unlink()

    validate_required(root)
    validate_python_syntax(root)
    validate_shell_syntax(root)
    validate_js_syntax(root)
    validate_placeholder_truth(root)
    write_manifest(
        root,
        artifact_name=output.name,
        parent=parent,
        status=status,
        scope=scope,
        validation=validation,
    )
    files = collect_files(root, output=output)
    output.parent.mkdir(parents=True, exist_ok=True)
    if output.exists():
        output.unlink()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for path in files:
            rel = path.relative_to(root).as_posix()
            info = _zip_info_for_path(path, rel)
            zf.writestr(
                info, path.read_bytes(),
                compress_type=zipfile.ZIP_DEFLATED, compresslevel=9,
            )
    integrity = safe_extract_and_verify(output, root)
    return {
        "artifact": str(output),
        "sha256": sha256(output),
        "size": output.stat().st_size,
        "integrity": integrity,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Build verified mini-SIEM complete-source artifact")
    ap.add_argument("--root", default=str(ROOT))
    ap.add_argument("--output", required=True)
    ap.add_argument("--parent", required=True)
    ap.add_argument("--status", default="IMPLEMENTED_TESTING_DEFERRED")
    ap.add_argument("--scope", action="append", default=[])
    ap.add_argument("--validation-json", default="")
    args = ap.parse_args()
    validation = {}
    if args.validation_json:
        validation = json.loads(Path(args.validation_json).read_text(encoding="utf-8"))
    result = build(
        Path(args.root), Path(args.output), parent=args.parent, status=args.status,
        scope=args.scope, validation=validation,
    )
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
