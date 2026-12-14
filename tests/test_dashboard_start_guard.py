"""Local E4 contract for the persistent systemd Dashboard launch guard."""
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import sqlite3
import sys

import pytest

from tools import dashboard_start_guard as guard

ROOT = Path(__file__).resolve().parents[1]


def test_current_release_proof_matches_site_viewer_enforcement():
    guard.verify_release(ROOT, guard.read_object(ROOT / guard.RELEASE_PROOF))


@pytest.fixture
def deployment(tmp_path):
    release = tmp_path / "app"
    for relative in guard.PROTECTED:
        path = release / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / relative, path)
    # Prove that the approved entry point starts with a schema 45 database.
    (release / "dashboard.py").write_text(
        "import pathlib, sqlite3, sys\n"
        "with sqlite3.connect(sys.argv[1]) as db:\n"
        "    assert db.execute('SELECT MAX(version) FROM schema_migrations').fetchone() == (45,)\n"
        "    assert db.execute('SELECT role FROM users').fetchone() == ('site_viewer',)\n"
        "pathlib.Path(sys.argv[2]).touch()\n",
        encoding="utf-8",
    )
    proof = {"capability": guard.CAPABILITY, "files": {
        path: guard.source_hash(release / path) for path in guard.PROTECTED
    }}
    (release / guard.RELEASE_PROOF).write_text(json.dumps(proof), encoding="utf-8")

    database = tmp_path / "siem.db"
    with sqlite3.connect(database) as conn:
        conn.executescript("CREATE TABLE schema_migrations(version INTEGER); INSERT INTO schema_migrations VALUES(45);"
                           "CREATE TABLE users(role TEXT); INSERT INTO users VALUES('site_viewer');")
    started = tmp_path / "dashboard-started"
    external = tmp_path / "persistent"
    external.mkdir()
    policy = external / "policy.json"
    policy.write_text(json.dumps(guard.create_policy(release, Path(sys.executable),
                                                    [str(database), str(started)])), encoding="utf-8")
    return release, external, policy, started


@pytest.mark.parametrize("rollback", ["old-entrypoint", "old-auth", "missing-scope", "copied-proof"])
def test_rollback_refuses_to_execute_before_any_import(deployment, rollback, monkeypatch, capsys):
    release, external, policy, started = deployment
    if rollback == "old-entrypoint":
        (release / "dashboard.py").write_text("raise RuntimeError('Old Dashboard ran')", encoding="utf-8")
    elif rollback == "old-auth":
        (release / "auth.py").write_text("ROLE_FALLBACK = 'viewer'", encoding="utf-8")
    elif rollback == "missing-scope":
        (release / "site_access.py").unlink()
    else:
        (release / guard.RELEASE_PROOF).unlink()
        (release / "auth.py").write_text("ROLE_FALLBACK = 'viewer'", encoding="utf-8")
        old = json.loads(policy.read_text(encoding="utf-8"))["release"]
        old["files"]["auth.py"] = guard.source_hash(release / "auth.py")
        (release / guard.RELEASE_PROOF).write_text(json.dumps(old), encoding="utf-8")
    # Inject the already installed policy for non-root Linux runners.
    monkeypatch.setattr(guard, "load_policy", guard.read_object)
    assert guard.main(["launch", "--policy", str(policy)]) == guard.EXIT_CONFIG
    assert "Dashboard startup refused" in capsys.readouterr().err
    assert not started.exists()


def test_approved_command_runs_and_missing_policy_refuses(deployment):
    import subprocess

    release, external, policy, started = deployment
    root, command = guard.pinned_command(guard.read_object(policy))
    assert "-B" in command and root == release
    subprocess.run(command, cwd=root, check=True, timeout=10)
    assert started.is_file()
    assert guard.main(["launch", "--policy", str(external / "missing.json")]) == 78


def test_systemd_overrides_survive_base_unit_replacement_and_block_combined():
    split = guard.service_overrides(PurePosixPath("/usr/bin/python3"))[guard.SPLIT].decode()
    legacy = guard.service_overrides(PurePosixPath("/usr/bin/python3"))[guard.LEGACY].decode()
    assert "ExecStart=\nExecStart=" in split and "ExecStart=\nExecStart=" in legacy
    assert guard.GUARD.as_posix() in split and guard.POLICY.as_posix() in split
    assert "RestartPreventExitStatus=78" in split and "refuse-legacy" in legacy
    assert guard.main(["refuse-legacy"]) == 78
    installer = (ROOT / "install-services.sh").read_text(encoding="utf-8")
    assert "tools/dashboard_start_guard.py\" install" in installer
    assert "systemctl show -p DropInPaths" in installer
    uninstall = installer.split(' == "uninstall" ]]', 1)[1].split("exit 0", 1)[0]
    assert "rm -f" in uninstall and "DASHBOARD_GUARD" not in uninstall


@pytest.mark.skipif(os.name != "posix", reason="POSIX ownership and permissions")
def test_policy_permissions_fail_closed(tmp_path):
    path = tmp_path / "dashboard.json"
    path.write_text("{}", encoding="utf-8")
    path.chmod(0o666)
    with pytest.raises(guard.Refused, match="protected and owned by root"):
        guard.load_policy(path)
