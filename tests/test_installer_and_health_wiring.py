"""Installer ATT&CK wiring and the health page's archive-disk gauge."""
import os
from pathlib import Path

import pytest

import db
import health

ROOT = Path(__file__).resolve().parents[1]


def test_attack_catalog_settings_reach_listener_and_dashboard_units():
    script = (ROOT / "install-services.sh").read_text(encoding="utf-8")
    assigned = script.index("    ATTACK_ENV_LINES=$'Environment=MINISIEM_ATTACK_CATALOG=")
    listener = script.index('cat > "${LISTENER_UNIT}" <<EOF')
    dashboard = script.index('cat > "${DASHBOARD_UNIT}" <<EOF')
    assert assigned < listener < dashboard
    for start in (listener, dashboard):
        unit = script[start:script.index("\nEOF\n", start)]
        assert "\n${ATTACK_ENV_LINES}\n" in unit


@pytest.mark.skipif(not os.path.isdir("/dev/shm"), reason="needs a tmpfs at /dev/shm")
def test_archive_disk_shown_when_archive_is_on_another_filesystem(tmp_path):
    archive_dir = Path("/dev/shm") / f"minisiem-archive-{os.getpid()}"
    archive_dir.mkdir(exist_ok=True)
    try:
        if os.stat(archive_dir).st_dev == os.stat(tmp_path).st_dev:
            pytest.skip("/dev/shm is on the same filesystem as the test directory")
        cfg = db.config_from_path(str(tmp_path / "h.db"))
        cfg["archive"] = {**cfg.get("archive", {}), "directory": str(archive_dir)}
        db.initialize(cfg)
        conn = db.connect(cfg)
        try:
            result = health.collect(conn, cfg)
        finally:
            conn.close()
        assert result["archive_disk"]["path"] == str(archive_dir)
        assert result["archive_disk"]["status"] in {"ok", "warning", "critical"}

        same = dict(cfg, archive={**cfg["archive"], "directory": str(tmp_path / "archive")})
        conn = db.connect(same)
        try:
            assert "archive_disk" not in health.collect(conn, same)
        finally:
            conn.close()
    finally:
        archive_dir.rmdir()
