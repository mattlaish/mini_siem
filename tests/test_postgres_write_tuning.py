"""PostgreSQL write tuning used by install-services.sh: plan logic and a live apply."""
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from tools import postgres_write_tuning as tuning

GIB = 1024 ** 3
ROOT = Path(__file__).resolve().parents[1]


def _factory_defaults(**changes):
    rows = {
        "shared_buffers": {"setting": "16384", "unit": "8kB"},      # 128MB
        "wal_buffers": {"setting": "512", "unit": "8kB"},           # 4MB
        "max_wal_size": {"setting": "1024", "unit": "MB"},
        "min_wal_size": {"setting": "80", "unit": "MB"},
        "checkpoint_timeout": {"setting": "300", "unit": "s"},
        "wal_compression": {"setting": "off", "unit": None, "enumvals": ["pglz", "lz4", "zstd", "on", "off"]},
    }
    for name, row in changes.items():
        rows[name] = {**rows[name], **row}
    return {name: {"name": name, **row} for name, row in rows.items()}


def _changes(result):
    return {c["name"]: c["to"] for c in result["changes"]}


def test_plan_matches_the_nas_tuning_for_16_gib():
    result = tuning.plan(_factory_defaults(), 16 * GIB)
    assert _changes(result) == {"shared_buffers": "2GB", "wal_buffers": "32MB", "max_wal_size": "8GB",
                                "min_wal_size": "1GB", "checkpoint_timeout": "30min", "wal_compression": "lz4"}


@pytest.mark.parametrize("gib, shared, wal, max_wal", [(64, "4GB", "64MB", "8GB"), (8, "1GB", "16MB", "4GB"),
                                                       (2, "512MB", "16MB", "2GB")])
def test_plan_tiers_follow_usable_memory(gib, shared, wal, max_wal):
    got = _changes(tuning.plan(_factory_defaults(), gib * GIB))
    assert (got["shared_buffers"], got["wal_buffers"], got["max_wal_size"]) == (shared, wal, max_wal)


def test_plan_never_lowers_an_administrators_larger_values():
    current = _factory_defaults(shared_buffers={"setting": str(8 * GIB // 8192)},      # 8GB
                                checkpoint_timeout={"setting": "3600"},
                                wal_compression={"setting": "zstd"})
    result = tuning.plan(current, 64 * GIB)
    assert "shared_buffers" not in _changes(result)
    assert "checkpoint_timeout" not in _changes(result)
    assert "wal_compression" not in _changes(result)
    assert {k["name"] for k in result["kept"]} == {"shared_buffers", "checkpoint_timeout", "wal_compression"}


def test_plan_counts_a_value_waiting_for_restart():
    current = _factory_defaults(shared_buffers={"file_setting": "2GB"}, wal_buffers={"file_setting": "4096"})
    got = _changes(tuning.plan(current, 16 * GIB))
    assert "shared_buffers" not in got and "wal_buffers" not in got          # 4096 x 8kB = 32MB


def test_wal_compression_falls_back_without_lz4():
    assert tuning._compression_choice(["pglz", "on", "off"]) == "pglz"
    assert tuning._compression_choice(None) == "on"


def test_bad_database_name_is_refused(tmp_path, capsys):
    cfg = tmp_path / "db-config.json"
    cfg.write_text(json.dumps({"postgres": {"dbname": "x'; DROP DATABASE y; --"}}))
    assert tuning.main(["--db-config", str(cfg)]) == 1
    assert "no usable postgres.dbname" in capsys.readouterr().err


def test_installer_calls_the_tool_and_never_fails_on_it():
    script = (ROOT / "install-services.sh").read_text(encoding="utf-8")
    block = script[script.index('PG_TUNE_ENABLED}" == "1"'):]
    block = block[:block.index("\nfi\n")]
    assert "tools/postgres_write_tuning.py" in block and "--apply" in block
    assert "ALTER SYSTEM" not in script
    assert "|| echo" in block or "|| true" in block or "if !" in block


PG_HOST = os.environ.get("MINISIEM_TEST_PG_HOST")
PG_PORT = os.environ.get("MINISIEM_TEST_PG_PORT", "5432")


@pytest.mark.skipif(not PG_HOST or os.geteuid() != 0 or not shutil.which("runuser"),
                    reason="needs MINISIEM_TEST_PG_HOST, root and runuser")
def test_apply_against_postgres_then_reset(tmp_path):
    server = tuning.local_server(None, PG_HOST, PG_PORT)
    backup = None
    try:
        result = tuning.run(server, apply=True, memory_bytes=16 * GIB)
        backup = result["backup"]
        assert result["applied"] and Path(backup).is_file()
        assert {"shared_buffers", "wal_buffers"} <= set(result["pending_restart"])
        assert result["restart_command"]
        live = server.settings()
        assert live["checkpoint_timeout"]["setting"] == "1800"                 # reloadable: already live
        assert live["wal_compression"]["setting"] in {"lz4", "pglz", "on"}
        assert live["shared_buffers"]["file_setting"] == "2GB"

        again = tuning.run(server, apply=True, memory_bytes=16 * GIB)          # second install run
        assert again["changes"] == [] and again["backup"] is None
    finally:
        server.psql("".join(f"ALTER SYSTEM RESET {name};\n" for name in tuning.SETTINGS)
                    + "SELECT pg_reload_conf();\n")
        if backup:
            Path(backup).unlink(missing_ok=True)
    assert server.settings()["checkpoint_timeout"]["setting"] == "300"
    assert server.settings()["shared_buffers"].get("file_setting") != "2GB"    # postgresql.conf value only


def test_docker_detection_picks_the_container_holding_the_database(monkeypatch):
    outputs = {
        ("docker", "ps"): "nas-redis\tredis:7\nother-db\tpostgres:16\nnas-paperless-db\tpostgres:18\n",
        ("docker", "exec", "other-db", "printenv"): "",
        ("docker", "exec", "nas-paperless-db", "printenv"): "paperless\n",
        ("docker", "inspect", "-f", "{{.HostConfig.Memory}}", "other-db"): "0\n",
        ("docker", "inspect", "-f", "{{.HostConfig.Memory}}", "nas-paperless-db"): str(6 * GIB) + "\n",
    }

    def fake_run(argv, timeout=30):
        for prefix, out in outputs.items():
            if tuple(argv[:len(prefix)]) == prefix:
                return out
        return None

    monkeypatch.setattr(tuning, "_run", fake_run)
    monkeypatch.setattr(tuning.shutil, "which", lambda name: "/usr/bin/" + name)
    monkeypatch.setattr(tuning.Server, "has_database", lambda self, db: self.name == "nas-paperless-db")
    server = tuning.find_server("minisiem")
    assert server.name == "nas-paperless-db" and server.mode == "docker"
    assert server.command[-2:] == ["-U", "paperless"]                 # the container's POSTGRES_USER
    assert server.memory_limit == 6 * GIB
    assert server.restart_hint == "docker restart -t 120 nas-paperless-db"


def test_storage_profile_hdd_corrects_ssd_values():
    current = _factory_defaults()
    current["random_page_cost"] = {"name": "random_page_cost", "setting": "1.1", "unit": None}
    current["effective_io_concurrency"] = {"name": "effective_io_concurrency", "setting": "200", "unit": None}
    got = _changes(tuning.plan(current, 16 * GIB, storage_profile="hdd"))
    assert got["random_page_cost"] == "3.0"
    assert got["effective_io_concurrency"] == "4"


def test_storage_profile_ssd_sets_ssd_values():
    current = _factory_defaults()
    current["random_page_cost"] = {"name": "random_page_cost", "setting": "4", "unit": None}
    current["effective_io_concurrency"] = {"name": "effective_io_concurrency", "setting": "1", "unit": None}
    got = _changes(tuning.plan(current, 16 * GIB, storage_profile="ssd"))
    assert got["random_page_cost"] == "1.1"
    assert got["effective_io_concurrency"] == "200"


def test_installer_prompts_for_hdd_or_ssd():
    script = (ROOT / "install-services.sh").read_text(encoding="utf-8")
    assert "MINISIEM_PG_STORAGE" in script
    assert "HDD / RAID 0" in script and "SSD / NVMe" in script
    assert "--storage" in script
