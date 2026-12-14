"""B6 sealed Central recovery and fail-closed restore acceptance."""
import json

import intelligent_probe as b2_store
import intelligent_recovery as recovery
from listener import Storage
from probe_registry import Registry
from test_operator_workflows import H, config, web
from test_probe_ab import envelope, policy, register_intelligent
from test_probe_v1 import ADMIN, TLS, bearer


def test_restore_is_additive_authenticated_and_remains_held(config, web, monkeypatch):
    monkeypatch.setenv("MINISIEM_PROBE_V1_ENABLED", "1")
    monkeypatch.setenv("MINISIEM_PROBE_B_METADATA_ENABLED", "1")
    _, client = web
    store = Storage(db_config=config)
    try:
        reg = Registry(store.conn, "fixture", "127.0.0.1")
        _, probe, secret = register_intelligent(reg)
        grant = policy()
        b2_store.activate_policy(reg, probe, grant)
        batch = envelope(probe, grant)
        original_ack = b2_store.accept(reg, secret, batch)
        ns = b2_store.prefix(probe)
        _, entry_key = b2_store.entry_keys(ns, batch["entries"][0])
        ack_key = ns + "batch:" + batch["batch_id"]
        path = ADMIN + "/probes/" + probe
        managed = path + "/intelligent-recovery"

        def post(url, document=None):
            return client.post(url, base_url=TLS, headers=H, json=document)

        assert post(managed + "/seal").status_code == 409
        assert post(path + "/intelligent-lifecycle", {"action": "hold", "expected_revision": 0}).status_code == 200
        assert client.post(managed + "/seal", base_url=TLS, json={}).status_code == 403
        result = post(managed + "/seal")
        assert result.status_code == 200, result.json
        sealed = result.json
        assert "192.0.2.24" not in sealed["backup"] and not sealed["execution_authorized"]
        body = {k: sealed[k] for k in ("backup", "sha256")}
        body["expected_revision"] = sealed["lifecycle_revision"]
        assert post(managed + "/restore", {**body, "sha256": "0" * 64}).status_code == 409
        token = body["backup"]
        forged = ("A" if token[10] != "A" else "B").join((token[:10], token[11:]))
        response = post(managed + "/restore", {**body, "backup": forged, "sha256": recovery.digest(forged)})
        assert response.json["error"] == "INVALID_RECOVERY_BACKUP"

        conn = store.conn
        saved = b2_store.load(conn, entry_key)
        conn.execute("UPDATE app_config SET value=? WHERE key=?", (json.dumps({**saved, "raw_length": 900}), entry_key))
        conn.execute("DELETE FROM app_config WHERE key=?", (ack_key,))
        conn.commit()
        assert post(managed + "/restore", body).json["error"] == "RECOVERY_TARGET_DIVERGED"
        assert b2_store.load(conn, ack_key) is None
        conn.execute("DELETE FROM app_config WHERE key=?", (entry_key,))
        conn.commit()
        restored = post(managed + "/restore", body)
        assert restored.status_code == 200 and restored.json["restored"] == 2
        assert restored.json["status"] == "RESTORED_HELD" and not restored.json["execution_authorized"]
        assert post(managed + "/restore", body).json["restored"] == 0
        assert b2_store.load(conn, entry_key) == saved
        assert client.get(b2_store.CAPABILITY, base_url=TLS, headers=bearer(secret)).status_code == 403
        assert post(path + "/intelligent-lifecycle", {"action": "resume", "expected_revision": 1}).status_code == 200
        assert b2_store.accept(reg, secret, batch) == original_ack
        assert post(path + "/intelligent-lifecycle", {"action": "hold", "expected_revision": 2}).status_code == 200
        assert post(managed + "/restore", body).json["error"] == "RECOVERY_BINDING_MISMATCH"
        assert conn.execute("SELECT MAX(version) AS n FROM schema_migrations").fetchone()["n"] == 45
    finally:
        store.close()
