"""Names, aliases and tags for log sources on the Sources page."""
import pytest

import db
import source_properties as sp
from session_helpers import sign_in

H = {"X-CSRF-Token": "t"}


@pytest.fixture
def conn(tmp_path):
    cfg = db.config_from_path(str(tmp_path / "sp.db"))
    db.initialize(cfg)
    c = db.connect(cfg)
    yield c
    c.close()


def test_validate_cleans_and_limits():
    v = sp.validate({"name": "  Head   office firewall ", "aliases": "fw01, FW01, , fw01.corp", "tags": ["Firewall", "prod", "firewall"]})
    assert v == {"name": "Head office firewall", "aliases": ["fw01", "fw01.corp"], "tags": ["firewall", "prod"]}
    assert sp.validate({"name": "fw", "aliases": ["FW"]})["aliases"] == []          # alias equal to the name
    for bad, message in (({"name": "x" * 81}, "longer than 80"), ({"tags": ["bad<tag>"]}, "Tag"),
                         ({"aliases": [str(i) for i in range(11)]}, "At most 10 aliases"),
                         ({"tags": [f"t{i}" for i in range(11)]}, "At most 10 tags"),
                         ({"name": "a\x07b"}, "control"), ({"colour": "red"}, "Unknown field"),
                         ({"aliases": {"a": 1}}, "must be a list")):
        with pytest.raises(ValueError, match=message):
            sp.validate(bad)


def test_save_keys_like_collection_status_and_clears(conn):
    key, stored = sp.save(conn, {"source": "2001:DB8::1", "name": "Edge", "tags": ["edge"]}, "ada")
    assert key == "2001:db8::1" and stored["updated_by"] == "ada"
    key, _ = sp.save(conn, {"source": "Sophos Central", "aliases": ["sophos"]}, "ada")
    assert key == "sophos central"
    assert set(sp.all_properties(conn)) == {"2001:db8::1", "sophos central"}
    assert sp.save(conn, {"source": "2001:db8::1", "name": "", "aliases": [], "tags": []}, "ada") == ("2001:db8::1", None)
    assert set(sp.all_properties(conn)) == {"sophos central"}
    with pytest.raises(ValueError, match="Choose a source"):
        sp.save(conn, {"name": "x"}, "ada")


def test_names_and_aliases_identify_one_source(conn):
    sp.save(conn, {"source": "192.0.2.1", "name": "Firewall", "aliases": ["fw01"]}, "ada")
    for body in ({"source": "192.0.2.2", "name": "FIREWALL"}, {"source": "192.0.2.2", "aliases": ["FW01"]},
                 {"source": "192.0.2.2", "name": "fw01"}):
        with pytest.raises(ValueError, match="already the name or an alias of source 192.0.2.1"):
            sp.save(conn, body, "ada")
    sp.save(conn, {"source": "192.0.2.1", "name": "Firewall", "aliases": ["fw01", "fw-a"]}, "ada")   # own names are fine
    sp.save(conn, {"source": "192.0.2.2", "name": "Firewall B", "tags": ["firewall"]}, "ada")       # tags may repeat


def test_api_roles_audit_and_csrf(tmp_path, monkeypatch):
    import dashboard
    cfg = db.config_from_path(str(tmp_path / "api.db"))
    monkeypatch.setattr(dashboard, "DB_CONFIG", cfg)
    dashboard.init_auth(None)
    admin = dashboard.app.test_client()
    sign_in(dashboard, admin, "ada", "admin")
    r = admin.put("/api/sources/properties", headers=H, json={"source": "192.0.2.9", "name": "Core switch", "tags": "network, core"})
    assert r.status_code == 200 and r.get_json()["properties"]["tags"] == ["core", "network"]
    assert admin.put("/api/sources/properties", headers=H, json={"source": "192.0.2.9", "tags": ["<x>"]}).status_code == 400
    assert admin.put("/api/sources/properties", json={"source": "192.0.2.9", "name": "x"}).status_code in (400, 403)  # no CSRF token
    for role in ("analyst", "viewer"):
        other = dashboard.app.test_client()
        sign_in(dashboard, other, "u_" + role, role)
        assert other.get("/api/sources/properties").get_json()["properties"]["192.0.2.9"]["name"] == "Core switch"
        assert other.put("/api/sources/properties", headers=H, json={"source": "192.0.2.9", "name": "x"}).status_code == 403
    site = dashboard.app.test_client()
    sign_in(dashboard, site, "sam", "site_viewer")
    assert site.get("/api/sources/properties").status_code == 403
    c = db.connect(cfg)
    try:
        actions = [r["action"] for r in c.execute("SELECT action FROM audit_log WHERE target=?", ("192.0.2.9",)).fetchall()]
    finally:
        c.close()
    assert "source_properties_changed" in actions
    assert admin.put("/api/sources/properties", headers=H, json={"source": "192.0.2.9"}).get_json()["properties"] is None


@pytest.fixture
def seeded(tmp_path, monkeypatch):
    """Two senders, one named; an alert whose evidence comes from both."""
    import json
    from datetime import datetime, timezone
    import dashboard
    import detection
    from listener import Storage, parse_syslog
    cfg = db.config_from_path(str(tmp_path / "names.db"))
    monkeypatch.setattr(dashboard, "DB_CONFIG", cfg)
    dashboard.init_auth(None)
    db.initialize(cfg)
    store = Storage(db_config=cfg)
    ids = []
    try:
        for sender, count in (("192.0.2.10", 2), ("192.0.2.20", 1)):
            for i in range(count):
                ids.append(store.insert_log(parse_syslog(f"<134>Dec 20 12:00:0{i} fw app: deny {i}", sender)))
        store.conn.commit()
    finally:
        store.close()
    conn = db.connect(cfg)
    alert = conn.insert_returning_id(
        "INSERT INTO alerts(created_at,rule_name,severity,source_ip,description,log_ids) VALUES(?,?,?,?,?,?)",
        (datetime.now(timezone.utc).isoformat(), "firewall_deny_burst", "high", "203.0.113.5",
         "burst" + detection.EVIDENCE_MARKER + json.dumps({"reason": "t", "fields": {}}), ",".join(map(str, ids))))
    sp.save(conn, {"source": "192.0.2.10", "name": "Head office firewall", "aliases": ["fw01"], "tags": ["firewall"]}, "ada")
    conn.commit()
    conn.close()
    client = dashboard.app.test_client()
    sign_in(dashboard, client, "alice", "analyst")
    return client, alert


def test_log_search_shows_names_and_filters_by_name_or_alias(seeded):
    client, _ = seeded
    items = client.get("/api/logs?page=1&scope=all").get_json()["items"]
    named = [i for i in items if i["peer_ip"] == "192.0.2.10"]
    assert len(named) == 2 and named[0]["log_source"] == {"name": "Head office firewall", "aliases": ["fw01"], "tags": ["firewall"]}
    assert all("log_source" not in i for i in items if i["peer_ip"] == "192.0.2.20")
    for term in ("Head office firewall", "FW01", "192.0.2.10"):
        rows = client.get("/api/logs?" + __import__("urllib.parse").parse.urlencode({"page": 1, "scope": "all", "peer": term})).get_json()["items"]
        assert {r["peer_ip"] for r in rows} == {"192.0.2.10"} and len(rows) == 2, term
    rows = client.get("/api/logs?page=1&scope=all&peer=nothing-by-this-name").get_json()["items"]
    assert rows == []


def test_alert_page_reports_senders_with_names(seeded):
    client, alert = seeded
    s = client.get(f"/api/alerts/{alert}/summary?format=json").get_json()
    assert s["reported_by"] == [{"source": "192.0.2.10", "name": "Head office firewall", "tags": ["firewall"], "events": 2},
                                {"source": "192.0.2.20", "name": "", "tags": [], "events": 1}]
    md = client.get(f"/api/alerts/{alert}/summary?format=md").get_json()["text"]
    assert "Reported by: Head office firewall (192.0.2.10), 192.0.2.20" in md
    events = client.get(f"/api/alerts/{alert}/evidence-events").get_json()["events"]
    assert {e["peer_ip"]: e["log_source_name"] for e in events} == {"192.0.2.10": "Head office firewall", "192.0.2.20": ""}


def test_postgres_inet_text_names_the_same_sender():
    found = {"192.0.2.10": {"name": "fw"}, "2001:db8::1": {"name": "v6"}, "sophos central": {"name": "cloud"}}
    assert sp.display(found, "192.0.2.10/32")["name"] == "fw"
    assert sp.display(found, "2001:DB8::1/128")["name"] == "v6"
    assert sp.display(found, "Sophos Central")["name"] == "cloud"
    assert sp.display(found, "192.0.2.0/24") is None
