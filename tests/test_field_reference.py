"""Log Search field reference popover: data and page integration."""
import re

import pytest

import db
import field_reference as fr
from session_helpers import sign_in


def test_canonical_values():
    assert fr.canonical(" 0xC000006A ") == "0xc000006a"
    assert fr.canonical("0x00000017") == "0x17" and fr.canonical("0x0") == "0x0"
    assert fr.canonical("NtLmSsp ") == "ntlmssp" and fr.canonical(3) == "3" and fr.canonical(None) == ""


def test_tables_are_well_formed():
    ids = [t["id"] for t in fr.TABLES]
    assert len(ids) == 8 and len(set(ids)) == 8
    for t in fr.TABLES:
        assert t["context"] in ("windows", "fortigate", "numeric"), t["id"]
        values = [row[0] for row in t["rows"]]
        assert values == [fr.canonical(v) for v in values], t["id"]           # rows match what JS compares
        assert len(set(values)) == len(values), t["id"]
        assert all(len(row) == len(t["columns"]) for row in t["rows"]), t["id"]
        assert all(f == f.lower() for f in t["fields"]), t["id"]


def test_shared_fields_are_resolvable():
    """Two tables may explain one field only if exactly one names event IDs (it wins for those)."""
    owners = {}
    for t in fr.TABLES:
        for f in t["fields"]:
            owners.setdefault(f, []).append(t)
    for field, tables in owners.items():
        if len(tables) > 1:
            assert sum(1 for t in tables if t.get("events")) == len(tables) - 1, field
    assert {t["id"] for t in owners["status"]} == {"ntstatus", "kerberos_failure"}


def test_design_coverage():
    by_id = {t["id"]: {row[0] for row in t["rows"]} for t in fr.TABLES}
    assert {str(n) for n in (2, 3, 4, 5, 7, 8, 9, 10, 11, 12, 13)} == by_id["logon_type"]
    assert {"0x6", "0x12", "0x18", "0x25"} <= by_id["kerberos_failure"]
    assert {"0x17", "0x1", "0x3", "0x11", "0x12"} <= by_id["ticket_encryption"]
    assert {"4624", "4625", "4648", "4672", "4768", "4769", "4771", "4776",
            "1", "3", "7", "8", "10", "11", "12", "13", "22"} <= by_id["event_id"]
    assert {"1", "6", "17", "47", "50", "51", "58"} == by_id["ip_protocol"]
    assert {"accept", "deny", "close", "timeout", "client-rst", "server-rst"} <= by_id["fortigate_action"]
    risk = {row[0]: row[2] for row in fr.TABLES[[t["id"] for t in fr.TABLES].index("ticket_encryption")]["rows"]}
    assert risk["0x17"].startswith("WATCH") and risk["0x1"].startswith("HIGH")


def test_log_search_renders_one_shared_popover(tmp_path, monkeypatch):
    import dashboard
    cfg = db.config_from_path(str(tmp_path / "fr.db"))
    monkeypatch.setattr(dashboard, "DB_CONFIG", cfg)
    dashboard.init_auth(None)
    client = dashboard.app.test_client()
    sign_in(dashboard, client, "vic", "viewer")
    html = client.get("/").get_data(as_text=True)
    assert html.count('id="field-reference"') == 1 and 'popover="manual"' in html
    assert len(re.findall(r'class="field-ref-table"', html)) == 8
    assert 'data-fields="status,substatus,failurereason"' in html and 'data-events="4768,4769,4771,4772"' in html
    assert 'data-windows-fields="channel,' in html and "field_reference.js" in html and "field-ref-legend" in html
    assert '<tr data-value="0xc000006a">' in html


def test_results_rows_carry_context_only_for_explained_columns(tmp_path, monkeypatch):
    import json
    import dashboard
    from listener import Storage, parse_syslog
    from normalize import FieldIndexer
    cfg = db.config_from_path(str(tmp_path / "ctx.db"))
    monkeypatch.setattr(dashboard, "DB_CONFIG", cfg)
    dashboard.init_auth(None)
    db.initialize(cfg)
    store = Storage(db_config=cfg)
    try:
        extract = FieldIndexer(store, background=False).extract
        for raw in (json.dumps({"EventID": 4625, "Channel": "Security", "LogonType": "3", "Status": "0xC000006D"}),
                    '<189>devname="FG100" type="traffic" proto=6 action="deny"'):
            event = parse_syslog(raw, "192.0.2.1")
            store.insert_log(event, fields=extract(event))
        store.conn.commit()
    finally:
        store.close()
    client = dashboard.app.test_client()
    sign_in(dashboard, client, "vic", "viewer")
    rows = client.get("/api/logs?page=1&scope=all&fields=logontype,action").get_json()["items"]
    ctx = {r["extracted"].get("logontype") or r["extracted"].get("action"): r["field_context"] for r in rows}
    assert ctx["3"] == {"channel": "Security", "eventid": "4625"}
    assert ctx["deny"] == {"devname": "FG100"}
    plain = client.get("/api/logs?page=1&scope=all&fields=srcip").get_json()["items"]
    assert all("field_context" not in r for r in plain)
