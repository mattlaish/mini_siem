"""Provider contract, lifecycle and scoped evidence export with synthetic responses."""

import csv
import io

import pytest

import db
import ioc_connector as connector
from test_operator_workflows import H, config, web


def profile(mode="page", start=0):
    return {"method": "POST", "mode": mode, "page_start_index": start, "page_size": 2,
            "request": {"page": "{{PAGE}}", "size": "{{PAGE_SIZE}}",
                        "start": "{{START_TS}}", "end": "{{END_TS}}"},
            "mapping": {"records": "iocs", "total": "total", "type": "iocType",
                        "value": "iocValue", "tlp": "postTLP", "confidence": "score"}}


def item(value, tlp="CLEAR"):
    return {"iocType": "domain", "iocValue": value, "postTLP": tlp, "score": 0}


def responses(monkeypatch, pages):
    seen = []
    def request(url, headers, settings, params, timeout):
        seen.append(params)
        return pages[params["page"]], 100
    monkeypatch.setattr(connector, "_request", request)
    return seen


@pytest.mark.parametrize("start", [0, 1])
def test_strict_pages_and_fixed_window(monkeypatch, start):
    seen = responses(monkeypatch, {
        start: {"total": 3, "iocs": [item("a.test"), item("b.test")]},
        start+1: {"total": 3, "iocs": [item("c.test")]},
    })
    records, counts = connector.collect("https://feed.invalid", {}, profile(start=start))
    assert counts["coverage"] == "STRICT_COMPLETE" and len(records) == 3
    assert [row["page"] for row in seen] == [start, start+1]
    assert len({(row["start"], row["end"]) for row in seen}) == 1
    assert seen[0]["end"] - seen[0]["start"] == 24 * 3600_000


def test_live_drift_and_repeated_page_guard(monkeypatch):
    first = {"total": 5, "iocs": [item("a.test"), item("b.test")]}
    responses(monkeypatch, {0: first, 1: {"total": 4, "iocs": [item("a.test")]}})
    assert connector.collect("https://feed.invalid", {}, profile("page_live"))[1]["coverage"] == "LIVE_OBSERVED"
    with pytest.raises(connector.CollectionError, match="contract"):
        connector.collect("https://feed.invalid", {}, profile("page"))
    responses(monkeypatch, {0: first, 1: {"total": 4, "iocs": list(reversed(first["iocs"]))}})
    with pytest.raises(connector.CollectionError, match="contract"):
        connector.collect("https://feed.invalid", {}, profile("page_live"))


def make_feed(client, mode):
    result = client.post("/api/ioc-feeds", headers=H, json={
        "name": "Synthetic provider", "url": "https://feed.invalid/fixture", "json_profile": profile(mode),
    })
    assert result.status_code == 200, result.get_json()
    return "/api/ioc-feeds/" + str(result.get_json()["id"])


def test_preview_and_duplicate_queue_then_filtered_publication(web, config, monkeypatch):
    _, client = web
    route = make_feed(client, "page_live")
    responses(monkeypatch, {
        0: {"total": 3, "iocs": [item("approved.test"), item("restricted.test", "AMBER")]},
        1: {"total": 2, "iocs": []},
    })
    preview = client.post(route + "/preview", headers=H)
    assert preview.get_json()["tlp"]["AMBER"] == 1
    assert "restricted.test" not in preview.get_data(as_text=True)
    assert client.get("/api/iocs").get_json() == []
    assert client.post(route + "/fetch").status_code == 403
    first = client.post(route + "/fetch", headers=H)
    second = client.post(route + "/fetch", headers=H)
    assert first.status_code == 202 and second.get_json()["id"] == first.get_json()["id"]
    assert connector.run_pending(lambda: db.connect(config), lambda feed: (feed["url"], {}))
    assert not connector.run_pending(lambda: db.connect(config), lambda feed: (feed["url"], {}))
    status = client.get(route + "/job")
    assert status.headers["Cache-Control"] == "no-store"
    data = status.get_json()
    assert data["state"] == "SUCCEEDED" and data["counts"]["created"] == 1
    assert data["counts"]["coverage"] == "LIVE_OBSERVED"
    assert [row["value"] for row in client.get("/api/iocs").get_json()] == ["approved.test"]


def test_strict_failure_does_not_publish_partial_page(web, config, monkeypatch):
    _, client = web
    route = make_feed(client, "page")
    responses(monkeypatch, {
        0: {"total": 3, "iocs": [item("approved.test"), item("preview.test")]},
        1: {"total": 4, "iocs": [item("drift.test")]},
    })
    assert client.post(route + "/fetch", headers=H).status_code == 202
    assert connector.run_pending(lambda: db.connect(config), lambda feed: (feed["url"], {}))
    result = client.get(route + "/job").get_json()
    assert result["state"] == "FAILED" and result["error"] == "incomplete"
    assert client.get("/api/iocs").get_json() == []


def test_ioc_match_csv_is_scoped_to_selected_indicator(web, config):
    _, client = web
    from listener import Storage, parse_syslog
    from threatintel import IOCMatcher

    for value in ("selected.test", "different.test"):
        response = client.post("/api/iocs", headers=H, json={"ioc_type": "domain", "value": value})
        assert response.status_code == 200
    assert client.get("/api/iocs/explore.csv").status_code == 400
    store = Storage(db_config=config)
    try:
        matcher = IOCMatcher(store, background=False)
        event = parse_syslog("selected.test different.test", "192.0.2.10")
        log_id = store.insert_log(event)
        assert matcher.process(log_id, event) == 2
    finally:
        store.close()
    export = client.get("/api/iocs/explore.csv?type=domain&value=selected.test")
    assert export.status_code == 200 and "text/csv" in export.content_type
    assert "different.test" not in export.get_data(as_text=True)
    rows = list(csv.DictReader(io.StringIO(export.get_data(as_text=True))))
    assert len(rows) == 1 and rows[0]["received_event_id"] == str(log_id)
    assert rows[0]["decision"] == "PROMOTED" and rows[0]["alert_id"]
