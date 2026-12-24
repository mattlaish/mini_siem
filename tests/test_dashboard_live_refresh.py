from pathlib import Path


INDEX = Path(__file__).resolve().parents[1] / "templates" / "index.html"


def _html():
    return INDEX.read_text(encoding="utf-8")


def test_auto_refresh_polls_overview_often_and_log_search_at_most_every_15_seconds():
    html = _html()
    # The overview (stats, alerts, AI queue) refreshes every 5 seconds; the
    # heavier Log Search query runs on a background tick at most every 15 s.
    assert "const BACKGROUND_LOG_REFRESH_MS = 15000;" in html
    assert "const pollLogs = !background || now - _lastLogPoll >= BACKGROUND_LOG_REFRESH_MS;" in html
    assert "if (pollLogs) {" in html and "requests.push(loadLogs({background: !!background}));" in html
    assert "refreshAll(true);\n}, 5000);" in html
    # A manual refresh always reloads logs immediately.
    assert "document.getElementById('refreshNowBtn').addEventListener('click', () => refreshAll(false));" in html


def test_background_refresh_is_non_overlapping_pauses_when_hidden_and_stops_after_sign_out():
    html = _html()
    assert "if (background && _refreshBusy) return;" in html
    assert "pending.finally(() => { _refreshBusy = false; });" in html
    assert "if (!autoRefresh || document.hidden) return;" in html
    assert "function refreshAll(background) {\n  if (MS.sessionEnded) return;" in html
    assert "'X-Background-Poll':'1'" in html
