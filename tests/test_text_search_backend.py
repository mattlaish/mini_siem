import ast
import ipaddress
import os
import re
from pathlib import Path

import db


DASHBOARD = Path(__file__).resolve().parents[1] / "dashboard.py"


class _Severity:
    @staticmethod
    def synonyms_of(value):
        return [str(value).lower()]


class Args(dict):
    def get(self, key, default=None):
        return super().get(key, default)


def _query_helpers():
    """Load only pure query-builder helpers from dashboard.py.

    This keeps the regression runnable in packaging environments where Flask is
    intentionally absent, while still executing the actual current source.
    """
    wanted = {
        "_fts_token", "_postgres_tsquery_token", "_fts_build_match", "_subnet_clause",
        "_like_escape", "_concept_match_mode", "_base_match_clause", "_alias_match_clause",
        "_concept_clause", "_concept_filter_terms", "_build_log_query",
    }
    tree = ast.parse(DASHBOARD.read_text(encoding="utf-8"), filename=str(DASHBOARD))
    nodes = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name in wanted]
    module = ast.Module(body=nodes, type_ignores=[])
    ns = {
        "re": re,
        "ipaddress": ipaddress,
        "severity_mod": _Severity,
        "get_search_aliases": lambda: {"source": [], "host": [], "destination": []},
    }
    exec(compile(module, str(DASHBOARD), "exec"), ns)
    return ns


def test_postgres_fts_sql_keeps_other_filters_conjunctive():
    """Message words use the stored tsvector; other filters stay ANDed with it."""
    build = _query_helpers()["_build_log_query"]
    sql, params = build(
        Args({"q": "failed password", "source_ip": "10.0.0.5", "hostname": "DC01"}),
        "id, received_at, source_ip, hostname, destination, severity, message",
        search_backend="postgres_v2",
    )
    where = sql.split(" WHERE ", 1)[1].split(" ORDER BY ", 1)[0]
    assert "l.message_terms @@ to_tsquery('simple',?)" in where
    assert "l.src_ip = ?::inet" in where
    assert "lower(l.hostname) LIKE ?" in where
    assert " OR " not in where.replace(" OR l.", "")      # no clause is ORed with the message match
    # Word / prefix-of-word search on the stored tsvector (POSTGRES_SEARCH.md).
    assert params[0] == "failed:* & password:*"


def test_sqlite_fts_builder_retains_prefix_match_contract():
    build = _query_helpers()["_build_log_query"]
    sql, params = build(
        Args({"q": "fort,!debug"}),
        "id, received_at, source_ip, hostname, destination, severity, message",
        search_backend="sqlite_fts5",
    )
    assert "logs_fts MATCH ?" in sql
    assert params == ['"fort"* NOT "debug"*']


def test_sqlite_like_fallback_has_no_fts_dependency():
    build = _query_helpers()["_build_log_query"]
    sql, params = build(
        Args({"q": "fort,!debug"}),
        "id, received_at, source_ip, hostname, destination, severity, message",
        search_backend="sqlite_like",
    )
    assert "logs_fts" not in sql
    assert "MATCH" not in sql
    assert "message LIKE ?" in sql
    assert "message NOT LIKE ?" in sql
    assert params == ["%fort%", "%debug%"]
