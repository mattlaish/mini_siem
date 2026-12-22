"""Field row allow-list policy: what is written and where readers look."""
import sqlite3

import pytest

import field_rows


class FakePostgres:
    """SQLite with app_config, reporting itself as PostgreSQL to field_rows."""
    backend = "postgres"

    def __init__(self):
        self.raw = sqlite3.connect(":memory:")
        self.raw.row_factory = sqlite3.Row
        self.raw.execute("CREATE TABLE app_config(key TEXT PRIMARY KEY, value TEXT)")

    def execute(self, sql, params=()):
        return self.raw.execute(sql, params)


@pytest.fixture
def conn():
    field_rows.forget_cache()
    yield FakePostgres()
    field_rows.forget_cache()


def test_off_by_default_writes_every_row_and_reads_log_fields(conn):
    fields = {"zone": "a", "act": "b"}
    assert field_rows.row_fields(conn, fields) == fields
    assert field_rows.relation(conn) == "log_fields"
    assert field_rows.relation(conn, ["zone"]) == "log_fields"


def test_enabled_keeps_listed_and_core_fields_ignoring_case(conn):
    field_rows.save(conn, True, ["Act"])
    kept = field_rows.row_fields(conn, {"act": 1, "ZONE": 2, "SrcIP": 3, "User.Name": 4})
    assert kept == {"act": 1, "SrcIP": 3, "User.Name": 4}
    assert field_rows.relation(conn, ["ACT", "srcip"]) == "log_fields"
    assert field_rows.relation(conn, ["zone"]) == field_rows.FIELD_VIEW
    assert field_rows.relation(conn) == field_rows.FIELD_VIEW


def test_reliable_set_only_shrinks_until_a_full_reindex(conn):
    field_rows.save(conn, True, ["act", "zone"])
    field_rows.save(conn, True, ["act", "policy"])
    policy = field_rows.load(conn, fresh=True)
    assert "zone" not in policy["reliable"] and "policy" not in policy["reliable"]
    assert "act" in policy["reliable"]
    field_rows.save(conn, False, [])
    assert field_rows.relation(conn, ["policy"]) == field_rows.FIELD_VIEW
    import time
    saved = field_rows.load(conn, fresh=True)["saved_at"]
    # A pass that began while listeners could still cache the old policy
    # (restricted rows for events past its last ID) must not clear the marker.
    too_soon = field_rows.after_full_reindex(conn, saved + field_rows.CACHE_SECONDS - 1)
    assert too_soon["reliable"] is not None
    assert field_rows.after_full_reindex(conn, saved + field_rows.CACHE_SECONDS + 2)["reliable"] is None
    assert field_rows.relation(conn, ["policy"]) == "log_fields"


def test_damaged_policy_writes_every_row_and_reads_the_copy(conn):
    conn.execute("INSERT INTO app_config VALUES (?, ?)", (field_rows.KEY, "{not json"))
    assert field_rows.row_fields(conn, {"zone": 1}) == {"zone": 1}
    assert field_rows.relation(conn, ["act"]) == field_rows.FIELD_VIEW


def test_sqlite_ignores_the_policy_and_refuses_enabling(tmp_path):
    import db
    cfg = db.config_from_path(str(tmp_path / "s.db"))
    db.initialize(cfg)
    c = db.connect(cfg)
    try:
        with pytest.raises(ValueError):
            field_rows.save(c, True, ["act"])
        assert field_rows.relation(c, ["anything"]) == "log_fields"
        assert field_rows.row_fields(c, {"x": 1}) == {"x": 1}
    finally:
        c.close()


@pytest.mark.parametrize("names", [["x" * 61], [""], "act", ["n%d" % i for i in range(201)]])
def test_field_names_are_validated(conn, names):
    with pytest.raises(ValueError):
        field_rows.save(conn, True, names)
