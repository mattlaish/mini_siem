"""Site viewer visibility based on committed standard Probe receipts."""
from datetime import datetime, timedelta, timezone
from contextlib import closing
import hashlib
import json
import re

from sensor_probe.transport_contract import uid

ROLE = "site_viewer"
SSO_POLICY_KEY = "site_viewer_sso_default_v1"
MAX_SITES = 32
MAX_ID = 2**63 - 1


def restrict_new_sso(conn):
    row = conn.execute("SELECT value FROM app_config WHERE key=?", (SSO_POLICY_KEY,)).fetchone()
    return bool(row and row["value"] != "0")


def set_sso_policy(conn, restricted, actor, address):
    conn.execute("INSERT INTO app_config(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                 (SSO_POLICY_KEY, "1" if restricted else "0"))
    conn.execute(
        "INSERT INTO audit_log(at,username,source_ip,action,target,detail) VALUES(?,?,?,?,?,?)",
        (datetime.now(timezone.utc).isoformat(), actor, address, "site_viewer_sso_policy",
         "new SSO accounts", ROLE if restricted else "viewer"),
    )
    conn.commit()


def assignment_key(username):
    return "site_viewer_v1:" + hashlib.sha256(username.encode("utf-8")).hexdigest()


def account_identity(user):
    return [user["username"], user["auth_source"], str(user["created_at"])]


def assignment(conn, user, lock=False):
    key = assignment_key(user["username"])
    if lock:
        conn.execute("INSERT INTO app_config(key,value) VALUES(?,?) ON CONFLICT(key) DO NOTHING",
                     (key, "{}"))
    suffix = " FOR UPDATE" if lock and conn.backend == "postgres" else ""
    row = conn.execute("SELECT value FROM app_config WHERE key=?" + suffix, (key,)).fetchone()
    value = json.loads(row["value"]) if row else {}
    if value.get("account") != account_identity(user):
        return {"revision": 0, "sites": []}
    revision, sites = value["revision"], value["sites"]
    if type(revision) is not int or revision < 1 or not isinstance(sites, list) or len(sites) > MAX_SITES:
        raise ValueError("Invalid site assignment")
    return {"revision": revision, "sites": [uid(site) for site in sites]}


def available(conn, sites):
    from probe_registry import state

    registry = state(conn)["sites"]
    return [registry[site] for site in sites if site in registry and registry[site]["status"] == "ACTIVE"]


def set_assignment(conn, user, sites, revision, actor, address):
    from probe_registry import Reject, state

    if not isinstance(sites, list) or len(sites) > MAX_SITES or type(revision) is not int or revision < 0:
        raise Reject("INVALID_ASSIGNMENT")
    try:
        clean = sorted(set(uid(site) for site in sites))
    except (ValueError, TypeError, AttributeError):
        raise Reject("INVALID_ASSIGNMENT") from None
    try:
        old = assignment(conn, user, lock=True)
        if old["revision"] != revision:
            raise Reject("STALE_ASSIGNMENT", 409)
        if set(clean) - state(conn)["sites"].keys():
            raise Reject("SITE_NOT_FOUND", 404)
        # Recheck the account incarnation in the same transaction as the write.
        changed = conn.execute(
            "UPDATE users SET role=? WHERE username=? AND auth_source=? AND created_at=? AND role IN (?,?)",
            (ROLE, user["username"], user["auth_source"], user["created_at"], ROLE, "viewer"),
        )
        if changed.rowcount != 1:
            raise Reject("ACCOUNT_CHANGED", 409)
        data = {"revision": revision + 1, "sites": clean}
        conn.execute("UPDATE app_config SET value=? WHERE key=?",
                     (json.dumps({**data, "account": account_identity(user)}), assignment_key(user["username"])))
        conn.execute(
            "INSERT INTO audit_log(at,username,source_ip,action,target,detail) VALUES(?,?,?,?,?,?)",
            (datetime.now(timezone.utc).isoformat(), actor, address, "site_viewer_assignment",
             user["username"], json.dumps({"previous": old["sites"], "sites": clean, "revision": revision + 1})),
        )
        conn.commit()
        return data
    except BaseException:
        conn.rollback()
        raise


def receipt_scope(sites, alias):
    if not sites:
        return "1=0", []
    clause = "(" + " OR ".join(f"{alias}.source_key LIKE ?" for _ in sites) + ")"
    return f"{alias}.receipt_id LIKE ? AND {clause}", ["probe:%:event:%", *(f"site:{site}:ip:%" for site in sites)]


def positive(value):
    if not isinstance(value, str) or not re.fullmatch(r"[1-9][0-9]{0,18}", value) or int(value) > MAX_ID:
        raise ValueError("Invalid page position or evidence ID")
    return int(value)


def search_window(raw_from, raw_to):
    now = datetime.now(timezone.utc)
    start = datetime.fromisoformat(raw_from) if raw_from else now - timedelta(hours=24)
    end = datetime.fromisoformat(raw_to) if raw_to else now + timedelta(seconds=1)
    if not start.tzinfo or not end.tzinfo or not timedelta(0) < end - start <= timedelta(days=31):
        raise ValueError("Choose a time range of up to 31 days with a timezone")
    return start.astimezone(timezone.utc).isoformat(), end.astimezone(timezone.utc).isoformat()


def site_of(row):
    data = dict(row)
    data["site_id"] = data.pop("source_key").split(":", 2)[1]
    return data


def logs(conn, sites, options, limit, before=None):
    scope, params = receipt_scope(sites, "r")
    start, stop = search_window(options.get("from"), options.get("to"))
    archived = options.get("storage", "hot")
    if archived not in ("hot", "archive"):
        raise ValueError("Invalid evidence storage filter")
    query = options.get("q", "").strip()
    if len(query) > 200 or "\x00" in query:
        raise ValueError("Search text is too long")
    if archived == "archive":
        if query:
            raise ValueError("Choose hot evidence to search by message")
        table = ("ingest_receipts r JOIN archive_occurrence_catalog c ON c.log_id=r.log_id "
                 "JOIN archive_segments a ON a.segment_id=c.segment_id AND a.state='SEALED'")
        columns = "r.log_id AS id,r.source_key,r.committed_at AS committed_at"
        time_col, id_col = "r.committed_at", "r.log_id"
    else:
        table = "logs l JOIN ingest_receipts r ON r.log_id=l.id"
        columns = "l.id,l.received_at,l.source_ip,l.hostname,l.severity,l.message,r.source_key"
        time_col, id_col = "l.received_at", "l.id"
    where = [scope, f"{time_col}>=?", f"{time_col}<?"]
    params.extend((start, stop))
    if query:
        like = query.lower().replace("!", "!!").replace("%", "!%").replace("_", "!_")
        where.append("LOWER(COALESCE(l.message,'')) LIKE ? ESCAPE '!'")
        params.append(f"%{like}%")
    if before:
        where.append(f"{id_col}<?")
        params.append(before)
    rows = conn.execute(f"SELECT {columns} FROM {table} WHERE " + " AND ".join(where) +
                        f" ORDER BY {id_col} DESC LIMIT ?", (*params, limit)).fetchall()
    return [site_of(row) for row in rows]


def evidence(conn, sites, log_id):
    import archive

    scope, params = receipt_scope(sites, "r")
    allowed = conn.execute("SELECT source_key,receipt_id,committed_at FROM ingest_receipts r "
                           f"WHERE {scope} AND r.log_id=? LIMIT 1", (*params, log_id)).fetchone()
    if not allowed:
        return None
    columns = "id,received_at,source_ip,hostname,severity,message,raw"
    row = conn.execute(f"SELECT {columns} FROM logs WHERE id=?", (log_id,)).fetchone()
    if not row:
        segment = conn.execute(
            "SELECT a.path,a.sha256 FROM archive_segments a JOIN archive_occurrence_catalog c "
            "ON a.segment_id=c.segment_id WHERE a.state='SEALED' AND c.log_id=?", (log_id,),
        ).fetchone()
        if not segment:
            return None
        archive._verify_segment(segment["path"], expected_ids=[log_id], expected_sha=segment["sha256"])
        with closing(archive.open_archive(segment["path"], readonly=True)) as backup:
            row = backup.execute(f"SELECT {columns} FROM logs WHERE id=?", (log_id,)).fetchone()
    if row:
        return {**dict(row), **site_of(allowed)}
    return None


def alerts(conn, sites, limit, before=None):
    scope, params = receipt_scope(sites, "r")
    if conn.backend == "postgres":
        tokens = "regexp_split_to_table(a.log_ids, ',') AS part(value)"
    else:
        tokens = """json_each('[' || replace(json_quote(a.log_ids), ',', '","') || ']') AS part"""
    # Check every reference, before paging. Unknown, malformed and out-of-scope evidence
    # all make the alert ineligible. Export only fields with site-bound evidence.
    filters = ["a.log_ids IS NOT NULL", "length(a.log_ids) BETWEEN 1 AND 12000",
               f"NOT EXISTS (SELECT 1 FROM {tokens} WHERE NOT EXISTS ("
               f"SELECT 1 FROM ingest_receipts r WHERE {scope} AND CAST(r.log_id AS TEXT)=trim(part.value)))"]
    if before:
        filters.append("a.id<?")
        params.append(before)
    rows = conn.execute(
        "SELECT a.id,a.created_at,a.rule_name,a.severity,a.workflow_status,a.log_ids FROM alerts a WHERE "
        + " AND ".join(filters) + " ORDER BY a.id DESC LIMIT ?", (*params, limit),
    ).fetchall()
    result = []
    for row in rows:
        item = dict(row)
        item["evidence_ids"] = [positive(token.strip()) for token in item.pop("log_ids").split(",")]
        result.append(item)
    return result
