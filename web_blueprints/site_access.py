"""Administrative grants and a read-only workspace for site viewers."""
import csv
import io
import sqlite3
import time

from flask import Blueprint, Response, jsonify, make_response, redirect, render_template, request, url_for

import archive
import auth
import db
from probe_registry import Reject, state
import site_access as access

bp = Blueprint("site_access", __name__)
_svc = None


def configure(services):
    global _svc
    _svc = services


def uncached(value):
    response = make_response(value)
    response.headers["Cache-Control"] = "private, no-store"
    return response


def scoped(op):
    if auth.current_role() != access.ROLE:
        return uncached((jsonify(error="Site viewer account required"), 403))
    conn = _svc.get_conn()
    try:
        user = auth.get_user(conn, auth.current_user())
        if user is None or user["role"] != access.ROLE:
            return uncached((jsonify(error="Site access has changed"), 403))
        grant = access.assignment(conn, user)
        sites = access.available(conn, grant["sites"])
    except (ValueError, TypeError, KeyError, AttributeError):
        return uncached((jsonify(error="Site access is unavailable"), 503))
    try:
        if conn.backend == "postgres":
            db.apply_local_statement_timeout(conn, _svc.db_config(), 10000)
        else:
            deadline = time.monotonic() + 10
            conn.raw.set_progress_handler(lambda: int(time.monotonic() >= deadline), 5000)
        return uncached(op(conn, sites))
    except ValueError as exc:
        return uncached((jsonify(error=str(exc)), 400))
    except sqlite3.OperationalError as exc:
        if exc.sqlite_errorcode != sqlite3.SQLITE_INTERRUPT:
            raise
        return uncached((jsonify(error="Search took too long. Narrow the time range."), 503))
    except (archive.ArchiveError, OSError):
        return uncached((jsonify(error="Archived evidence is unavailable"), 503))
    finally:
        if conn.backend == "sqlite":
            conn.raw.set_progress_handler(None, 0)


def selection(conn, sites, size):
    ids = [site["site_id"] for site in sites]
    options = {key: request.args[key] for key in ("from", "to", "q", "storage", "site_id") if key in request.args}
    if options.get("site_id"):
        ids = [site for site in ids if site == options["site_id"]]
    options["storage"] = options.get("storage", "hot")
    before = access.positive(request.args["before"]) if "before" in request.args else None
    if options["storage"] == "alerts":
        rows = access.alerts(conn, ids, size + 1, before)
    else:
        options["from"], options["to"] = access.search_window(options.get("from"), options.get("to"))
        rows = access.logs(conn, ids, options, size + 1, before)
    cursor = str(rows[size - 1]["id"]) if len(rows) > size else None
    return rows[:size], cursor, options


@bp.get("/site-workspace")
def workspace():
    def show(conn, sites):
        items, cursor, options = selection(conn, sites, 50)
        after = url_for("site_access.workspace", before=cursor, **options) if cursor else None
        return render_template("site_workspace.html", sites=sites, items=items, options=options,
                               after=after, export=url_for("site_access.export", **options))
    return scoped(show)


@bp.get("/api/site-workspace")
def query():
    def search(conn, sites):
        items, cursor, options = selection(conn, sites, 100)
        return jsonify(items=items, next_before=cursor, filters=options,
                       sites=[{"name": s["name"], "site_id": s["site_id"]} for s in sites])
    return scoped(search)


@bp.get("/api/site-workspace/evidence/<int:log_id>")
def evidence(log_id):
    def show(conn, sites):
        row = access.evidence(conn, [site["site_id"] for site in sites], access.positive(str(log_id)))
        if row is None:
            return jsonify(error="Evidence not found"), 404
        return jsonify(row)
    return scoped(show)


def csv_cell(value):
    if isinstance(value, str) and (value.startswith(("\t", "\r", "\n")) or
                                  value.lstrip().startswith(("=", "+", "-", "@"))):
        return "'" + value
    return value


@bp.get("/api/site-workspace/export")
def export():
    def render(conn, sites):
        items, cursor, options = selection(conn, sites, 1000)
        keys = {
            "hot": ("id", "site_id", "received_at", "source_ip", "hostname", "severity", "message"),
            "archive": ("id", "site_id", "committed_at"),
            "alerts": ("id", "created_at", "rule_name", "severity", "workflow_status", "evidence_ids"),
        }[options["storage"]]
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(keys)
        writer.writerows([csv_cell(row.get(key)) for key in keys] for row in items)
        response = Response(output.getvalue(), mimetype="text/csv",
                            headers={"Content-Disposition": "attachment; filename=site-evidence.csv"})
        if cursor:
            response.headers["Link"] = "<" + url_for("site_access.export", before=cursor, **options) + '>; rel="next"'
        return response
    return scoped(render)


@bp.route("/site-access", methods=["GET", "POST"])
def manage():
    denied = _svc.require_admin()
    if denied:
        return denied
    conn = _svc.get_conn()
    username = request.form.get("username") if request.method == "POST" else request.args.get("username")
    if username and len(username) > 256:
        return uncached((jsonify(error="Invalid account"), 400))
    user = auth.get_user(conn, username) if username else None
    if username and (not user or user["role"] not in (access.ROLE, "viewer")):
        return uncached((jsonify(error="Choose an existing viewer account"), 404))
    if request.method == "POST":
        if request.form.get("action") == "sso_policy":
            access.set_sso_policy(conn, request.form.get("restrict_sso") == "1",
                                  auth.current_user(), request.remote_addr or "")
            return uncached(redirect(url_for("site_access.manage", saved="1")))
        try:
            if not user:
                raise Reject("ACCOUNT_REQUIRED")
            revision = int(request.form.get("revision", ""))
            access.set_assignment(conn, user, request.form.getlist("site"), revision,
                                  auth.current_user(), request.remote_addr or "")
        except Reject as exc:
            return uncached((jsonify(error=exc.code), exc.status))
        except (ValueError, TypeError, KeyError, OverflowError):
            return uncached((jsonify(error="Invalid site assignment"), 400))
        return uncached(redirect(url_for("site_access.manage", username=username, saved="1")))
    users = conn.execute("SELECT username,role FROM users WHERE role IN (?,?) ORDER BY username LIMIT 1000",
                         (access.ROLE, "viewer")).fetchall()
    binding = access.assignment(conn, user) if user else {"revision": 0, "sites": []}
    return uncached(render_template("site_access.html", users=users, username=username,
                                    sites=state(conn)["sites"].values(), binding=binding,
                                    restrict_sso=access.restrict_new_sso(conn),
                                    saved=request.args.get("saved") == "1"))
