"""13.4 entity context page and API (every role except site viewers)."""
from flask import Blueprint, jsonify, render_template, request

import entity_context

bp = Blueprint("entities", __name__)
_svc = None


def configure(services):
    global _svc
    _svc = services


@bp.get("/entity")
def page():
    return render_template("entity.html")


@bp.get("/api/entities/<kind>/<path:value>")
def profile(kind, value):
    conn = _svc.get_conn()
    try:
        return jsonify(entity_context.profile(conn, kind, value, request.args.get("from"), request.args.get("to")))
    except ValueError as exc:
        return jsonify(error=str(exc)), 400
    finally:
        conn.close()
