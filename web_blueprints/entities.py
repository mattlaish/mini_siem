"""13.4 entity context page and API (every role except site viewers)."""
from flask import Blueprint, jsonify, render_template, request

import entity_context
import entity_labels
import process_tree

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
        result = entity_context.profile(conn, kind, value, request.args.get("from"), request.args.get("to"))
        result["label"] = entity_labels.get(conn, kind, value)
        return jsonify(result)
    except ValueError as exc:
        return jsonify(error=str(exc)), 400
    finally:
        conn.close()


# Label writes are analyst/admin (auth.py write guard) and audited.
@bp.route("/api/entity-labels/<kind>/<path:value>", methods=["PUT"])
def set_label(kind, value):
    import auth
    conn = _svc.get_conn()
    try:
        before, after = entity_labels.save(conn, kind, value, request.get_json(silent=True),
                                           auth.current_user() or "unknown")
        conn.commit()
    except ValueError as exc:
        conn.rollback()
        return jsonify(error=str(exc)), 400
    finally:
        conn.close()
    _svc.audit("entity_label_changed", target=f"{after['kind']}:{after['value']}",
               detail=f"label={after['label']}; importance={after['criticality']}"
                      + (f"; was {before['label']}" if before else "; new"))
    return jsonify(after)


@bp.route("/api/entity-labels/<kind>/<path:value>", methods=["DELETE"])
def delete_label(kind, value):
    conn = _svc.get_conn()
    try:
        before = entity_labels.delete(conn, kind, value)
        conn.commit()
    except ValueError as exc:
        conn.rollback()
        return jsonify(error=str(exc)), 400
    finally:
        conn.close()
    if before:
        _svc.audit("entity_label_removed", target=f"{before['kind']}:{before['value']}", detail=f"was {before['label']}")
    return jsonify(ok=True, removed=bool(before))


@bp.get("/api/process-tree/<int:log_id>")
def process_tree_view(log_id):
    """Parent chain and children of one Windows process-creation event (D5)."""
    conn = _svc.get_conn()
    try:
        result = process_tree.tree(conn, log_id)
    finally:
        conn.close()
    if result is None:
        return jsonify(error="Not a stored process-creation event"), 404
    return jsonify(result)
