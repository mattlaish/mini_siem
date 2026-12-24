"""13.6 SOC metrics page and API (analysts and administrators)."""
import json
import threading
import time

from flask import Blueprint, jsonify, render_template, request

import auth
import soc_metrics

bp = Blueprint("soc_metrics", __name__)
_svc = None
_cache = {}
_lock = threading.Lock()
CACHE_SECONDS = 60


def configure(services):
    global _svc
    _svc = services


@bp.get("/soc-metrics")
def page():
    return render_template("soc_metrics.html", allowed=auth.current_role() in ("admin", "analyst"))


@bp.route("/api/soc/metrics/noisy-threshold", methods=["PUT"])
def set_noisy_threshold():
    """Administrators only (auth.py default write guard); audited."""
    conn = _svc.get_conn()
    try:
        value = soc_metrics.save_threshold(conn, request.get_json(silent=True))
        conn.commit()
    except ValueError as exc:
        conn.rollback()
        return jsonify(error=str(exc)), 400
    finally:
        conn.close()
    with _lock:
        _cache.clear()
    _svc.audit("soc_noisy_threshold_changed", target=soc_metrics.NOISY_KEY,
               detail=f"min_resolved={value['min_resolved']}; share={value['share']}")
    return jsonify(value)


@bp.get("/api/soc/metrics")
def metrics():
    denied = _svc.require_analyst()
    if denied is not None:
        return denied
    window = request.args.get("window", "30d")
    if window not in soc_metrics.WINDOWS:
        return jsonify(error="window must be 7d, 30d or 90d"), 400
    key = (window, json.dumps(_svc.db_config(), sort_keys=True, default=str))
    with _lock:
        hit = _cache.get(key)
        if hit and time.monotonic() - hit[0] < CACHE_SECONDS:
            return jsonify(hit[1])
    conn = _svc.get_conn()
    try:
        data = soc_metrics.compute(conn, window)
    finally:
        conn.close()
    with _lock:
        if len(_cache) > 16:
            _cache.clear()
        _cache[key] = (time.monotonic(), data)
    return jsonify(data)
