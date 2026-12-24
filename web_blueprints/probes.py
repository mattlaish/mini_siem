"""Session-admin control and separately authenticated HTTPS Probe machine routes."""
from collections import OrderedDict
import ipaddress
import json
import os
import re
import threading
import time

from flask import Blueprint, Response, current_app, jsonify, make_response, request

import auth
import intelligent_probe as intelligent
import intelligent_recovery as recovery
import intelligent_raw as raw_evidence
import intelligent_handover as handover
import intelligent_search as search
import probe_rule_packages as rule_packages
import probe_findings as findings
from probe_delivery import submit
from probe_registry import Registry, Reject, check
from sensor_probe import control_contract as control, transport_contract as wire
from sensor_probe import b2_contract as metadata
from sensor_probe import b4_contract as search_wire

bp = Blueprint("probes", __name__)
_svc = None
_windows = OrderedDict()
_lock = threading.Lock()
PREFIX = "/api/v1/sensor-probes"
MACHINE = "probes.machine"


def configure(services):
    global _svc
    _svc = services


def proxy():
    return os.environ.get("MINISIEM_SENSOR_TRUST_LOOPBACK_PROXY") == "1" and request.remote_addr in ("127.0.0.1", "::1")


def peer(machine):
    socket_address = request.remote_addr or ""
    if request.is_secure:
        return str(check(ipaddress.ip_address, socket_address))
    if proxy():
        if not machine and request.headers.get("X-Forwarded-Proto") == "https":
            return socket_address
        if machine and request.headers.get("X-Mini-SIEM-Probe-TLS") == "https":
            value = request.headers.get("X-Mini-SIEM-Probe-Peer", "")
            if "%" not in value and 0 < len(value) <= 45:
                return str(check(ipaddress.ip_address, value))
    raise Reject("HTTPS_REQUIRED", 403)


def rate_limit(address):
    window = int(time.monotonic() // 60)
    with _lock:
        before, count = _windows.get(address, (window, 0))
        count = count + 1 if before == window else 1
        _windows[address] = (window, count)
        _windows.move_to_end(address)
        if len(_windows) > 4096:
            _windows.popitem(last=False)
        if count > 120:
            raise Reject("RATE_LIMITED", 429)


def pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError("Duplicate key")
        result[key] = value
    return result


def body(required=(), optional=(), limit=4096):
    if request.mimetype != "application/json":
        raise Reject("JSON_REQUIRED", 415)
    if request.content_length is None or not 0 < request.content_length <= limit or request.headers.get("Transfer-Encoding"):
        raise Reject("INVALID_BODY_LENGTH", 413)
    obj = check(lambda raw: json.loads(raw.decode("utf-8"), object_pairs_hook=pairs),
                request.get_data(cache=False))
    if not isinstance(obj, dict) or not set(required) <= obj.keys() <= set(required) | set(optional):
        raise Reject("INVALID_FIELDS")
    return obj


def execute(op, machine=False):
    conn = None
    try:
        address = peer(machine)
        if machine:
            rate_limit(address)
            actor = "sensor-machine"
        else:
            denied = _svc.require_admin()
            if denied:
                return denied
            actor = auth.current_user()
            if not actor:
                raise Reject("AUTHENTICATION_REQUIRED", 401)
        conn = _svc.get_conn()
        result = op(Registry(conn, actor, address))
        if result is None:
            response = make_response("", 304)
        elif isinstance(result, Response):
            response = result
        elif isinstance(result, tuple):
            status, doc = result
            response = make_response(jsonify(doc), status)
        else:
            response = make_response(jsonify(result))
    except Reject as exc:
        response = make_response(jsonify(error=exc.code), exc.status)
        if exc.status in (429, 503):
            response.headers["Retry-After"] = "2" if exc.code == "STORE_PENDING" else "60"
    except OSError:
        response = make_response(jsonify(error="JOURNAL_CAPACITY"), 503)
        response.headers["Retry-After"] = "60"
    except Exception as exc:
        current_app.logger.warning("Probe service unavailable (%s)", type(exc).__name__)
        response = make_response(jsonify(error="REGISTRY_UNAVAILABLE"), 503)
        response.headers["Retry-After"] = "60"
    finally:
        if conn is not None:
            conn.close()
    response.headers["Cache-Control"] = "no-store"
    return response


@bp.get("/api/sensor-probes")
def inventory():
    return execute(lambda r: r.inventory())


@bp.post("/api/sensor-probes/sites")
def create_site():
    return execute(lambda r: r.create_site(**body(("name",), ("description",))))


@bp.put("/api/sensor-probes/sites/<uuid:site_id>")
def update_site(site_id):
    return execute(lambda r: r.update_site(str(site_id), **body(("name", "description", "status", "expected_updated_at"))))


@bp.post("/api/sensor-probes/probes")
def create_probe():
    return execute(lambda r: r.create_probe(**body(("site_id", "name"), ("mode",))))


@bp.post("/api/sensor-probes/probes/<uuid:probe_id>/issue")
def issue(probe_id):
    return execute(lambda r: r.issue(str(probe_id)))


@bp.post("/api/sensor-probes/probes/<uuid:probe_id>/<action>")
def transition(probe_id, action):
    return execute(lambda r: r.transition(str(probe_id), action))


@bp.get("/api/sensor-probes/probes/<uuid:probe_id>/config")
def desired_config(probe_id):
    return execute(lambda r: r.desired(str(probe_id)))


@bp.post("/api/sensor-probes/probes/<uuid:probe_id>/config")
def publish_config(probe_id):
    return execute(lambda r: r.publish(str(probe_id), **body(("expected_revision", "config"))))


@bp.post("/api/sensor-probes/probes/<uuid:probe_id>/authorize-rotation")
def authorize_rotation(probe_id):
    return execute(lambda r: r.authorize_rotation(str(probe_id)))


def enabled():
    return os.environ.get("MINISIEM_PROBE_V1_ENABLED") == "1"


@bp.put("/api/sensor-probes/probes/<uuid:probe_id>/metadata-policy")
def set_metadata_policy(probe_id):
    return execute(lambda r: intelligent.activate_policy(
        r, str(probe_id), body(("version", "policy_revision", "policy"),
                               ("installation_id", "generation", "parser_profile"),
                               limit=intelligent.MAX_POLICY)))


@bp.get("/api/sensor-probes/probes/<uuid:probe_id>/metadata")
def metadata_status(probe_id):
    return execute(lambda r: intelligent.status(r, str(probe_id)))


@bp.get("/api/sensor-probes/probes/<uuid:probe_id>/metadata/entries")
def metadata_entries(probe_id):
    return execute(lambda r: intelligent.entries(r, str(probe_id), request.args.get("after")))


@bp.put("/api/sensor-probes/probes/<uuid:probe_id>/rule-packages")
def publish_rule_package(probe_id):
    return execute(lambda r: rule_packages.publish(
        r, str(probe_id), **body(("expected_revision", "central", "profile"), limit=rule_packages.MAX_BYTES)
    ))


@bp.get("/api/sensor-probes/probes/<uuid:probe_id>/rule-packages/ioc-entries")
def rule_package_ioc_entries(probe_id):
    """Central IOCs (?ids=1,2,3) in the Probe package format for a profile's iocs."""
    def parse(text):
        parts = [part for part in str(text or "").split(",") if part.strip()]
        if not 1 <= len(parts) <= rule_packages.MAX_IOCS or not all(part.strip().isdigit() for part in parts):
            raise ValueError("ids must list 1 to 1024 IOC numbers")
        return [int(part) for part in parts]
    return execute(lambda r: rule_packages.ioc_entries(r.conn, check(parse, request.args.get("ids"))))


@bp.get("/api/sensor-probes/probes/<uuid:probe_id>/runtime-binding")
def intelligent_runtime_binding(probe_id):
    def read(r):
        binding = rule_packages.runtime_binding(r, str(probe_id))
        binding["central_admission_ready"] &= enabled() and os.environ.get("MINISIEM_PROBE_B_METADATA_ENABLED") == "1"
        return binding
    return execute(read)


@bp.post("/api/sensor-probes/probes/<uuid:probe_id>/rule-packages/rollback")
def rollback_rule_package(probe_id):
    return execute(lambda r: rule_packages.rollback_candidate(
        r, str(probe_id), **body(("target_revision", "target_sha256", "current_sha256"))
    ))


def rule_machine(registry, secret):
    if os.environ.get("MINISIEM_PROBE_B_METADATA_ENABLED") != "1":
        raise Reject("INTELLIGENT_METADATA_DISABLED", 503)
    intelligent.authenticate(registry, secret)
    if request.content_type != "application/json":
        raise Reject("JSON_REQUIRED", 415)
    if request.content_length is None or not 0 < request.content_length <= 4096:
        raise Reject("INVALID_BODY_LENGTH", 413)
    raw = request.get_data(cache=False)
    payload = check(lambda value: metadata.decode(value, rule_packages.validate_fetch, 4096), raw)
    return Response(wire.canonical(rule_packages.fetch(registry, secret, payload)), mimetype="application/json")


@bp.get("/api/sensor-probes/probes/<uuid:probe_id>/findings")
def probe_findings(probe_id):
    return execute(lambda r: findings.inspect(r, str(probe_id), request.args.get("after")))


def findings_machine(registry, secret):
    if os.environ.get("MINISIEM_PROBE_B_METADATA_ENABLED") != "1":
        raise Reject("INTELLIGENT_METADATA_DISABLED", 503)
    intelligent.authenticate(registry, secret)
    if request.content_type != "application/json":
        raise Reject("JSON_REQUIRED", 415)
    if request.content_length is None or not 0 < request.content_length <= metadata.MAX_BATCH:
        raise Reject("INVALID_BODY_LENGTH", 413)
    raw = request.get_data(cache=False)
    payload = check(lambda value: metadata.decode(value, findings.validate), raw)
    return Response(wire.canonical(findings.accept(registry, secret, payload)), mimetype="application/json")


def metadata_machine(registry, secret):
    if os.environ.get("MINISIEM_PROBE_B_METADATA_ENABLED") != "1":
        raise Reject("INTELLIGENT_METADATA_DISABLED", 503)
    if request.path == intelligent.CAPABILITY:
        if request.content_length not in (None, 0):
            raise Reject("INVALID_REQUEST")
        result = intelligent.capability(registry, secret)
    else:
        # Reject unauthorized peers before reading the metadata body.
        intelligent.authenticate(registry, secret)
        if request.content_type != "application/json":
            raise Reject("JSON_REQUIRED", 415)
        if request.content_length is None or not 0 < request.content_length <= metadata.MAX_BATCH:
            raise Reject("INVALID_BODY_LENGTH", 413)
        batch = check(metadata.decode, request.get_data(cache=False))
        result = intelligent.accept(registry, secret, batch)
    return Response(wire.canonical(result), mimetype="application/json")


@bp.post("/api/sensor-probes/probes/<uuid:probe_id>/search")
def queue_search(probe_id):
    return execute(lambda r: search.start_search(r, str(probe_id), **body(("origin", "query"))))


@bp.get("/api/sensor-probes/probes/<uuid:probe_id>/search/<uuid:job_id>")
def search_page(probe_id, job_id):
    return execute(lambda r: search.view(r, str(probe_id), str(job_id),
                                         check(int, request.args.get("page", "0"))))


@bp.post("/api/sensor-probes/probes/<uuid:probe_id>/intelligent-lifecycle")
def intelligent_lifecycle(probe_id):
    return execute(lambda r: search.transition(
        r, str(probe_id), **body(("action", "expected_revision"))
    ))


@bp.post("/api/sensor-probes/probes/<uuid:probe_id>/intelligent-checkpoint")
def intelligent_checkpoint(probe_id):
    return execute(lambda r: search.checkpoint(r, str(probe_id), request.args.get("sha256")))


@bp.post("/api/sensor-probes/probes/<uuid:probe_id>/intelligent-recovery/seal")
def seal_intelligent_recovery(probe_id):
    return execute(lambda r: recovery.seal(r, str(probe_id)))


@bp.post("/api/sensor-probes/probes/<uuid:probe_id>/intelligent-recovery/restore")
def restore_intelligent_recovery(probe_id):
    return execute(lambda r: recovery.restore(
        r, str(probe_id), **body(("backup", "sha256", "expected_revision"), limit=recovery.MAX_REQUEST)
    ))


@bp.post("/api/sensor-probes/probes/<uuid:probe_id>/intelligent-successor/check")
def compare_intelligent_successor(probe_id):
    return execute(lambda r: search.compare_successor(
        r, str(probe_id), **body(("successor_id", "source_sha256", "successor_sha256"))
    ))


@bp.post("/api/sensor-probes/probes/<uuid:probe_id>/intelligent-handover/prepare")
def prepare_intelligent_handover(probe_id):
    return execute(lambda r: handover.prepare(
        r, str(probe_id), **body(("receiver_id",), ("transfer_local_work",))
    ))


@bp.post("/api/sensor-probes/probes/<uuid:probe_id>/intelligent-handover/commit")
def commit_intelligent_handover(probe_id):
    return execute(lambda r: handover.commit(
        r, str(probe_id), **body(("handover_sha256", "source_report", "receiver_report"), limit=8192)
    ))


@bp.post("/api/sensor-probes/probes/<uuid:probe_id>/search-history/prune")
def prune_intelligent_search(probe_id):
    return execute(lambda r: search.prune(r, str(probe_id)))


def search_machine(registry, secret):
    if os.environ.get("MINISIEM_PROBE_B_METADATA_ENABLED") != "1":
        raise Reject("INTELLIGENT_METADATA_DISABLED", 503)
    intelligent.authenticate(registry, secret)
    if request.content_type != "application/json":
        raise Reject("JSON_REQUIRED", 415)
    raw_lane = request.path in (raw_evidence.POLL, raw_evidence.RESULT)
    if raw_lane:
        require_raw_evidence()
    polling = request.path in (search.POLL, raw_evidence.POLL)
    limit = 4096 if polling else search_wire.MAX_RAW_WIRE if raw_lane else search_wire.MAX_PAGE
    if request.content_length is None or not 0 < request.content_length <= limit:
        raise Reject("INVALID_BODY_LENGTH", 413)
    validator = search_wire.poll if polling else search_wire.result
    payload = check(lambda raw: metadata.decode(raw, validator, limit), request.get_data(cache=False))
    if polling:
        result = search.poll(registry, secret, payload, action="raw.fetch" if raw_lane else "remote.search")
    else:
        result = raw_evidence.accept(registry, secret, payload) if raw_lane else search.accept(registry, secret, payload)
    return Response(wire.canonical(result), mimetype="application/json")


def machine():
    def op(r):
        if not enabled():
            raise Reject("PROBE_V1_DISABLED", 503)
        if request.query_string or request.headers.get("Transfer-Encoding"):
            raise Reject("INVALID_REQUEST")
        header = request.headers.get("Authorization", "")
        if len(header) != 74 or not header.startswith("Bearer "):
            raise Reject("INVALID_CREDENTIAL", 401)
        secret = header[7:]
        if request.path == rule_packages.FETCH:
            return rule_machine(r, secret)
        if request.path == findings.PATH:
            return findings_machine(r, secret)
        if request.path in (search.POLL, search.RESULT, raw_evidence.POLL, raw_evidence.RESULT):
            return search_machine(r, secret)
        if request.path in (intelligent.CAPABILITY, intelligent.METADATA):
            return metadata_machine(r, secret)
        action = request.path.removeprefix(PREFIX + "/")
        if request.headers.get("X-Protocol-Version", "1" if action == "enroll" else "") != "1":
            raise Reject("PROTOCOL_VERSION_UNSUPPORTED")
        if action == "enroll":
            return r.enroll(secret, **body(("protocol_version", "candidate_verifier", "probe_version")))
        if action == "enroll/status":
            return r.status(secret)
        if action == "heartbeat":
            keys = ("protocol_version", "probe_version", "sequence", "uptime_seconds", "applied_config_revision",
                    "applied_config_sha256", "queue", "collection", "health")
            return r.heartbeat(secret, body(keys, ("telemetry",)), ready=True)
        if action == "config":
            rev = request.headers.get("X-Applied-Revision", "0")
            sha = request.headers.get("X-Applied-Hash", "")
            if not re.fullmatch(r"[0-9]{1,19}", rev) or (sha and not re.fullmatch(r"[0-9a-f]{64}", sha)):
                raise Reject("INVALID_CONTROL_FIELDS")
            return r.configuration(secret, check(control.number, int(rev)), sha)
        if action == "batches":
            keys = ("protocol_version", "probe_id", "batch_id", "created_at", "events")
            return submit(r, _svc.db_config(), secret, lambda: body(keys, limit=wire.MAX_BATCH))
        keys = ("protocol_version", "candidate_verifier") if action == "rotation/register" else ("protocol_version",)
        data = body(keys)
        if type(data["protocol_version"]) is not int or data["protocol_version"] != 1:
            raise Reject("PROTOCOL_VERSION_UNSUPPORTED")
        if action == "rotation/register":
            return r.register_rotation(secret, data["candidate_verifier"])
        return r.confirm_rotation(secret)
    return execute(op, machine=True)


for path, method in (("enroll", "POST"), ("enroll/status", "GET"), ("heartbeat", "POST"), ("config", "GET"),
                     ("batches", "POST"), ("rotation/register", "POST"), ("rotation/confirm", "POST")):
    bp.add_url_rule(PREFIX + "/" + path, "machine", machine, methods=[method], provide_automatic_options=False)
for path, method in ((intelligent.CAPABILITY, "GET"), (intelligent.METADATA, "POST"), (rule_packages.FETCH, "POST"),
                     (search.POLL, "POST"), (search.RESULT, "POST"), (findings.PATH, "POST"),
                     (raw_evidence.POLL, "POST"), (raw_evidence.RESULT, "POST")):
    bp.add_url_rule(path, "machine", machine, methods=[method], provide_automatic_options=False)


def require_raw_evidence():
    if (not enabled() or os.environ.get("MINISIEM_PROBE_B_METADATA_ENABLED") != "1"
            or os.environ.get("MINISIEM_PROBE_B_RAW_ENABLED") != "1"):
        raise Reject("RAW_EVIDENCE_DISABLED", 503)


@bp.post("/api/sensor-probes/probes/<uuid:probe_id>/raw-fetch")
def start_raw_fetch(probe_id):
    def run(r):
        require_raw_evidence()
        return raw_evidence.start(r, str(probe_id), **body(("event_id", "projection_revision")))
    return execute(run)


@bp.post("/api/sensor-probes/probes/<uuid:probe_id>/raw-fetch/<uuid:job_id>/download")
def download_raw_fetch(probe_id, job_id):
    def run(r):
        require_raw_evidence()
        return Response(raw_evidence.download(r, str(probe_id), str(job_id)),
                        mimetype="application/octet-stream",
                        headers={"Content-Disposition": "attachment; filename=probe-event.log",
                                 "X-Content-Type-Options": "nosniff"})
    return execute(run)
