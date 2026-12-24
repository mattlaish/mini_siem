"""Schema 45 Probe identity and control state, stored in app_config."""
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import hashlib
import json
import re
import secrets
import uuid

from sensor_probe import control_contract as control, telemetry, transport_contract as wire

KEY = "sensor_probe_registry_v1"
ACTIVE_DAYS = 90
MAX_ENTRIES = 1000


class Reject(Exception):
    def __init__(self, code, status=400):
        super().__init__(code)
        self.code, self.status = code, status


def now():
    return datetime.now(timezone.utc)


def stamp(value):
    return value.isoformat(timespec="microseconds")


def digest(secret):
    return hashlib.sha256(secret.encode("ascii")).hexdigest()


def verifier(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value):
        raise Reject("INVALID_VERIFIER")
    return value


def valid_token(secret, prefix):
    if not re.fullmatch(prefix + r"_[0-9a-f]{64}", secret):
        raise Reject("INVALID_CREDENTIAL", 401)
    return digest(secret)


def check(fn, value):
    try:
        return fn(value)
    except (ValueError, TypeError, KeyError, AttributeError, OverflowError, RecursionError):
        raise Reject("INVALID_FIELDS") from None


def label(value, maximum, allow_empty=False):
    if not isinstance(value, str) or len(value) > maximum or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise Reject("INVALID_FIELD")
    value = value.strip()
    if not value and not allow_empty:
        raise Reject("INVALID_FIELD")
    return value


def state(conn, locked=False):
    empty = {"sites": {}, "probes": {}, "credentials": {}}
    if locked:
        conn.execute("INSERT INTO app_config(key,value) VALUES(?,?) ON CONFLICT(key) DO NOTHING",
                     (KEY, json.dumps(empty)))
    suffix = " FOR UPDATE" if locked and conn.backend == "postgres" else ""
    lookup = "SELECT value FROM app_config WHERE key=?" + suffix   # suffix: fixed FOR UPDATE
    row = conn.execute(lookup, (KEY,)).fetchone()
    return json.loads(row["value"]) if row else empty


class Registry:
    def __init__(self, conn, actor, peer):
        self.conn, self.actor, self.peer = conn, actor, peer

    @contextmanager
    def change(self):
        try:
            data = state(self.conn, locked=True)
            yield data
            self.conn.execute("UPDATE app_config SET value=? WHERE key=?", (control.canonical(data), KEY))
            self.conn.commit()
        except BaseException:
            self.conn.rollback()
            raise

    def audit(self, action, target):
        self.conn.execute(
            "INSERT INTO audit_log(at,username,source_ip,action,target,detail) VALUES(?,?,?,?,?,?)",
            (stamp(now()), self.actor, self.peer, "sensor_" + action, target, ""),
        )

    @staticmethod
    def find(data, collection, identity):
        if not isinstance(identity, str) or identity not in data[collection]:
            raise Reject("PROBE_NOT_FOUND" if collection == "probes" else "SITE_NOT_FOUND", 404)
        return data[collection][identity]

    @staticmethod
    def credentials(data, probe):
        return data["credentials"].setdefault(probe["probe_id"], {})

    def inventory(self):
        data = state(self.conn)
        observed = now()
        visible = ("probe_id", "site_id", "name", "status", "last_seen_at", "last_peer_ip", "probe_version",
                   "applied_config_revision")
        probes = []
        for p in data["probes"].values():
            row = {key: p.get(key) for key in visible}
            row["mode"] = p.get("mode", "collector")
            row["desired_config_revision"] = p.get("revision", 0)
            row["online"] = bool(p.get("last_seen_at") and p["status"] == "ACTIVE"
                                 and data["sites"][p["site_id"]]["status"] == "ACTIVE"
                                 and datetime.fromisoformat(p["last_seen_at"]) >
                                 observed - timedelta(seconds=control.OFFLINE_SECONDS))
            probes.append(row)
        return {"sites": list(data["sites"].values()), "probes": probes, "limit": MAX_ENTRIES}

    def create_site(self, name, description=""):
        name, description = label(name, 120), label(description, 500, True)
        with self.change() as data:
            sites = data["sites"]
            if len(sites) >= MAX_ENTRIES or any(s["name"] == name for s in sites.values()):
                raise Reject("SITE_ALREADY_EXISTS_OR_LIMIT", 409)
            ident = str(uuid.uuid4())
            sites[ident] = {"site_id": ident, "name": name, "description": description,
                            "status": "ACTIVE", "updated_at": stamp(now())}
            self.audit("site_created", ident)
        return {"site_id": ident}

    def update_site(self, site_id, name, description, status, expected_updated_at):
        name, description = label(name, 120), label(description, 500, True)
        if status not in ("ACTIVE", "DISABLED"):
            raise Reject("INVALID_STATUS")
        with self.change() as data:
            site = self.find(data, "sites", site_id)
            if site["updated_at"] != expected_updated_at:
                raise Reject("STALE_SITE", 409)
            if any(s["name"] == name and s["site_id"] != site_id for s in data["sites"].values()):
                raise Reject("NAME_EXISTS", 409)
            site.update(name=name, description=description, status=status, updated_at=stamp(now()))
            if status == "DISABLED":
                for p in data["probes"].values():
                    if p["site_id"] == site_id:
                        self.clear_online(data, p)
            self.audit("site_updated", site_id)
        return {"ok": True}

    def create_probe(self, site_id, name, mode="collector"):
        name = label(name, 120)
        if mode not in ("collector", "intelligent"):
            raise Reject("INVALID_PROBE_MODE")
        with self.change() as data:
            if self.find(data, "sites", site_id)["status"] != "ACTIVE":
                raise Reject("SITE_DISABLED", 409)
            probes = data["probes"]
            if len(probes) >= MAX_ENTRIES or any(p["site_id"] == site_id and p["name"] == name for p in probes.values()):
                raise Reject("PROBE_ALREADY_EXISTS_OR_LIMIT", 409)
            ident = str(uuid.uuid4())
            probes[ident] = {"probe_id": ident, "site_id": site_id, "name": name, "mode": mode,
                             "status": "PENDING_ENROLLMENT"}
            self.audit("probe_created", ident)
        return {"probe_id": ident}

    @staticmethod
    def site_active(data, p):
        return data["sites"][p["site_id"]]["status"] == "ACTIVE"

    def issue(self, probe_id):
        with self.change() as data:
            p = self.find(data, "probes", probe_id)
            if p["status"] != "PENDING_ENROLLMENT" or not self.site_active(data, p):
                raise Reject("INVALID_STATE", 409)
            secret = "en_" + secrets.token_hex(32)
            expiry = stamp(now() + timedelta(minutes=15))
            self.credentials(data, p)["enrollment"] = {"hash": digest(secret), "expires_at": expiry}
            self.audit("enrollment_issued", probe_id)
        return {"probe_id": probe_id, "enrollment_token": secret, "expires_at": expiry}

    def enroll(self, secret, candidate_verifier, probe_version, protocol_version):
        key = valid_token(secret, "en")
        candidate = verifier(candidate_verifier)
        if type(protocol_version) is not int or protocol_version != 1:
            raise Reject("PROTOCOL_VERSION_UNSUPPORTED")
        if not isinstance(probe_version, str) or not re.fullmatch(r"[0-9][0-9A-Za-z.+_-]{0,63}", probe_version):
            raise Reject("INVALID_VERSION")
        with self.change() as data:
            p, certs = self.lookup(data, key, "enrollment")
            if p["status"] != "PENDING_ENROLLMENT" or not self.site_active(data, p):
                raise Reject("INVALID_CREDENTIAL", 401)
            self.unique(data, candidate)
            del certs["enrollment"]
            certs["current"] = {"hash": candidate, "expires_at": stamp(now() + timedelta(days=1))}
            p.update(status="PENDING_APPROVAL", probe_version=probe_version)
            self.audit("enrolled", p["probe_id"])
            return self.identity(p, "PENDING_APPROVAL")

    @staticmethod
    def identity(p, status):
        return {"probe_id": p["probe_id"], "site_id": p["site_id"], "status": status,
                "protocol_version": 1, "supported_protocol_versions": [1]}

    @staticmethod
    def unique(data, candidate):
        for certs in data["credentials"].values():
            if any(c["hash"] == candidate for c in certs.values() if isinstance(c, dict)) or candidate in certs.get("retired", []):
                raise Reject("CANDIDATE_CONFLICT", 409)

    @staticmethod
    def lookup(data, key, slot):
        t = stamp(now())
        for ident, certs in data["credentials"].items():
            cert = certs.get(slot)
            if cert and secrets.compare_digest(key, cert["hash"]) and t < cert["expires_at"]:
                return data["probes"][ident], certs
        raise Reject("INVALID_CREDENTIAL", 401)

    def authenticate(self, data, secret, allow_disabled=False, pending=False):
        p, certs = self.lookup(data, valid_token(secret, "pr"), "current")
        if p["status"] not in ("ACTIVE", "DISABLED") and not (pending and p["status"] == "PENDING_APPROVAL"):
            raise Reject("INVALID_CREDENTIAL", 401)
        if not allow_disabled and (p["status"] == "DISABLED" or not self.site_active(data, p)):
            raise Reject("PROBE_DISABLED", 403)
        return p, certs

    def status(self, secret):
        data = state(self.conn)
        p, certs = self.authenticate(data, secret, allow_disabled=True, pending=True)
        status = p["status"] if self.site_active(data, p) else "DISABLED"
        return {**self.identity(p, status), "expires_at": certs["current"]["expires_at"]}

    def clear_online(self, data, p):
        p.pop("last_seen_at", None)
        p.pop("rotation_until", None)
        self.retire(self.credentials(data, p), "replacement")

    @staticmethod
    def retire(certs, slot):
        cert = certs.pop(slot, None)
        if cert:
            certs.setdefault("retired", []).append(cert["hash"])

    def transition(self, probe_id, action):
        with self.change() as data:
            p = self.find(data, "probes", probe_id)
            certs = self.credentials(data, p)
            status = p["status"]
            active_site = self.site_active(data, p)
            current = certs.get("current")
            valid = bool(current and current["expires_at"] > stamp(now()))
            if action == "approve" and status == "PENDING_APPROVAL" and valid and active_site:
                current["expires_at"] = stamp(now() + timedelta(days=ACTIVE_DAYS))
                p["status"] = "ACTIVE"
            elif action == "disable" and status == "ACTIVE":
                p["status"] = "DISABLED"
                self.clear_online(data, p)
            elif action == "enable" and status == "DISABLED" and valid and active_site:
                p["status"] = "ACTIVE"
            elif status != "REVOKED" and (action == "revoke" or
                   (action == "reset" and (status.startswith("PENDING_") or not valid))):
                self.clear_online(data, p)
                self.retire(certs, "current")
                certs.pop("enrollment", None)
                p["status"] = "REVOKED" if action == "revoke" else "PENDING_ENROLLMENT"
                for key in ("heartbeat", "applied_config_revision", "last_peer_ip", "probe_version"):
                    p.pop(key, None)
            else:
                raise Reject("INVALID_STATE", 409)
            self.audit("probe_" + action, probe_id)
        return {"ok": True}

    def heartbeat(self, secret, obj, ready):
        check(control.heartbeat, obj)
        with self.change() as data:
            p, _ = self.authenticate(data, secret, allow_disabled=True)
            active = p["status"] == "ACTIVE" and self.site_active(data, p)
            if active:
                old = p.get("heartbeat")
                if old and obj["sequence"] <= old["sequence"]:
                    raise Reject("STALE_HEARTBEAT", 409)
                rev = obj["applied_config_revision"]
                if rev and p.get("config_hashes", {}).get(str(rev)) != obj["applied_config_sha256"]:
                    raise Reject("INVALID_APPLIED_REVISION", 409)
                p.update(heartbeat=obj, last_seen_at=stamp(now()), last_peer_ip=self.peer,
                         probe_version=obj["probe_version"], applied_config_revision=rev)
            return {**self.identity(p, "ACTIVE" if active else "DISABLED"),
                    "transport_ready": bool(active and ready and p.get("mode", "collector") == "collector"),
                    "transport_max_events": wire.MAX_EVENTS,
                    "desired_config_revision": p.get("revision", 0) if active else 0,
                    "heartbeat_interval_seconds": control.INTERVAL, "telemetry_version": telemetry.VERSION,
                    "rotation_authorized": bool(active and p.get("rotation_until", "") > stamp(now()))}

    def desired(self, probe_id):
        p = self.find(state(self.conn), "probes", probe_id)
        return self.config(p)

    @staticmethod
    def config(p):
        rev = p.get("revision", 0)
        if not rev:
            return {"revision": 0, "config": None}
        config = check(control.configuration, p["config"])
        sha = control.config_hash(config)
        if sha != p["config_hashes"][str(rev)]:
            raise Reject("CONFIG_UNAVAILABLE", 503)
        return {"revision": rev, "config_sha256": sha, "config": config}

    def publish(self, probe_id, expected_revision, config):
        check(control.configuration, config)
        check(control.number, expected_revision)
        with self.change() as data:
            p = self.find(data, "probes", probe_id)
            if p["status"] != "ACTIVE" or not self.site_active(data, p):
                raise Reject("INVALID_STATE", 409)
            if p.get("revision", 0) != expected_revision:
                raise Reject("STALE_CONFIG", 409)
            revision = expected_revision + 1
            sha = control.config_hash(config)
            p.setdefault("config_hashes", {})[str(revision)] = sha
            p.update(revision=revision, config=config)
            self.audit("config_published", probe_id)
        return {"revision": revision, "config_sha256": sha}

    def configuration(self, secret, revision, sha):
        p, _ = self.authenticate(state(self.conn), secret)
        cfg = self.config(p)
        if not cfg["revision"] or (cfg["revision"], cfg["config_sha256"]) == (revision, sha):
            return None
        return {**cfg, "protocol_version": 1, "schema_version": 1,
                "probe_id": p["probe_id"], "site_id": p["site_id"]}

    def authorize_rotation(self, probe_id):
        with self.change() as data:
            p = self.find(data, "probes", probe_id)
            certs = self.credentials(data, p)
            t = now()
            current = certs.get("current")
            if p["status"] != "ACTIVE" or not self.site_active(data, p) or not current or current["expires_at"] <= stamp(t):
                raise Reject("INVALID_STATE", 409)
            if p.get("rotation_until", "") > stamp(t):
                raise Reject("ROTATION_ALREADY_OPEN", 409)
            self.retire(certs, "replacement")
            until = min(stamp(t + timedelta(minutes=15)), current["expires_at"])
            p["rotation_until"] = until
            self.audit("rotation_authorized", probe_id)
        return {"rotation_until": until}

    def register_rotation(self, secret, candidate):
        candidate = verifier(candidate)
        with self.change() as data:
            p, certs = self.authenticate(data, secret)
            until = p.get("rotation_until", "")
            if until <= stamp(now()):
                raise Reject("ROTATION_NOT_AUTHORIZED", 409)
            replacement = certs.get("replacement")
            if replacement and replacement["hash"] != candidate:
                raise Reject("ROTATION_CONFLICT", 409)
            if not replacement:
                self.unique(data, candidate)
                certs["replacement"] = {"hash": candidate, "expires_at": until}
                self.audit("rotation_registered", p["probe_id"])
        return {"status": "REPLACEMENT_REGISTERED", "protocol_version": 1}

    def confirm_rotation(self, secret):
        key = valid_token(secret, "pr")
        with self.change() as data:
            try:
                p, certs = self.lookup(data, key, "replacement")
            except Reject:
                p, certs = self.authenticate(data, secret)
                if not certs["current"].get("rotated"):
                    raise Reject("ROTATION_NOT_REGISTERED", 409)
            else:
                if (p["status"] != "ACTIVE" or not self.site_active(data, p)
                        or p.get("rotation_until", "") <= stamp(now())
                        or certs["current"]["expires_at"] <= stamp(now())):
                    raise Reject("ROTATION_NOT_AUTHORIZED", 409)
                replacement = certs.pop("replacement")
                self.retire(certs, "current")
                certs["current"] = {**replacement, "rotated": True,
                                    "expires_at": stamp(now() + timedelta(days=ACTIVE_DAYS))}
                p.pop("rotation_until", None)
                self.audit("rotation_confirmed", p["probe_id"])
            return {"status": "ROTATION_CONFIRMED", "protocol_version": 1,
                    "probe_id": p["probe_id"], "site_id": p["site_id"]}
