"""Manual on-demand external reputation lookup for IP / Domain / Hash.

Supports VirusTotal v3, AbuseIPDB v2, AlienVault OTX v1, and MISP.
Unlike ioc_connector.py (bulk feed auto-import), this module queries a single
indicator on demand and never automatically inserts indicators into the DB.
"""
from __future__ import annotations

import collections
import ipaddress
import json
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable

CFG_KEY = "ioc_rep_cfg"
HISTORY_KEY = "ioc_rep_history"
KEY_PREFIX = "ioc_rep_key_"
MAX_HISTORY = 100
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
HTTP_TIMEOUT_SECONDS = 10

PROVIDERS = ("virustotal", "abuseipdb", "otx", "misp")
INDICATOR_TYPES = ("ip", "domain", "md5", "sha1", "sha256")

PROVIDER_META: dict[str, dict[str, Any]] = {
    "virustotal": {
        "id": "virustotal",
        "label": "VirusTotal v3",
        "supported_types": ["ip", "domain", "md5", "sha1", "sha256"],
        "is_public": True,
        "requires_origin": False,
        "default_max_per_min": 4,
        "default_max_per_day": 500,
        "default_cache_seconds": 600,
    },
    "abuseipdb": {
        "id": "abuseipdb",
        "label": "AbuseIPDB v2",
        "supported_types": ["ip"],
        "is_public": True,
        "requires_origin": False,
        "default_max_per_min": 20,
        "default_max_per_day": 1000,
        "default_cache_seconds": 600,
    },
    "otx": {
        "id": "otx",
        "label": "AlienVault OTX v1",
        "supported_types": ["ip", "domain", "md5", "sha1", "sha256"],
        "is_public": True,
        "requires_origin": False,
        "default_max_per_min": 20,
        "default_max_per_day": 1000,
        "default_cache_seconds": 600,
    },
    "misp": {
        "id": "misp",
        "label": "MISP",
        "supported_types": ["ip", "domain", "md5", "sha1", "sha256"],
        "is_public": False,
        "requires_origin": True,
        "default_max_per_min": 60,
        "default_max_per_day": 5000,
        "default_cache_seconds": 300,
    },
}

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$"
)
_MD5_RE = re.compile(r"^[0-9a-fA-F]{32}$")
_SHA1_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_PRIVATE_TLDS = {
    "local", "localhost", "internal", "lan", "home",
    "test", "invalid", "example", "onion", "corp", "arpa",
}


class ReputationError(ValueError):
    """Safe, user-facing lookup or configuration error."""


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ReputationError(f"Unexpected HTTP redirect ({code}) from provider")


_cache_lock = threading.Lock()
_result_cache: dict[tuple[str, str, str], tuple[float, dict[str, Any]]] = {}
_rate_lock = threading.Lock()
_rate_events: dict[str, collections.deque[float]] = {p: collections.deque() for p in PROVIDERS}


def reset_runtime_state() -> None:
    """Clear in-memory cache and rate-limit windows (used by tests)."""
    with _cache_lock:
        _result_cache.clear()
    with _rate_lock:
        for dq in _rate_events.values():
            dq.clear()


def key_config_name(provider: str) -> str:
    if provider not in PROVIDER_META:
        raise ReputationError(f"Unsupported provider: {provider}")
    return f"{KEY_PREFIX}{provider}"


def default_provider_config(provider: str) -> dict[str, Any]:
    meta = PROVIDER_META[provider]
    return {
        "enabled": False,
        "origin": "",
        "cache_seconds": meta["default_cache_seconds"],
        "max_per_min": meta["default_max_per_min"],
        "max_per_day": meta["default_max_per_day"],
    }


def validate_misp_origin(raw: str) -> str:
    origin = (raw or "").strip().rstrip("/")
    if not origin:
        raise ReputationError("MISP origin URL is required (e.g. https://misp.internal)")
    parts = urllib.parse.urlsplit(origin)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ReputationError("MISP origin must be an http:// or https:// URL")
    if parts.username is not None or parts.password is not None:
        raise ReputationError("MISP origin must not contain credentials")
    if parts.query or parts.fragment:
        raise ReputationError("MISP origin must not contain query parameters or fragments")
    return origin


def _clamp_int(val: Any, default: int, minimum: int, maximum: int, label: str) -> int:
    if val is None or val == "":
        return default
    if isinstance(val, bool):
        raise ReputationError(f"{label} must be an integer")
    try:
        n = int(val)
    except (TypeError, ValueError):
        raise ReputationError(f"{label} must be an integer") from None
    return max(minimum, min(n, maximum))


def normalize_provider_config(provider: str, raw: dict[str, Any] | None) -> dict[str, Any]:
    if provider not in PROVIDER_META:
        raise ReputationError(f"Unsupported provider: {provider}")
    meta = PROVIDER_META[provider]
    src = raw if isinstance(raw, dict) else {}
    enabled = bool(src.get("enabled", False))
    origin = ""
    if provider == "misp":
        raw_origin = str(src.get("origin") or "").strip()
        if raw_origin:
            origin = validate_misp_origin(raw_origin)
        elif enabled:
            raise ReputationError("MISP origin URL is required when enabling MISP")
    cache_seconds = _clamp_int(
        src.get("cache_seconds"), meta["default_cache_seconds"], 0, 3600, "cache_seconds"
    )
    max_per_min = _clamp_int(
        src.get("max_per_min"), meta["default_max_per_min"], 1, 120, "max_per_min"
    )
    max_per_day = _clamp_int(
        src.get("max_per_day"), meta["default_max_per_day"], 1, 50000, "max_per_day"
    )
    return {
        "enabled": enabled,
        "origin": origin,
        "cache_seconds": cache_seconds,
        "max_per_min": max_per_min,
        "max_per_day": max_per_day,
    }


def classify_indicator(raw_value: str, requested_type: str = "auto") -> tuple[str, str]:
    """Validate and classify indicator as ('ip'|'domain'|'md5'|'sha1'|'sha256', normalized)."""
    value = (raw_value or "").strip()
    if not value or len(value) > 253 or any(not (33 <= ord(c) <= 126) for c in value):
        raise ReputationError("Enter a valid IP address, domain, or MD5/SHA1/SHA256 hash")
    req = (requested_type or "auto").strip().lower()
    if req not in ("auto",) + INDICATOR_TYPES:
        raise ReputationError("indicator_type must be auto, ip, domain, md5, sha1, or sha256")

    def _as_ip(v: str) -> str | None:
        if "%" in v:
            return None
        try:
            addr = ipaddress.ip_address(v)
        except ValueError:
            return None
        return str(addr)

    if req == "ip":
        norm = _as_ip(value)
        if not norm:
            raise ReputationError("Invalid IP address")
        return "ip", norm
    if req == "domain":
        if not _DOMAIN_RE.fullmatch(value):
            raise ReputationError("Invalid domain name")
        return "domain", value.lower().rstrip(".")
    if req == "md5":
        if not _MD5_RE.fullmatch(value):
            raise ReputationError("Invalid MD5 hash (expected 32 hex characters)")
        return "md5", value.lower()
    if req == "sha1":
        if not _SHA1_RE.fullmatch(value):
            raise ReputationError("Invalid SHA1 hash (expected 40 hex characters)")
        return "sha1", value.lower()
    if req == "sha256":
        if not _SHA256_RE.fullmatch(value):
            raise ReputationError("Invalid SHA256 hash (expected 64 hex characters)")
        return "sha256", value.lower()

    # Auto-detect
    ip_norm = _as_ip(value)
    if ip_norm:
        return "ip", ip_norm
    if _SHA256_RE.fullmatch(value):
        return "sha256", value.lower()
    if _SHA1_RE.fullmatch(value):
        return "sha1", value.lower()
    if _MD5_RE.fullmatch(value):
        return "md5", value.lower()
    clean_domain = value.rstrip(".")
    if _DOMAIN_RE.fullmatch(clean_domain):
        return "domain", clean_domain.lower()
    raise ReputationError("Could not recognize indicator as IP, domain, MD5, SHA1, or SHA256")


def ensure_public_target(ind_type: str, value: str) -> None:
    """Block private/internal targets from being sent to public cloud services."""
    if ind_type == "ip":
        addr = ipaddress.ip_address(value)
        if (
            not addr.is_global
            or addr.is_multicast
            or addr.is_reserved
            or addr.is_loopback
            or addr.is_link_local
            or addr.is_unspecified
            or getattr(addr, "ipv4_mapped", None) is not None
        ):
            raise ReputationError("Private or reserved IP addresses cannot be sent to public providers")
    elif ind_type == "domain":
        tld = value.lower().rsplit(".", 1)[-1]
        if tld in _PRIVATE_TLDS:
            raise ReputationError("Internal/reserved domain names cannot be sent to public providers")


def _check_and_record_rate(provider: str, cfg: dict[str, Any], now: float) -> None:
    max_min = int(cfg.get("max_per_min", 4))
    max_day = int(cfg.get("max_per_day", 500))
    with _rate_lock:
        dq = _rate_events.setdefault(provider, collections.deque())
        cutoff_day = now - 86400.0
        while dq and dq[0] < cutoff_day:
            dq.popleft()
        if len(dq) >= max_day:
            raise ReputationError(f"Daily rate limit reached for {PROVIDER_META[provider]['label']} ({max_day}/day)")
        cutoff_min = now - 60.0
        recent_min = sum(1 for ts in dq if ts >= cutoff_min)
        if recent_min >= max_min:
            raise ReputationError(f"Per-minute rate limit reached for {PROVIDER_META[provider]['label']} ({max_min}/min)")
        dq.append(now)


def build_request(
    provider: str,
    cfg: dict[str, Any],
    api_key: str,
    ind_type: str,
    target: str,
) -> tuple[str, str, dict[str, str], bytes | None]:
    """Return (method, url, headers, body_bytes)."""
    if provider == "virustotal":
        if ind_type == "ip":
            path = f"ip_addresses/{urllib.parse.quote(target, safe='')}"
        elif ind_type == "domain":
            path = f"domains/{urllib.parse.quote(target, safe='')}"
        else:
            path = f"files/{target}"
        return (
            "GET",
            f"https://www.virustotal.com/api/v3/{path}",
            {"Accept": "application/json", "x-apikey": api_key},
            None,
        )
    if provider == "abuseipdb":
        if ind_type != "ip":
            raise ReputationError("AbuseIPDB v2 only supports IP address lookups")
        qs = urllib.parse.urlencode({"ipAddress": target, "maxAgeInDays": "90"})
        return (
            "GET",
            f"https://api.abuseipdb.com/api/v2/check?{qs}",
            {"Accept": "application/json", "Key": api_key},
            None,
        )
    if provider == "otx":
        if ind_type == "ip":
            otx_kind = "IPv4" if ipaddress.ip_address(target).version == 4 else "IPv6"
        elif ind_type == "domain":
            otx_kind = "domain"
        else:
            otx_kind = "file"
        return (
            "GET",
            f"https://otx.alienvault.com/api/v1/indicators/{otx_kind}/{urllib.parse.quote(target, safe='')}/general",
            {"Accept": "application/json", "X-OTX-API-KEY": api_key},
            None,
        )
    if provider == "misp":
        origin = validate_misp_origin(cfg.get("origin") or "")
        payload = json.dumps(
            {"value": target, "returnFormat": "json", "limit": 50, "page": 1}
        ).encode("utf-8")
        return (
            "POST",
            f"{origin}/attributes/restSearch",
            {
                "Accept": "application/json",
                "Content-Type": "application/json",
                "Authorization": api_key,
            },
            payload,
        )
    raise ReputationError(f"Unsupported provider: {provider}")


def _safe_int(val: Any, default: int = 0) -> int:
    if isinstance(val, bool):
        return default
    if isinstance(val, int):
        return val
    return default


def _safe_str(val: Any, max_len: int = 80) -> str:
    if not isinstance(val, str):
        return ""
    return val.strip()[:max_len]


def project_response(provider: str, payload: Any, ind_type: str, target: str) -> dict[str, Any]:
    """Project untrusted provider JSON into a safe, concise reputation dict."""
    if not isinstance(payload, dict):
        raise ReputationError("Unexpected non-object JSON response from provider")

    if provider == "virustotal":
        data = payload.get("data")
        if not isinstance(data, dict):
            raise ReputationError("VirusTotal response missing data object")
        attrs = data.get("attributes") if isinstance(data.get("attributes"), dict) else {}
        stats = attrs.get("last_analysis_stats") if isinstance(attrs.get("last_analysis_stats"), dict) else {}
        malicious = _safe_int(stats.get("malicious"))
        suspicious = _safe_int(stats.get("suspicious"))
        harmless = _safe_int(stats.get("harmless"))
        undetected = _safe_int(stats.get("undetected"))
        total = malicious + suspicious + harmless + undetected
        verdict = "malicious" if malicious > 0 else ("suspicious" if suspicious > 0 else ("clean" if total > 0 else "unknown"))
        return {
            "verdict": verdict,
            "summary": f"{malicious} malicious / {suspicious} suspicious / {total} engines",
            "metrics": {
                "malicious": malicious,
                "suspicious": suspicious,
                "harmless": harmless,
                "undetected": undetected,
                "total_engines": total,
                "reputation": _safe_int(attrs.get("reputation")),
            },
        }

    if provider == "abuseipdb":
        data = payload.get("data")
        if not isinstance(data, dict):
            raise ReputationError("AbuseIPDB response missing data object")
        score = max(0, min(_safe_int(data.get("abuseConfidenceScore")), 100))
        reports = _safe_int(data.get("totalReports"))
        verdict = "malicious" if score >= 75 else ("suspicious" if score >= 25 else "clean")
        country = _safe_str(data.get("countryCode"), 8)
        isp = _safe_str(data.get("isp"), 64)
        extra = f" · {country}" if country else ""
        if isp:
            extra += f" · {isp}"
        return {
            "verdict": verdict,
            "summary": f"Abuse score {score}% ({reports} reports){extra}",
            "metrics": {
                "abuse_confidence_score": score,
                "total_reports": reports,
                "country_code": country,
                "isp": isp,
                "last_reported_at": _safe_str(data.get("lastReportedAt"), 40),
            },
        }

    if provider == "otx":
        pulse_info = payload.get("pulse_info") if isinstance(payload.get("pulse_info"), dict) else {}
        pulses = _safe_int(pulse_info.get("count"))
        rep = _safe_int(payload.get("reputation"))
        verdict = "malicious" if pulses >= 5 else ("suspicious" if pulses >= 1 else "clean")
        return {
            "verdict": verdict,
            "summary": f"{pulses} OTX pulse(s)" + (f" · reputation {rep}" if rep else ""),
            "metrics": {
                "pulse_count": pulses,
                "reputation": rep,
                "country_code": _safe_str(payload.get("country_code"), 8),
                "asn": _safe_str(payload.get("asn"), 32),
            },
        }

    if provider == "misp":
        resp = payload.get("response") if isinstance(payload.get("response"), dict) else {}
        rows = resp.get("Attribute")
        if not isinstance(rows, list):
            raise ReputationError("MISP response missing response.Attribute list")
        exact = 0
        event_ids: set[str] = set()
        for r in rows[:100]:
            if isinstance(r, dict):
                if r.get("value") == target:
                    exact += 1
                eid = r.get("event_id")
                if eid is not None:
                    event_ids.add(str(eid))
        verdict = "malicious" if exact > 0 else "clean"
        return {
            "verdict": verdict,
            "summary": f"{exact} exact match(es) across {len(event_ids)} event(s)",
            "metrics": {
                "exact_matches": exact,
                "returned_rows": len(rows),
                "event_count": len(event_ids),
            },
        }

    raise ReputationError(f"Unsupported provider: {provider}")


def default_http_transport(
    method: str, url: str, headers: dict[str, str], body: bytes | None
) -> tuple[int, Any]:
    opener = urllib.request.build_opener(_NoRedirectHandler())
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with opener.open(req, timeout=HTTP_TIMEOUT_SECONDS) as resp:
            raw = resp.read(MAX_RESPONSE_BYTES + 1)
            if len(raw) > MAX_RESPONSE_BYTES:
                raise ReputationError("Provider response exceeded 2 MiB limit")
            status = getattr(resp, "status", 200)
            return status, json.loads(raw.decode("utf-8"))
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return 404, {}
        if exc.code in (401, 403):
            raise ReputationError(f"Provider authentication failed (HTTP {exc.code})") from None
        if exc.code == 429:
            raise ReputationError("Provider rate limit exceeded (HTTP 429)") from None
        raise ReputationError(f"Provider returned HTTP {exc.code}") from None
    except urllib.error.URLError as exc:
        raise ReputationError(f"Network error contacting provider: {exc.reason}") from None
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ReputationError("Provider returned invalid JSON") from None


TransportFn = Callable[[str, str, dict[str, str], bytes | None], tuple[int, Any]]


def lookup_one(
    provider: str,
    cfg: dict[str, Any],
    api_key: str,
    ind_type: str,
    target: str,
    *,
    public_confirm: bool = False,
    transport: TransportFn = default_http_transport,
    now_fn: Callable[[], float] = time.time,
) -> dict[str, Any]:
    if provider not in PROVIDER_META:
        raise ReputationError(f"Unsupported provider: {provider}")
    meta = PROVIDER_META[provider]
    if not cfg.get("enabled"):
        return {"provider": provider, "label": meta["label"], "ok": False, "error": "Provider is disabled"}
    if not api_key:
        return {"provider": provider, "label": meta["label"], "ok": False, "error": "API key is not configured"}
    if ind_type not in meta["supported_types"]:
        return {
            "provider": provider,
            "label": meta["label"],
            "ok": False,
            "error": f"{meta['label']} does not support {ind_type.upper()} lookups",
        }
    if meta["is_public"]:
        ensure_public_target(ind_type, target)
        if not public_confirm:
            return {
                "provider": provider,
                "label": meta["label"],
                "ok": False,
                "error": "Confirm sending this indicator to a public provider first",
            }

    now = now_fn()
    cache_ttl = int(cfg.get("cache_seconds", meta["default_cache_seconds"]))
    cache_key = (provider, ind_type, target)
    if cache_ttl > 0:
        with _cache_lock:
            hit = _result_cache.get(cache_key)
            if hit and hit[0] > now:
                out = dict(hit[1])
                out["cached"] = True
                return out

    _check_and_record_rate(provider, cfg, now)
    method, url, headers, body = build_request(provider, cfg, api_key, ind_type, target)
    status, payload = transport(method, url, headers, body)
    if status == 404:
        result = {
            "provider": provider,
            "label": meta["label"],
            "ok": True,
            "cached": False,
            "verdict": "not_found",
            "summary": "No record found",
            "metrics": {},
        }
    else:
        projected = project_response(provider, payload, ind_type, target)
        result = {
            "provider": provider,
            "label": meta["label"],
            "ok": True,
            "cached": False,
            **projected,
        }

    if cache_ttl > 0:
        with _cache_lock:
            if len(_result_cache) > 1000:
                _result_cache.clear()
            _result_cache[cache_key] = (now + cache_ttl, dict(result))
    return result
