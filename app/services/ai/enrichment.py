"""External threat intelligence enrichment: VirusTotal v3 & AbuseIPDB v2.

Design (docs/specs/threat_enrichment.md):
- Off by default (air-gap safe). Admin enables each provider with `confirm_remote=True`
  and supplies an API key stored in `AUTH_DIR/enrichment/enrichment.json` (never returned
  in plaintext; public view exposes `has_key` only).
- Strict data-leak guard (`classify_indicator`): ONLY globally routable public IPs,
  valid hex file hashes (MD5/SHA1/SHA256), and public external domains may be queried.
  Private/RFC1918/CGNAT/loopback/link-local IPs, internal domains (`.local`, `.corp`,
  etc.), URLs, usernames, and raw log text are strictly refused before any HTTP call.
- Local JSON cache with configurable TTL (default 24h) reduces quota usage on free tiers
  and speeds up repeat lookups across UI clicks and Forensic Copilot runs.
- Hash-chained audit log records every settings change and external lookup.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import httpx

from ... import config
from ..store import hashchain, storage

PROVIDERS = ("virustotal", "abuseipdb")
PROVIDER_NAMES = {
    "virustotal": "VirusTotal (v3)",
    "abuseipdb": "AbuseIPDB (v2)",
}
PROVIDER_KINDS = {
    "virustotal": ("ip", "hash", "domain"),
    "abuseipdb": ("ip",),
}
PROVIDER_HOSTS = {
    "virustotal": "www.virustotal.com",
    "abuseipdb": "api.abuseipdb.com",
}

DEFAULT_CACHE_TTL_HOURS = 24
MIN_CACHE_TTL_HOURS = 1
MAX_CACHE_TTL_HOURS = 168
HTTP_TIMEOUT_SECONDS = 15.0
MAX_RESPONSE_BYTES = 10 * 1024 * 1024  # 10 MB cap on upstream enrichment responses

_CGNAT = ipaddress.ip_network("100.64.0.0/10")
_DOC_V4 = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)
_DOC_V6 = ipaddress.ip_network("2001:db8::/32")
_HASH_RE = re.compile(r"^[0-9a-fA-F]{32}$|^[0-9a-fA-F]{40}$|^[0-9a-fA-F]{64}$")
_DOMAIN_RE = re.compile(
    r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$"
)
_INTERNAL_TLDS = frozenset({
    "local", "internal", "lan", "corp", "home", "arpa", "localhost",
    "localdomain", "intranet", "private", "test", "example", "invalid",
    "ad", "localnet",
})

_LOCK = threading.Lock()


class Refused(ValueError):
    """Invalid input or data-leak guard refusal."""


class RemoteNotConfirmed(Refused):
    """Enabling an external provider requires explicit remote confirmation."""


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _settings_dir() -> Path:
    # Keep third-party API keys in AUTH_DIR (apart from customer DATA_DIR, gotcha #41),
    # matching auth.py and llm_settings.py.
    d = Path(config.AUTH_DIR) / "enrichment"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _legacy_settings_path() -> Path:
    return Path(config.DATA_DIR) / "settings" / "enrichment.json"


def _cache_dir() -> Path:
    d = Path(config.DATA_DIR) / "cache"
    d.mkdir(parents=True, exist_ok=True)
    return d


def settings_path() -> Path:
    return _settings_dir() / "enrichment.json"


def log_path() -> Path:
    return _settings_dir() / "enrichment_log.jsonl"


def cache_path() -> Path:
    return _cache_dir() / "enrichment_cache.json"


def _atomic_write_json(path: Path, data: dict, *, secret: bool = True) -> None:
    storage.atomic_write_text(
        path,
        json.dumps(data, indent=2, ensure_ascii=False),
        mode=0o600 if secret else None,
    )


def _default_settings() -> dict:
    return {
        "cache_ttl_hours": DEFAULT_CACHE_TTL_HOURS,
        "providers": {
            "virustotal": {"enabled": False, "api_key": ""},
            "abuseipdb": {"enabled": False, "api_key": ""},
        },
    }


def _load_settings() -> dict:
    p = settings_path()
    if not p.is_file():
        legacy = _legacy_settings_path()
        if legacy.is_file():
            p = legacy
        else:
            return _default_settings()
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return _default_settings()
    base = _default_settings()
    ttl = raw.get("cache_ttl_hours", DEFAULT_CACHE_TTL_HOURS)
    try:
        base["cache_ttl_hours"] = max(MIN_CACHE_TTL_HOURS, min(int(ttl), MAX_CACHE_TTL_HOURS))
    except (TypeError, ValueError):
        pass
    provs = raw.get("providers") or {}
    for pid in PROVIDERS:
        cfg = provs.get(pid) or {}
        base["providers"][pid] = {
            "enabled": bool(cfg.get("enabled", False)),
            "api_key": str(cfg.get("api_key") or ""),
        }
    return base


def _audit(entry: dict) -> None:
    hashchain.append(log_path(), entry)


def view_settings() -> dict:
    """Public/admin settings view (API keys are never exposed in plaintext)."""
    s = _load_settings()
    out_provs = {}
    for pid in PROVIDERS:
        cfg = s["providers"][pid]
        has_key = bool(cfg["api_key"])
        out_provs[pid] = {
            "id": pid,
            "name": PROVIDER_NAMES[pid],
            "host": PROVIDER_HOSTS[pid],
            "supports": list(PROVIDER_KINDS[pid]),
            "enabled": bool(cfg["enabled"]) and has_key,
            "has_key": has_key,
        }
    return {
        "cache_ttl_hours": s["cache_ttl_hours"],
        "providers": out_provs,
        "any_enabled": any(p["enabled"] for p in out_provs.values()),
    }


def history(limit: int = 40) -> list[dict]:
    items = hashchain.entries(log_path())
    return items[-limit:][::-1]


def update_settings(actor: str, fields: dict, confirm_remote: bool = False) -> dict:
    """Update provider API keys, enabled toggles, and cache TTL (admin only)."""
    with _LOCK:
        cur = _load_settings()
        if "cache_ttl_hours" in fields and fields["cache_ttl_hours"] is not None:
            try:
                ttl = int(fields["cache_ttl_hours"])
            except (TypeError, ValueError) as exc:
                raise Refused("cache_ttl_hours must be an integer") from exc
            if not MIN_CACHE_TTL_HOURS <= ttl <= MAX_CACHE_TTL_HOURS:
                raise Refused(
                    f"cache_ttl_hours must be between {MIN_CACHE_TTL_HOURS} and {MAX_CACHE_TTL_HOURS}"
                )
            cur["cache_ttl_hours"] = ttl

        incoming = fields.get("providers") or {}
        enabling_remote: list[str] = []
        changed: dict[str, dict] = {}
        for pid in PROVIDERS:
            if pid not in incoming or not isinstance(incoming[pid], dict):
                continue
            upd = incoming[pid]
            old_cfg = cur["providers"][pid]
            new_key = old_cfg["api_key"]
            if upd.get("clear_key"):
                new_key = ""
            elif upd.get("api_key") is not None and str(upd.get("api_key")).strip():
                new_key = str(upd["api_key"]).strip()

            new_enabled = bool(upd["enabled"]) if "enabled" in upd else old_cfg["enabled"]
            if new_enabled and not new_key:
                raise Refused(f"{PROVIDER_NAMES[pid]} requires an API key before it can be enabled")
            if new_enabled and not old_cfg["enabled"]:
                enabling_remote.append(f"{PROVIDER_NAMES[pid]} ({PROVIDER_HOSTS[pid]})")

            cur["providers"][pid] = {"enabled": new_enabled, "api_key": new_key}
            changed[pid] = {"enabled": new_enabled, "has_key": bool(new_key)}

        if enabling_remote and not confirm_remote:
            raise RemoteNotConfirmed(
                "Enabling external threat enrichment sends public IPs, file hashes, or external "
                f"domains to {', '.join(enabling_remote)}. Confirm with confirm_remote=true."
            )

        _atomic_write_json(settings_path(), cur)
        _audit({
            "kind": "enrichment_settings",
            "actor": actor or "unknown",
            "cache_ttl_hours": cur["cache_ttl_hours"],
            "changed": changed,
        })
    return view_settings()


# ------------------------------------------------------------ Data-Leak Guard

def classify_indicator(raw: str) -> tuple[str, str]:
    """Validate and classify an indicator as ('ip'|'hash'|'domain', normalized_value).

    Raises `Refused` for private/internal IPs, internal hostnames/domains, URLs,
    or anything that could leak internal/customer data to third-party APIs.
    """
    if not isinstance(raw, str):
        raise Refused("Indicator must be a string")
    val = raw.strip()
    if not val or len(val) > 255 or any(c.isspace() for c in val):
        raise Refused("Indicator must be a single public IP, file hash, or domain with no spaces")
    if "://" in val or "/" in val or "@" in val or "?" in val:
        raise Refused("Full URLs, paths, CIDR ranges, and email addresses are not sent externally; pass a bare IP, hash, or domain")

    # 1. File hash (MD5 / SHA-1 / SHA-256)
    if _HASH_RE.match(val):
        return "hash", val.lower()

    # 2. IP address (must be globally routable public address)
    try:
        ip_obj = ipaddress.ip_address(val)
    except ValueError:
        ip_obj = None
    if ip_obj is not None:
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
            ip_obj = ip_obj.ipv4_mapped
        if (
            (isinstance(ip_obj, ipaddress.IPv4Address) and any(ip_obj in net for net in _DOC_V4))
            or (isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj in _DOC_V6)
        ):
            raise Refused(
                f"Documentation/test IP address '{val}' (RFC 5737/3849) is not a real internet-routable IP and cannot be queried on VirusTotal/AbuseIPDB"
            )
        if (
            not ip_obj.is_global
            or ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
            or (isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in _CGNAT)
        ):
            raise Refused(
                f"Private or non-public IP address '{val}' cannot be sent to external enrichment"
            )
        return "ip", str(ip_obj)

    # 3. External domain (must be a valid FQDN with a non-internal TLD)
    low = val.lower().rstrip(".")
    if _DOMAIN_RE.match(low):
        tld = low.rsplit(".", 1)[-1]
        if tld in _INTERNAL_TLDS:
            raise Refused(
                f"Internal or non-public domain '{low}' cannot be sent to external enrichment"
            )
        return "domain", low

    raise Refused(
        f"'{val[:60]}' is not a valid public IP, file hash (MD5/SHA1/SHA256), or external domain"
    )


def is_enrichable_ip(value: str | None) -> bool:
    """Fast helper for UI/Copilot to check whether an IP string is a public IP."""
    if not value:
        return False
    try:
        kind, _ = classify_indicator(str(value))
        return kind == "ip"
    except Refused:
        return False


# --------------------------------------------------------------- Local Cache

def _cache_key(provider: str, kind: str, value: str) -> str:
    return f"{provider}|{kind}|{value}"


def _read_cache() -> dict:
    p = cache_path()
    if not p.is_file():
        return {}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def _get_cached(provider: str, kind: str, value: str, ttl_hours: int) -> dict | None:
    key = _cache_key(provider, kind, value)
    with _LOCK:
        cache = _read_cache()
        entry = cache.get(key)
    if not isinstance(entry, dict):
        return None
    ts = float(entry.get("_cached_epoch") or 0)
    if time.time() - ts > ttl_hours * 3600:
        return None
    out = {k: v for k, v in entry.items() if k != "_cached_epoch"}
    out["cached"] = True
    return out


def _put_cached(provider: str, kind: str, value: str, result: dict) -> None:
    # Only cache clean answers (ok / not_found); never cache transient auth/rate-limit/network errors
    if result.get("status") not in ("ok", "not_found"):
        return
    key = _cache_key(provider, kind, value)
    with _LOCK:
        cache = _read_cache()
        # Cap cache size to 2,000 entries to keep file compact
        if len(cache) >= 2000:
            oldest = sorted(cache.items(), key=lambda kv: float((kv[1] or {}).get("_cached_epoch") or 0))
            for k, _ in oldest[:400]:
                cache.pop(k, None)
        cache[key] = {**result, "_cached_epoch": time.time()}
        _atomic_write_json(cache_path(), cache)


def clear_cache(actor: str) -> int:
    with _LOCK:
        cache = _read_cache()
        n = len(cache)
        _atomic_write_json(cache_path(), {})
        _audit({"kind": "enrichment_cache_cleared", "actor": actor or "unknown", "removed": n})
    return n


# ----------------------------------------------------------- Provider Clients

def _http_get(url: str, headers: dict, params: dict | None = None) -> tuple[int, dict | None, str]:
    """Isolated HTTP GET helper (monkeypatched in unit tests), capped at MAX_RESPONSE_BYTES."""
    try:
        with httpx.Client(timeout=HTTP_TIMEOUT_SECONDS, follow_redirects=False) as client:
            with client.stream("GET", url, headers=headers, params=params) as resp:
                status = resp.status_code
                cl = resp.headers.get("content-length", "")
                if cl.isdigit() and int(cl) > MAX_RESPONSE_BYTES:
                    return 0, None, "Response too large"
                chunks: list[bytes] = []
                seen = 0
                for chunk in resp.iter_bytes():
                    seen += len(chunk)
                    if seen > MAX_RESPONSE_BYTES:
                        return 0, None, "Response too large"
                    chunks.append(chunk)
                raw = b"".join(chunks)
        text = raw.decode("utf-8", "replace")
        body = None
        try:
            body = json.loads(text)
        except ValueError:
            body = None
        return status, body, text[:300]
    except httpx.TimeoutException:
        return 0, None, "Request timed out"
    except httpx.HTTPError as exc:
        return 0, None, f"Network error: {type(exc).__name__}"


def _fmt_epoch(val) -> str | None:
    if not isinstance(val, (int, float)) or val <= 0:
        return None
    try:
        return datetime.fromtimestamp(val, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    except (OSError, OverflowError, ValueError):
        return None


def _query_virustotal(kind: str, value: str, api_key: str) -> dict:
    if kind == "ip":
        url = f"https://www.virustotal.com/api/v3/ip_addresses/{value}"
        gui = f"https://www.virustotal.com/gui/ip-address/{value}"
    elif kind == "hash":
        url = f"https://www.virustotal.com/api/v3/files/{value}"
        gui = f"https://www.virustotal.com/gui/file/{value}"
    elif kind == "domain":
        url = f"https://www.virustotal.com/api/v3/domains/{value}"
        gui = f"https://www.virustotal.com/gui/domain/{value}"
    else:
        return {"provider": "virustotal", "status": "unsupported_kind", "reason": f"Unsupported kind {kind}"}

    code, body, text = _http_get(url, headers={"x-apikey": api_key, "Accept": "application/json"})
    checked_at = _now_iso()
    if code == 404:
        return {"provider": "virustotal", "status": "not_found", "indicator": value, "kind": kind,
                "checked_at": checked_at, "gui_url": gui, "cached": False}
    if code in (401, 403):
        return {"provider": "virustotal", "status": "auth_error", "error": f"VirusTotal rejected API key (HTTP {code})",
                "checked_at": checked_at, "cached": False}
    if code == 429:
        return {"provider": "virustotal", "status": "rate_limited", "error": "VirusTotal rate limit exceeded (HTTP 429)",
                "checked_at": checked_at, "cached": False}
    if code != 200 or not isinstance(body, dict):
        return {"provider": "virustotal", "status": "error", "error": f"VirusTotal HTTP {code}: {text[:160]}",
                "checked_at": checked_at, "cached": False}

    attrs = ((body.get("data") or {}).get("attributes")) or {}
    stats = attrs.get("last_analysis_stats") or {}
    mal = int(stats.get("malicious") or 0)
    susp = int(stats.get("suspicious") or 0)
    harmless = int(stats.get("harmless") or 0)
    undetected = int(stats.get("undetected") or 0)
    total_engines = mal + susp + harmless + undetected

    out = {
        "provider": "virustotal",
        "status": "ok",
        "indicator": value,
        "kind": kind,
        "checked_at": checked_at,
        "cached": False,
        "malicious": mal,
        "suspicious": susp,
        "harmless": harmless,
        "undetected": undetected,
        "total_engines": total_engines,
        "reputation": attrs.get("reputation"),
        "tags": list((attrs.get("tags") or [])[:10]),
        "last_analysis_date": _fmt_epoch(attrs.get("last_analysis_date")),
        "gui_url": gui,
    }
    if kind == "ip":
        out["asn"] = attrs.get("asn")
        out["as_owner"] = attrs.get("as_owner")
        out["country"] = attrs.get("country")
        out["network"] = attrs.get("network")
    elif kind == "hash":
        out["meaningful_name"] = attrs.get("meaningful_name")
        out["type_description"] = attrs.get("type_description")
        ptc = attrs.get("popular_threat_classification") or {}
        out["threat_label"] = ptc.get("suggested_threat_label")
    elif kind == "domain":
        out["registrar"] = attrs.get("registrar")
        cats = attrs.get("categories") or {}
        out["categories"] = sorted({str(v) for v in cats.values()})[:8]
    return out


def _query_abuseipdb(kind: str, value: str, api_key: str) -> dict:
    if kind != "ip":
        return {
            "provider": "abuseipdb",
            "status": "unsupported_kind",
            "reason": "AbuseIPDB supports IP addresses only",
            "cached": False,
        }
    url = "https://api.abuseipdb.com/api/v2/check"
    gui = f"https://www.abuseipdb.com/check/{value}"
    code, body, text = _http_get(
        url,
        headers={"Key": api_key, "Accept": "application/json"},
        params={"ipAddress": value, "maxAgeInDays": "90"},
    )
    checked_at = _now_iso()
    if code in (401, 403):
        return {"provider": "abuseipdb", "status": "auth_error", "error": f"AbuseIPDB rejected API key (HTTP {code})",
                "checked_at": checked_at, "cached": False}
    if code == 429:
        return {"provider": "abuseipdb", "status": "rate_limited", "error": "AbuseIPDB daily quota exceeded (HTTP 429)",
                "checked_at": checked_at, "cached": False}
    if code != 200 or not isinstance(body, dict):
        return {"provider": "abuseipdb", "status": "error", "error": f"AbuseIPDB HTTP {code}: {text[:160]}",
                "checked_at": checked_at, "cached": False}

    d = body.get("data") or {}
    return {
        "provider": "abuseipdb",
        "status": "ok",
        "indicator": value,
        "kind": kind,
        "checked_at": checked_at,
        "cached": False,
        "abuse_confidence_score": int(d.get("abuseConfidenceScore") or 0),
        "total_reports": int(d.get("totalReports") or 0),
        "num_distinct_users": int(d.get("numDistinctUsers") or 0),
        "isp": d.get("isp"),
        "domain": d.get("domain"),
        "usage_type": d.get("usageType"),
        "country_code": d.get("countryCode"),
        "is_tor": bool(d.get("isTor")),
        "is_whitelisted": bool(d.get("isWhitelisted")),
        "last_reported_at": d.get("lastReportedAt"),
        "gui_url": gui,
    }


_QUERY_FN = {
    "virustotal": _query_virustotal,
    "abuseipdb": _query_abuseipdb,
}


def _summarize(results: dict[str, dict]) -> dict:
    """Deterministic summary across all returned provider payloads (never invents verdicts)."""
    vt = results.get("virustotal") or {}
    ab = results.get("abuseipdb") or {}
    vt_mal = int(vt.get("malicious") or 0) if vt.get("status") == "ok" else 0
    vt_susp = int(vt.get("suspicious") or 0) if vt.get("status") == "ok" else 0
    ab_score = int(ab.get("abuse_confidence_score") or 0) if ab.get("status") == "ok" else 0
    ab_reports = int(ab.get("total_reports") or 0) if ab.get("status") == "ok" else 0

    any_ok = any((r or {}).get("status") == "ok" for r in results.values())
    if not any_ok:
        risk = "unknown"
    elif vt_mal >= 3 or ab_score >= 50:
        risk = "malicious"
    elif vt_mal >= 1 or vt_susp >= 1 or ab_score >= 15 or ab_reports >= 5:
        risk = "suspicious"
    else:
        risk = "clean"

    parts: list[str] = []
    if vt.get("status") == "ok":
        parts.append(f"VirusTotal: {vt_mal}/{vt.get('total_engines', 0)} malicious"
                     + (f", {vt_susp} suspicious" if vt_susp else "")
                     + (f" ({vt['as_owner']})" if vt.get("as_owner") else "")
                     + (f" [{vt['threat_label']}]" if vt.get("threat_label") else ""))
    elif vt.get("status") == "not_found":
        parts.append("VirusTotal: not found in dataset")
    if ab.get("status") == "ok":
        parts.append(f"AbuseIPDB: {ab_score}% confidence ({ab_reports} reports"
                     + (f", ISP: {ab['isp']}" if ab.get("isp") else "")
                     + (", Tor exit" if ab.get("is_tor") else "") + ")")
    return {
        "risk": risk,
        "headline": "; ".join(parts) if parts else "No active provider returned data",
    }


def enrich_indicator(
    indicator: str,
    actor: str = "system",
    providers: list[str] | None = None,
    bypass_cache: bool = False,
    context: dict | None = None,
) -> dict:
    """Look up a public IP, file hash, or external domain across enabled providers."""
    kind, norm = classify_indicator(indicator)
    cfg = _load_settings()
    ttl = cfg["cache_ttl_hours"]

    wanted = [p for p in (providers or PROVIDERS) if p in PROVIDERS]
    active = [
        pid for pid in wanted
        if cfg["providers"][pid]["enabled"] and cfg["providers"][pid]["api_key"]
    ]
    if not active:
        return {
            "status": "off",
            "indicator": norm,
            "kind": kind,
            "providers": {},
            "summary": {"risk": "unknown", "headline": "External threat enrichment is off (configure in LLM & Tools settings)"},
        }

    results: dict[str, dict] = {}
    live_calls: list[str] = []
    for pid in active:
        if kind not in PROVIDER_KINDS[pid]:
            results[pid] = {
                "provider": pid,
                "status": "unsupported_kind",
                "reason": f"{PROVIDER_NAMES[pid]} does not support {kind} indicators",
                "cached": False,
            }
            continue
        hit = None if bypass_cache else _get_cached(pid, kind, norm, ttl)
        if hit is not None:
            results[pid] = hit
            continue
        res = _QUERY_FN[pid](kind, norm, cfg["providers"][pid]["api_key"])
        _put_cached(pid, kind, norm, res)
        results[pid] = res
        live_calls.append(pid)

    summary = _summarize(results)
    _audit({
        "kind": "enrichment_lookup",
        "actor": actor or "unknown",
        "indicator": norm,
        "ioc_kind": kind,
        "providers": active,
        "live_calls": live_calls,
        "risk": summary["risk"],
        **({"context": context} if context else {}),
    })
    return {
        "status": "ok",
        "indicator": norm,
        "kind": kind,
        "providers": results,
        "summary": summary,
    }


def test_provider(provider: str, api_key: str | None = None) -> dict:
    """Test an API key using public DNS 8.8.8.8 (zero customer data sent)."""
    if provider not in PROVIDERS:
        raise Refused(f"Unknown provider '{provider}'")
    key = (api_key or "").strip()
    if not key:
        key = _load_settings()["providers"][provider]["api_key"]
    if not key:
        raise Refused(f"No API key supplied or saved for {PROVIDER_NAMES[provider]}")
    t0 = time.monotonic()
    res = _QUERY_FN[provider]("ip", "8.8.8.8", key)
    dt = round(time.monotonic() - t0, 2)
    ok = res.get("status") == "ok"
    return {
        "ok": ok,
        "provider": provider,
        "seconds": dt,
        "status": res.get("status"),
        "error": res.get("error"),
        "sample": _summarize({provider: res})["headline"] if ok else None,
    }
