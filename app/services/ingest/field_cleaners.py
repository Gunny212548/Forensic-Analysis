"""Canonical 24-column field cleaners, timestamp normalization, and DuckDB staging helpers."""
from __future__ import annotations

import csv
import ipaddress
import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

from ... import config
from . import decode

CANONICAL_FIELDS = (
    "ts", "srcip", "dstip", "dstport", "username", "program", "hostname",
    "action", "verdict", "app", "category", "bytes_sent",
    "bytes_recv", "domain", "url", "http_method", "http_status",
    "user_agent", "file_hash",
)
MAX_REGEX_LEN = 400
MAX_DRY_RUN_LINES = 1000
MAX_EXTRAS_BYTES = 4096
REGEX_BATCH_BUDGET_S = 2.0  # per 1,000 lines watchdog against pathological inputs

_IPV4_SIMPLE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_SAFE_ID_RE = re.compile(r"^cp-[a-f0-9]{12}$")
_EPOCH_RE = re.compile(r"^\d{10}(?:\.\d{1,6})?$|^\d{13}$")
_DATE_ONLY_RE = re.compile(r"^\d{4}[-/]\d{2}[-/]\d{2}$|^\d{8}$")
_HTTP_METHODS = frozenset({
    "GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "CONNECT",
    "TRACE", "PROPFIND", "MKCOL", "COPY", "MOVE",
})
_HEX_HASH_RE = re.compile(r"^(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$")
_DOMAIN_CLEAN_RE = re.compile(
    r"^(?:[a-z0-9_](?:[a-z0-9\-_]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9\-]{1,58}[a-z0-9])$"
)
_EMPTY_SENTINELS = frozenset({"", "-", "null", "none", "n/a"})
_PRIORITY_EXTRAS = frozenset({
    "eventname", "eventsource", "awsregion", "errorcode", "useridentity.type",
    "operationname", "operationname.value", "resourceid", "eventtype",
    "actor.alternateid", "protopayload.methodname", "gcp.audit.method_name",
    "image", "commandline", "parentimage", "parentcommandline",
    "process.executable", "process.command_line", "exe", "proctitle", "type",
    "channel", "eventid", "winlog.channel", "winlog.event_id",
})
_EVENT_TZ = timezone(timedelta(hours=config.EVENT_TZ_OFFSET_HOURS))

# Closed canonical firewall verdict vocabulary (never includes auth success/fail, gotcha #11).
CLOSED_VERDICT_MAP: dict[str, str] = {
    **decode.VERDICT_ALIASES,
    "allow": "allow",
    "pass": "allow",
    "close": "allow",
    "timeout": "allow",
    "client-rst": "allow",
    "server-rst": "allow",
    "ip-conn": "allow",
    "dns": "allow",
    "start": "allow",
    "deny": "deny",
    "drop": "drop",
    "drop icmp": "drop",
    "reject": "reject",
    "block": "deny",
    "blocked": "deny",
    "reset-both": "reset-both",
    "reset both": "reset-both",
    "reset-client": "reset-client",
    "reset client": "reset-client",
    "reset-server": "reset-server",
    "reset server": "reset-server",
    "prevent": "prevent",
    "detect": "detect",
    "key install": "",
    "log out": "",
}

# ----------------------------------------------------------------- Parsing helpers
def parse_ts_any(text: str | None, *, allow_date_only: bool = False) -> datetime | None:
    """Parse ISO/common timestamps (via `decode.parse_ts`) PLUS Unix epoch sec/ms/float.
    By default rejects bare date-only strings (`2026-03-01` or `20260301`) so split
    date/time columns (e.g. FortiGate `date=`) are never mistaken for full timestamps."""
    if not text:
        return None
    s = str(text).strip()
    if not s:
        return None
    if not allow_date_only and _DATE_ONLY_RE.match(s):
        return None
    if _EPOCH_RE.match(s):
        try:
            sec = float(s) / (1000.0 if (len(s) == 13 and "." not in s) else 1.0)
            if 946684800 <= sec <= 2208988800:  # 2000-01-01 .. 2040-01-01
                return datetime.fromtimestamp(sec, tz=timezone.utc).astimezone(_EVENT_TZ).replace(tzinfo=None)
        except (ValueError, OSError, OverflowError):
            pass
        return None
    return decode.parse_ts(s)


def _normalize_field_map(field_map_in: dict) -> dict[str, str | list[str]]:
    out: dict[str, str | list[str]] = {}
    for k, v in field_map_in.items():
        if k not in CANONICAL_FIELDS:
            continue
        if isinstance(v, str) and v.strip():
            out[k] = v.strip()[:160]
        elif isinstance(v, (list, tuple)):
            cols = [str(c).strip()[:160] for c in v if isinstance(c, str) and c.strip()]
            cols = list(dict.fromkeys(cols))
            if len(cols) == 1:
                out[k] = cols[0]
            elif len(cols) > 1:
                out[k] = cols[:12]
    return out


def field_columns(spec: str | list[str] | tuple[str, ...] | None) -> list[str]:
    if not spec:
        return []
    if isinstance(spec, str):
        return [spec]
    return [c for c in spec if isinstance(c, str) and c]

def _clean_text(val: str | None, limit: int) -> str | None:
    if not val:
        return None
    s = str(val).strip()
    if not s or s.lower() in _EMPTY_SENTINELS:
        return None
    return s[:limit]


def _clean_ip(val: str | None) -> str | None:
    if not val:
        return None
    s = str(val).strip()
    if not s or s.lower() in _EMPTY_SENTINELS:
        return None
    ip = decode.extract_ip(s)
    if ip:
        return ip[:64]
    return s[:64]


def _clean_port(val: str | None) -> str | None:
    if not val:
        return None
    s = str(val).strip()
    return s if (s.isdigit() and 0 <= int(s) <= 65535) else None


def _clean_int(val: str | None) -> int | None:
    if not val:
        return None
    try:
        return int(str(val).strip())
    except ValueError:
        return None


def _clean_domain(val: str | None) -> str | None:
    if not val:
        return None
    s = str(val).strip().lower().rstrip(".")
    if not s or s in _EMPTY_SENTINELS:
        return None
    if "://" in s:
        s = s.split("://", 1)[1]
    if "/" in s:
        s = s.split("/", 1)[0]
    if ":" in s and not s.startswith("["):
        host, _, port = s.rpartition(":")
        if port.isdigit():
            s = host
    if not s or len(s) > 253 or _IPV4_SIMPLE.match(s):
        return None
    return s if _DOMAIN_CLEAN_RE.match(s) else None


def _clean_url(val: str | None) -> str | None:
    if not val:
        return None
    s = str(val).strip()
    if not s or s.lower() in _EMPTY_SENTINELS:
        return None
    return s[:1000]


def _clean_http_method(val: str | None) -> str | None:
    if not val:
        return None
    s = str(val).strip().upper()
    return s if s in _HTTP_METHODS else None


def _clean_http_status(val: str | None) -> int | None:
    n = _clean_int(val)
    return n if (n is not None and 100 <= n <= 599) else None


def _clean_user_agent(val: str | None) -> str | None:
    if not val:
        return None
    s = str(val).strip()
    if not s or s.lower() in _EMPTY_SENTINELS:
        return None
    return s[:400]


def _clean_file_hash(val: str | None) -> str | None:
    if not val:
        return None
    s = str(val).strip()
    if not s or s.lower() in _EMPTY_SENTINELS:
        return None
    for pfx in ("sha256:", "sha1:", "md5:", "sha-256:", "sha-1:"):
        if s.lower().startswith(pfx):
            s = s[len(pfx):].strip()
            break
    if not _HEX_HASH_RE.match(s) or s.isdigit():
        return None
    return s.lower()


def _pack_extras(row: dict, mapped_cols: set[str] | None = None, max_bytes: int = MAX_EXTRAS_BYTES) -> str | None:
    """Pack unmapped non-empty structured keys into a UTF-8 byte-bounded compact JSON object,
    packing security-relevant keys first and continuing past oversized fields."""
    if not row:
        return None
    skip = mapped_cols or set()
    items = [
        (str(k), v) for k, v in row.items()
        if k and k not in skip and k != "_raw" and v is not None
    ]
    if not items:
        return None
    items.sort(key=lambda kv: (0 if kv[0].strip().lower() in _PRIORITY_EXTRAS else 1))
    kept: dict[str, str] = {}
    used_bytes = 2  # "{}"
    for sk, v in items:
        sv = str(v).strip()
        if not sv or sv.lower() in _EMPTY_SENTINELS:
            continue
        if len(sv) > 512:
            sv = sv[:512]
        pair_bytes = (
            len(json.dumps(sk, ensure_ascii=False).encode("utf-8"))
            + len(json.dumps(sv, ensure_ascii=False).encode("utf-8"))
            + (2 if kept else 1)
        )
        if used_bytes + pair_bytes > max_bytes:
            continue
        kept[sk] = sv
        used_bytes += pair_bytes
    if not kept:
        return None
    return json.dumps(kept, ensure_ascii=False, separators=(",", ":"))


def _norm_verdict(val: str | None, *, http_verdict: bool = False) -> str | None:
    """Canonical firewall verdict normalisation. Never folds auth success/fail into allow/deny (#11)."""
    if not val:
        return None
    s = str(val).strip().lower()
    if not s or s in ("-", "null", "none", "n/a"):
        return None
    if http_verdict and s.isdigit():
        code = int(s)
        if 200 <= code < 400:
            return "allow"
        if 400 <= code < 600:
            return "deny"
        return None
    if s in CLOSED_VERDICT_MAP:
        return CLOSED_VERDICT_MAP[s] or None
    # Never treat auth vocabulary as a firewall verdict (gotcha #11).
    if s in decode.AUTH_STATUS or s == "interrupted":
        return None
    return s[:32]


def _norm_action(val: str | None, username: str | None) -> str | None:
    """Normalize auth outcome when `val` is in AUTH_STATUS (requires username, gotcha #11).
    Non-auth semantic actions (e.g. 'token_login') pass through untouched."""
    if not val:
        return None
    s = str(val).strip()
    if not s or s.lower() in _EMPTY_SENTINELS:
        return None
    lo = s.lower()
    if lo in decode.AUTH_STATUS:
        return decode.AUTH_STATUS[lo] if username else None
    if lo == "interrupted":
        return None
    return s[:120]


def _to_canonical(extracted: dict[str, str], raw_line: str, *, http_verdict: bool = False,
                  extras: str | None = None) -> dict:
    ts_raw = _clean_text(extracted.get("ts"), 120)
    ts = parse_ts_any(ts_raw) if ts_raw else None
    username = _clean_text(extracted.get("username"), 120)
    http_status = _clean_http_status(extracted.get("http_status"))
    if http_status is None and http_verdict:
        http_status = _clean_http_status(extracted.get("verdict"))
    return {
        "ts": ts,
        "ts_raw": ts_raw,
        "srcip": _clean_ip(extracted.get("srcip")),
        "dstip": _clean_ip(extracted.get("dstip")),
        "dstport": _clean_port(extracted.get("dstport")),
        "username": username,
        "program": _clean_text(extracted.get("program"), 120),
        "hostname": _clean_text(extracted.get("hostname"), 160),
        "action": _norm_action(extracted.get("action"), username),
        "verdict": _norm_verdict(extracted.get("verdict"), http_verdict=http_verdict),
        "app": _clean_text(extracted.get("app"), 120),
        "risk": None,
        "bytes_sent": _clean_int(extracted.get("bytes_sent")),
        "category": _clean_text(extracted.get("category"), 120),
        "raw": raw_line[:4000],
        "bytes_recv": _clean_int(extracted.get("bytes_recv")),
        "domain": _clean_domain(extracted.get("domain")),
        "url": _clean_url(extracted.get("url")),
        "http_method": _clean_http_method(extracted.get("http_method")),
        "http_status": http_status,
        "user_agent": _clean_user_agent(extracted.get("user_agent")),
        "file_hash": _clean_file_hash(extracted.get("file_hash")),
        "extras": extras,
    }


def _extract_from_row(row: dict, fmap: dict, composite_ts: list[str] | None = None,
                      composite_url: list[str] | None = None,
                      consumed_out: set[str] | None = None) -> dict[str, str]:
    extracted: dict[str, str] = {}
    for canon, spec in fmap.items():
        val = ""
        for col in field_columns(spec):
            v = row.get(col)
            if v is not None:
                s = str(v).strip()
                if s and s.lower() not in _EMPTY_SENTINELS:
                    val = s
                    if consumed_out is not None:
                        consumed_out.add(col)
                    break
        extracted[canon] = val
    if composite_ts and not extracted.get("ts"):
        d = str(row.get(composite_ts[0]) or "").strip()
        t = str(row.get(composite_ts[1]) or "").strip()
        if d and t:
            extracted["ts"] = f"{d} {t}"
            if consumed_out is not None:
                consumed_out.update(composite_ts)
    if composite_url:
        stem = str(row.get(composite_url[0]) or "").strip()
        qry = str(row.get(composite_url[1]) or "").strip()
        if stem and stem.lower() not in _EMPTY_SENTINELS:
            if qry and qry.lower() not in _EMPTY_SENTINELS:
                extracted["url"] = f"{stem}?{qry}" if "?" not in stem else f"{stem}&{qry}"
                if consumed_out is not None:
                    consumed_out.update(composite_url)
            elif not extracted.get("url"):
                extracted["url"] = stem
                if consumed_out is not None:
                    consumed_out.add(composite_url[0])
    return extracted


def _mapped_source_cols(fmap: dict, composite_ts: list[str] | None = None,
                        composite_url: list[str] | None = None) -> set[str]:
    cols = {c for spec in fmap.values() for c in field_columns(spec)}
    if composite_ts:
        cols.update(composite_ts)
    if composite_url:
        cols.update(composite_url)
    return cols


STAGE_24_COLS = (
    "{row_id: 'BIGINT', ts: 'VARCHAR', ts_raw: 'VARCHAR', srcip: 'VARCHAR', dstip: 'VARCHAR', "
    "dstport: 'VARCHAR', username: 'VARCHAR', program: 'VARCHAR', hostname: 'VARCHAR', "
    "action: 'VARCHAR', verdict: 'VARCHAR', app: 'VARCHAR', risk: 'INTEGER', "
    "bytes_sent: 'BIGINT', category: 'VARCHAR', raw: 'VARCHAR', "
    "bytes_recv: 'BIGINT', domain: 'VARCHAR', url: 'VARCHAR', http_method: 'VARCHAR', "
    "http_status: 'INTEGER', user_agent: 'VARCHAR', file_hash: 'VARCHAR', extras: 'VARCHAR'}"
)


def stage_24_row(row_id: int, rec: dict) -> list:
    ts = rec.get("ts")
    return [
        row_id,
        ts.isoformat(sep=" ") if ts else "",
        rec.get("ts_raw") or "", rec.get("srcip") or "", rec.get("dstip") or "", rec.get("dstport") or "",
        rec.get("username") or "", rec.get("program") or "", rec.get("hostname") or "",
        rec.get("action") or "", rec.get("verdict") or "", rec.get("app") or "",
        "" if rec.get("risk") is None else rec.get("risk"),
        "" if rec.get("bytes_sent") is None else rec.get("bytes_sent"),
        rec.get("category") or "", rec.get("raw") or "",
        "" if rec.get("bytes_recv") is None else rec.get("bytes_recv"),
        rec.get("domain") or "", rec.get("url") or "", rec.get("http_method") or "",
        "" if rec.get("http_status") is None else rec.get("http_status"),
        rec.get("user_agent") or "", rec.get("file_hash") or "", rec.get("extras") or "",
    ]


def load_stage_24(con, stage_path: Path) -> None:
    con.execute(f"""
        INSERT INTO raw_events
            (row_id, ts, ts_raw, srcip, dstip, dstport, username, program, hostname,
             action, verdict, app, risk, bytes_sent, category, raw,
             bytes_recv, domain, url, http_method, http_status, user_agent, file_hash, extras)
        SELECT row_id, try_cast(nullif(ts, '') AS TIMESTAMP), nullif(ts_raw, ''),
               nullif(srcip, ''), nullif(dstip, ''), nullif(dstport, ''),
               nullif(username, ''), nullif(program, ''), nullif(hostname, ''),
               nullif(action, ''), nullif(verdict, ''), nullif(app, ''),
               risk, bytes_sent, nullif(category, ''), nullif(raw, ''),
               bytes_recv, nullif(domain, ''), nullif(url, ''), nullif(http_method, ''),
               http_status, nullif(user_agent, ''), nullif(file_hash, ''), nullif(extras, '')
        FROM read_csv(?, header=false, columns={STAGE_24_COLS}, nullstr='',
                      auto_detect=false, delim=',', quote='"', escape='"',
                      max_line_size=1048576)
    """, [stage_path.as_posix()])


def _clean_nul_lines(fh):
    """Strip stray NUL bytes so Python's csv.reader never raises `csv.Error: line contains NUL`."""
    for line in fh:
        yield line.replace("\x00", "") if "\x00" in line else line
