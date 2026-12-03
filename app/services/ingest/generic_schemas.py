"""Documented generic log schemas: ECS JSON, ArcSight CEF, and IBM QRadar LEEF
(docs/specs/universal_ingest.md Rev 2, Step 3).

Runs BEFORE exporter envelopes (Step 4) so Elastic/Filebeat/Logstash exports that
include both structured ECS fields (`source.ip`, `destination.ip`, ...) and raw
`message` keep their parsed ECS fields instead of discarding them.

All three schemas run generic rules only (`product = None`) with `basis = "documented"`.
"""
from __future__ import annotations

import csv
import os
import re
import tempfile
from pathlib import Path

from ... import config
from . import custom_profiles, decode, parsers

# ------------------------------------------------------------------ ECS JSON
ECS_PROFILE_ID = "ecs-json"
ECS_NAME = "Elastic Common Schema (ECS) JSON log"
_ECS_CORE_KEYS = {
    "source.ip", "destination.ip", "destination.port", "user.name", "host.name",
    "host.hostname", "event.action", "event.outcome", "event.category",
    "network.bytes", "source.bytes", "destination.bytes", "url.path", "url.original",
    "url.full", "dns.question.name", "http.request.method", "http.response.status_code",
    "user_agent.original", "file.hash.sha256", "process.name", "ecs.version",
    "client.ip", "server.ip", "server.port",
}
_ECS_PROFILE = {
    "name": ECS_NAME,
    "kind": "json",
    "field_map": {
        "ts": ["@timestamp", "event.created"],
        "srcip": ["source.ip", "client.ip"],
        "dstip": ["destination.ip", "server.ip"],
        "dstport": ["destination.port", "server.port"],
        "username": ["user.name", "source.user.name"],
        "hostname": ["host.hostname", "host.name", "agent.name"],
        "verdict": "event.action",
        "action": "event.outcome",
        "app": ["network.application", "service.name", "url.path"],
        "category": ["event.category", "threat.indicator.type"],
        "program": ["process.executable", "process.name"],
        "bytes_sent": ["source.bytes", "network.bytes"],
        "bytes_recv": ["destination.bytes", "server.bytes"],
        "domain": ["dns.question.name", "url.domain", "destination.domain", "tls.client.server_name"],
        "url": ["url.original", "url.full", "url.path"],
        "http_method": ["http.request.method"],
        "http_status": ["http.response.status_code"],
        "user_agent": ["user_agent.original"],
        "file_hash": ["file.hash.sha256", "file.hash.sha1", "file.hash.md5", "process.hash.sha256"],
    },
}


def is_ecs(sniffed: dict) -> bool:
    """True when a sniffed JSON file carries `@timestamp` plus >= 2 documented ECS dotted keys."""
    if sniffed.get("structure") != "json":
        return False
    keys = set(sniffed.get("header") or [])
    if "@timestamp" not in keys:
        return False
    return len(keys & _ECS_CORE_KEYS) >= 2


# ------------------------------------------------------------------ CEF
CEF_PROFILE_ID = "arcsight-cef"
CEF_NAME = "ArcSight Common Event Format (CEF)"
_CEF_PREFIX_RE = re.compile(r"^(?P<prefix>.*?)CEF:(?P<ver>\d+)\|(?P<rest>.*)$")
_CEF_KEY_RE = re.compile(r"(?:^|\s)([A-Za-z0-9_.\-]+)=")


def _split_cef_header(rest: str) -> tuple[list[str], str] | None:
    """Split the 6 pipe-delimited CEF header fields respecting `\\|` escapes, returning (fields, ext)."""
    fields: list[str] = []
    cur: list[str] = []
    i = 0
    n = len(rest)
    while i < n and len(fields) < 6:
        ch = rest[i]
        if ch == "\\" and i + 1 < n and rest[i + 1] in ("|", "\\"):
            cur.append(rest[i + 1])
            i += 2
            continue
        if ch == "|":
            fields.append("".join(cur))
            cur = []
            i += 1
            continue
        cur.append(ch)
        i += 1
    if len(fields) < 6:
        return None
    return fields, rest[i:]


def _parse_cef_ext(ext: str) -> dict[str, str]:
    matches = list(_CEF_KEY_RE.finditer(ext))
    out: dict[str, str] = {}
    for idx, m in enumerate(matches):
        key = m.group(1)
        val_start = m.end()
        val_end = matches[idx + 1].start() if idx + 1 < len(matches) else len(ext)
        val = ext[val_start:val_end].strip().replace("\\=", "=").replace("\\\\", "\\")
        if val:
            out[key] = val
    return out


def decode_cef_line(line: str) -> dict | None:
    """Decode one CEF line (with optional syslog prefix) into a canonical event dict."""
    m = _CEF_PREFIX_RE.match(line.strip())
    if not m:
        return None
    split = _split_cef_header(m.group("rest"))
    if split is None:
        return None
    hdr, ext_str = split
    vendor, product, _dev_ver, _sig_id, ev_name, _sev = hdr
    ext = _parse_cef_ext(ext_str)

    # Extract fallback timestamp / hostname from optional syslog prefix
    prefix = m.group("prefix").strip()
    pre_ts, pre_host = None, None
    if prefix:
        pre_ev = decode.decode_line(prefix + " cef: msg")
        pre_ts = pre_ev.get("ts_raw")
        pre_host = pre_ev.get("hostname")

    ts_raw = ext.get("rt") or ext.get("end") or ext.get("start") or ext.get("deviceReceiptTime") or pre_ts or ""
    extracted = {
        "ts": ts_raw,
        "srcip": ext.get("src") or ext.get("c6a2") or "",
        "dstip": ext.get("dst") or ext.get("c6a3") or "",
        "dstport": ext.get("dpt") or "",
        "username": ext.get("suser") or ext.get("duser") or "",
        "hostname": ext.get("dvchost") or ext.get("dhost") or ext.get("shost") or pre_host or "",
        "program": ext.get("sproc") or ext.get("dproc") or product or "",
        "verdict": ext.get("act") or "",
        "action": ext.get("outcome") or "",
        "app": ext.get("app") or ext.get("proto") or "",
        "category": ext.get("cat") or ext.get("deviceEventCategory") or ev_name or "",
        "bytes_sent": ext.get("out") or "",
        "bytes_recv": ext.get("in") or "",
        "domain": ext.get("dhost") or ext.get("qname") or "",
        "url": ext.get("request") or "",
        "http_method": ext.get("requestMethod") or "",
        "http_status": ext.get("statusCode") or ext.get("httpStatus") or "",
        "user_agent": ext.get("requestClientApplication") or "",
        "file_hash": ext.get("fileHash") or ext.get("sha256") or "",
    }
    used = {"rt", "end", "start", "deviceReceiptTime", "src", "c6a2", "dst", "c6a3", "dpt",
            "suser", "duser", "dvchost", "dhost", "shost", "sproc", "dproc", "act", "outcome",
            "app", "proto", "cat", "deviceEventCategory", "out", "in", "qname", "request",
            "requestMethod", "statusCode", "httpStatus", "requestClientApplication", "fileHash", "sha256"}
    extras = custom_profiles._pack_extras(ext, used)
    return custom_profiles._to_canonical(extracted, line, extras=extras)


# ------------------------------------------------------------------ LEEF
LEEF_PROFILE_ID = "qradar-leef"
LEEF_NAME = "IBM QRadar Log Event Extended Format (LEEF)"
_LEEF_PREFIX_RE = re.compile(r"^(?P<prefix>.*?)LEEF:(?P<ver>[12]\.0)\|(?P<rest>.*)$")


def _parse_leef_delim(token: str) -> str:
    t = token.strip()
    if not t:
        return "\t"
    if t.lower().startswith("0x"):
        try:
            return chr(int(t, 16))
        except ValueError:
            return "\t"
    if t.lower().startswith("x") and len(t) == 3:
        try:
            return chr(int(t[1:], 16))
        except ValueError:
            return "\t"
    return t[0]


def decode_leef_line(line: str) -> dict | None:
    """Decode one LEEF 1.0 or LEEF 2.0 line into a canonical event dict."""
    m = _LEEF_PREFIX_RE.match(line.strip())
    if not m:
        return None
    ver = m.group("ver")
    rest = m.group("rest")
    if ver == "2.0":
        # Header has 4 fields before delimiter: vendor|product|ver|eventId|<delim>|<ext>
        head4 = rest.split("|", 4)
        if len(head4) < 5:
            return None
        vendor, product, _pver, _ev_id, tail = head4
        # Wire format for custom pipe delimiter can be `|||` (delim='|') or `|0x7c|` or `||` fallback.
        if tail.startswith("||"):
            delim, ext_str = "|", tail[2:]
        elif "|" in tail:
            d_tok, ext_str = tail.split("|", 1)
            if not d_tok and "|" in ext_str and "\t" not in ext_str:
                delim = "|"
            else:
                delim = _parse_leef_delim(d_tok)
        else:
            delim, ext_str = "\t", tail
    else:
        parts = rest.split("|", 4)
        if len(parts) < 5:
            return None
        vendor, product, _pver, _ev_id, ext_str = parts
        delim = "\t"

    ext: dict[str, str] = {}
    for pair in ext_str.split(delim):
        if "=" in pair:
            k, v = pair.split("=", 1)
            k, v = k.strip(), v.strip()
            if k and v:
                ext[k] = v

    prefix = m.group("prefix").strip()
    pre_ts, pre_host = None, None
    if prefix:
        pre_ev = decode.decode_line(prefix + " leef: msg")
        pre_ts = pre_ev.get("ts_raw")
        pre_host = pre_ev.get("hostname")

    ts_raw = ext.get("devTime") or pre_ts or ""
    extracted = {
        "ts": ts_raw,
        "srcip": ext.get("src") or "",
        "dstip": ext.get("dst") or "",
        "dstport": ext.get("dstPort") or "",
        "username": ext.get("usrName") or "",
        "hostname": ext.get("identHostName") or ext.get("devName") or pre_host or "",
        "program": product or vendor or "",
        "verdict": ext.get("action") or "",
        "action": ext.get("result") or ext.get("outcome") or "",
        "app": ext.get("service") or ext.get("proto") or "",
        "category": ext.get("cat") or "",
        "bytes_sent": ext.get("srcBytes") or ext.get("totalBytes") or "",
        "bytes_recv": ext.get("dstBytes") or "",
        "domain": ext.get("domain") or ext.get("dnsQuery") or "",
        "url": ext.get("url") or ext.get("resource") or "",
        "http_method": ext.get("httpMethod") or "",
        "http_status": ext.get("httpStatus") or ext.get("statusCode") or "",
        "user_agent": ext.get("userAgent") or "",
        "file_hash": ext.get("sha256") or ext.get("md5") or ext.get("fileHash") or "",
    }
    used = {"devTime", "src", "dst", "dstPort", "usrName", "identHostName", "devName", "action",
            "result", "outcome", "service", "proto", "cat", "srcBytes", "totalBytes", "dstBytes",
            "domain", "dnsQuery", "url", "resource", "httpMethod", "httpStatus", "statusCode",
            "userAgent", "sha256", "md5", "fileHash"}
    extras = custom_profiles._pack_extras(ext, used)
    return custom_profiles._to_canonical(extracted, line, extras=extras)


# ------------------------------------------------------------------ Orchestrator
def _ingest_line_decoder(con, path: Path, start: int, decoder, profile_id: str, name: str,
                         kind_label: str, found: dict, report) -> tuple[int, bool, dict]:
    stage_dir = Path(config.DATA_DIR) / "tmp"
    stage_dir.mkdir(parents=True, exist_ok=True)
    fd, stage_name = tempfile.mkstemp(suffix=".csv", dir=str(stage_dir))
    os.close(fd)
    stage_path = Path(stage_name)
    total = 0
    truncated = False
    try:
        with parsers.open_text(path) as in_fh, stage_path.open("w", encoding="utf-8", newline="") as out_fh:
            writer = csv.writer(out_fh)
            for line in in_fh:
                if config.MAX_ROWS and total >= config.MAX_ROWS:
                    truncated = True
                    break
                s = line.rstrip("\r\n")
                if not s.strip():
                    continue
                rec = decoder(s)
                if rec is None:
                    continue
                writer.writerow(custom_profiles.stage_24_row(start + total, rec))
                total += 1
        report(0.9)
        if total:
            custom_profiles.load_stage_24(con, stage_path)
        report(1.0)
    finally:
        stage_path.unlink(missing_ok=True)

    mapping = {
        "method": "documented",
        "basis": "documented",
        "profile": profile_id,
        "name": name,
        "kind": kind_label,
        "structure": kind_label,
        "fields": {k: k for k in ("ts", "srcip", "dstip", "dstport", "username", "hostname", "action", "verdict", "app", "category", "bytes_sent")},
        "heuristic_fields": [],
        "docs": [],
        "notes": [f"Decoded using documented generic protocol {name} (generic rules only)."],
        "logsource": found,
        "read_as": kind_label,
    }
    return total, truncated, mapping


def match_and_ingest(con, path: Path, sniffed: dict, start: int, found: dict, report) -> tuple[int, bool, dict] | None:
    """Try ECS JSON, CEF, and LEEF. Returns `(added, truncated, mapping)` or `None`."""
    struct = sniffed.get("structure")
    if struct == "cef":
        added, trunc, mp = _ingest_line_decoder(
            con, path, start, decode_cef_line, CEF_PROFILE_ID, CEF_NAME, "cef", found, report,
        )
        return (added, trunc, mp) if added > 0 else None

    if struct == "leef":
        added, trunc, mp = _ingest_line_decoder(
            con, path, start, decode_leef_line, LEEF_PROFILE_ID, LEEF_NAME, "leef", found, report,
        )
        return (added, trunc, mp) if added > 0 else None

    if is_ecs(sniffed):
        added, trunc, mp = custom_profiles.ingest(
            con, path, start, {**_ECS_PROFILE, "profile_id": ECS_PROFILE_ID}, report,
            basis="documented", method="documented",
            extra_mapping={
                "profile": ECS_PROFILE_ID,
                "structure": "json",
                "notes": ["Decoded using Elastic Common Schema (ECS) JSON field definitions (generic rules only)."],
            },
        )
        mp["logsource"] = found
        mp["read_as"] = "ecs"
        return (added, trunc, mp) if added > 0 else None

    return None
