"""Hardened deterministic schema inference v2 (docs/specs/universal_ingest.md Rev 2).

Maps tabular / JSON / KV / XML candidate columns onto the canonical `raw_events` schema
using:
  - strict value typing (ISO + epoch timestamps rejecting date-only strings, composite
    date+time pair detection, bare + wrapped IPs, closed firewall verdict vocabulary +
    HTTP status companion, auth outcome vocabulary + `#11` username guard)
  - whole-token name matching (leaf + parent context, never raw substrings, #2/#12)
  - explicit negative (exclusion) tokens eliminating known false-positive traps
    (`UserAgent`, `SSL_FlowStatus`, `ProcessStartTime`, `DeviceUUID`, `Bytes Received`)
  - specificity ranking + pairwise row co-occurrence coalesce lists for heterogeneous
    multi-event logs (e.g. OTRF Windows JSON, CloudTrail, CrowdStrike)
  - minimum sample support (`min(5, total_rows)`) and minimum usability guard.
"""
from __future__ import annotations

import ipaddress
import re
from collections import defaultdict

from . import custom_profiles, decode

_TOKEN_SPLIT_RE = re.compile(r"[_\-\.\s/()]+|(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
_EMBEDDED_IP_RE = re.compile(r"(?:^|\()((?:\d{1,3}\.){3}\d{1,3})(?:\)|$)")
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$|^[0-9a-fA-F]{32}$")
_HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._\-]{0,252}$")
_DATE_ONLY_RE = re.compile(r"^\d{4}[-/]\d{2}[-/]\d{2}$")
_TIME_ONLY_RE = re.compile(r"^\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?$")
_EPOCH_RE = re.compile(r"^\d{10}(?:\.\d{1,6})?$|^\d{13}$")

_CLOSED_VERDICT_KEYS = set(custom_profiles.CLOSED_VERDICT_MAP)
_CORE_VERDICTS = {
    "allow", "deny", "drop", "reject", "accept", "permit", "block", "blocked",
    "allowed", "denied", "dropped", "rejected", "prevent", "pass",
    "close", "timeout", "client-rst", "server-rst",
}
_AUTH_KEYS = set(decode.AUTH_STATUS) | {"interrupted", "pending"}
_CORE_AUTH = set(decode.AUTH_STATUS)


def tokenize(name: str) -> list[str]:
    return [t.lower() for t in _TOKEN_SPLIT_RE.split(name.strip()) if t]


def _leaf(name: str) -> str:
    return name.rsplit(".", 1)[-1].strip()


def _parent_tokens(name: str) -> set[str]:
    if "." not in name:
        return set()
    return set(tokenize(name.rsplit(".", 1)[0]))


def _is_ip(v: str) -> bool:
    s = v.strip()
    if not s:
        return False
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        m = _EMBEDDED_IP_RE.search(s)
        if m:
            try:
                ipaddress.ip_address(m.group(1))
                return True
            except ValueError:
                return False
        return False


def _is_port(v: str) -> bool:
    s = v.strip()
    return s.isdigit() and 0 <= int(s) <= 65535


def _is_hostname(v: str) -> bool:
    s = v.strip()
    if not s or len(s) > 253 or " " in s or _is_ip(s) or s.isdigit() or _UUID_RE.match(s):
        return False
    return bool(_HOST_RE.match(s))


def _is_domain(v: str) -> bool:
    return custom_profiles._clean_domain(v) is not None


def _is_url(v: str) -> bool:
    s = v.strip()
    if not s or " " in s:
        return False
    lo = s.lower()
    return s.startswith("/") or lo.startswith("http://") or lo.startswith("https://")


def _is_http_method(v: str) -> bool:
    return v.strip().upper() in custom_profiles._HTTP_METHODS


def _is_file_hash(v: str) -> bool:
    return custom_profiles._clean_file_hash(v) is not None


def _co_occurrence(records: list[dict[str, str]], col_a: str, col_b: str) -> float:
    """Fraction of rows (where either column is non-empty) that have BOTH non-empty."""
    either = 0
    both = 0
    for r in records:
        a = bool(str(r.get(col_a) or "").strip())
        b = bool(str(r.get(col_b) or "").strip())
        if a or b:
            either += 1
            if a and b:
                both += 1
    return (both / either) if either else 0.0


def _pick_or_coalesce(
    scored: list[tuple[int, float, str, str, dict]],
    records: list[dict[str, str]],
) -> tuple[tuple[str | list[str], str, dict] | None, list[dict]]:
    """Select the highest-ranked candidate. If multiple tie at the top rank:
    - if mutually exclusive across rows (pairwise co-occurrence < 5%), merge into an
      ordered coalesce list (sorted by coverage descending);
    - otherwise drop all tied candidates to `low`."""
    if not scored:
        return None, []
    scored.sort(key=lambda x: (x[0], x[1], x[2]), reverse=True)
    top_rank = scored[0][0]
    tied = [x for x in scored if x[0] == top_rank]
    if len(tied) == 1:
        _, _, col, conf, ev = tied[0]
        return (col, conf, ev), []

    # Check whether all tied top-rank candidates are mutually exclusive (< 5% co-occurrence).
    cols = [x[2] for x in tied]
    mutually_exclusive = True
    for i in range(len(cols)):
        for j in range(i + 1, len(cols)):
            if _co_occurrence(records, cols[i], cols[j]) >= 0.05:
                mutually_exclusive = False
                break
        if not mutually_exclusive:
            break

    if mutually_exclusive:
        conf = tied[0][3]
        ev = {**tied[0][4], "coalesced": True, "columns": cols}
        return (cols, conf, ev), []

    dropped = [
        {"column": x[2], "reason": f"tie at rank {x[0]}", "rank": x[0], "coverage": round(x[1], 3), "samples": x[4].get("samples", [])}
        for x in tied
    ]
    return None, dropped


def _classify_log(mapped: dict, col_names_lower: set[str], http_verdict: bool) -> str:
    if http_verdict or "url" in mapped or "http_status" in mapped or "http_method" in mapped or (
        {"url", "method", "status"} & col_names_lower and "srcip" in mapped
    ):
        return "web"
    if "domain" in mapped and (col_names_lower & {"dns", "qname", "query", "rrname", "qtype", "rcode"}):
        return "dns"
    if col_names_lower & {"eventsource", "eventname", "cloudtrail", "awsregion", "operationname", "resourceid"}:
        return "cloud"
    if "action" in mapped and "username" in mapped:
        return "authentication"
    if "srcip" in mapped and ("dstip" in mapped or "verdict" in mapped or "dstport" in mapped):
        return "network"
    if "program" in mapped and ("hostname" in mapped or "username" in mapped):
        return "host"
    return "other"


def infer_records(records: list[dict[str, str]], *, allow_headerless_names: bool = False) -> dict:
    """Infer canonical field mapping, confidence, evidence, low-confidence candidates,
    composite timestamps, and log class from sampled head records."""
    if not records:
        return {
            "usable": False,
            "reason": "no records in sample",
            "field_map": {},
            "confidence": {},
            "evidence": {},
            "low_candidates": {},
            "composite_ts": None,
            "composite_url": None,
            "http_verdict": False,
            "log_class": "other",
        }

    total_rows = len(records)
    min_support = min(5, max(1, total_rows))

    col_vals: dict[str, list[str]] = defaultdict(list)
    for r in records:
        for k, v in r.items():
            if not k:
                continue
            s = str(v).strip() if v is not None else ""
            if s and s not in ("-", "null", "None", "N/A"):
                col_vals[k].append(s)

    stats: dict[str, dict] = {}
    for c, vals in col_vals.items():
        n = len(vals)
        if n < min_support:
            continue
        ts_s = sum(1 for v in vals if custom_profiles.parse_ts_any(v) is not None) / n
        date_only_s = sum(1 for v in vals if _DATE_ONLY_RE.match(v)) / n
        time_only_s = sum(1 for v in vals if _TIME_ONLY_RE.match(v)) / n
        ip_s = sum(1 for v in vals if _is_ip(v)) / n
        port_s = sum(1 for v in vals if _is_port(v)) / n
        int_s = sum(1 for v in vals if v.isdigit()) / n
        host_s = sum(1 for v in vals if _is_hostname(v)) / n
        epoch_s = sum(1 for v in vals if _EPOCH_RE.match(v)) / n
        uuid_s = sum(1 for v in vals if _UUID_RE.match(v)) / n
        sid_s = sum(1 for v in vals if v.startswith("S-1-")) / n

        lo_vals = [v.lower() for v in vals]
        verdict_share = sum(1 for v in lo_vals if v in _CLOSED_VERDICT_KEYS) / n
        verdict_has_core = any(v in _CORE_VERDICTS for v in lo_vals)
        auth_share = sum(1 for v in lo_vals if v in _AUTH_KEYS) / n
        auth_has_core = any(v in _CORE_AUTH for v in lo_vals)
        http_share = sum(1 for v in vals if v.isdigit() and 100 <= int(v) <= 599) / n
        domain_s = sum(1 for v in vals if _is_domain(v)) / n
        url_s = sum(1 for v in vals if _is_url(v)) / n
        method_s = sum(1 for v in vals if _is_http_method(v)) / n
        hash_s = sum(1 for v in vals if _is_file_hash(v)) / n

        text_ok = (
            ip_s < 0.1 and int_s < 0.5 and ts_s < 0.1 and epoch_s < 0.1
            and date_only_s < 0.5 and time_only_s < 0.5 and uuid_s < 0.5 and sid_s < 0.5
        )
        leaf = _leaf(c)
        leaf_toks = set(tokenize(leaf))
        all_toks = set(tokenize(c))
        stats[c] = {
            "n": n,
            "coverage": n / total_rows,
            "ts": ts_s,
            "date_only": date_only_s,
            "time_only": time_only_s,
            "ip": ip_s,
            "port": port_s,
            "int": int_s,
            "host": host_s,
            "domain": domain_s,
            "url": url_s,
            "http_method": method_s,
            "file_hash": hash_s,
            "verdict_share": verdict_share,
            "verdict_core": verdict_has_core,
            "auth_share": auth_share,
            "auth_core": auth_has_core,
            "http_share": http_share,
            "text": text_ok,
            "leaf": leaf.lower(),
            "leaf_toks": leaf_toks,
            "parent_toks": _parent_tokens(c),
            "all_toks": all_toks,
            "samples": list(dict.fromkeys(vals))[:5],
        }

    field_map: dict[str, str | list[str]] = {}
    confidence: dict[str, str] = {}
    evidence: dict[str, dict] = {}
    low_candidates: dict[str, list[dict]] = {}
    composite_ts: list[str] | None = None
    http_verdict = False

    def commit(canon: str, cands: list[tuple[int, float, str, str, dict]]):
        res, dropped = _pick_or_coalesce(cands, records)
        if res is not None:
            col, conf, ev = res
            field_map[canon] = col
            confidence[canon] = conf
            evidence[canon] = ev
        elif dropped:
            low_candidates[canon] = dropped

    # 1. Timestamp (`ts`) + composite (date, time) fallback
    ts_cands = []
    for c, s in stats.items():
        if s["ts"] < 0.95:
            continue
        t = s["leaf_toks"]
        if t & {"start", "end", "last", "expire", "expiry", "modified", "birth"}:
            continue
        rank = 0
        if "high" in t and "res" in t:
            rank = 50
        elif s["leaf"] in ("@timestamp", "timestamp", "eventtime", "createddatetime", "utctime"):
            rank = 45
        elif t & {"timestamp", "datetime", "eventtime"}:
            rank = 40
        elif "generate" in t or "created" in t:
            rank = 35
        elif t & {"time", "date"} and "receive" not in t and "received" not in t:
            rank = 30
        elif "receive" in t or "received" in t:
            rank = 25
        elif "first" in t and "second" in t:
            rank = 20
        conf = "high" if rank > 0 else "medium"
        eff_rank = rank if rank > 0 else 10
        ts_cands.append((eff_rank, s["coverage"], c, conf, {
            "share": round(s["ts"], 3), "samples": s["samples"], "token_rank": eff_rank,
        }))
    commit("ts", ts_cands)

    if "ts" not in field_map:
        # Detect split date + time pair (e.g. FortiGate `date=2026-03-01 time=22:19:00`).
        date_cols = [c for c, s in stats.items() if s["date_only"] >= 0.95 and (s["all_toks"] & {"date", "day"} or allow_headerless_names)]
        time_cols = [c for c, s in stats.items() if s["time_only"] >= 0.95 and (s["all_toks"] & {"time", "clock"} or allow_headerless_names)]
        if len(date_cols) == 1 and len(time_cols) == 1:
            composite_ts = [date_cols[0], time_cols[0]]
            confidence["ts"] = "high"
            evidence["ts"] = {
                "composite": composite_ts,
                "share": round(min(stats[date_cols[0]]["date_only"], stats[time_cols[0]]["time_only"]), 3),
                "samples": [f"{a} {b}" for a, b in zip(stats[date_cols[0]]["samples"], stats[time_cols[0]]["samples"])][:5],
            }

    # 2. Source & Destination IP (`srcip`, `dstip`)
    ip_cols = [c for c, s in stats.items() if s["ip"] >= 0.95]
    src_cands, dst_cands = [], []
    unnamed_ips = []
    for c in ip_cols:
        s = stats[c]
        t = s["all_toks"]
        lo_c = c.strip().lower()
        is_nat = bool(t & {"nat", "translated", "xlate"})
        pen = -10 if is_nat else 0
        is_src = bool(t & {"src", "source", "srcip", "client", "from", "caller", "initiator"}) or lo_c in ("c-ip", "cs-ip")
        is_dst = bool(t & {"dst", "dest", "destination", "dstip", "server", "to", "target", "responder"}) or lo_c in ("s-ip", "sc-ip")
        if is_src and not is_dst:
            src_cands.append((30 + pen, s["coverage"], c, "high", {"share": round(s["ip"], 3), "samples": s["samples"]}))
        elif is_dst and not is_src:
            dst_cands.append((30 + pen, s["coverage"], c, "high", {"share": round(s["ip"], 3), "samples": s["samples"]}))
        else:
            unnamed_ips.append(c)

    if not src_cands and not dst_cands and len(ip_cols) == 1:
        c = ip_cols[0]
        s = stats[c]
        if s["all_toks"] & {"ip", "address", "ipaddress", "addr", "aip"}:
            src_cands.append((15, s["coverage"], c, "medium", {"share": round(s["ip"], 3), "single_ip_col": True, "samples": s["samples"]}))
    elif not src_cands and len(unnamed_ips) >= 2:
        low_candidates["srcip"] = [{"column": c, "reason": "multiple IP columns without src/dst name token", "samples": stats[c]["samples"]} for c in unnamed_ips]
        low_candidates["dstip"] = [{"column": c, "reason": "multiple IP columns without src/dst name token", "samples": stats[c]["samples"]} for c in unnamed_ips]

    commit("srcip", src_cands)
    commit("dstip", dst_cands)

    # 3. Destination Port (`dstport`) — ALWAYS requires a port name token!
    dp_cands = []
    for c, s in stats.items():
        if s["port"] < 0.95:
            continue
        t = s["all_toks"]
        if t & {"src", "source", "client", "initiator"}:
            continue
        is_nat = bool(t & {"nat", "translated", "xlate"})
        pen = -10 if is_nat else 0
        if (t & {"dport", "dstport", "dpt", "destport"}) or c.strip().lower() == "s-port" or (
            "port" in t and (t & {"dst", "dest", "destination", "server", "target", "responder"})
        ):
            dp_cands.append((30 + pen, s["coverage"], c, "high", {"share": round(s["port"], 3), "samples": s["samples"]}))
    commit("dstport", dp_cands)

    # 4. Verdict (closed firewall vocab >= 85% + core token, OR HTTP status with URL/method companion)
    all_col_tokens = {tok for s in stats.values() for tok in s["all_toks"]}
    has_http_companion = bool(all_col_tokens & {"url", "uri", "method", "path", "http"})
    v_cands = []
    for c, s in stats.items():
        t = s["all_toks"]
        if s["verdict_share"] >= 0.85 and s["verdict_core"] and (t & {"action", "verdict", "disposition", "decision"}):
            v_cands.append((30, s["coverage"], c, "high", {"share": round(s["verdict_share"], 3), "samples": s["samples"], "http": False}))
        elif has_http_companion and s["http_share"] >= 0.95 and (t & {"status", "statuscode", "code"}):
            v_cands.append((25, s["coverage"], c, "medium", {"share": round(s["http_share"], 3), "samples": s["samples"], "http": True}))
    commit("verdict", v_cands)
    if "verdict" in evidence and evidence["verdict"].get("http"):
        http_verdict = True

    # 5. Username (with explicit negative tokens!)
    user_neg = {"agent", "id", "userid", "sid", "guid", "type", "domain", "count", "flag", "group", "role", "outbound", "display"}
    u_cands = []
    for c, s in stats.items():
        if not s["text"]:
            continue
        lt = s["leaf_toks"]
        if lt & user_neg:
            continue
        pt = s["parent_toks"]
        if s["leaf"] in ("userprincipalname", "upn", "username", "suser", "targetusername", "accountname"):
            u_cands.append((40, s["coverage"], c, "high", {"samples": s["samples"]}))
        elif (lt & {"source", "src"} or pt & {"source", "src"}) and (lt & {"user", "username"}):
            u_cands.append((38, s["coverage"], c, "high", {"samples": s["samples"]}))
        elif lt & {"username", "account", "login", "principal", "upn"}:
            u_cands.append((35, s["coverage"], c, "high", {"samples": s["samples"]}))
        elif (lt == {"name"} and (pt & {"user", "account"})) or ("user" in lt):
            u_cands.append((20, s["coverage"], c, "high", {"samples": s["samples"]}))
    commit("username", u_cands)

    # 6. Auth outcome (`action`) — requires username (#11) + non-auth domain exclusions!
    auth_neg = {"ssl", "tls", "flow", "http", "mail", "delivery", "link", "tcp", "dns", "vpn", "connection", "file"}
    if "username" in field_map:
        a_cands = []
        for c, s in stats.items():
            if s["auth_share"] < 0.80 or not s["auth_core"]:
                continue
            if s["all_toks"] & auth_neg:
                continue
            if s["all_toks"] & {"status", "result", "outcome", "auth", "login", "logon", "signin", "response"}:
                a_cands.append((30, s["coverage"], c, "high", {"share": round(s["auth_share"], 3), "samples": s["samples"]}))
        commit("action", a_cands)

    # 7. Outbound bytes (`bytes_sent`) — requires byte token + outbound direction; excludes received/packets!
    bytes_neg = {"received", "recv", "in", "rx", "responder", "download", "server", "packet", "packets"}
    b_cands = []
    for c, s in stats.items():
        if s["int"] < 0.95:
            continue
        t = s["all_toks"]
        lo_c = c.strip().lower()
        if t & bytes_neg:
            continue
        if lo_c in ("cs-bytes", "sentbyte", "bytesout", "outbytes", "bytessent", "bytes_sent") or (t & {"sentbyte", "bytesout", "outbytes", "bytessent"}) or (
            (t & {"bytes", "byte"}) and (t & {"sent", "out", "tx", "egress", "initiator", "client", "upload"})
        ):
            b_cands.append((30, s["coverage"], c, "high", {"share": round(s["int"], 3), "samples": s["samples"]}))
    commit("bytes_sent", b_cands)

    # 8. App & Category (handle parent context like `application.name` and `threat.category`)
    app_neg = {"id", "appid", "version", "detector", "category", "risk", "sid", "guid", "used"}
    app_cands, cat_cands = [], []
    for c, s in stats.items():
        if not s["text"]:
            continue
        lt = s["leaf_toks"]
        pt = s["parent_toks"]
        if not (lt & app_neg):
            if s["leaf"] in ("application", "app", "service", "appdisplayname", "servicename"):
                app_cands.append((40, s["coverage"], c, "high", {"samples": s["samples"]}))
            elif s["leaf"] == "name" and (pt & {"app", "application", "service"}):
                app_cands.append((38, s["coverage"], c, "high", {"samples": s["samples"]}))
            elif s["leaf"] in ("url", "uri", "path") and has_http_companion:
                app_cands.append((25, s["coverage"], c, "medium", {"samples": s["samples"]}))
            elif (lt & {"app", "application", "service"}) and "category" not in lt:
                app_cands.append((25, s["coverage"], c, "high", {"samples": s["samples"]}))
        if s["leaf"] in ("category", "urlcategory", "appcat"):
            cat_cands.append((40, s["coverage"], c, "high", {"samples": s["samples"]}))
        elif (lt & {"category", "cat"}) and "app" not in lt and "id" not in lt:
            cat_cands.append((30, s["coverage"], c, "high", {"samples": s["samples"]}))
    commit("app", app_cands)
    commit("category", cat_cands)

    # 9. Program / Process (`program`) — excludes id/pid/guid/time/flags/parent/hash/command!
    prog_neg = {"id", "pid", "guid", "time", "start", "flags", "type", "parent", "hash", "logon", "command"}
    p_cands = []
    for c, s in stats.items():
        if not s["text"]:
            continue
        lt = s["leaf_toks"]
        pt = s["parent_toks"]
        if lt & prog_neg:
            continue
        if s["leaf"] in ("program", "processname", "newprocessname", "image", "process", "eve_process"):
            p_cands.append((40, s["coverage"], c, "high", {"samples": s["samples"]}))
        elif s["leaf"] == "name" and (pt & {"process", "program"}):
            p_cands.append((38, s["coverage"], c, "high", {"samples": s["samples"]}))
        elif lt & {"program", "process", "prog"}:
            p_cands.append((25, s["coverage"], c, "high", {"samples": s["samples"]}))
    commit("program", p_cands)

    # 10. Hostname (`hostname`) — rejects UUIDs and remote/target hosts!
    host_neg = {"uuid", "id", "referenced", "remote", "target", "dest", "dst"}
    h_cands = []
    for c, s in stats.items():
        if s["host"] < 0.95:
            continue
        lt = s["leaf_toks"]
        pt = s["parent_toks"]
        if lt & host_neg:
            continue
        if s["leaf"] in ("hostname", "host", "devname", "computer", "computername"):
            h_cands.append((40, s["coverage"], c, "high", {"samples": s["samples"]}))
        elif s["leaf"] == "name" and (pt & {"host", "device", "agent"}):
            h_cands.append((38, s["coverage"], c, "high", {"samples": s["samples"]}))
        elif s["leaf"] == "origin":
            h_cands.append((25, s["coverage"], c, "high", {"samples": s["samples"]}))
        elif lt & {"host", "hostname", "device", "devname", "computer"}:
            h_cands.append((25, s["coverage"], c, "high", {"samples": s["samples"]}))
    commit("hostname", h_cands)

    # 11. Extended OCSF/ECS fields (Wave 1): bytes_recv, domain, url, http_method, http_status, user_agent, file_hash
    # 11a. Inbound / response bytes (`bytes_recv`)
    brecv_neg = {"sent", "out", "tx", "egress", "upload", "client", "packet", "packets", "request"}
    br_cands = []
    for c, s in stats.items():
        if s["int"] < 0.95:
            continue
        t = s["all_toks"]
        lo_c = c.strip().lower()
        if t & brecv_neg:
            continue
        if lo_c in ("sc-bytes", "rcvdbyte", "bytes_in", "bytesin", "inbytes", "bytes_recv", "bytesrecv", "response_bytes") or (
            (t & {"bytes", "byte"}) and (t & {"received", "recv", "in", "rx", "responder", "download", "server", "destination", "response"})
        ):
            br_cands.append((30, s["coverage"], c, "high", {"share": round(s["int"], 3), "samples": s["samples"]}))
    commit("bytes_recv", br_cands)

    # 11b. Domain / DNS query / HTTP host (`domain`)
    dom_neg = {"user", "account", "ntdomain", "logon", "sid", "guid", "id", "src", "dst", "ip", "role"}
    dom_cands = []
    for c, s in stats.items():
        if s["domain"] < 0.85:
            continue
        t = s["all_toks"]
        lt = s["leaf_toks"]
        lo_c = c.strip().lower()
        if lt & dom_neg:
            continue
        if lo_c in ("dns.question.name", "qname", "rrname", "query", "query_name", "queryname", "cs-host", "sni", "host_header", "url.domain", "domain"):
            dom_cands.append((40, s["coverage"], c, "high", {"share": round(s["domain"], 3), "samples": s["samples"]}))
        elif (t & {"dns", "qname", "rrname", "sni", "fqdn"}) and not (lt & {"type", "class", "code", "rcode", "status"}):
            dom_cands.append((35, s["coverage"], c, "high", {"share": round(s["domain"], 3), "samples": s["samples"]}))
        elif ("domain" in lt) and not (t & {"user", "account", "logon"}):
            dom_cands.append((30, s["coverage"], c, "high", {"share": round(s["domain"], 3), "samples": s["samples"]}))
    commit("domain", dom_cands)

    # 11c. HTTP URL / URI (`url`) + optional composite_url (IIS `cs-uri-stem` + `cs-uri-query`)
    url_neg = {"file", "filepath", "image", "process", "executable", "exe", "bin", "parent", "reg", "registry", "dll"}
    url_cands = []
    composite_url: list[str] | None = None
    for c, s in stats.items():
        if s["url"] < 0.80:
            continue
        t = s["all_toks"]
        lt = s["leaf_toks"]
        lo_c = c.strip().lower()
        if lt & url_neg:
            continue
        if lo_c in ("url.original", "url.full", "url.path", "request_uri", "cs-uri-stem", "uri", "url", "c-uri", "request_url"):
            url_cands.append((40, s["coverage"], c, "high", {"share": round(s["url"], 3), "samples": s["samples"]}))
        elif t & {"url", "uri", "endpoint"}:
            url_cands.append((35, s["coverage"], c, "high", {"share": round(s["url"], 3), "samples": s["samples"]}))
        elif has_http_companion and (lt & {"path", "stem", "request", "resource", "target"}):
            url_cands.append((25, s["coverage"], c, "medium", {"share": round(s["url"], 3), "samples": s["samples"]}))
    commit("url", url_cands)
    col_by_lower = {k.strip().lower(): k for r in records for k in r if k}
    if "cs-uri-stem" in col_by_lower and "cs-uri-query" in col_by_lower:
        composite_url = [col_by_lower["cs-uri-stem"], col_by_lower["cs-uri-query"]]

    # 11d. HTTP Method (`http_method`)
    hm_cands = []
    for c, s in stats.items():
        if s["http_method"] < 0.95:
            continue
        t = s["all_toks"]
        lo_c = c.strip().lower()
        if t & {"auth", "login", "logon"}:
            continue
        if lo_c in ("cs-method", "http.request.method", "http_method", "method", "request_method", "verb") or (t & {"method", "verb"}):
            hm_cands.append((35, s["coverage"], c, "high", {"share": round(s["http_method"], 3), "samples": s["samples"]}))
    commit("http_method", hm_cands)

    # 11e. HTTP Status (`http_status`)
    has_http_any = has_http_companion or ("url" in field_map) or ("http_method" in field_map)
    hs_cands = []
    if has_http_any:
        for c, s in stats.items():
            if s["http_share"] < 0.95:
                continue
            t = s["all_toks"]
            lo_c = c.strip().lower()
            if lo_c in ("sc-status", "http.response.status_code", "http_status", "status_code", "statuscode", "status"):
                hs_cands.append((40, s["coverage"], c, "high", {"share": round(s["http_share"], 3), "samples": s["samples"]}))
            elif t & {"status", "statuscode", "code"}:
                hs_cands.append((30, s["coverage"], c, "medium", {"share": round(s["http_share"], 3), "samples": s["samples"]}))
    commit("http_status", hs_cands)

    # 11f. User-Agent (`user_agent`)
    ua_cands = []
    for c, s in stats.items():
        if not s["text"]:
            continue
        t = s["all_toks"]
        lo_c = c.strip().lower()
        if lo_c in ("cs(user-agent)", "user_agent.original", "http_user_agent", "user_agent", "useragent", "ua") or (
            "user" in t and "agent" in t
        ):
            ua_cands.append((35, s["coverage"], c, "high", {"samples": s["samples"]}))
    commit("user_agent", ua_cands)

    # 11g. File Hash (`file_hash`)
    fh_cands = []
    for c, s in stats.items():
        if s["file_hash"] < 0.95:
            continue
        t = s["all_toks"]
        if t & {"hash", "md5", "sha1", "sha256", "checksum", "digest", "filehash"}:
            rank = 40 if (t & {"sha256", "filehash"}) else 30
            fh_cands.append((rank, s["coverage"], c, "high", {"share": round(s["file_hash"], 3), "samples": s["samples"]}))
    commit("file_hash", fh_cands)

    # Minimum usability guard: must map at least a timestamp OR an entity (srcip / dstip / username).
    has_ts = ("ts" in field_map) or bool(composite_ts)
    has_entity = bool({"srcip", "dstip", "username", "domain", "url", "file_hash"} & set(field_map))
    usable = bool(has_ts or has_entity)
    if not usable:
        return {
            "usable": False,
            "reason": "no timestamp or entity column (srcip/dstip/username) inferred with sufficient confidence",
            "field_map": {},
            "confidence": {},
            "evidence": {},
            "low_candidates": low_candidates,
            "composite_ts": None,
            "composite_url": None,
            "http_verdict": False,
            "log_class": "other",
        }

    log_class = _classify_log(field_map, all_col_tokens, http_verdict)
    return {
        "usable": True,
        "field_map": field_map,
        "confidence": confidence,
        "evidence": evidence,
        "low_candidates": low_candidates,
        "composite_ts": composite_ts,
        "composite_url": composite_url,
        "http_verdict": http_verdict,
        "log_class": log_class,
    }


def validate_ai_suggestion(
    records: list[dict[str, str]],
    canon: str,
    column: str,
    *,
    has_username: bool = False,
) -> tuple[bool, str]:
    """Verify an AI-suggested `canon <- column` mapping against the exact same v2 value tests
    and negative-token exclusions (universal_ingest.md U14). Returns `(ok, reason)`."""
    if canon not in custom_profiles.CANONICAL_FIELDS:
        return False, f"unknown canonical field '{canon}'"
    vals = [
        str(r.get(column)).strip()
        for r in records
        if r.get(column) is not None and str(r.get(column)).strip() not in ("", "-", "null", "None", "N/A")
    ]
    if not vals:
        return False, f"column '{column}' has no non-empty values in sample"
    n = len(vals)
    lo_vals = [v.lower() for v in vals]
    lt = set(tokenize(_leaf(column)))
    at = set(tokenize(column))

    if canon == "ts":
        share = sum(1 for v in vals if custom_profiles.parse_ts_any(v) is not None) / n
        return (share >= 0.95, f"timestamp parse share {share:.0%}")
    if canon in ("srcip", "dstip"):
        share = sum(1 for v in vals if _is_ip(v)) / n
        return (share >= 0.95, f"IP share {share:.0%}")
    if canon == "dstport":
        share = sum(1 for v in vals if _is_port(v)) / n
        return (share >= 0.95, f"port share {share:.0%}")
    if canon == "verdict":
        share = sum(1 for v in lo_vals if v in _CLOSED_VERDICT_KEYS) / n
        if share >= 0.85 and any(v in _CORE_VERDICTS for v in lo_vals):
            return True, f"verdict vocab share {share:.0%}"
        return False, f"verdict vocab share too low ({share:.0%})"
    if canon == "action":
        if not has_username:
            return False, "auth outcome requires a mapped username field (gotcha #11)"
        if at & {"ssl", "tls", "flow", "http", "mail", "delivery", "link", "tcp", "dns", "vpn", "connection", "file"}:
            return False, f"column '{column}' carries non-auth domain token"
        share = sum(1 for v in lo_vals if v in _AUTH_KEYS) / n
        return (share >= 0.80 and any(v in _CORE_AUTH for v in lo_vals), f"auth vocab share {share:.0%}")
    if canon == "bytes_sent":
        if at & {"received", "recv", "in", "rx", "responder", "download", "server", "packet", "packets"}:
            return False, f"column '{column}' is inbound/packets, not bytes_sent"
        share = sum(1 for v in vals if v.isdigit()) / n
        return (share >= 0.95, f"non-negative int share {share:.0%}")
    if canon == "hostname":
        if lt & {"uuid", "id", "referenced", "remote", "target", "dest", "dst"}:
            return False, f"column '{column}' carries excluded hostname token"
        share = sum(1 for v in vals if _is_hostname(v)) / n
        return (share >= 0.95, f"hostname share {share:.0%}")
    if canon == "username":
        if lt & {"agent", "id", "userid", "sid", "guid", "type", "domain", "count", "flag", "group", "role"}:
            return False, f"column '{column}' carries excluded username token"
        ip_s = sum(1 for v in vals if _is_ip(v)) / n
        int_s = sum(1 for v in vals if v.isdigit()) / n
        return (ip_s < 0.1 and int_s < 0.5, "text username check")
    if canon == "program":
        if lt & {"id", "pid", "guid", "time", "start", "flags", "type", "parent", "hash", "logon"}:
            return False, f"column '{column}' carries excluded program token"
        epoch_s = sum(1 for v in vals if _EPOCH_RE.match(v)) / n
        int_s = sum(1 for v in vals if v.isdigit()) / n
        return (epoch_s < 0.1 and int_s < 0.5, "text program check")
    if canon == "bytes_recv":
        if at & {"sent", "out", "tx", "egress", "upload", "client", "packet", "packets"}:
            return False, f"column '{column}' is outbound/packets, not bytes_recv"
        share = sum(1 for v in vals if v.isdigit()) / n
        return (share >= 0.95, f"non-negative int share {share:.0%}")
    if canon == "domain":
        share = sum(1 for v in vals if _is_domain(v)) / n
        return (share >= 0.85, f"domain share {share:.0%}")
    if canon == "url":
        share = sum(1 for v in vals if _is_url(v)) / n
        return (share >= 0.80, f"url share {share:.0%}")
    if canon == "http_method":
        share = sum(1 for v in vals if _is_http_method(v)) / n
        return (share >= 0.95, f"http method share {share:.0%}")
    if canon == "http_status":
        share = sum(1 for v in vals if v.isdigit() and 100 <= int(v) <= 599) / n
        return (share >= 0.95, f"http status share {share:.0%}")
    if canon == "file_hash":
        share = sum(1 for v in vals if _is_file_hash(v)) / n
        return (share >= 0.95, f"file hash share {share:.0%}")
    # app, category, user_agent
    ip_s = sum(1 for v in vals if _is_ip(v)) / n
    int_s = sum(1 for v in vals if v.isdigit()) / n
    return (ip_s < 0.1 and int_s < 0.5, "text check")
