"""Per-task Indicator of Compromise (IOC) extraction and export.

Extracts every observable from a task's ready evidence files directly in SQL
(read-only DuckDB connections) — never invented or guessed by an LLM:
  - IP addresses (`srcip`, `dstip`) tagged External vs Internal (RFC 1918 / loopback / etc.)
  - Domains (`domain` — DNS, HTTP Host, TLS SNI) tagged External vs Internal
  - URLs (`url`)
  - File hashes (`file_hash` + Sysmon `win_events.data['Hashes']`: MD5 / SHA1 / SHA256)
  - Implicated accounts (`username`) and hosts (`hostname`)

Default scope is `confirmed`: only rows backing Accepted/Modified findings plus
events manually marked as Attack events via Follow / Copilot. Scope `flagged`
previews all rule-flagged rows + confirmed lead events before triage finishes.
Matches extracted technical IOCs against local offline threat-intel feeds
(`intel.staging_path()`, purely local — air-gap safe) and exports CSV, plain/defanged
TXT, or OASIS STIX 2.1 bundles.
"""
from __future__ import annotations

import csv
import io
import ipaddress
import json
import re
from datetime import datetime, timezone

from ..ai import enrichment
from ..detection import intel
from ..findings import review
from ..ingest import universal
from ..report import stix_export
from ..store import db, storage
from . import case_views, projects

CONFIRMED_STATUSES = (review.ACCEPTED, review.MODIFIED)
VALID_SCOPES = ("confirmed", "flagged")
VALID_KINDS = ("ip", "domain", "url", "hash", "account", "host")

_HEX_HASH_RE = re.compile(r"^[0-9a-f]{32}$|^[0-9a-f]{40}$|^[0-9a-f]{64}$")
_SYSMON_HASH_RE = re.compile(r"\b(MD5|SHA1|SHA256)=([0-9a-fA-F]{32,64})\b")
_INTERNAL_TLDS = (
    ".local", ".internal", ".lan", ".corp", ".home", ".arpa",
    ".localhost", ".localdomain", ".intranet", ".test", ".example", ".invalid",
)
_HASH_ALGO_BY_LEN = {32: "MD5", 40: "SHA1", 64: "SHA256"}
_STIX_HASH_KEY = {"MD5": "MD5", "SHA1": "SHA-1", "SHA256": "SHA-256"}
_TYPE_ORDER = {"ip": 0, "hash": 1, "domain": 2, "url": 3, "account": 4, "host": 5}


def defang(kind: str, value: str) -> str:
    """Return a safe, non-clickable defanged representation for sharing in tickets/email."""
    if not value:
        return ""
    if kind == "ip":
        if ":" in value:
            return value.replace(":", "[:]")
        return value.replace(".", "[.]")
    if kind == "domain":
        return value.replace(".", "[.]")
    if kind == "url":
        out = re.sub(r"^https://", "hxxps://", value, flags=re.IGNORECASE)
        out = re.sub(r"^http://", "hxxp://", out, flags=re.IGNORECASE)
        # Defang host portion up to the first path slash after scheme
        if "://" in out:
            scheme, rest = out.split("://", 1)
            host, sep, path = rest.partition("/")
            return f"{scheme}://{host.replace('.', '[.]')}{sep}{path}"
        return out.replace(".", "[.]")
    return value


_INTERNAL_V4 = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
)


def _classify_ip(raw: str | None) -> tuple[str, str] | None:
    if not raw:
        return None
    s = str(raw).strip()
    if not s or s in ("-", "0.0.0.0", "::"):
        return None
    try:
        ip = ipaddress.ip_address(s)
    except ValueError:
        return None
    # Match graph_queries.py: RFC 1918 / CGNAT / loopback / link-local / multicast / unspecified
    # are internal; do not use ip.is_private on IPv4 because it marks RFC 5737 doc ranges private.
    if isinstance(ip, ipaddress.IPv4Address):
        is_internal = (
            any(ip in net for net in _INTERNAL_V4)
            or ip.is_multicast
            or ip.is_unspecified
        )
    else:
        is_internal = (
            ip.is_private or ip.is_loopback or ip.is_multicast
            or ip.is_unspecified or ip.is_link_local or ip.is_reserved
        )
    return str(ip), ("internal" if is_internal else "external")


def _is_enrichable(kind: str, value: str) -> bool:
    if kind not in ("ip", "domain", "hash"):
        return False
    try:
        enrichment.classify_indicator(value)
        return True
    except enrichment.Refused:
        return False


def _classify_domain(raw: str | None) -> tuple[str, str] | None:
    if not raw:
        return None
    s = str(raw).strip().lower().rstrip(".")
    if not s or s == "-" or " " in s or "://" in s or "/" in s or "@" in s:
        return None
    if ":" in s:
        host, _, port = s.rpartition(":")
        if port.isdigit():
            s = host
        else:
            return None
    if not s or len(s) > 253:
        return None
    try:
        ipaddress.ip_address(s)
        return None  # IP address, not a domain
    except ValueError:
        pass
    is_internal = "." not in s or any(s.endswith(tld) for tld in _INTERNAL_TLDS)
    return s, ("internal" if is_internal else "external")


def _parse_hashes(file_hash: str | None, sysmon_hashes: str | None) -> list[tuple[str, str]]:
    """Return list of (lowercase_hex, algo) from raw_events.file_hash and Sysmon Hashes."""
    found: list[tuple[str, str]] = []
    if file_hash:
        h = str(file_hash).strip().lower()
        if _HEX_HASH_RE.match(h):
            found.append((h, _HASH_ALGO_BY_LEN[len(h)]))
    if sysmon_hashes:
        for algo, hexval in _SYSMON_HASH_RE.findall(str(sysmon_hashes)):
            h = hexval.lower()
            expected = _HASH_ALGO_BY_LEN.get(len(h))
            if expected and expected == algo.upper():
                found.append((h, expected))
    return found


def _load_offline_intel(wanted: set[tuple[str, str]]) -> dict[tuple[str, str], dict]:
    """Match extracted (type, lowercase_value) pairs against the local offline staging CSV."""
    if not wanted:
        return {}
    staging = intel.staging_path()
    if not staging.is_file():
        return {}
    matches: dict[tuple[str, str], dict] = {}
    try:
        with open(staging, encoding="utf-8", newline="") as fh:
            for row in csv.reader(fh):
                if len(row) < 3:
                    continue
                val, typ, src = row[0].strip().lower(), row[1].strip().lower(), row[2].strip()
                note = row[3].strip() if len(row) > 3 else ""
                key = (typ, val)
                if key in wanted and key not in matches:
                    matches[key] = {"source": src, "note": note}
    except OSError:
        return {}
    return matches


def _ts_str(val) -> str | None:
    if val is None:
        return None
    return db._fmt_ts(val) or str(val)


def _csv_safe(val: str) -> str:
    """Prevent spreadsheet formula injection when CSV is opened in Excel."""
    if val and val[0] in ("=", "+", "-", "@", "\t", "\r"):
        return f"'{val}"
    return val


def extract(company_id: str, project_id: str, *, scope: str = "confirmed") -> dict:
    """Collect deduplicated IOCs across every ready evidence file of a task."""
    if scope not in VALID_SCOPES:
        raise ValueError(f"scope must be one of {', '.join(VALID_SCOPES)}")
    project = storage.load_project(company_id, project_id)
    if project is None:
        raise LookupError(project_id)
    manifests = sorted(
        projects.cases_of(company_id, project_id),
        key=lambda m: (m.get("uploaded_at") or "", m["case_id"]),
    )
    inferred_files = universal.inferred_in_task(manifests)

    bucket: dict[tuple[str, str], dict] = {}
    undecided_total = 0
    confirmed_findings_total = 0
    confirmed_leads_total = 0

    def add_ioc(
        kind: str,
        value: str,
        subtype: str,
        *,
        case_id: str,
        case_file: str,
        ts: str | None,
        rids: set[str],
        fds: set[str],
        from_lead: bool,
        role: str | None = None,
        port: int | None = None,
    ) -> None:
        key = (kind, value.lower() if kind in ("ip", "domain", "hash") else value)
        entry = bucket.get(key)
        if entry is None:
            entry = {
                "type": kind,
                "value": value,
                "defanged": defang(kind, value),
                "subtype": subtype,
                "roles": set(),
                "ports": set(),
                "events": 0,
                "files": {},
                "first_seen": ts,
                "last_seen": ts,
                "rules": set(),
                "fds": set(),
                "from_lead": False,
            }
            bucket[key] = entry
        entry["events"] += 1
        entry["files"][case_id] = case_file
        if ts:
            if not entry["first_seen"] or ts < entry["first_seen"]:
                entry["first_seen"] = ts
            if not entry["last_seen"] or ts > entry["last_seen"]:
                entry["last_seen"] = ts
        entry["rules"].update(rids)
        entry["fds"].update(fds)
        if from_lead:
            entry["from_lead"] = True
        if role:
            entry["roles"].add(role)
        if port is not None and isinstance(port, int) and 0 < port <= 65535:
            entry["ports"].add(port)

    for m in manifests:
        if not case_views.holds_findings(m):
            continue
        cid = m["case_id"]
        cfile = m.get("original_filename") or cid
        if not db.db_path(cid).exists():
            continue

        fview = case_views.findings_view(cid, m)
        undecided_total += sum(1 for f in fview if f["review"]["status"] == review.UNREVIEWED)
        confirmed_findings = [f for f in fview if f["review"]["status"] in CONFIRMED_STATUSES]
        confirmed_findings_total += len(confirmed_findings)

        active_findings = confirmed_findings if scope == "confirmed" else fview
        key_meta = {
            f["key"]: (f.get("rid") or "", f.get("fd") or "")
            for f in active_findings
        }
        lead_rows = set(review.attack_events(cid))
        confirmed_leads_total += len(lead_rows)

        if not key_meta and not lead_rows:
            continue

        con = db.connect(cid, read_only=True)
        try:
            cols = {
                c for (c,) in con.execute(
                    "SELECT column_name FROM duckdb_columns() WHERE table_name = 'raw_events'"
                ).fetchall()
            }
            tables = {
                t for (t,) in con.execute(
                    "SELECT table_name FROM duckdb_tables()"
                ).fetchall()
            }

            row_meta: dict[int, tuple[set[str], set[str], bool]] = {}
            if key_meta:
                has_entity = "entity_src" in {
                    c for (c,) in con.execute(
                        "SELECT column_name FROM duckdb_columns() WHERE table_name = 'findings'"
                    ).fetchall()
                }
                src_expr = "coalesce(f.entity_src, r.srcip, '')" if has_entity else "coalesce(r.srcip, '')"
                usr_expr = "coalesce(f.entity_user, r.username, '')" if has_entity else "coalesce(r.username, '')"
                rows = con.execute(
                    f"SELECT f.row_id, f.rid || '|' || {src_expr} || '|' || {usr_expr} AS fkey "
                    f"FROM findings f JOIN raw_events r ON r.row_id = f.row_id"
                ).fetchall()
                for row_id, fkey in rows:
                    meta = key_meta.get(fkey)
                    if meta is None:
                        continue
                    rid, fd = meta
                    rids, fds, is_lead = row_meta.setdefault(int(row_id), (set(), set(), False))
                    if rid:
                        rids.add(rid)
                    if fd:
                        fds.add(fd)

            for rid_row in lead_rows:
                rids, fds, _ = row_meta.setdefault(int(rid_row), (set(), set(), True))
                row_meta[int(rid_row)] = (rids, fds, True)

            if not row_meta:
                continue

            row_ids = sorted(row_meta.keys())
            sel_domain = "r.domain" if "domain" in cols else "NULL::VARCHAR"
            sel_url = "r.url" if "url" in cols else "NULL::VARCHAR"
            sel_hash = "r.file_hash" if "file_hash" in cols else "NULL::VARCHAR"
            sel_port = "r.dstport" if "dstport" in cols else "NULL::INTEGER"
            sel_host = "r.hostname" if "hostname" in cols else "NULL::VARCHAR"

            win_hashes: dict[int, str] = {}
            if "win_events" in tables:
                for wid, hval in con.execute(
                    "SELECT row_id, data['Hashes'] FROM win_events "
                    "WHERE row_id IN (SELECT unnest(from_json(?, '[\"BIGINT\"]'))) "
                    "AND data['Hashes'] IS NOT NULL",
                    [json.dumps(row_ids)],
                ).fetchall():
                    if hval:
                        win_hashes[int(wid)] = str(hval)

            ev_rows = con.execute(
                f"SELECT r.row_id, r.ts, r.srcip, r.dstip, {sel_port}, r.username, {sel_host}, "
                f"{sel_domain}, {sel_url}, {sel_hash} "
                "FROM raw_events r "
                "WHERE r.row_id IN (SELECT unnest(from_json(?, '[\"BIGINT\"]')))",
                [json.dumps(row_ids)],
            ).fetchall()
        finally:
            con.close()

        for row_id, ts_raw, srcip, dstip, dstport, username, hostname, domain, url, file_hash in ev_rows:
            rids, fds, from_lead = row_meta[int(row_id)]
            ts = _ts_str(ts_raw)
            common = dict(case_id=cid, case_file=cfile, ts=ts, rids=rids, fds=fds, from_lead=from_lead)

            src_info = _classify_ip(srcip)
            if src_info:
                add_ioc("ip", src_info[0], src_info[1], role="source", **common)

            dst_info = _classify_ip(dstip)
            if dst_info:
                add_ioc("ip", dst_info[0], dst_info[1], role="destination", port=dstport, **common)

            dom_info = _classify_domain(domain)
            if dom_info:
                add_ioc("domain", dom_info[0], dom_info[1], **common)

            if url and str(url).strip():
                u = str(url).strip()
                if u != "-":
                    add_ioc("url", u, "", **common)

            for hval, algo in _parse_hashes(file_hash, win_hashes.get(int(row_id))):
                add_ioc("hash", hval, algo, **common)

            if username and str(username).strip() and str(username).strip() != "-":
                add_ioc("account", str(username).strip(), "", **common)

            if hostname and str(hostname).strip() and str(hostname).strip() != "-":
                hname = str(hostname).strip()
                if _classify_ip(hname) is None:
                    add_ioc("host", hname, "", **common)

    # Offline threat-intel enrichment (purely local, air-gap safe)
    wanted_intel = {
        (e["type"], e["value"].lower())
        for e in bucket.values()
        if e["type"] in ("ip", "domain", "url", "hash")
    }
    intel_hits = _load_offline_intel(wanted_intel)

    items = []
    counts = {k: 0 for k in VALID_KINDS}
    intel_match_count = 0
    for e in bucket.values():
        t = e["type"]
        counts[t] = counts.get(t, 0) + 1
        hit = intel_hits.get((t, e["value"].lower()))
        if hit:
            intel_match_count += 1
        enrichable = _is_enrichable(t, e["value"])
        items.append({
            "type": t,
            "value": e["value"],
            "defanged": e["defanged"],
            "subtype": e["subtype"],
            "roles": sorted(e["roles"]),
            "ports": sorted(e["ports"])[:10],
            "events": e["events"],
            "files": [{"case_id": k, "case_file": v} for k, v in sorted(e["files"].items(), key=lambda kv: kv[1].lower())],
            "file_count": len(e["files"]),
            "first_seen": e["first_seen"],
            "last_seen": e["last_seen"],
            "rules": sorted(e["rules"]),
            "fds": sorted(e["fds"]),
            "from_lead": e["from_lead"],
            "intel": hit,
            "enrichable": enrichable,
        })

    items.sort(key=lambda x: (
        0 if x["intel"] else 1,
        0 if x["subtype"] == "external" else 1,
        _TYPE_ORDER.get(x["type"], 9),
        -x["events"],
        x["value"].lower(),
    ))

    return {
        "company_id": company_id,
        "project_id": project_id,
        "project_name": project.get("name") or project_id,
        "scope": scope,
        "total": len(items),
        "counts": counts,
        "intel_matches": intel_match_count,
        "undecided": undecided_total,
        "confirmed_findings": confirmed_findings_total,
        "confirmed_leads": confirmed_leads_total,
        "inferred_files": inferred_files,
        "iocs": items,
    }


def _filter_items(items: list[dict], kind: str | None) -> list[dict]:
    if not kind:
        return items
    if kind not in VALID_KINDS:
        raise ValueError(f"kind must be one of {', '.join(VALID_KINDS)}")
    return [x for x in items if x["type"] == kind]


def export_csv(data: dict, *, kind: str | None = None, defang_values: bool = False) -> str:
    items = _filter_items(data["iocs"], kind)
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "type", "subtype", "indicator", "events", "files",
        "first_seen", "last_seen", "rules", "fd_ids", "intel_feed", "intel_note",
    ])
    for x in items:
        val = x["defanged"] if defang_values else x["value"]
        writer.writerow([
            x["type"],
            x["subtype"],
            _csv_safe(val),
            x["events"],
            "; ".join(f["case_file"] for f in x["files"]),
            x["first_seen"] or "",
            x["last_seen"] or "",
            "; ".join(x["rules"]),
            "; ".join(x["fds"]),
            _csv_safe(x["intel"]["source"]) if x["intel"] else "",
            _csv_safe(x["intel"]["note"]) if x["intel"] else "",
        ])
    return buf.getvalue()


def export_txt(data: dict, *, kind: str | None = None, defang_values: bool = False) -> str:
    items = _filter_items(data["iocs"], kind)
    lines = [(x["defanged"] if defang_values else x["value"]) for x in items]
    return "\n".join(lines) + ("\n" if lines else "")


def _stix_escape(val: str) -> str:
    return val.replace("\\", "\\\\").replace("'", "\\'")


def export_stix(data: dict, *, kind: str | None = None) -> dict:
    """Build an OASIS STIX 2.1 Bundle for the task's extracted IOCs."""
    items = _filter_items(data["iocs"], kind)
    now_utc = stix_export._utc(datetime.now(timezone.utc))
    co = data["company_id"]
    pj = data["project_id"]
    co_rec = storage.load_company(co) or {}
    customer_name = co_rec.get("name") or co

    tool = {
        "type": "identity",
        "spec_version": "2.1",
        "id": stix_export._sdo_id("identity", "tool"),
        "created": now_utc,
        "modified": now_utc,
        "name": "forensic-analyzer",
        "identity_class": "system",
    }
    customer = {
        "type": "identity",
        "spec_version": "2.1",
        "id": stix_export._sdo_id("identity", "customer", co),
        "created": now_utc,
        "modified": now_utc,
        "created_by_ref": tool["id"],
        "name": customer_name,
        "identity_class": "organization",
    }
    objects: dict[str, dict] = {tool["id"]: tool, customer["id"]: customer}
    report_refs: list[str] = []

    for x in items:
        t = x["type"]
        val = x["value"]
        sco = None
        pattern = None
        if t == "ip":
            sco = stix_export._ip_sco(val)
            pattern = f"[{sco['type']}:value = '{_stix_escape(val)}']"
        elif t == "domain":
            sco = {
                "type": "domain-name",
                "spec_version": "2.1",
                "id": stix_export._sco_id("domain-name", {"value": val}),
                "value": val,
            }
            pattern = f"[domain-name:value = '{_stix_escape(val)}']"
        elif t == "url":
            sco = {
                "type": "url",
                "spec_version": "2.1",
                "id": stix_export._sco_id("url", {"value": val}),
                "value": val,
            }
            pattern = f"[url:value = '{_stix_escape(val)}']"
        elif t == "hash":
            stix_algo = _STIX_HASH_KEY.get(x["subtype"], "SHA-256")
            hashes = {stix_algo: val}
            sco = {
                "type": "file",
                "spec_version": "2.1",
                "id": stix_export._sco_id("file", {"hashes": hashes}),
                "hashes": hashes,
            }
            pattern = f"[file:hashes.'{stix_algo}' = '{_stix_escape(val)}']"
        elif t == "account":
            sco = stix_export._account_sco(val)
        elif t == "host":
            sco = {
                "type": "infrastructure",
                "spec_version": "2.1",
                "id": stix_export._sdo_id("infrastructure", co, pj, val),
                "created": now_utc,
                "modified": now_utc,
                "created_by_ref": tool["id"],
                "name": val,
                "infrastructure_types": ["unknown"],
            }

        if sco:
            objects[sco["id"]] = sco
            report_refs.append(sco["id"])

        if pattern:
            valid_from = stix_export._utc(x["first_seen"]) or now_utc
            ind = {
                "type": "indicator",
                "spec_version": "2.1",
                "id": stix_export._sdo_id("indicator", co, pj, t, val),
                "created": now_utc,
                "modified": now_utc,
                "created_by_ref": tool["id"],
                "name": f"{t.upper()}: {val}",
                "pattern_type": "stix",
                "pattern": pattern,
                "valid_from": valid_from,
                "indicator_types": ["malicious-activity" if data["scope"] == "confirmed" else "anomalous-activity"],
                "description": (
                    f"Observed in {x['events']} event(s) across {x['file_count']} evidence file(s)"
                    + (f"; rules: {', '.join(x['rules'])}" if x["rules"] else "")
                    + (f"; offline feed: {x['intel']['source']}" if x["intel"] else "")
                ),
            }
            objects[ind["id"]] = ind
            report_refs.append(ind["id"])

    report_obj = {
        "type": "report",
        "spec_version": "2.1",
        "id": stix_export._sdo_id("report", co, pj, "iocs", data["scope"]),
        "created": now_utc,
        "modified": now_utc,
        "created_by_ref": tool["id"],
        "name": f"IOCs — {data['project_name']} ({data['scope']})",
        "description": (
            f"Indicators of Compromise extracted from task '{data['project_name']}' "
            f"(scope: {data['scope']}, {len(items)} indicator(s))."
        ),
        "report_types": ["indicator"],
        "published": now_utc,
        "object_refs": sorted(set(report_refs)) or [customer["id"]],
    }
    objects[report_obj["id"]] = report_obj

    return {
        "type": "bundle",
        "id": stix_export._sdo_id("bundle", co, pj, "iocs", data["scope"]),
        "objects": list(objects.values()),
    }
