"""SigmaHQ non-Windows rules on canonical `raw_events` + `extras` (docs/specs/universal_detection_v2.md Wave 4).

Converts and executes SigmaHQ's Webserver, Proxy, DNS, Cloud (AWS CloudTrail,
Azure Activity/Audit/Sign-in, GCP Audit, Okta), and Linux (structured auditd /
process_creation) rules from the same pinned SigmaHQ commit (`/opt/sigma/generic_rules.json`).

Design invariants (mirroring sigma.py S-D3..S-D14):
  - Zero runtime network access, zero pySigma import at runtime.
  - Strict `GROUP_WHERE` scoping + `applies()` short-circuiting so non-matching
    cases (Windows EVTX, Palo Alto, Check Point, FortiGate, Supabase, plain sshd)
    execute 0 non-Windows SigmaHQ queries (zero parity drift, 0 ms overhead).
  - High / critical rules in `rules` and `rules-emerging-threats` become findings
    (`SIGMA-<uuid>`, DRL 1.1 author attribution, per-rule error isolation);
    medium / low / informational rules write `sigma_marks` only.
"""
from __future__ import annotations

import functools
import hashlib
import json
import os
from pathlib import Path

RULES_PATH = Path(os.environ.get("SIGMA_GENERIC_RULES", "/opt/sigma/generic_rules.json"))
SUGGEST_LEVELS = ("high", "critical")
SUGGEST_FOLDERS = ("rules", "rules-emerging-threats")

# Twin SigmaHQ rules whose exact behaviour is already decided by in-house rules -> marks only.
TWINS: dict[str, str] = {}
LOCAL_FILTERS: dict[str, dict] = {}


def _lit(s: str | None) -> str:
    return "'" + (s or "").replace("'", "''") + "'"


def _quoted(field: str) -> str:
    return '"' + field.replace('"', '""') + '"'


def _json_key(field: str) -> str:
    """DuckDB JSONPath for flat-or-simple key inside `r.extras` (`$."<key>"`), safe on malformed JSON."""
    safe = field.replace("\\", "\\\\").replace('"', '\\"').replace("'", "''")
    return f"CASE WHEN r.extras IS NOT NULL THEN json_extract_string(try_cast(r.extras AS JSON), '$.\"{safe}\"') END"


def _jx(key: str) -> str:
    """Safe `json_extract_string(try_cast(r.extras AS JSON), '$."<key>"')` for GROUP_WHERE."""
    safe = key.replace("\\", "\\\\").replace('"', '\\"').replace("'", "''")
    return f"json_extract_string(try_cast(r.extras AS JSON), '$.\"{safe}\"')"


# Strict per-group row scope on `raw_events r` so each SigmaHQ group ONLY reads rows
# belonging to that log domain (never firing on built-in Windows/Firewall/Supabase/sshd rows).
GROUP_WHERE: dict[str, str] = {
    "webserver": (
        "(r.product IS NULL AND (r.url IS NOT NULL OR r.http_status IS NOT NULL OR r.http_method IS NOT NULL))"
    ),
    "proxy": (
        "(r.product IS NULL AND ("
        "(r.url IS NOT NULL AND (starts_with(lower(r.url), 'http://') OR starts_with(lower(r.url), 'https://') OR r.domain IS NOT NULL)) "
        "OR (r.domain IS NOT NULL AND (r.user_agent IS NOT NULL OR r.http_status IS NOT NULL OR r.http_method IS NOT NULL))))"
    ),
    "dns": (
        "(r.product IS NULL AND r.domain IS NOT NULL AND r.url IS NULL AND r.http_status IS NULL)"
    ),
    "aws_cloudtrail": (
        f"(r.product IS NULL AND r.extras IS NOT NULL AND ("
        f"{_jx('eventSource')} IS NOT NULL OR "
        f"{_jx('eventName')} IS NOT NULL OR "
        f"{_jx('awsRegion')} IS NOT NULL))"
    ),
    "azure": (
        f"((r.product IS NULL OR r.product = 'entra') AND r.extras IS NOT NULL AND ("
        f"{_jx('operationName.value')} IS NOT NULL OR "
        f"{_jx('operationName')} IS NOT NULL OR "
        f"{_jx('properties.message')} IS NOT NULL OR "
        f"{_jx('resourceId')} IS NOT NULL))"
    ),
    "gcp": (
        f"(r.product IS NULL AND r.extras IS NOT NULL AND ("
        f"{_jx('protoPayload.methodName')} IS NOT NULL OR "
        f"{_jx('data.protoPayload.methodName')} IS NOT NULL OR "
        f"{_jx('gcp.audit.method_name')} IS NOT NULL))"
    ),
    "okta": (
        f"(r.product IS NULL AND r.extras IS NOT NULL AND "
        f"{_jx('eventType')} IS NOT NULL AND ("
        f"{_jx('actor.alternateId')} IS NOT NULL OR "
        f"{_jx('displayMessage')} IS NOT NULL))"
    ),
    # Structured Linux telemetry only (`extras IS NOT NULL`, e.g. auditd / Sysmon-for-Linux / ECS JSON);
    # plain openssh-sshd / linux-pam text files (`extras IS NULL`) keep exact built-in parity,
    # and Windows OTRF/Sysmon/EDR flat JSON (Channel/EventID/single-backslash paths) is excluded.
    "linux": (
        f"(r.extras IS NOT NULL AND r.url IS NULL "
        f"AND {_jx('Channel')} IS NULL "
        f"AND {_jx('EventID')} IS NULL "
        f"AND {_jx('winlog.channel')} IS NULL "
        f"AND {_jx('winlog.event_id')} IS NULL "
        f"AND NOT contains(coalesce({_jx('Image')}, {_jx('process.executable')}, r.program, ''), '\\') "
        f"AND (r.product = 'linux' OR ("
        f"r.product IS NULL AND ("
        f"starts_with(coalesce(r.program, ''), '/') OR "
        f"{_jx('Image')} IS NOT NULL OR "
        f"{_jx('CommandLine')} IS NOT NULL OR "
        f"{_jx('process.command_line')} IS NOT NULL OR "
        f"{_jx('process.executable')} IS NOT NULL OR "
        f"{_jx('exe')} IS NOT NULL OR "
        f"{_jx('proctitle')} IS NOT NULL OR "
        f"{_jx('type')} IN ('SYSCALL', 'EXECVE', 'PROCTITLE')))))"
    ),
}

# SigmaHQ field name -> DuckDB expression over `raw_events r` per logsource group.
# Any field absent from this map falls back to `json_extract_string(try_cast(r.extras AS JSON), '$."<field>"')`.
_URL_PATH = "split_part(regexp_replace(r.url, '^https?://[^/]+', '', 'i'), '?', 1)"
_HTTP_COMMON: dict[str, str] = {
    "cs-uri-stem": _URL_PATH,
    "c-uri-stem": _URL_PATH,
    "cs-uri": "r.url",
    "c-uri": "r.url",
    "cs-uri-query": "CASE WHEN contains(r.url, '?') THEN substr(r.url, strpos(r.url, '?') + 1) ELSE NULL END",
    "c-uri-query": "CASE WHEN contains(r.url, '?') THEN substr(r.url, strpos(r.url, '?') + 1) ELSE NULL END",
    "c-uri-extension": f"nullif(CASE WHEN contains({_URL_PATH}, '/') THEN regexp_extract({_URL_PATH}, '\\.([A-Za-z0-9]{{1,8}})$', 1) END, '')",
    "url": "r.url",
    "cs-method": "r.http_method",
    "c-method": "r.http_method",
    "sc-status": "CAST(r.http_status AS VARCHAR)",
    "status": "CAST(r.http_status AS VARCHAR)",
    "cs-user-agent": "r.user_agent",
    "c-useragent": "r.user_agent",
    "cs(User-Agent)": "r.user_agent",
    "User-Agent": "r.user_agent",
    "c-ip": "r.srcip",
    "cs-ip": "r.srcip",
    "src_ip": "r.srcip",
    "s-ip": "r.dstip",
    "r-ip": "r.dstip",
    "dst_ip": "r.dstip",
    "cs-host": "r.domain",
    "c-dns": "r.domain",
    "dst_host": "r.domain",
    "r-dns": "r.domain",
    "cs-username": "r.username",
    "cs-bytes": "CAST(r.bytes_sent AS VARCHAR)",
    "sc-bytes": "CAST(r.bytes_recv AS VARCHAR)",
    "cs-categories": "r.category",
    "cs-category": "r.category",
}

GROUP_COLUMNS: dict[str, dict[str, str]] = {
    "webserver": _HTTP_COMMON,
    "proxy": _HTTP_COMMON,
    "dns": {
        "query": "r.domain",
        "QueryName": "r.domain",
        "qname": "r.domain",
        "rrname": "r.domain",
        "src_ip": "r.srcip",
        "SourceIp": "r.srcip",
        "dst_ip": "r.dstip",
        "DestinationIp": "r.dstip",
    },
    "aws_cloudtrail": {
        "eventName": f"coalesce({_json_key('eventName')}, r.action, r.app)",
        "eventSource": f"coalesce({_json_key('eventSource')}, r.program)",
        "sourceIPAddress": f"coalesce(r.srcip, {_json_key('sourceIPAddress')})",
        "userAgent": f"coalesce(r.user_agent, {_json_key('userAgent')})",
        "userIdentity.userName": f"coalesce(r.username, {_json_key('userIdentity.userName')})",
    },
    "azure": {
        "operationName": f"coalesce({_json_key('operationName.value')}, {_json_key('operationName')}, r.action, r.app)",
        "properties.message": f"coalesce({_json_key('properties.message')}, r.action)",
        "callerIpAddress": f"coalesce(r.srcip, {_json_key('callerIpAddress')})",
    },
    "gcp": {
        "gcp.audit.method_name": f"coalesce({_json_key('protoPayload.methodName')}, {_json_key('gcp.audit.method_name')}, r.action)",
        "data.protoPayload.methodName": f"coalesce({_json_key('protoPayload.methodName')}, {_json_key('data.protoPayload.methodName')}, r.action)",
    },
    "okta": {
        "eventType": f"coalesce({_json_key('eventType')}, r.action, r.app)",
        "client.ipAddress": f"coalesce(r.srcip, {_json_key('client.ipAddress')})",
        "actor.alternateId": f"coalesce(r.username, {_json_key('actor.alternateId')})",
    },
    "linux": {
        "Image": f"coalesce({_json_key('Image')}, {_json_key('exe')}, {_json_key('process.executable')}, r.program)",
        "CommandLine": f"coalesce({_json_key('CommandLine')}, {_json_key('proctitle')}, {_json_key('process.command_line')})",
        "ParentImage": f"coalesce({_json_key('ParentImage')}, {_json_key('process.parent.executable')})",
        "ParentCommandLine": f"coalesce({_json_key('ParentCommandLine')}, {_json_key('process.parent.command_line')})",
        "User": f"coalesce({_json_key('User')}, r.username)",
        "DestinationIp": "r.dstip",
        "SourceIp": "r.srcip",
        "DestinationPort": "r.dstport",
        "TargetFilename": f"coalesce({_json_key('TargetFilename')}, {_json_key('file.path')})",
        "exe": f"coalesce({_json_key('exe')}, {_json_key('Image')}, r.program)",
        "comm": f"coalesce({_json_key('comm')}, r.program)",
    },
}

REQUIRED_RAW_COLS = ("url", "domain", "http_method", "http_status", "user_agent", "bytes_recv", "extras")


@functools.lru_cache(maxsize=1)
def bundle() -> dict:
    """The converted non-Windows SigmaHQ rule set and its provenance; empty when absent."""
    if not RULES_PATH.is_file():
        return {"provenance": None, "rules": [], "sha256": None}
    raw = RULES_PATH.read_bytes()
    body = json.loads(raw)
    body["sha256"] = hashlib.sha256(raw).hexdigest()
    return body


def runnable(r: dict) -> bool:
    return (
        bool(r.get("conditions"))
        and not r.get("not_readable")
        and not r.get("error")
        and r.get("group") in GROUP_WHERE
    )


def suggests(r: dict) -> bool:
    return (
        runnable(r)
        and r.get("level") in SUGGEST_LEVELS
        and r.get("folder") in SUGGEST_FOLDERS
        and r.get("id") not in TWINS
    )


def _column(group: str, field: str) -> str:
    gmap = GROUP_COLUMNS.get(group) or {}
    if field in gmap:
        return gmap[field]
    return _json_key(field)


def condition(r: dict) -> str:
    cond = " OR ".join(f"({c})" for c in r["conditions"])
    local = LOCAL_FILTERS.get(r["id"])
    return f"({cond}) AND NOT COALESCE({local['filter']}, FALSE)" if local else cond


def local_filter(r: dict) -> dict | None:
    """Our filter on a non-Windows SigmaHQ rule, if any (S-D14), matching sigma.local_filter schema."""
    f = LOCAL_FILTERS.get(r.get("id"))
    return {"what": f["what"], "why": f["why"]} if f else None


def group_table(group: str) -> str:
    return f"_sg_grp_{group}"


def prepare_group(con, group: str, cache: dict | None = None) -> bool:
    """Materialize the filtered rows for `group` once into a TEMP TABLE with pre-parsed JSON `extras`.
    Returns True if the group has at least one matching row."""
    if cache is None:
        cache = {}
    if "__raw_cols" not in cache:
        cache["__raw_cols"] = {r[0] for r in con.execute("DESCRIBE raw_events").fetchall()}
    if any(c not in cache["__raw_cols"] for c in REQUIRED_RAW_COLS):
        return False
    gk = f"__sg_grp_{group}"
    if gk in cache:
        return cache[gk]
    w = GROUP_WHERE.get(group)
    if not w:
        cache[gk] = False
        return False
    tbl = group_table(group)
    src_from = (
        "raw_events r"
        if "product" in cache["__raw_cols"]
        else "(SELECT *, CAST(NULL AS VARCHAR) AS product FROM raw_events) r"
    )
    try:
        has_rows = bool(con.execute(
            f"SELECT EXISTS (SELECT 1 FROM {src_from} WHERE {w})"
        ).fetchone()[0])
        if not has_rows:
            cache[gk] = False
            return False
        con.execute(
            f"CREATE OR REPLACE TEMP TABLE {tbl} AS "
            f"SELECT row_id, srcip, dstip, dstport, username, program, hostname, action, verdict, app, "
            f"bytes_sent, bytes_recv, category, domain, url, http_method, http_status, user_agent, "
            f"try_cast(extras AS JSON) AS extras "
            f"FROM {src_from} WHERE {w}"
        )
        cache[gk] = True
    except Exception:
        cache[gk] = False
    return cache[gk]


def logs_cte(r: dict, *, prepared: bool = False) -> str:
    group = r["group"]
    fields = r.get("fields") or []
    cols = "".join(f", {_column(group, f)} AS {_quoted(f)}" for f in fields)
    src_expr = "coalesce(r.srcip, r.hostname, '')"
    usr_expr = "coalesce(r.username, '')"
    if prepared:
        tbl = group_table(group)
        return (
            f'logs AS (SELECT r.row_id, {src_expr} AS "__fa_src", {usr_expr} AS "__fa_user"{cols} '
            f"FROM {tbl} r)"
        )
    where = GROUP_WHERE[group]
    return (
        f'logs AS (SELECT r.row_id, {src_expr} AS "__fa_src", {usr_expr} AS "__fa_user"{cols} '
        f"FROM raw_events r WHERE {where})"
    )


def author(r: dict) -> str:
    return r.get("author") or "unknown author"


def finding_sql(r: dict, *, prepared: bool = False) -> str:
    techs = "[" + ", ".join(_lit(t) for t in r["techniques"]) + "]" if r["techniques"] else "[]::VARCHAR[]"
    head = _lit(f"{r['title']} (SigmaHQ {r['group']}, by {author(r)})")
    return f"""
        INSERT INTO findings
        WITH {logs_cte(r, prepared=prepared)}
        SELECT row_id, {_lit(r['rid'])}, NULL,
               {head} || CASE WHEN "__fa_src" <> '' THEN ' on ' || "__fa_src" ELSE '' END
                      || CASE WHEN "__fa_user" <> '' THEN ' as ' || "__fa_user" ELSE '' END,
               {techs}, "__fa_src", "__fa_user"
        FROM logs
        WHERE {condition(r)}
    """


def group_present(con, group: str, cache: dict) -> bool:
    """True only when `raw_events` has extended columns AND at least one row matching `group`."""
    return prepare_group(con, group, cache)


def apply_marks(con, *, clear: bool = True, on_rule=None) -> dict:
    """Append marks for non-Windows runnable SigmaHQ rules that are not suggestions."""
    b = bundle()
    if not b["rules"]:
        return {"status": "not run", "reason": f"no converted generic SigmaHQ rules at {RULES_PATH}"}
    from . import sigma as _win_sigma
    win_rids = {r["rid"] for r in _win_sigma.bundle()["rules"]}
    con.execute("CREATE TABLE IF NOT EXISTS sigma_marks (row_id BIGINT, rid VARCHAR, level VARCHAR)")
    rules = [r for r in b["rules"] if r["rid"] not in win_rids]
    marks = [r for r in rules if runnable(r) and not suggests(r)]
    if clear and marks:
        con.execute("DELETE FROM sigma_marks WHERE rid IN (SELECT unnest(?))", [[r["rid"] for r in marks]])
    cache: dict = {}
    counts = {"ran": 0, "not_applicable": 0, "not_readable": 0, "not_convertible": 0}
    errors, marked = [], {}
    for r in rules:
        if r.get("error"):
            counts["not_convertible"] += 1
        elif r.get("not_readable") or r.get("group") not in GROUP_WHERE:
            counts["not_readable"] += 1
        elif prepare_group(con, r["group"], cache):
            counts["ran"] += 1
        else:
            counts["not_applicable"] += 1
    for i, r in enumerate(marks, 1):
        if prepare_group(con, r["group"], cache):
            try:
                n = con.execute(
                    f"INSERT INTO sigma_marks WITH {logs_cte(r, prepared=True)} "
                    f"SELECT row_id, {_lit(r['rid'])}, {_lit(r['level'])} FROM logs WHERE {condition(r)}"
                ).fetchone()[0]
                if n:
                    marked[r["rid"]] = n
            except Exception as e:
                errors.append({"rid": r["rid"], "error": f"{type(e).__name__}: {str(e)[:200]}"})
        if on_rule:
            on_rule(i, len(marks))
    return {
        "status": "ran",
        "provenance": b["provenance"],
        "sha256": b["sha256"],
        "rules": len(rules),
        "suggesting_rules": sum(1 for r in rules if suggests(r)),
        **counts,
        "marks": marked,
        "errors": errors,
    }


@functools.lru_cache(maxsize=1)
def by_rid() -> dict[str, dict]:
    return {r["rid"]: r for r in bundle()["rules"]}
