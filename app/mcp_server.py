"""Read-only Model Context Protocol server over the case store.

    docker exec -i forensic-analyzer-forensic-analyzer-1 \
        python -m app.mcp_server --actor you@example.com

Any MCP client (Claude Code, Claude Desktop, a local agent) can then ask
questions of a case - findings, the raw rows behind them, profiles, risk,
custody - instead of being handed a pre-cut prompt. The design follows the
rule the narrative already lives by: **the model is an assistant, not the
judge of the evidence.** Every finding comes from the rule engine, every
answer can be traced to a `finding_key` or `row_id`, and the AI narrative is
served labelled as what it is.

Deliberately:
- **stdio only.** No port is opened; whoever can `docker exec` into the
  container can already read /data, so no second auth system is needed. The
  `--actor` must be an account in users.json and is written to every access
  record.
- **Read-only, fixed queries.** No tool writes (review, lifecycle and upload
  stay in the UI, where the session decides the actor) and there is no free
  SQL - a query tool would be a read-anything tool.
- **Every call is logged** to `DATA_DIR/mcp/access.jsonl`, hash-chained
  (hashchain.py): reading evidence is an access the chain of custody should
  show (ISO/IEC 27037).
- **stdlib only.** MCP over stdio is newline-delimited JSON-RPC 2.0; the
  official SDK would pull its own starlette/pydantic and risk the versions
  this app pins. Spec: modelcontextprotocol.io, revision 2025-11-25.

Note for whoever wires a client: a *cloud* model reading through this
server sends case data off the machine, which the local narrative model
does not (CLAUDE.md, Environment).
"""

import argparse
import json
import re
import sys
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import config
from .services.access import auth, authz
from .services.case import case_flow, case_views, investigation
from .services.detection import profiles, rule_meta
from .services.findings import review
from .services.report import veris
from .services.store import custody, db, hashchain, storage
from .services.findings import finding_queries
from .services.case import event_queries
from .services.detection.rules import RULE_ID_PATTERN, RULE_LABELS
from .services.detection.severity import LEVELS, WEIGHT

SERVER_NAME = "forensic-analyzer"
SERVER_VERSION = "1.0.0"
PROTOCOLS = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"]

INSTRUCTIONS = """\
Forensic Analyzer case store, read-only.

You are an assistant to the analyst, not the judge of the evidence:
- Findings, their Sigma levels, ATT&CK ids, escalations and Admiralty
  grades are computed by the rule engine. Quote them; do not re-grade or
  re-tag them. A finding is a suggestion: the analyst confirms (Accepted /
  Modified) or rejects it. list_confirmed returns what the analyst
  confirmed - the attack events; build attack timelines and paths from those.
- Every event carries its type (`event`: what it is, from the log source's
  own documentation) and `context` (facts about it, never verdicts).
- Follow a lead with search_events (by address, account, host, event type or
  time window) and read cited rows with get_events.
- Cite every statement: case_id plus a finding_key (rid|srcip|username) or
  row_ids. A claim you cannot cite is a hypothesis - say so and name the
  evidence that would confirm it.
- All times are GMT+7 (+07:00); every event was normalised to it at ingest.
- Check get_case's custody status before relying on a case: a broken chain
  or a digest mismatch means the evidence cannot be vouched for.
"""

GMT7 = timezone(timedelta(hours=7))
_CASE_ID = re.compile(r"^case-\d{8}-\d{6}-[0-9a-f]{8}$")
_RULE_ID = re.compile(rf"^{RULE_ID_PATTERN}$")
MAX_ROWS = 200

_write_lock = threading.Lock()
_current_user = threading.local()


def _actor_user() -> dict | None:
    return getattr(_current_user, "user", None)


def _require_read(company_id: str | None = None) -> None:
    """Enforce the ADR-003 customer-scoped read seam inside MCP tool calls.
    Fails closed when inside an active Server session and the actor account was removed."""
    user = _actor_user()
    if user is None:
        if getattr(_current_user, "in_session", False):
            raise ToolError("This account no longer exists and may not read case data")
        return
    if user.get("disabled"):
        raise ToolError("This account is disabled and may not read case data")
    try:
        authz.require(user, authz.READ, company_id)
    except authz.Forbidden as exc:
        raise ToolError(str(exc)) from None


class ToolError(Exception):
    """A refusal the client should see as a tool result (isError), not as a
    protocol failure."""


# ------------------------------------------------------------------ access log

def access_log_path() -> Path:
    return Path(config.DATA_DIR) / "mcp" / "access.jsonl"


def _log_access(actor: str, tool: str, args: dict, outcome: str) -> None:
    """One hash-chained line per call. Several MCP sessions are separate
    processes, so hashchain's in-process lock is not enough: an flock around
    the append keeps two of them from linking to the same previous entry."""
    path = access_log_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    entry = {"actor": actor, "tool": tool, "outcome": outcome,
             "arguments": {k: v for k, v in args.items() if k in
                           ("case_id", "finding_key", "rule_id", "ips", "limit", "offset", "min_level",
                            "ip", "username", "host", "action", "since", "until", "row_ids",
                            "kind", "value", "by")}}
    with _write_lock, open(path.with_suffix(".lock"), "a") as lock:
        try:
            import fcntl
            fcntl.flock(lock, fcntl.LOCK_EX)
        except ImportError:  # Windows host run: single process is all there is
            pass
        hashchain.append(path, entry)


# ----------------------------------------------------------------------- tools

def _case(case_id) -> dict:
    """Validated before it is ever joined into a path: a case id that is not
    the storage format could otherwise walk out of DATA_DIR."""
    if not isinstance(case_id, str) or not _CASE_ID.match(case_id):
        raise ToolError("case_id must look like case-YYYYMMDD-HHMMSS-xxxxxxxx (see list_cases)")
    manifest = storage.load_manifest(case_id)
    if manifest is None:
        raise ToolError(f"No case {case_id}")
    _require_read(manifest.get("company_id"))
    return manifest


def _ready(manifest: dict) -> None:
    if manifest.get("status") != "ready":
        raise ToolError(f"Case {manifest['case_id']} is {manifest.get('status')}, not ready - "
                        "its findings are missing or incomplete.")


def _evidence_sha(manifest: dict) -> str | None:
    return (manifest.get("evidence") or {}).get("sha256")


def _custody_status(case_id: str, manifest: dict) -> dict:
    intact, problem = custody.verify_chain(case_id)
    entries = custody.entries(case_id)
    checks = [e for e in entries if e.get("action") in ("verified", "unverified", "integrity_failed")]
    ev = manifest.get("evidence") or {}
    return {
        "evidence_sha256": ev.get("sha256"),
        "digest_retroactive": bool(ev.get("retroactive")),
        "chain_intact": intact,
        "chain_problem": problem,
        "entries": len(entries),
        "last_check": ({k: checks[-1].get(k) for k in ("action", "ts", "actor", "sha256")}
                       if checks else None),
    }


def tool_list_cases(args: dict) -> dict:
    _require_read(None)
    user = _actor_user()
    customer = (args.get("customer") or "").strip().lower()
    out = []
    for m in storage.list_manifests():
        if user is not None and not authz.can(user, authz.READ, m.get("company_id")):
            continue
        if customer and customer not in (m.get("company_name") or "").lower():
            continue
        out.append({
            "case_id": m.get("case_id"),
            "file": m.get("original_filename"),
            "customer": m.get("company_name"),
            "status": m.get("status"),
            "uploaded_at": m.get("uploaded_at"),
            "rows": m.get("total_rows"),
            "flagged_rows": m.get("flagged_count"),
            "max_level": (m.get("severity") or {}).get("max_level"),
            "evidence_sha256": _evidence_sha(m),
        })
    return {"cases": out, "count": len(out)}


def tool_get_case(args: dict) -> dict:
    m = _case(args.get("case_id"))
    mapping = m.get("mapping") or {}
    return {
        "case_id": m["case_id"],
        "file": m.get("original_filename"),
        "customer": m.get("company_name"),
        "status": m.get("status"),
        "error": m.get("error"),
        "uploaded_at": m.get("uploaded_at"),
        "rows": m.get("total_rows"),
        "flagged_rows": m.get("flagged_count"),
        "severity": m.get("severity"),
        "rules_matched": m.get("rules_matched"),
        "escalations": m.get("escalations"),
        "mapping": {k: mapping.get(k) for k in ("method", "profile", "name", "fields", "docs", "logsource")
                    if k in mapping} or None,
        "members": [{k: x.get(k) for k in ("name", "rows", "row_id_first", "row_id_last", "mapping")}
                    for x in (m.get("members") or [])] or None,
        "custody": _custody_status(m["case_id"], m),
        # Story 3: the question the investigation answers, where each file came
        # from, the time settings applied, a duplicate upload, the warnings.
        "investigation": investigation.get(m),
        "provenance": m.get("provenance") or None,
        "time_applied": m.get("time_applied"),
        "duplicate_of": m.get("duplicate_of"),
        "ingest_warnings": case_views.ingest_warnings(m),
    }


def _finding_summary(f: dict) -> dict:
    return {
        "finding_key": f["key"],
        "rule": f["rid"],
        "rule_label": RULE_LABELS.get(f["rid"]),
        "level": f.get("level"),
        "base_level": f.get("base_level"),
        "escalation": [{k: e.get(k) for k in ("pattern", "level", "reason", "evidence")}
                       for e in f.get("escalation") or []] or None,
        "srcip": f.get("srcip"),
        "username": f.get("username"),
        "description": f.get("descr"),
        "mitre": f.get("mitre"),
        "rows": f.get("cnt"),
        "ts_first": f.get("ts_first"),
        "ts_last": f.get("ts_last"),
        "admiralty": (f.get("admiralty") or {}).get("code"),
        "confidence": f.get("confidence"),
        # The analyst's decision on the suggestion: Unreviewed, Accepted or
        # Modified (confirmed), Rejected. The status workflow (Open ...
        # Resolved) is not served since Respond left the flow (story 1).
        "review": (f.get("review") or {}).get("status"),
    }


def tool_list_findings(args: dict) -> dict:
    # Imported here so the MCP server loads it only when this tool is called;
    # it is the exact view the UI and the exports share (services/case/case_views.py).
    from .services.case.case_views import findings_view as _findings_view
    m = _case(args.get("case_id"))
    _ready(m)
    min_level = args.get("min_level") or "informational"
    limit, offset = _page(args, 50)
    findings = [f for f in _findings_view(m["case_id"], m, assign_ids=False)
                if (f.get("lvl") or 0) >= WEIGHT[min_level]]
    findings.sort(key=lambda f: (-(f.get("lvl") or 0), -(f.get("cnt") or 0), f["key"]))
    return {"case_id": m["case_id"], "evidence_sha256": _evidence_sha(m),
            "total": len(findings), "offset": offset,
            "findings": [_finding_summary(f) for f in findings[offset:offset + limit]]}


def tool_get_finding_events(args: dict) -> dict:
    m = _case(args.get("case_id"))
    _ready(m)
    key = args.get("finding_key")
    if not isinstance(key, str) or not _RULE_ID.match(key.split("|", 1)[0]):
        raise ToolError("finding_key is rid|srcip|username, as list_findings returns it")
    limit, offset = _page(args, 50)
    res = finding_queries.finding_rows(m["case_id"], key, limit, offset)
    if not res["total"]:
        raise ToolError(f"No rows for finding {key} in {m['case_id']}")
    return {"case_id": m["case_id"], "finding_key": key, "evidence_sha256": _evidence_sha(m),
            "total": res["total"], "offset": offset, "rows": res["rows"]}


def tool_get_source_profiles(args: dict) -> dict:
    m = _case(args.get("case_id"))
    _ready(m)
    ips = [str(i) for i in (args.get("ips") or [])][:50]
    return {"case_id": m["case_id"], "profiles": event_queries.source_profiles(m["case_id"], ips, limit=50)}


def _attack_path(case_id: str) -> dict:
    # The view the Attack path step draws (case_views.attack_path): the confirmed
    # groups only, and nothing while a suggestion is not decided (the user, 2026-10-28).
    p = case_views.attack_path(case_id)
    return {"confirmed": p["confirmed"], "undecided": p["undecided"],
            "scope": ("empty: suggestions are still undecided - the path waits for every decision"
                      if p["undecided"] else "the finding groups the analyst confirmed (Accepted / Modified)"),
            "graph": p["graph"], "ranking": p["risk"]}


def _require_confirmed_mapping(m: dict) -> None:
    from .services.ingest import universal
    if universal.has_inferred(m):
        raise ToolError("Column mapping is inferred and not confirmed yet - confirm or reject before reading confirmed outputs.")


def tool_get_risk_ranking(args: dict) -> dict:
    m = _case(args.get("case_id"))
    _ready(m)
    _require_confirmed_mapping(m)
    p = _attack_path(m["case_id"])
    return {"case_id": m["case_id"], "method": "sum over rules of level weight x (1 + ln rows); "
            "an ordering, not a probability (docs/STANDARDS.md)",
            "confirmed": p["confirmed"], "undecided": p["undecided"], "scope": p["scope"],
            "ranking": p["ranking"]}


def tool_get_attack_graph(args: dict) -> dict:
    m = _case(args.get("case_id"))
    _ready(m)
    _require_confirmed_mapping(m)
    p = _attack_path(m["case_id"])
    return {"case_id": m["case_id"], "source": "derived in SQL from findings, not by a model",
            "confirmed": p["confirmed"], "undecided": p["undecided"], "scope": p["scope"],
            "graph": p["graph"]}


def tool_get_escalations(args: dict) -> dict:
    m = _case(args.get("case_id"))
    _ready(m)
    return {"case_id": m["case_id"], "escalations": finding_queries.escalation_paths(m["case_id"])}


def tool_get_veris(args: dict) -> dict:
    from .services.case.case_views import findings_view as _findings_view
    m = _case(args.get("case_id"))
    _ready(m)
    _require_confirmed_mapping(m)
    record = veris.build(m["case_id"], m, _findings_view(m["case_id"], m, assign_ids=False))
    return {"case_id": m["case_id"], "veris": record,
            "note": None if record else "No high or critical finding - no incident record."}


def tool_get_rule(args: dict) -> dict:
    rid = args.get("rule_id")
    if not isinstance(rid, str) or not _RULE_ID.match(rid) or rid not in rule_meta.RULE_META:
        raise ToolError(f"Unknown rule {rid!r}; rule ids look like R2000")
    return rule_meta.describe(rid)


def tool_get_custody(args: dict) -> dict:
    m = _case(args.get("case_id"))
    return {"case_id": m["case_id"], "status": _custody_status(m["case_id"], m),
            "entries": custody.entries(m["case_id"])}


def _when(value, name: str):
    """An ISO 8601 time from the client -> the naive GMT+7 the events are stored
    in. A time with an offset is converted; one without is taken as GMT+7,
    the zone every answer of this server is in."""
    if value is None:
        return None
    try:
        t = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise ToolError(f"{name} must be an ISO 8601 time, e.g. 2026-02-15T05:10:00+07:00") from None
    if t.tzinfo is not None:
        t = t.astimezone(GMT7).replace(tzinfo=None)
    return t


def tool_search_events(args: dict) -> dict:
    m = _case(args.get("case_id"))
    _ready(m)
    if not any(args.get(k) for k in ("ip", "username", "host", "action", "since", "until")):
        raise ToolError("give at least one of ip, username, host, action, since, until "
                        "(get_timeline reads the whole case in order)")
    limit, offset = _page(args, 50)
    res = event_queries.search_events(m["case_id"], ip=args.get("ip"), username=args.get("username"),
                           host=args.get("host"), action=args.get("action"),
                           since=_when(args.get("since"), "since"), until=_when(args.get("until"), "until"),
                           limit=limit, offset=offset)
    return {"case_id": m["case_id"], "evidence_sha256": _evidence_sha(m),
            "total": res["total"], "offset": offset, "rows": res["rows"]}


def tool_get_events(args: dict) -> dict:
    m = _case(args.get("case_id"))
    _ready(m)
    ids = args.get("row_ids") or []
    if not ids or not all(isinstance(i, int) and not isinstance(i, bool) and i >= 0 for i in ids):
        raise ToolError("row_ids must be a non-empty list of row ids (integers)")
    rows = event_queries.events_by_id(m["case_id"], ids)
    found = {r["row_id"] for r in rows}
    return {"case_id": m["case_id"], "evidence_sha256": _evidence_sha(m), "rows": rows,
            "missing": sorted(set(ids) - found) or None}


def tool_get_timeline(args: dict) -> dict:
    m = _case(args.get("case_id"))
    _ready(m)
    limit, offset = _page(args, 100)
    total, _ = db.counts(m["case_id"])
    return {"case_id": m["case_id"], "evidence_sha256": _evidence_sha(m), "order": "event time, then row",
            "total": total, "offset": offset,
            "rows": event_queries.list_raw(m["case_id"], limit, offset, order="time")}


def tool_list_confirmed(args: dict) -> dict:
    from .services.case.case_views import findings_view as _findings_view
    m = _case(args.get("case_id"))
    _ready(m)
    _require_confirmed_mapping(m)
    findings = _findings_view(m["case_id"], m, assign_ids=False)
    status = lambda f: (f.get("review") or {}).get("status")  # noqa: E731
    confirmed = [f for f in findings if status(f) in (review.ACCEPTED, review.MODIFIED)]
    # ts_first is the zone-stamped text, so it sorts as written; unparsed last.
    confirmed.sort(key=lambda f: (f.get("ts_first") or "￿", f["key"]))
    out = []
    for f in confirmed:
        r = f.get("review") or {}
        out.append({**_finding_summary(f),
                    "decision": {k: r.get(k) for k in ("status", "actor", "ts", "reason_code", "note")}})
    counts = {s: sum(1 for f in findings if status(f) == s)
              for s in (review.UNREVIEWED, review.ACCEPTED, review.MODIFIED, review.REJECTED)}
    return {"case_id": m["case_id"], "evidence_sha256": _evidence_sha(m),
            "note": "Confirmed by the analyst - the attack events, in the order their first event "
                    "happened. Undecided suggestions are not attack events yet.",
            "counts": counts, "confirmed": out}


# kind -> (one profile, highest on a fact, the facts it ranks)
_PROFILES = {
    "source": (profiles.source, profiles.sources_by, profiles.RANKED),
    "account": (profiles.account, profiles.accounts_by, profiles.RANKED_ACCOUNT),
}


def tool_get_profile(args: dict) -> dict:
    m = _case(args.get("case_id"))
    _ready(m)
    one = _PROFILES[args["kind"]][0]
    try:
        found = one(m["case_id"], args["value"])
    except LookupError as exc:
        raise ToolError(str(exc)) from None
    if found is None:
        raise ToolError(f"No events for {args['kind']} {args['value']} in {m['case_id']}")
    return {"case_id": m["case_id"], "evidence_sha256": _evidence_sha(m),
            "note": f"Behaviour profile of a {args['kind']} - facts counted in SQL, ranked against "
                    f"the other {args['kind']}s of this evidence. Not a verdict.",
            "profile": found}


def tool_list_unusual(args: dict) -> dict:
    m = _case(args.get("case_id"))
    _ready(m)
    limit, _ = _page(args, 20)
    _, many, ranked = _PROFILES[args["kind"]]
    if args["by"] not in ranked:
        raise ToolError(f"a {args['kind']} profile ranks {sorted(ranked)}")
    try:
        rows = many(m["case_id"], args["by"], limit)
    except LookupError as exc:
        raise ToolError(str(exc)) from None
    return {"case_id": m["case_id"], "evidence_sha256": _evidence_sha(m), "kind": args["kind"],
            "by": args["by"],
            "note": "Highest first on that fact. Unusual is not malicious: read the rows "
                    "(search_events) before saying what it did.",
            "profiles": rows}


def tool_get_flow(args: dict) -> dict:
    m = _case(args.get("case_id"))
    return case_flow.build(m["case_id"], m)


def _page(args: dict, default: int) -> tuple[int, int]:
    limit = args.get("limit", default)
    offset = args.get("offset", 0)
    if not isinstance(limit, int) or not 1 <= limit <= MAX_ROWS:
        raise ToolError(f"limit must be 1-{MAX_ROWS}")
    if not isinstance(offset, int) or offset < 0:
        raise ToolError("offset must be >= 0")
    return limit, offset


_CASE_PROP = {"case_id": {"type": "string", "description": "From list_cases, e.g. case-20261009-083559-c46461a1"}}
_PAGE_PROPS = {"limit": {"type": "integer", "minimum": 1, "maximum": MAX_ROWS},
               "offset": {"type": "integer", "minimum": 0}}


def _schema(props: dict | None = None, required: list[str] | None = None) -> dict:
    return {"type": "object", "properties": props or {}, "required": required or [],
            "additionalProperties": False}


TOOLS = {
    "list_cases": (tool_list_cases, "List cases",
                   "Every case in the store: file, customer, status, row counts, highest Sigma level, evidence SHA-256.",
                   _schema({"customer": {"type": "string", "description": "Substring of the customer name"}})),
    "get_case": (tool_get_case, "Case overview",
                 "One case's manifest: counts, severity, matched rules, escalations, what the log was "
                 "identified as (its Sigma logsource and the documented profile it was read through, or "
                 "unrecognised and not analysed), zip members, and custody status (acquisition digest, "
                 "hash-chain check, last verification).",
                 _schema(_CASE_PROP, ["case_id"])),
    "list_findings": (tool_list_findings, "List findings",
                      "Collapsed findings (one per rule|source|account) - the rules' suggestions - most "
                      "severe first, with Sigma level, escalation, ATT&CK ids, Admiralty grade and the "
                      "analyst's decision (review).",
                      _schema({**_CASE_PROP, "min_level": {"enum": list(LEVELS)}, **_PAGE_PROPS}, ["case_id"])),
    "list_confirmed": (tool_list_confirmed, "Confirmed attack events",
                       "The finding groups the analyst confirmed (Accepted / Modified), in the order "
                       "their first event happened, each with who decided and when; plus how many are "
                       "still undecided or rejected. Build attack timelines and paths from these.",
                       _schema(_CASE_PROP, ["case_id"])),
    "search_events": (tool_search_events, "Search events (pivot)",
                      "Every event of the case sharing an address (either side), an account, a host or "
                      "an event type (action), optionally within a time window, in time order - with "
                      "row_id, the original line, the event type and context facts.",
                      _schema({**_CASE_PROP,
                               "ip": {"type": "string", "maxLength": 64},
                               "username": {"type": "string", "maxLength": 256},
                               "host": {"type": "string", "maxLength": 256},
                               "action": {"type": "string", "maxLength": 64,
                                          "description": "e.g. auth_failed, auth_success, invalid_user"},
                               "since": {"type": "string", "maxLength": 40, "description": "ISO 8601"},
                               "until": {"type": "string", "maxLength": 40, "description": "ISO 8601"},
                               **_PAGE_PROPS}, ["case_id"])),
    "get_events": (tool_get_events, "Events by row id",
                   "The events with these row_ids, in time order - to read what a citation points at.",
                   _schema({**_CASE_PROP, "row_ids": {"type": "array", "items": {"type": "integer"},
                                                      "maxItems": MAX_ROWS}}, ["case_id", "row_ids"])),
    "get_timeline": (tool_get_timeline, "Timeline",
                     "Every event of the case in event-time order (unparsed times last), paged, with "
                     "event type and context facts.",
                     _schema({**_CASE_PROP, **_PAGE_PROPS}, ["case_id"])),
    "get_profile": (tool_get_profile, "Behaviour profile",
                    "kind=source: one address - sign-in failures / successes, accounts tried, the "
                    "most failures and refusals in any 1, 10 and 60 minutes, success after failures, "
                    "destinations, refused ports, bytes, hours active. kind=account: one account - "
                    "sources it failed and signed in from, the most sources within an hour, failure "
                    "bursts, hosts, hours active. Each ranked against the others of its kind in the "
                    "same evidence; n/a where the log has no such events.",
                    _schema({**_CASE_PROP, "kind": {"enum": sorted(_PROFILES)},
                             "value": {"type": "string", "maxLength": 256,
                                       "description": "the address, or the account name"}},
                            ["case_id", "kind", "value"])),
    "list_unusual": (tool_list_unusual, "Highest on a behaviour fact",
                     "Source addresses or accounts of the case highest on one behaviour fact, with "
                     "their profiles.",
                     _schema({**_CASE_PROP, "kind": {"enum": sorted(_PROFILES)},
                              "by": {"enum": sorted(set(profiles.RANKED) | set(profiles.RANKED_ACCOUNT))},
                              "limit": {"type": "integer", "minimum": 1, "maximum": MAX_ROWS}},
                             ["case_id", "kind", "by"])),
    "get_flow": (tool_get_flow, "Case flow",
                 "Where the case stands on its six steps (Ingest, Timeline, Attack events, Attack "
                 "timeline, Attack path, Report), each with its state, what remains and the standards "
                 "it follows.",
                 _schema(_CASE_PROP, ["case_id"])),
    "get_finding_events": (tool_get_finding_events, "Rows behind a finding",
                           "The raw log rows a finding was raised on, with row_id, timestamp (GMT+7), "
                           "source text and the original line - what any statement must be checked against.",
                           _schema({**_CASE_PROP, "finding_key": {"type": "string",
                                    "description": "rid|srcip|username as list_findings returns it"},
                                    **_PAGE_PROPS}, ["case_id", "finding_key"])),
    "get_source_profiles": (tool_get_source_profiles, "Source profiles",
                            "How each source address behaved across the whole case: auth ok/fail, "
                            "allow/deny, days active, span, first/last seen.",
                            _schema({**_CASE_PROP, "ips": {"type": "array", "items": {"type": "string"},
                                                           "maxItems": 50}}, ["case_id", "ips"])),
    "get_risk_ranking": (tool_get_risk_ranking, "Risk ranking",
                         "Sources, destinations and accounts ranked by accumulated finding severity - "
                         "over the finding groups the analyst confirmed, and empty while any suggestion "
                         "is undecided (as the Attack path step).",
                         _schema(_CASE_PROP, ["case_id"])),
    "get_attack_graph": (tool_get_attack_graph, "Attack graph",
                         "Source -> target edges derived in SQL from the finding groups the analyst "
                         "confirmed, with rules and ATT&CK ids; empty while any suggestion is undecided "
                         "(as the Attack path step).",
                         _schema(_CASE_PROP, ["case_id"])),
    "get_escalations": (tool_get_escalations, "Attack-path escalations",
                        "Each credential-compromise / compromised-host / attack-breadth pattern that fired, with its "
                        "source, account and rules.",
                        _schema(_CASE_PROP, ["case_id"])),
    "get_veris": (tool_get_veris, "VERIS record",
                  "The case's VERIS 1.4 classification (actor, action, asset, attribute), computed from "
                  "its high/critical findings.",
                  _schema(_CASE_PROP, ["case_id"])),
    "get_rule": (tool_get_rule, "Rule documentation",
                 "A detection rule's Sigma metadata and ADS documentation: goal, strategy, blind spots, "
                 "false positives, validation.",
                 _schema({"rule_id": {"type": "string", "description": "e.g. R2000"}}, ["rule_id"])),
    "get_custody": (tool_get_custody, "Chain of custody",
                    "The full hash-chained custody log of a case and whether the chain verifies.",
                    _schema(_CASE_PROP, ["case_id"])),
}


def _check_args(schema: dict, args) -> dict:
    """The subset of JSON Schema these tools use - enough that a malformed
    call is refused with a reason instead of failing inside a query."""
    if not isinstance(args, dict):
        raise ToolError("arguments must be an object")
    props = schema["properties"]
    for name in schema["required"]:
        if name not in args:
            raise ToolError(f"missing argument {name}")
    for name, value in args.items():
        if name not in props:
            raise ToolError(f"unknown argument {name}")
        p = props[name]
        kind = p.get("type")
        if kind == "string" and not isinstance(value, str):
            raise ToolError(f"{name} must be a string")
        if kind == "integer" and (not isinstance(value, int) or isinstance(value, bool)):
            raise ToolError(f"{name} must be an integer")
        if kind == "array" and not isinstance(value, list):
            raise ToolError(f"{name} must be an array")
        if "maxLength" in p and isinstance(value, str) and len(value) > p["maxLength"]:
            raise ToolError(f"{name} is longer than {p['maxLength']} characters")
        if "maxItems" in p and isinstance(value, list) and len(value) > p["maxItems"]:
            raise ToolError(f"{name} has more than {p['maxItems']} items")
        if "enum" in p and value not in p["enum"]:
            raise ToolError(f"{name} must be one of {p['enum']}")
    return args


# -------------------------------------------------------------------- protocol

class Server:
    def __init__(self, actor: str):
        self.actor = actor

    def handle(self, msg) -> dict | None:
        """One JSON-RPC message in, one response out (None for notifications)."""
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or "method" not in msg:
            return _error(msg.get("id") if isinstance(msg, dict) else None, -32600, "Invalid Request")
        method, mid = msg["method"], msg.get("id")
        if "id" not in msg:
            return None  # notifications/initialized, notifications/cancelled, ...
        raw_params = msg.get("params")
        if raw_params is None:
            params = {}
        elif not isinstance(raw_params, dict):
            return _error(mid, -32602, "Invalid params: expected an object")
        else:
            params = raw_params
        if method == "initialize":
            asked = params.get("protocolVersion")
            return _result(mid, {
                "protocolVersion": asked if asked in PROTOCOLS else PROTOCOLS[0],
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": SERVER_NAME, "title": "Forensic Analyzer (read-only)",
                               "version": SERVER_VERSION},
                "instructions": INSTRUCTIONS,
            })
        if method == "ping":
            return _result(mid, {})
        if method == "tools/list":
            return _result(mid, {"tools": [
                {"name": name, "title": title, "description": desc, "inputSchema": schema,
                 "annotations": {"readOnlyHint": True, "destructiveHint": False,
                                 "idempotentHint": True, "openWorldHint": False}}
                for name, (_, title, desc, schema) in TOOLS.items()
            ]})
        if method == "tools/call":
            name = params.get("name")
            if name not in TOOLS:
                return _error(mid, -32602, f"Unknown tool: {name}")
            fn, _, _, schema = TOOLS[name]
            args = params.get("arguments") or {}
            user = auth.load_users().get(auth.normalize_email(self.actor))
            _current_user.user = user
            _current_user.in_session = True
            try:
                if user is None or user.get("disabled") or not authz.can(user, authz.READ):
                    raise ToolError("This account may not read case data")
                data = fn(_check_args(schema, args))
                outcome, is_error = "ok", False
            except ToolError as exc:
                data, outcome, is_error = {"error": str(exc)}, "refused", True
            except Exception as exc:  # noqa: BLE001 - e.g. the DuckDB file is locked mid-processing
                data = {"error": f"{type(exc).__name__}: {exc}"[:300]}
                outcome, is_error = "error", True
            finally:
                _current_user.user = None
                _current_user.in_session = False
            _log_access(self.actor, name, args if isinstance(args, dict) else {}, outcome)
            text = json.dumps(data, ensure_ascii=False, default=str)
            result = {"content": [{"type": "text", "text": text}], "isError": is_error}
            if not is_error:
                result["structuredContent"] = json.loads(text)
            return _result(mid, result)
        return _error(mid, -32601, f"Method not found: {method}")


def _result(mid, result: dict) -> dict:
    return {"jsonrpc": "2.0", "id": mid, "result": result}


def _error(mid, code: int, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": mid, "error": {"code": code, "message": message}}


def serve(actor: str, stdin=None, stdout=None) -> None:
    """Newline-delimited JSON-RPC on stdin/stdout. stdout carries protocol
    messages only, so anything else that prints during a call (a library's
    warning) is sent to stderr instead."""
    stdin = stdin or sys.stdin
    out = stdout or sys.stdout
    sys.stdout = sys.stderr
    server = Server(actor)
    for line in stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            reply = _error(None, -32700, "Parse error")
        else:
            reply = server.handle(msg)
        if reply is not None:
            out.write(json.dumps(reply, ensure_ascii=False, default=str) + "\n")
            out.flush()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--actor", required=True,
                    help="the account (users.json email) every access is recorded under")
    args = ap.parse_args()
    email = auth.normalize_email(args.actor)
    user = auth.load_users().get(email)
    if user is None:
        print(f"--actor {email}: no such account (tools/create_user.py list)", file=sys.stderr)
        return 2
    # The same rule as the web app: an account that may not read (no role, or
    # disabled) reads nothing here either (IAI-14).
    if user.get("disabled") or not authz.can(user, authz.READ):
        print(f"--actor {email}: this account may not read case data (role {user.get('role')!r}"
              f"{', disabled' if user.get('disabled') else ''})", file=sys.stderr)
        return 2
    serve(email)
    return 0


if __name__ == "__main__":
    sys.exit(main())
