"""The Findings page: every finding that entered the workflow, across cases (FR-4.4).

Only high and critical findings enter the workflow and have a status
(lifecycle.tracked); the rest stay on their case page. A row here is one such
finding: its id, the rule's name and the host or account, the customer, its
severity and status, the log type, the file it was found in, the assignee and
when the activity was first seen.

Building a row means reading the case's DuckDB, so a case's rows are cached
against a fingerprint of what they come from - the case database, its review
log (decisions and lifecycle share it), its custody log and the customer's id
registry.

In case/ since 2026-11-30 (it was findings/findings_index.py): it lists every case's
suggestions through case_views, a view over cases (docs/specs/store_split.md).
"""

from collections import OrderedDict
import threading

from . import case_views
from ..findings import finding_ids, lifecycle, review
from ..detection import areas
from ..store import custody, filestamp, storage
from ..detection.rules import RULE_LABELS
from ..detection.severity import WEIGHT

_cache: "OrderedDict[str, tuple[tuple, list[dict]]]" = OrderedDict()
_CACHE_MAX = 512
_lock = threading.Lock()


def evict(case_id: str) -> None:
    with _lock:
        _cache.pop(case_id, None)

STATUS_RANK = {lifecycle.OPEN: 0, lifecycle.INVESTIGATING: 1, lifecycle.CONTAINED: 2,
               lifecycle.RESOLVED: 3}
# The analyst's decision (review.py) is what the page filters and counts since
# 2026-10-27: the status workflow lost its buttons with the Respond step (gotcha
# #54), so every status stayed Open. Not decided first, as on Attack events.
DECISIONS = (review.UNREVIEWED, review.ACCEPTED, review.MODIFIED, review.REJECTED)
DECISION_RANK = {review.UNREVIEWED: 0, review.MODIFIED: 1, review.ACCEPTED: 2, review.REJECTED: 3}
SEVERITIES = tuple(WEIGHT)
# A status filter that is not one status: every finding not yet Resolved - what
# the Overview's area cards and the menu badge count.
OPEN_FILTER = "open"


def _stamp(case_id: str, company_id: str) -> tuple:
    from ..store import db
    # Include the case manifest so metadata changes (e.g. projects.rename updating
    # project_name) invalidate cached rows immediately, alongside db, review, custody, and ids.
    return filestamp.of(storage.manifest_path(case_id), db.db_path(case_id),
                        review.review_path(case_id), custody.custody_path(case_id)) + (finding_ids.stamp(case_id),)


def case_rows(manifest: dict) -> list[dict]:
    """The workflow findings of one ready case."""
    case_id, company_id = manifest["case_id"], manifest["company_id"]
    stamp = _stamp(case_id, company_id)
    with _lock:
        hit = _cache.get(case_id)
        if hit and hit[0] == stamp:
            _cache.move_to_end(case_id)
            return hit[1]

    rows = []
    for f in case_views.findings_view(case_id, manifest):
        lc = f["lifecycle"]
        if not lc.get("tracked"):
            continue
        rows.append({
            "fd": f["fd"],
            "key": f["key"],
            "case_id": case_id,
            "company_id": company_id,
            "company_name": manifest.get("company_name"),
            "project_name": manifest.get("project_name"),
            "rid": f["rid"],
            "area": areas.AREA_OF.get(f["rid"]),
            "name": RULE_LABELS.get(f["rid"], f["rid"]),
            "descr": f["descr"],
            "host": f["srcip"] or f["username"],
            "srcip": f["srcip"],
            "username": f["username"],
            "level": f["level"],
            "lvl": f["lvl"] or 0,
            "status": lc["status"],
            "assignee": lc.get("assignee"),
            "review": f["review"]["status"],
            "confidence": f["confidence"],
            "log_type": case_views.log_type(manifest, f["sample_row_id"]),
            "source_file": case_views.source_file(manifest, f["sample_row_id"]),
            "detected": f["ts_first"],
            "detected_ts": str(f["ts_min"]) if f.get("ts_min") else "",
            "events": f["cnt"],
            "related_count": f["related_count"],
            "evidence_problem": case_views.integrity_refused(manifest),
        })
    with _lock:
        # Guard against resurrecting a deleted case or caching stale rows over a concurrent update.
        if storage.manifest_path(case_id).exists() and _stamp(case_id, company_id) == stamp:
            _cache[case_id] = (stamp, rows)
            _cache.move_to_end(case_id)
            while len(_cache) > _CACHE_MAX:
                _cache.popitem(last=False)
    return rows


def _matches(row: dict, q: str) -> bool:
    hay = " ".join(str(row.get(k) or "") for k in
                   ("fd", "name", "rid", "host", "company_name", "source_file", "log_type",
                    "assignee", "case_id")).lower()
    return all(term in hay for term in q.lower().split())


def listing(company_id: str | None = None, status: str | None = None, severity: str | None = None,
            q: str | None = None, limit: int = 100, offset: int = 0,
            area: str | None = None, unassigned: bool = False, decision: str | None = None,
            project_id: str | None = None, *, company_allowed=None) -> dict:
    """Workflow findings for one customer, or for every customer - with `project_id`,
    for one investigation of it (docs/specs/projects.md P2). The counts in the header
    describe that scope, before the status / severity / text filters narrow the table."""
    rows = []
    for m in storage.list_manifests(company_id):
        if company_allowed is not None and not company_allowed(m.get("company_id")):
            continue
        if project_id is not None and m.get("project_id") != project_id:
            continue
        if m.get("company_id") and case_views.holds_findings(m):
            rows += case_rows(m)

    by_severity = {s: 0 for s in SEVERITIES if WEIGHT[s] >= lifecycle.ADMIT_LEVEL}
    by_status = {s: 0 for s in lifecycle.STATES}
    by_decision = {d: 0 for d in DECISIONS}
    for r in rows:
        by_severity[r["level"]] = by_severity.get(r["level"], 0) + 1
        by_status[r["status"]] += 1
        by_decision[r["review"]] += 1
    open_count = sum(n for s, n in by_status.items() if s != lifecycle.RESOLVED)

    shown = [r for r in rows
             if (not status or r["status"] == status
                 or (status == OPEN_FILTER and r["status"] != lifecycle.RESOLVED))
             and (not severity or r["level"] == severity)
             and (not area or r["area"] == area)
             and (not unassigned or not r["assignee"])
             and (not decision or r["review"] == decision)
             and (not q or _matches(r, q))]
    shown.sort(key=lambda r: (r["company_name"] or "", r["fd"] or ""))
    shown.sort(key=lambda r: r["detected_ts"], reverse=True)
    shown.sort(key=lambda r: (-r["lvl"], DECISION_RANK[r["review"]]))

    return {
        "total": len(shown),
        "scope_total": len(rows),
        "open_count": open_count,
        "by_severity": by_severity,
        "by_status": by_status,
        # The menu badge and the page's "Not decided" (2026-10-27).
        "by_decision": by_decision,
        "undecided_count": by_decision[review.UNREVIEWED],
        "areas": [{"id": a["id"], "name": a["name"]} for a in areas.AREAS],
        "limit": limit,
        "offset": offset,
        "rows": shown[offset:offset + limit],
    }
