"""A task (a project, gotcha #75) as the analyst works it: every case of it read as one -
the Timeline of every event, the Attack events of every suggestion, and what happened on
one edge of its attack path (docs/specs/task_flow.md, 2026-11-23: the work happens on the
task; a case is only the evidence file).

Nothing here writes, apart from the FD ids `findings_view` hands out (as the case's own
findings route does). Each case's DuckDB is opened on its own, one after the other; the
merge across them is in Python. Decisions stay per case: the review log is the case's
(gotchas #19, #31), and the page sends each decision to the case its suggestion is in.
"""

from . import case_views, projects, tracking
from ..detection import areas, rule_meta
from ..findings import review
from ..store import db, storage
from ..findings import finding_queries
from . import graph_queries
from . import event_queries

# A row with no parsed time sorts after every timed one, as `ts NULLS LAST` does in a case.
_LAST = (1,)


def _project(company_id: str, project_id: str) -> dict:
    project = storage.load_project(company_id, project_id)
    if project is None:
        raise LookupError(project_id)
    return project


def _cases(company_id: str, project_id: str) -> list[dict]:
    """The task's cases, oldest upload first - the order a tie in time is broken by."""
    _project(company_id, project_id)
    return sorted(projects.cases_of(company_id, project_id),
                  key=lambda m: (m.get("uploaded_at") or "", m["case_id"]))


def _case_ref(m: dict) -> dict:
    return {"case_id": m["case_id"], "case_file": m.get("original_filename")}


def findings(company_id: str, project_id: str) -> dict:
    """Every suggestion of every case of the task, each naming its case and file, with the
    review summary over all of them - the task's Attack events. `cases` says, per case, how
    far the AI review is and whether its decision history is intact."""
    project = _project(company_id, project_id)
    out, summary, cases = [], {s: 0 for s in (review.UNREVIEWED, review.ACCEPTED, review.MODIFIED,
                                              review.REJECTED)}, []
    for m in _cases(company_id, project_id):
        if not case_views.holds_findings(m):
            continue
        found = case_views.findings_view(m["case_id"], m)
        for status, n in review.summary(m["case_id"], [f["key"] for f in found]).items():
            summary[status] = summary.get(status, 0) + n
        out += [{**f, **_case_ref(m)} for f in found]
        cases.append({**_case_ref(m), "suggestions": len(found),
                      "ai_review": m.get("ai_review"), "review_chain": review.verify(m["case_id"]),
                      "evidence_problem": case_views.integrity_refused(m)})
    closed = storage.project_status(project) == storage.PROJECT_CLOSED
    return {
        "company_id": company_id,
        "project_id": project_id,
        "findings": out,
        "count": len(out),
        "review_summary": summary,
        "cases": cases,
        # The task is Closed: every case refuses a decision (409), so the page says so first.
        "decisions_locked": f"task \"{project['name']}\" is closed - reopen it to change a decision" if closed else None,
        "ai_review": _ai_review([c["ai_review"] for c in cases], len(out)),
        "reason_codes": review.REASON_CODES,
        "tactic_order": [{"id": t, "ta": ta, "name": n} for t, ta, n in rule_meta.TACTIC_ORDER],
        "areas": [{"id": a["id"], "name": a["name"], "about": a["about"]} for a in areas.AREAS],
    }


def _ai_review(states: list[dict | None], total: int) -> dict | None:
    """The AI review of the task's cases as one state: running while any case's is, failed
    when any case's stopped, else done - with the suggestions advised on in all."""
    states = [s for s in states if s]
    if not states:
        return None
    status = next((s for s in ("running", "queued", "stopped", "failed") if any(x.get("status") == s for x in states)),
                  states[0].get("status") if len({x.get("status") for x in states}) == 1 else "done")
    return {"status": status, "done": sum(x.get("done") or 0 for x in states),
            "failed": sum(x.get("failed") or 0 for x in states), "total": total,
            "model": next((x.get("model") for x in states if x.get("model")), None),
            # Why a case has no advice: its review was off (no profile active, M-D9) or stopped.
            "reason": next((x.get("reason") for x in states if x.get("status") in ("off", "stopped") and x.get("reason")), None),
            "error": next((x.get("error") for x in states if x.get("status") == "failed" and x.get("error")), None)}


def events(company_id: str, project_id: str, only_flagged: bool, limit: int, offset: int,
           since=None, until=None, q: str | None = None, case_id: str | None = None) -> dict:
    """One page of the task's Timeline: the events (or rule-match lines) of every processed
    case in event time, each naming its case and file. Each case gives the sort keys of its
    first `offset + limit` rows, the keys are merged, and only the page's rows are read in
    full - so a deep page costs keys, not rows. Ties: the older upload, then the row.
    Optional `q` filters case-insensitively across core event fields; optional `case_id`
    scopes to one evidence file of the task while still listing all ready files in `cases`."""
    all_ready = [m for m in _cases(company_id, project_id) if m.get("status") == "ready"]
    cases = [m for m in all_ready if not case_id or m["case_id"] == case_id]
    q_clean = (q or "").strip() or None
    keyed = []
    total_rows = flagged = total = 0
    firsts, lasts = [], []
    for i, m in enumerate(cases):
        cid = m["case_id"]
        rows_n, flagged_n = (db.window_counts(cid, since, until, q_clean)
                             if (since or until or q_clean) else db.counts(cid))
        total_rows += rows_n
        flagged += flagged_n
        lo, hi = db.ts_range(cid)
        if lo:
            firsts.append(lo)
        if hi:
            lasts.append(hi)
        for k in finding_queries.time_keys(cid, offset + limit, only_flagged, since, until, q=q_clean):
            keyed.append(((0, k[0]) if k[0] is not None else _LAST, i, k[1], k[2] if only_flagged else "", cid))
        if only_flagged:
            total += finding_queries.list_findings(cid, 1, 0, order="time", since=since, until=until,
                                                   q=q_clean)["total"]
    if not only_flagged:
        total = total_rows
    keyed.sort(key=lambda k: k[:4])
    page = keyed[offset:offset + limit]
    by_case: dict[str, list] = {}
    for _, _, row_id, rid, cid in page:
        by_case.setdefault(cid, []).append((row_id, rid))
    rows: dict[tuple, dict] = {}
    for m in cases:
        cid = m["case_id"]
        want = by_case.get(cid)
        if not want:
            continue
        got = (finding_queries.finding_lines(cid, want) if only_flagged
               else event_queries.events_by_id(cid, [r for r, _ in want]))
        for row in got:
            row.update(_case_ref(m))
            rows[(cid, row["row_id"], row.get("rid", "") if only_flagged else "")] = row
    ordered = [rows[(cid, row_id, rid)] for _, _, row_id, rid, cid in page if (cid, row_id, rid) in rows]
    return {
        "company_id": company_id,
        "project_id": project_id,
        "events": ordered,
        "count": len(ordered),
        "total": total,
        "total_rows": total_rows,
        "flagged_count": flagged,
        "limit": limit,
        "offset": offset,
        "ts_first": min(firsts) if firsts else None,
        "ts_last": max(lasts) if lasts else None,
        "windowed": bool(since or until),
        "q": q_clean or "",
        "case_id": case_id or "",
        "cases": [_case_ref(m) for m in all_ready],
    }


def edge_story(company_id: str, project_id: str, src: str, dst: str) -> dict:
    """What happened on one edge of the task's attack path, by kind of event, over every case
    (graph_queries.edge_events of each case's confirmed groups, merged by kind). Empty, with `undecided`,
    while any suggestion of the task is not decided - as the graph is (projects.graph)."""
    cases = [m for m in _cases(company_id, project_id) if case_views.holds_findings(m)]
    decisions = {m["case_id"]: case_views.decided(m["case_id"]) for m in cases}
    undecided = sum(n for _, n in decisions.values())
    if undecided:
        return {"undecided": undecided, "total": 0, "summary": [], "cases": []}
    merged: dict = {}
    total, per_case = 0, []
    ties = tracking.task_ties([m["case_id"] for m in cases])
    for m in cases:
        keys = decisions[m["case_id"]][0]
        events = review.attack_events(m["case_id"])
        if not keys and not events:
            continue
        story = graph_queries.edge_events(m["case_id"], src, dst, keys=keys, with_accounts=True,
                                          events=events, extra_hosts=ties)
        if not story["total"]:
            continue
        total += story["total"]
        per_case.append({**_case_ref(m), "total": story["total"]})
        for s in story["summary"]:
            have = merged.get(s["action"])
            if have is None:
                merged[s["action"]] = {**s, "programs": list(s["programs"]), "ports": list(s["ports"]),
                                       "verdicts": list(s["verdicts"])}
                continue
            have["count"] += s["count"]
            have["first"] = min(x for x in (have["first"], s["first"]) if x) if have["first"] or s["first"] else None
            have["last"] = max(x for x in (have["last"], s["last"]) if x) if have["last"] or s["last"] else None
            for k, n in (("programs", "program_count"), ("ports", "port_count")):
                union = sorted(set(have[k]) | set(s[k]), key=str)
                have[n] = max(have[n] + s[n] - len(set(have[k]) & set(s[k])), len(union))
                have[k] = union[:5 if k == "programs" else 8]
            # One account however many cases saw it: a Windows sign-in is logged on the host and
            # on the DC, so summing each case's count counted it twice (2026-11-24).
            have["account_keys"] = sorted(set(have["account_keys"]) | set(s["account_keys"]))
            have["account_count"] = len(have["account_keys"])
            have["verdicts"] = sorted(set(have["verdicts"]) | set(s["verdicts"]))
    for s in merged.values():
        del s["account_keys"]  # a spray holds hundreds; the panel shows the count
    summary = sorted(merged.values(), key=lambda s: (s["first"] is None, s["first"] or "", s["action"] or ""))
    return {"undecided": 0, "from": src, "to": dst, "total": total, "summary": summary, "cases": per_case}
