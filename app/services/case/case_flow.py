"""A case as six steps, and where it stands on each (docs/specs/case_flow_design.md).

The steps are revision 3's forensic flow - Ingest, Timeline, Attack events,
Attack timeline, Attack path, Report - in the order of NIST SP 800-86's
process: Collection, Examination, Analysis, Reporting. Respond (containment,
Contained / Resolved, MTTC) is not one of them since the user removed it on
2026-10-20; the separate AI step went with revision 2 - the AI narrative is
part of the Report. Story 1 (docs/specs/story1_case_flow_steps.md) built the steps
from what exists; a step not built in full says which story builds it.

Every state here is computed from records the case already has - manifest,
custody log, review log - so the browser never derives one. Nothing in this
module writes.

Each step names the standards it follows. `source` is the document's name as
docs/standards/SOURCES.md lists it; tests/check_case_flow.py fails when a step
has no source marked read there (the user's rule: every step cites a standard,
and only a standard that was read is relied on).
"""

from . import case_views
from ..findings import review
from ..ingest import universal
from ..store import custody

DONE, ACTIVE, BLOCKED, NOT_STARTED, OPTIONAL = "done", "active", "blocked", "not_started", "optional"

STEPS = [
    {"id": "ingest", "title": "Ingest", "standards": [
        {"source": "NIST SP 800-86", "ref": "Collection phase, 3.1"},
        {"source": "RFC 3227", "ref": "4.1 chain of custody"},
        {"source": "RFC 3227", "ref": "2, 3.2 time zone and clock drift"},
        {"source": "ACPO Good Practice Guide", "ref": "principle 3, 5.5 tasking"},
        {"source": "NIST SP 800-92", "ref": "fn 24 out-of-sync sources"},
        {"source": "Sigma rules specification", "ref": "logsource taxonomy appendix 2.1.0"},
        {"source": "NIST CSWP 29", "ref": "CSF 2.0 RS.AN-07"},
        {"source": "FIPS 180-4", "ref": "SHA-256"},
    ]},
    {"id": "timeline", "title": "Timeline", "standards": [
        {"source": "NIST SP 800-86", "ref": "Examination phase, 3.2"},
        {"source": "NIST SP 800-92", "ref": "3.2 log normalization"},
        {"source": "NIST IR 8354", "ref": "4.7.1 time-line tools"},
    ]},
    {"id": "attack-events", "title": "Attack events", "standards": [
        {"source": "NIST SP 800-86", "ref": "6.4.2 validate data based on interpretation"},
        {"source": "FIRST CSIRT Services Framework", "ref": "2.1, 5.2 Event analysis"},
        {"source": "NIST CSWP 29", "ref": "CSF 2.0 RS.MA-02"},
        {"source": "NIST AI 600-1", "ref": "Human-AI Configuration"},
    ]},
    {"id": "attack-timeline", "title": "Attack timeline", "standards": [
        {"source": "NIST SP 800-86", "ref": "Analysis phase, 6.4.3"},
        {"source": "NIST IR 8354", "ref": "4.7 analysis of results"},
    ]},
    {"id": "attack-path", "title": "Attack path", "standards": [
        {"source": "NIST SP 800-86", "ref": "3.3 people, places, items and events"},
        {"source": "MITRE ATT&CK", "ref": "techniques and tactics"},
        {"source": "NIST IR 8354", "ref": "4.7.1 link analysis"},
    ]},
    {"id": "report", "title": "Report", "standards": [
        {"source": "NIST SP 800-86", "ref": "Reporting phase, 3.4"},
        {"source": "ACPO Good Practice Guide", "ref": "6.3-6.5 reporting"},
        {"source": "NIST AI 600-1", "ref": "Confabulation"},
        {"source": "OASIS STIX 2.1", "ref": "bundle export"},
        {"source": "MITRE ATT&CK Navigator", "ref": "layer format 4.5"},
    ]},
]
STEP_IDS = [s["id"] for s in STEPS]
# Revision 1's step ids (triage, investigate, respond, analyse) still open:
# App.jsx redirects them to the step that holds their content now.

CONFIRMED = (review.ACCEPTED, review.MODIFIED)


def _plural(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


def build(case_id: str, manifest: dict) -> dict:
    steps = {s["id"]: {**s, "state": NOT_STARTED, "remaining": None, "total": None, "reason": "",
                       "warnings": []}
             for s in STEPS}
    _ingest(case_id, manifest, steps["ingest"])

    if manifest.get("status") == "ready":
        steps["timeline"].update(state=DONE, reason=f"{manifest.get('total_rows', 0):,} events in time "
                                                    "order - one evidence item until story 4")
    if case_views.holds_findings(manifest):
        findings = case_views.findings_view(case_id, manifest)
        unreviewed = [f for f in findings if f["review"]["status"] == review.UNREVIEWED]
        confirmed = [f for f in findings if f["review"]["status"] in CONFIRMED]
        _attack_events(findings, unreviewed, steps["attack-events"])
        _attack_timeline(findings, unreviewed, confirmed, steps["attack-timeline"])
        _attack_path(findings, unreviewed, confirmed, steps["attack-path"])
        _report(findings, unreviewed, steps["report"], manifest,
                inferred=universal.inferred_items(manifest))

    ordered = [steps[i] for i in STEP_IDS]
    recommended = next((s["id"] for s in ordered if s["state"] in (ACTIVE, BLOCKED, NOT_STARTED)),
                       "report")
    return {"case_id": case_id, "steps": ordered, "recommended": recommended}


def identified(manifest: dict) -> list[dict]:
    """What each file of the case was identified as (identify.py) - one entry,
    or one per zip member. Cases processed before IAI-92 have none."""
    maps = [m.get("mapping") or {} for m in manifest.get("members") or []] or [manifest.get("mapping") or {}]
    return [m["logsource"] for m in maps if m.get("logsource")]


def logsource_label(found: dict) -> str:
    sigma = " / ".join(f"{k}: {v}" for k, v in found.get("sigma", {}).items())
    custom = f"custom product: {found['custom']}" if found.get("custom") else ""
    return " · ".join(x for x in (sigma, custom) if x) or "-"


def _ingest(case_id: str, manifest: dict, step: dict) -> None:
    status = manifest.get("status")
    found = identified(manifest)
    items = universal.manifest_items(manifest)
    inferred = universal.inferred_items(manifest)
    read_items = [
        (name, mp) for name, mp in items
        if universal.item_basis(mp) in (
            universal.BASIS_DOCUMENTED, universal.BASIS_OBSERVED,
            universal.BASIS_CONFIRMED, universal.BASIS_INFERRED,
        )
    ]
    read_supported = [f for f in found if f["status"] == "supported"]
    if status == "ready" and found and not read_supported and not read_items:
        # Kept as evidence, not analysed (unreadable / rejected): say what it is, or that it is nothing known.
        f = found[0]
        what = (f"Identified as {f['name']} ({logsource_label(f)}) - no reader for it yet"
                if f["status"] == "no_reader" else "Not a log format this tool can identify")
        step.update(state=BLOCKED, reason=f"{what}; the file is kept as evidence and was not analysed")
    elif status == "ready":
        problem = custody.problem(case_id)
        names = ", ".join(dict.fromkeys(
            (mp.get("name") or (mp.get("logsource") or {}).get("name") or "")
            for _, mp in read_items if (mp.get("name") or (mp.get("logsource") or {}).get("name"))
        ))
        skipped = max(0, len(items) - len(read_items))
        prefix = (f"{names} - " if names else "") + (f"{skipped} file(s) not analysed - " if skipped else "")
        if problem:
            step.update(state=BLOCKED, reason=f"Evidence cannot be relied on: {problem}")
        elif inferred:
            step.update(
                state=ACTIVE,
                reason=f"{prefix}{manifest.get('total_rows', 0):,} events read with inferred mapping - "
                       f"confirm or correct ({inferred[0]}) before reporting",
            )
        elif not manifest.get("evidence"):
            step.update(state=DONE, reason=f"{prefix}processed; no acquisition digest was recorded for this file")
        else:
            step.update(state=DONE, reason=f"{prefix}{manifest.get('total_rows', 0):,} events read, digest verified")
    elif status == "failed":
        step.update(state=BLOCKED, reason=manifest.get("error") or "Processing failed")
    else:
        pct = (manifest.get("progress") or {}).get("pct")
        step.update(state=ACTIVE, reason=f"Processing ({pct}%)" if pct is not None else f"Status: {status}")
    # Question, provenance, declared time, duplicates (story 3): listed under
    # the step, never a block (D8, D9).
    step["warnings"] = case_views.ingest_warnings(manifest)


def _attack_events(findings: list[dict], unreviewed: list[dict], step: dict) -> None:
    """The rules suggest, the analyst decides - one decision per finding group
    (D7). Done when no suggestion is left undecided (revision 2's gate)."""
    step.update(total=len(findings), remaining=len(unreviewed))
    if not findings:
        step.update(state=DONE, reason="No rule suggested an attack event")
    elif not unreviewed:
        step.update(state=DONE, reason=f"All {_plural(len(findings), 'suggestion')} decided")
    else:
        step.update(state=ACTIVE, reason=f"{len(unreviewed)} of {_plural(len(findings), 'suggestion')} "
                                         "not decided yet")


def _built_from(confirmed: list[dict], events: int) -> str:
    """"3 confirmed groups and 2 events confirmed from a lead" (attack_tracking.md AT-D7)."""
    parts = ([_plural(len(confirmed), 'confirmed group')] if confirmed else []) + \
            ([_plural(events, 'event') + " confirmed from a lead"] if events else [])
    return " and ".join(parts)


def _attack_timeline(findings: list[dict], unreviewed: list[dict], confirmed: list[dict],
                     step: dict, events: int = 0) -> None:
    """Built from the confirmed groups - and the events confirmed from a lead - once every
    suggestion is decided: a suggestion not decided is not proven either way (the user, 2026-10-28)."""
    step.update(total=len(confirmed) + events)
    if unreviewed:
        # How many are left is the summary card's figure (said once on a page).
        step.update(state=NOT_STARTED, reason="Built once every suggestion is decided")
    elif confirmed or events:
        step.update(state=DONE, reason=f"{_built_from(confirmed, events)} in time order - "
                                       "gaps and hypotheses come in story 6")
    else:
        step.update(state=DONE, reason="No attack event was confirmed")


def _attack_path(findings: list[dict], unreviewed: list[dict], confirmed: list[dict],
                 step: dict, events: int = 0) -> None:
    """The path is what the confirmed events show, drawn once every suggestion
    is decided (the user, 2026-10-28) - until then the graph is empty
    (case_views.attack_path) and the step waits."""
    step.update(total=len(confirmed) + events)
    if not findings and not events:
        step.update(state=DONE, reason="No finding - nothing to draw")
    elif unreviewed:
        # How many are left is the summary card's figure (said once on a page).
        step.update(state=NOT_STARTED, reason="Drawn once every suggestion is decided")
    elif confirmed or events:
        step.update(state=DONE, reason=f"Every suggestion decided; drawn from {_built_from(confirmed, events)}")
    else:
        step.update(state=DONE, reason="No attack event was confirmed - there is no path to draw")


def _report(findings: list[dict], unreviewed: list[dict], step: dict,
            manifest: dict | None = None, *, inferred: list[str] | None = None) -> None:
    step.update(total=len(findings), remaining=len(unreviewed))
    if inferred:
        more = f" (+{len(inferred) - 1} more)" if len(inferred) > 1 else ""
        step.update(state=BLOCKED, reason=f"Gate closed: inferred mapping not confirmed ({inferred[0]}{more})")
    elif not findings:
        step.update(state=ACTIVE, reason="No findings - nothing to report beyond the exports")
    elif unreviewed:
        step.update(state=BLOCKED, reason=f"Gate closed: {len(unreviewed)} "
                                          f"{'suggestion' if len(unreviewed) == 1 else 'suggestions'} not decided")
    elif not (manifest or {}).get("project_id"):
        step.update(state=ACTIVE, reason="Gate open - the written report is made per task; "
                                         "move this evidence into one to make it")
    else:
        # The draft is the project's (docs/specs/forensic_report.md R-D1); imported here, report.py
        # reads this module's STEPS.
        from ..report import report
        made = report.drafts(manifest["company_id"], manifest["project_id"])
        step.update(state=ACTIVE, reason=(
            f"Report draft {made[-1]['version']} made - the next is made here"
            if made else "Every suggestion decided - make the report draft here"))


def _iocs(findings: list[dict], unreviewed: list[dict], confirmed: list[dict],
          step: dict, events: int = 0) -> None:
    """Task-level IOC extraction: finalized from confirmed findings and lead events once every
    suggestion is decided; analysts can still preview all flagged indicators earlier."""
    step.update(total=len(confirmed) + events)
    if not findings and not events:
        step.update(state=DONE, reason="No attack event was confirmed - nothing to export yet")
    elif unreviewed:
        step.update(
            state=NOT_STARTED,
            reason="Confirmed IOCs finalize once every suggestion is decided - switch to All flagged to preview now",
        )
    elif confirmed or events:
        step.update(state=DONE, reason=f"Extracted from {_built_from(confirmed, events)} - filter, defang, or export")
    else:
        step.update(state=DONE, reason="No attack event was confirmed - switch to All flagged to preview rule hits")


# The task's seven steps (docs/specs/task_flow.md): the work happens on the task, a case is
# only the evidence file - so its first step lists the cases, IOCs collects task indicators
# before the final Report, and the single-case STEPS above stays six steps.
IOCS_STEP = {
    "id": "iocs",
    "title": "IOCs",
    "standards": [
        {"source": "OASIS STIX 2.1", "ref": "bundle export"},
        {"source": "NIST SP 800-86", "ref": "3.3, 6.4.3 indicator extraction"},
    ],
}
TASK_STEPS = [{**STEPS[0], "id": "cases", "title": "Evidence"}] + STEPS[1:-1] + [IOCS_STEP, STEPS[-1]]
TASK_STEP_IDS = [s["id"] for s in TASK_STEPS]


def build_task(company_id: str, project_id: str) -> dict:
    """The task as seven steps and where it stands on each, over every case of it: a step is
    computed as a case's is, from the suggestions of all the cases together."""
    from . import projects
    from ..store import storage
    project = storage.load_project(company_id, project_id)
    if project is None:
        raise LookupError(project_id)
    manifests = sorted(projects.cases_of(company_id, project_id), key=lambda m: m.get("uploaded_at") or "")
    steps = {s["id"]: {**s, "state": NOT_STARTED, "remaining": None, "total": None, "reason": "",
                       "warnings": []}
             for s in TASK_STEPS}
    _cases_step(manifests, steps["cases"])

    ready = [m for m in manifests if m.get("status") == "ready"]
    if ready:
        rows = sum(m.get("total_rows") or 0 for m in ready)
        steps["timeline"].update(state=DONE, reason=f"{rows:,} events of {_plural(len(ready), 'evidence item')} in time order")
    findings = []
    for m in manifests:
        if case_views.holds_findings(m):
            findings += case_views.findings_view(m["case_id"], m)
    if any(case_views.holds_findings(m) for m in manifests):
        unreviewed = [f for f in findings if f["review"]["status"] == review.UNREVIEWED]
        confirmed = [f for f in findings if f["review"]["status"] in CONFIRMED]
        events = sum(len(review.attack_events(m["case_id"])) for m in manifests if case_views.holds_findings(m))
        _attack_events(findings, unreviewed, steps["attack-events"])
        _attack_timeline(findings, unreviewed, confirmed, steps["attack-timeline"], events)
        _attack_path(findings, unreviewed, confirmed, steps["attack-path"], events)
        _iocs(findings, unreviewed, confirmed, steps["iocs"], events)
        _report(findings, unreviewed, steps["report"],
                {"company_id": company_id, "project_id": project_id},
                inferred=universal.inferred_in_task(manifests))

    ordered = [steps[i] for i in TASK_STEP_IDS]
    # A task with no evidence yet, or with a file still being read, opens on its Cases.
    recommended = next((s["id"] for s in ordered if s["state"] in (ACTIVE, BLOCKED, NOT_STARTED)), "report")
    return {"company_id": company_id, "project_id": project_id, "steps": ordered, "recommended": recommended}


def _cases_step(manifests: list[dict], step: dict) -> None:
    """The task's evidence: done when every file is processed and can be relied on; a file
    still being read makes it active, a failed or unreadable one blocked. A case's own
    Ingest reasons and warnings are listed under it, naming the file."""
    if not manifests:
        step.update(state=NOT_STARTED, total=0, reason="No evidence yet - add the first file")
        return
    states = []
    for m in manifests:
        one = {"state": NOT_STARTED, "reason": "", "warnings": []}
        _ingest(m["case_id"], m, one)
        name = m.get("original_filename") or m["case_id"]
        states.append((name, one))
        step["warnings"] += [f"{name}: {w}" for w in one["warnings"]]
    blocked = [(n, s) for n, s in states if s["state"] == BLOCKED]
    active = [(n, s) for n, s in states if s["state"] == ACTIVE]
    step.update(total=len(manifests), remaining=len(blocked) + len(active))
    if blocked:
        n, s = blocked[0]
        more = f" (+{len(blocked) - 1} more)" if len(blocked) > 1 else ""
        step.update(state=BLOCKED, reason=f"{n}: {s['reason']}{more}")
    elif active:
        n, s = active[0]
        step.update(state=ACTIVE, reason=f"{n}: {s['reason']}" + (f" (+{len(active) - 1} more)" if len(active) > 1 else ""))
    else:
        rows = sum(m.get("total_rows") or 0 for m in manifests)
        step.update(state=DONE, reason=f"{_plural(len(manifests), 'file')} processed, {rows:,} events read")
