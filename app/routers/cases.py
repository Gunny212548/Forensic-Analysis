import asyncio
import re
from collections import OrderedDict
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, BackgroundTasks, Body, HTTPException, Query, Request
from fastapi.responses import JSONResponse

from .. import config
from ..services.access import auth, authz
from ..services.ai import analysis, analysis_jobs, triage
from ..services.case import case_delete, case_flow, case_views, investigation, projects
from ..services.detection import profiles
from ..services.findings import lifecycle, review
from ..services.ingest import merge, provenance
from ..services.report import attack_layer, stix_export, veris
from ..services.store import custody, db, jobs, storage
from ..services.detection import areas, rule_meta
from ..services.detection.rules import RULE_ID_PATTERN

router = APIRouter(prefix="/api/cases", tags=["cases"])


def _authorize(request: Request, action: str, company_id: str | None = None) -> None:
    """Ask the authz seam (services/access/authz.py); a refusal is a 403."""
    try:
        authz.require(request.state.user, action, company_id)
    except authz.Forbidden as exc:
        raise HTTPException(403, str(exc))


def _case_workers() -> list[dict]:
    """The accounts a finding can be assigned to: those who work cases
    (IAI-14; an admin too since the user's decision of 2026-10-22)."""
    return [u for u in sorted(auth.load_users().values(), key=lambda u: u["email"])
            if authz.can(u, authz.REVIEW) and not u.get("disabled")]


@router.get("")
async def list_cases(company_id: str | None = None):
    if company_id is not None and storage.load_company(company_id) is None:
        raise HTTPException(404, "Customer not found")
    manifests = storage.list_manifests(company_id)
    for m in manifests:
        m["has_analysis"] = storage.load_analysis(m["case_id"]) is not None
    return manifests


@router.get("/{case_id}")
async def get_case(case_id: str):
    manifest = storage.load_manifest(case_id)
    if manifest is None:
        raise HTTPException(404, "Case not found")
    return manifest


# Behaviour profiles (profiles.py): kind -> (one, highest-on-a-fact, the facts it ranks).
_PROFILE_KINDS = {
    "source": (profiles.source, profiles.sources_by, profiles.RANKED),
    "account": (profiles.account, profiles.accounts_by, profiles.RANKED_ACCOUNT),
}


@router.get("/{case_id}/profiles/{kind}")
async def list_profiles(
    case_id: str,
    kind: str,
    by: str = Query("fail_max_10m"),
    limit: int = Query(20, ge=1, le=200),
):
    """Source addresses or accounts highest on one profile fact."""
    if storage.load_manifest(case_id) is None:
        raise HTTPException(404, "Case not found")
    if kind not in _PROFILE_KINDS:
        raise HTTPException(404, f"No {kind} profiles - kinds are {sorted(_PROFILE_KINDS)}")
    _, many, ranked = _PROFILE_KINDS[kind]
    if by not in ranked:
        raise HTTPException(422, f"by must be one of {sorted(ranked)}")
    try:
        return {"case_id": case_id, "kind": kind, "by": by, "profiles": many(case_id, by, limit)}
    except LookupError as exc:
        raise HTTPException(409, str(exc))


# :path, so an account name with a "/" in it still reaches the route.
@router.get("/{case_id}/profiles/{kind}/{value:path}")
async def get_profile(case_id: str, kind: str, value: str):
    """One source address's or account's behaviour profile - layer C facts,
    not a verdict."""
    if storage.load_manifest(case_id) is None:
        raise HTTPException(404, "Case not found")
    if kind not in _PROFILE_KINDS:
        raise HTTPException(404, f"No {kind} profiles - kinds are {sorted(_PROFILE_KINDS)}")
    try:
        found = _PROFILE_KINDS[kind][0](case_id, value)
    except LookupError as exc:
        raise HTTPException(409, str(exc))
    if found is None:
        raise HTTPException(404, f"No events for {kind} {value} in this case")
    return found


def _raw_file(case_id: str):
    """The preserved original, whatever its extension (.csv, .log.gz, .zip)."""
    found = sorted(storage.case_dir(case_id, "raw").glob(f"{case_id}.*"))
    return found[0] if found else None


@router.get("/{case_id}/attack-layer")
async def get_attack_layer(case_id: str):
    """The case's techniques as an ATT&CK Navigator layer (format 4.5),
    served as a download (services/report/attack_layer.py)."""
    manifest = storage.load_manifest(case_id)
    if manifest is None:
        raise HTTPException(404, "Case not found")
    # A failed case may still hold findings from an earlier run - including
    # one refused because its evidence changed (custody.py). Exporting those
    # would hand on findings the tool itself no longer stands behind.
    if manifest.get("status") != "ready":
        raise HTTPException(409, f"Case is {manifest.get('status')}, not ready - nothing to export")
    return JSONResponse(
        attack_layer.build(case_id, manifest),
        headers={"Content-Disposition": f'attachment; filename="{case_id}-attack-layer.json"'},
    )


@router.get("/{case_id}/stix")
async def get_stix(case_id: str):
    """The case as a STIX 2.1 bundle, served as a download
    (services/report/stix_export.py). Ready cases only, as the layer export."""
    manifest = storage.load_manifest(case_id)
    if manifest is None:
        raise HTTPException(404, "Case not found")
    if manifest.get("status") != "ready":
        raise HTTPException(409, f"Case is {manifest.get('status')}, not ready - nothing to export")
    bundle = stix_export.build(case_id, manifest, case_views.findings_view(case_id, manifest),
                               case_views.created_at(case_id, manifest))
    return JSONResponse(
        bundle,
        headers={"Content-Disposition": f'attachment; filename="{case_id}-stix21.json"'},
    )


@router.get("/{case_id}/veris")
async def get_veris(case_id: str):
    """The case as a VERIS 1.4 incident record (services/report/veris.py), as a
    download. 409 unless the case is ready and has high/critical findings."""
    manifest = storage.load_manifest(case_id)
    if manifest is None:
        raise HTTPException(404, "Case not found")
    if manifest.get("status") != "ready":
        raise HTTPException(409, f"Case is {manifest.get('status')}, not ready - nothing to export")
    record = veris.build(case_id, manifest, case_views.findings_view(case_id, manifest))
    if record is None:
        raise HTTPException(409, "No high or critical finding - there is no incident to classify")
    return JSONResponse(
        record, headers={"Content-Disposition": f'attachment; filename="{case_id}-veris.json"'})


@router.get("/{case_id}/custody")
async def get_custody(case_id: str):
    """The evidence digest and the full chain-of-custody log, with the log's
    own hash chain checked on every read (custody.py)."""
    manifest = storage.load_manifest(case_id)
    if manifest is None:
        raise HTTPException(404, "Case not found")
    return case_views.custody_view(case_id, manifest)


@router.post("/{case_id}/verify")
async def verify_evidence(case_id: str, request: Request):
    """Re-compute the preserved file's SHA-256 now, on demand, and record the
    check - who asked, when, and whether it matched - in the custody log."""
    manifest = storage.load_manifest(case_id)
    if manifest is None:
        raise HTTPException(404, "Case not found")
    _authorize(request, authz.VERIFY, manifest.get("company_id"))
    raw = _raw_file(case_id)
    if raw is None:
        raise HTTPException(409, "The preserved original file is missing")
    recorded = manifest.get("evidence")
    # Hashing a 10 GB file takes a while; keep it off the event loop.
    ok, actual = await asyncio.to_thread(custody.check, case_id, raw, recorded)
    actor = request.state.user["email"]
    if ok is False:
        custody.record(case_id, "integrity_failed", actor, sha256=actual,
                       expected=recorded["sha256"], purpose="on request")
    else:
        custody.record(case_id, "verified" if ok else "unverified", actor, sha256=actual,
                       purpose="on request",
                       **({} if ok else {"note": "no acquisition digest was recorded for this file"}))
    return {"match": ok, "sha256": actual, **case_views.custody_view(case_id, manifest)}


@router.delete("/{case_id}")
async def delete_case(case_id: str, request: Request):
    """Delete the case and its evidence for good (docs/specs/case_delete.md): admin
    and manager only; refused while it is processed or analysed. The deletion
    is recorded, hash-chained, in the customer's deleted/log.jsonl."""
    manifest = storage.load_manifest(case_id)
    if manifest is None:
        raise HTTPException(404, "Case not found")
    _authorize(request, authz.DELETE_CASE, manifest.get("company_id"))
    try:
        record = await asyncio.to_thread(case_delete.delete, case_id, request.state.user["email"])
    except case_delete.Busy as exc:
        raise HTTPException(409, str(exc))
    except LookupError:
        raise HTTPException(404, "Case not found")
    return {"deleted": case_id, "record": record}


@router.get("/{case_id}/ingest")
async def get_ingest(case_id: str):
    """What the Ingest step shows beyond custody (story 3): the investigation's
    question, each evidence item's provenance and the time settings its last
    run applied, a duplicate upload, and the reproducibility record."""
    manifest = storage.load_manifest(case_id)
    if manifest is None:
        raise HTTPException(404, "Case not found")
    return case_views.ingest_view(case_id, manifest)


@router.put("/{case_id}/question")
async def put_question(case_id: str, request: Request, body: dict = Body(...)):
    """The question of the investigation this case belongs to - its project's,
    or its own when it has no project (investigation.py). Only the fields sent
    change; each change is a hash-chained line."""
    manifest = storage.load_manifest(case_id)
    if manifest is None:
        raise HTTPException(404, "Case not found")
    _authorize(request, authz.QUESTION, manifest.get("company_id"))
    try:
        return investigation.save(case_id, body, request.state.user["email"])
    except ValueError as exc:
        raise HTTPException(400, str(exc))


@router.put("/{case_id}/provenance")
async def put_provenance(case_id: str, request: Request, body: dict = Body(...),
                         item: str | None = Query(None, max_length=512)):
    """One evidence item's provenance (provenance.py); `item` names a zip
    member. A changed zone or clock offset applies on the next re-process,
    which the response says is needed - nothing re-processes on its own."""
    manifest = storage.load_manifest(case_id)
    if manifest is None:
        raise HTTPException(404, "Case not found")
    _authorize(request, authz.PROVENANCE, manifest.get("company_id"))
    try:
        return provenance.save(case_id, item, body, request.state.user["email"])
    except LookupError as exc:
        raise HTTPException(404, str(exc))
    except ValueError as exc:
        raise HTTPException(400, str(exc))


@router.post("/{case_id}/reprocess")
async def reprocess(case_id: str, request: Request, body: dict = Body(default={})):
    """Run the pipeline again over the preserved original (ACPO principle 3).
    Review decisions survive: they are keyed by finding, not stored in the
    case DuckDB (gotcha #19)."""
    manifest = storage.load_manifest(case_id)
    if manifest is None:
        raise HTTPException(404, "Case not found")
    _authorize(request, authz.REPROCESS, manifest.get("company_id"))
    if manifest.get("status") in ("queued", "processing"):
        raise HTTPException(409, "The case is already queued or processing")
    raw = _raw_file(case_id)
    if raw is None:
        raise HTTPException(409, "The preserved original file is missing")
    reason = str(body.get("reason") or "").strip()[:500] or "analyst request"
    custody.record(case_id, "reprocess_requested", request.state.user["email"], reason=reason)
    storage.update_status(case_id, "queued")
    try:
        jobs.submit(case_id, raw, manifest["file_kind"])
    except jobs.JobActive as exc:
        raise HTTPException(409, str(exc))
    return storage.load_manifest(case_id)


@router.post("/{case_id}/ai-review")
async def ai_review_again(case_id: str, request: Request):
    """Send the suggestions that have no AI advice yet - a failed call, a review cut short - to
    the model again (docs/specs/ai_review_coverage.md C-D4, Q103). Nothing else is re-sent."""
    manifest = storage.load_manifest(case_id)
    if manifest is None:
        raise HTTPException(404, "Case not found")
    _authorize(request, authz.REPROCESS, manifest.get("company_id"))
    if manifest.get("status") != "ready":
        raise HTTPException(409, "The case is not ready")
    if (manifest.get("ai_review") or {}).get("status") in ("queued", "running"):
        raise HTTPException(409, "The AI review is already queued or running")
    if not config.TRIAGE_ENABLED:
        raise HTTPException(409, "AI review is switched off (TRIAGE_ENABLED)")
    custody.record(case_id, "ai_review_requested", request.state.user["email"])
    triage.enqueue(case_id, again=True)
    return storage.load_manifest(case_id).get("ai_review")


@router.post("/merge")
async def merge_cases_route(request: Request, body: dict = Body(...)):
    """Concatenate several already-ingested line-log cases into one new case
    and run the normal pipeline over it (rules in services/ingest/merge.py)."""
    _authorize(request, authz.MERGE)
    try:
        return await merge.merge_cases(body, request.state.user["email"])
    except merge.MergeRefused as exc:
        raise HTTPException(exc.status, exc.message)




_EVENT_FACTS: "OrderedDict[tuple, object]" = OrderedDict()
_EVENT_FACTS_MAX = 256


def _cached(case_id: str, what: tuple, compute):
    """`compute()` once per case file and question: keyed on the DuckDB file's size and
    modification time, so a re-process (a new file) is asked again."""
    try:
        st = db.db_path(case_id).stat()
    except OSError:
        return compute()
    key = (case_id, st.st_mtime_ns, st.st_size, *what)
    if key in _EVENT_FACTS:
        _EVENT_FACTS.move_to_end(key)
        return _EVENT_FACTS[key]
    value = compute()
    _EVENT_FACTS[key] = value
    while len(_EVENT_FACTS) > _EVENT_FACTS_MAX:
        _EVENT_FACTS.popitem(last=False)
    return value


@router.get("/{case_id}/events")
async def get_case_events(
    case_id: str,
    only_flagged: bool = True,
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    # "time" for the Timeline step (event time, then row); "row" is file order -
    # for the flagged lines, most severe first.
    order: str = Query("row", pattern="^(row|time)$"),
    # An event-time window, GMT+7 like every stored time: YYYY-MM-DD[THH:MM[:SS]].
    # Both ends inclusive to the precision given - "to 10:15" keeps 10:15:59.
    since: str | None = None,
    until: str | None = None,
):
    manifest = storage.load_manifest(case_id)
    if manifest is None:
        raise HTTPException(404, "Case not found")
    lo, hi = _when(since, "since"), _when(until, "until", upper=True)

    # Inside a window the counts are the window's (an event with no readable time is in none).
    # Cached per case file: the table fetches a page per screenful as it scrolls, and these
    # full-table scans gave the same answer every time (code review, 2026-11-03).
    total_rows, flagged = _cached(case_id, ("counts", lo, hi),
                                  lambda: db.window_counts(case_id, lo, hi) if lo or hi else db.counts(case_id))
    if only_flagged:
        # `total` is the number of rule-match lines (what is paged through);
        # `flagged_count` stays the number of distinct events flagged.
        page = db.list_findings(case_id, limit, offset, order="time" if order == "time" else "severity",
                                since=lo, until=hi)
        events, total = page["rows"], page["total"]
    else:
        events = db.list_raw(case_id, limit, offset, order=order, since=lo, until=hi)
        total = total_rows
    first, last = _cached(case_id, ("ts_range",), lambda: db.ts_range(case_id))

    return {
        "case_id": case_id,
        "events": events,
        "count": len(events),
        "total": total,
        "total_rows": total_rows,
        "flagged_count": flagged,
        "limit": limit,
        "offset": offset,
        # The case's first and last event time - the bounds of the filter on the page.
        "ts_first": first or None,
        "ts_last": last or None,
        "windowed": bool(lo or hi),
    }


_WHEN = re.compile(r"^(\d{4}-\d{2}-\d{2})(?:[T ](\d{2}:\d{2})(:\d{2})?(\.\d{1,6})?)?$")


def _when(text: str | None, name: str, upper: bool = False):
    """A naive GMT+7 datetime from YYYY-MM-DD[THH:MM[:SS[.ffffff]]], or None. With
    `upper`, the first instant after it at the precision written, so the end of the
    window can be exclusive (db.time_window) and still keep the whole minute or day
    the analyst named. An offset is refused rather than guessed (gotcha #21)."""
    if text is None or not text.strip():
        return None
    m = _WHEN.match(text.strip())
    if not m:
        raise HTTPException(422, f"{name} must be YYYY-MM-DD, or YYYY-MM-DDTHH:MM[:SS], in GMT+7")
    try:
        when = datetime.fromisoformat(text.strip().replace(" ", "T"))
    except ValueError:
        raise HTTPException(422, f"{name} is not a real date or time")
    if not upper:
        return when
    step = (timedelta(microseconds=1) if m.group(4) else timedelta(seconds=1) if m.group(3)
            else timedelta(minutes=1) if m.group(2) else timedelta(days=1))
    return when + step


@router.get("/{case_id}/findings/events")
async def get_finding_events(
    case_id: str,
    key: str = Query(..., max_length=300, description="finding_key: rid|srcip|username"),
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
):
    """The events behind one finding, each with the file it came from: how a
    finding is traced back to its source (FR-4.1). Not the finding's own rows
    only - `total` is how many there are, `rows` is the page asked for."""
    manifest = storage.load_manifest(case_id)
    if manifest is None:
        raise HTTPException(404, "Case not found")
    # A case refused for integrity still lists its findings, so their events
    # must open too - that is how an analyst checks them against the evidence.
    if manifest.get("status") != "ready" and not case_views.integrity_refused(manifest):
        raise HTTPException(409, f"Case is not ready yet (status: {manifest.get('status')})")
    if not re.match(rf"^{RULE_ID_PATTERN}\|", key) or key.count("|") != 2:
        raise HTTPException(400, "key must be a finding key: rid|srcip|username")
    res = await asyncio.to_thread(case_views.finding_sources, case_id, manifest, key, limit, offset)
    if not res["total"]:
        raise HTTPException(404, "No events for this finding in this case")
    return res


@router.get("/{case_id}/findings")
async def get_case_findings(case_id: str):
    """Findings collapsed to the unit an analyst actually reviews, each with
    a computed confidence and its current review status."""
    manifest = storage.load_manifest(case_id)
    if manifest is None:
        raise HTTPException(404, "Case not found")

    findings = case_views.findings_view(case_id, manifest)
    counts = review.summary(case_id, [f["key"] for f in findings])
    return {
        "case_id": case_id,
        "findings": findings,
        "count": len(findings),
        "review_summary": counts,
        # Set when the case's project is Closed: decisions are refused (409), so the page
        # disables its buttons and says why.
        "decisions_locked": projects.closed_reason(manifest),
        # The AI review's own state (docs/specs/ai_review_coverage.md): queued / running / done /
        # failed / off, with how many suggestions it has advised on.
        "ai_review": manifest.get("ai_review"),
        "lifecycle_summary": lifecycle.summary(findings, case_views.created_at(case_id, manifest)),
        "classifications": lifecycle.CLASSIFICATIONS,
        "assignees": [{"email": u["email"], "name": u.get("name") or u["email"], "role": u.get("role")}
                      for u in _case_workers()],
        # FR-5.6: the export gate reads exactly this - nothing may be left
        # Unreviewed when a final report is produced.
        "ready_for_report": counts.get(review.UNREVIEWED, 0) == 0 and bool(findings),
        "reason_codes": review.REASON_CODES,
        # The Attack timeline's stages: ATT&CK's Enterprise tactics, in its order.
        "tactic_order": [{"id": t, "ta": ta, "name": n} for t, ta, n in rule_meta.TACTIC_ORDER],
        # The detection areas in their order (areas.py), each finding's `area` names one.
        "areas": [{"id": a["id"], "name": a["name"], "about": a["about"]} for a in areas.AREAS],
        # Whether the decision history behind these statuses is untampered.
        "review_chain": review.verify(case_id),
    }


@router.get("/{case_id}/flow")
def get_case_flow(case_id: str):
    """The case as six steps and where it stands on each (case_flow.py).
    A plain `def`: it reads the case DuckDB and several logs, so FastAPI runs
    it in its threadpool rather than on the event loop."""
    manifest = storage.load_manifest(case_id)
    if manifest is None:
        raise HTTPException(404, "Case not found")
    return case_flow.build(case_id, manifest)


@router.get("/{case_id}/graph")
def get_case_graph(case_id: str):
    """The attack graph and the risk ranking of the confirmed groups, in SQL -
    the same two the narrative is built around (analysis_jobs), served without
    it, so the Attack path step never waits for the AI. Empty, with
    `undecided`, while a suggestion is not decided (case_views.attack_path)."""
    manifest = storage.load_manifest(case_id)
    if manifest is None:
        raise HTTPException(404, "Case not found")
    if not case_views.holds_findings(manifest):
        raise HTTPException(409, f"Case is not ready yet (status: {manifest.get('status')})")
    return case_views.attack_path(case_id)


@router.get("/{case_id}/graph/edge")
async def get_case_graph_edge(
    case_id: str,
    src: str = Query(..., min_length=1, max_length=300, description="the edge's `from`, as /graph names it"),
    dst: str = Query(..., min_length=1, max_length=300, description="the edge's `to`, as /graph names it"),
):
    """What happened on one edge of the attack graph: each kind of event on it, in the order it
    first happened (the Explore view's side panel). The confirmed groups only, as /graph; empty,
    with `undecided`, until every suggestion is decided."""
    manifest = storage.load_manifest(case_id)
    if manifest is None:
        raise HTTPException(404, "Case not found")
    if not case_views.holds_findings(manifest):
        raise HTTPException(409, f"Case is not ready yet (status: {manifest.get('status')})")
    return await asyncio.to_thread(case_views.edge_story, case_id, src, dst)


@router.post("/{case_id}/lifecycle")
async def change_lifecycle(case_id: str, request: Request, body: dict = Body(...)):
    """One status change or assignment on a tracked finding (lifecycle.py).
    The actor is the signed-in account; the rules are enforced here, not
    only by the UI."""
    manifest = storage.load_manifest(case_id)
    if manifest is None:
        raise HTTPException(404, "Case not found")
    _authorize(request, authz.LIFECYCLE, manifest.get("company_id"))
    # The key exactly as sent: a user name can end in a space (a Check Point
    # src_user_name did), and a stripped key then matches no finding.
    key = body.get("finding_key") or ""
    finding = next((f for f in db.collapsed_findings(case_id) if f["key"] == key), None)
    if finding is None:
        raise HTTPException(404, "Finding not found in this case")
    if not lifecycle.tracked(finding):
        raise HTTPException(400, "This finding is below the workflow threshold (high) and has no lifecycle")
    current = lifecycle.state(case_id).get(key)
    action = body.get("action") or ""
    # Which change this role may make on this finding (an analyst: their own, IAI-14).
    try:
        authz.require_lifecycle(request.state.user, action, current, body, manifest.get("company_id"))
    except authz.Forbidden as exc:
        raise HTTPException(403, str(exc))
    review_status = (review.current(case_id).get(key) or {}).get("status", review.UNREVIEWED)
    try:
        entry = lifecycle.apply(
            case_id, finding, current, action,
            request.state.user["email"], body, review_status, {u["email"] for u in _case_workers()},
        )
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    return {"entry": entry, "lifecycle": lifecycle.state(case_id).get(key)}


@router.post("/{case_id}/review")
async def record_review(case_id: str, request: Request, body: dict = Body(...)):
    """Record one review decision. Appends to the case's audit log; never
    overwrites an earlier decision.

    The actor is the signed-in account, not whatever the body says: an audit
    log whose author the client picks is not an audit log (FR-7.6)."""
    manifest = storage.load_manifest(case_id)
    if manifest is None:
        raise HTTPException(404, "Case not found")
    _authorize(request, authz.REVIEW, manifest.get("company_id"))

    key = body.get("finding_key") or ""  # as sent, never stripped (see the lifecycle route)
    if not isinstance(key, str) or not key.strip():
        raise HTTPException(400, "finding_key is required")
    if key not in {f["key"] for f in db.collapsed_findings(case_id)}:
        raise HTTPException(404, f"No finding '{key}' in this case")

    # Under the project lock, the one closing takes: a decision cannot slip in between the close's
    # "every suggestion decided" check and the project turning Closed, nor change one after it.
    with storage.PROJECT_LOCK:
        closed = projects.closed_reason(manifest)
        if closed:
            raise HTTPException(409, closed)
        try:
            entry = review.record_review(
                case_id,
                finding_key=key,
                action=(body.get("action") or "").strip(),
                actor=request.state.user["email"],
                reason_code=(body.get("reason_code") or "").strip(),
                note=body.get("note") or "",
                ai=triage.explanation_of(case_id, key),
            )
        except ValueError as exc:
            raise HTTPException(400, str(exc))
    return entry


BATCH_REVIEW_MAX = 2000


@router.post("/{case_id}/review/batch")
async def record_review_batch(case_id: str, request: Request, body: dict = Body(...)):
    """Accept several suggestions the analyst ticked, in one request (the user, 2026-11-04: on a
    case of 526 suggestions, one click each was too many). Accept only - a rejection needs its
    reason, and Modified says something changed. All or nothing: every key is checked before
    any is recorded. The review log still holds one hash-chained entry per suggestion, each
    with the signed-in actor, exactly as one at a time would write it."""
    manifest = storage.load_manifest(case_id)
    if manifest is None:
        raise HTTPException(404, "Case not found")
    _authorize(request, authz.REVIEW, manifest.get("company_id"))
    if (body.get("action") or "").strip() != "accept":
        raise HTTPException(400, "only 'accept' is taken for several suggestions at once")
    keys = body.get("finding_keys")
    if not isinstance(keys, list) or not keys or not all(isinstance(k, str) and k.strip() for k in keys):
        raise HTTPException(400, "finding_keys must be a non-empty list of keys")
    if len(keys) > BATCH_REVIEW_MAX:
        raise HTTPException(400, f"at most {BATCH_REVIEW_MAX} suggestions at once")
    keys = list(dict.fromkeys(keys))  # a key ticked twice is recorded once
    known = {f["key"] for f in db.collapsed_findings(case_id)}
    missing = [k for k in keys if k not in known]
    if missing:
        raise HTTPException(404, f"No finding '{missing[0]}' in this case" +
                            (f" (and {len(missing) - 1} more)" if len(missing) > 1 else ""))
    ai = triage.explanations_of(case_id, keys)
    with storage.PROJECT_LOCK:
        closed = projects.closed_reason(manifest)
        if closed:
            raise HTTPException(409, closed)
        # Only suggestions not decided yet: a page left open while someone else decided one
        # must not overturn that decision. One at a time (POST /review) can still change it.
        state = review.current(case_id)
        decided = [k for k in keys if (state.get(k) or {}).get("status", review.UNREVIEWED)
                   != review.UNREVIEWED]
        if decided:
            raise HTTPException(409, f"'{decided[0]}' was decided meanwhile" +
                                (f" (and {len(decided) - 1} more)" if len(decided) > 1 else "") +
                                "; nothing was recorded")
        entries = review.accept_many(case_id, keys, request.state.user["email"], ai)
    return {"recorded": len(entries), "entries": entries}


@router.get("/{case_id}/review-log")
async def get_review_log(case_id: str):
    """The full decision history for this case, oldest first (audit trail)."""
    if storage.load_manifest(case_id) is None:
        raise HTTPException(404, "Case not found")
    return {"case_id": case_id, "entries": review.log(case_id), "chain": review.verify(case_id)}


@router.get("/{case_id}/analysis")
async def get_case_analysis(case_id: str):
    """Poll point for both the fast path and a queued map-reduce job.

    How a caller tells the three states apart:
      404                                  -> never analysed, none queued
      200 + analysis_status "ready"        -> the analysis (as before)
      202 + analysis_status "running"      -> queued, nothing cached yet
      200 + analysis_status "running"      -> queued, an OLDER analysis is
                                              being returned meanwhile
      200 + analysis_status "failed"       -> the queued job gave up; `summary`
                                              carries the reason
    """
    manifest = storage.load_manifest(case_id)
    if manifest is None:
        raise HTTPException(404, "Case not found")

    job = storage.load_analysis_job(case_id)
    result = storage.load_analysis(case_id)

    if result is not None:
        # Every existing key is untouched; only the status fields are added.
        result["analysis_status"] = "running" if analysis_jobs.job_running(job) else "ready"
        if analysis_jobs.job_running(job):
            result["analysis_job"] = job
        return result

    if analysis_jobs.job_running(job):
        return JSONResponse(analysis_jobs.job_view(job), status_code=202)
    if job and job.get("status") == "failed":
        return analysis_jobs.job_view(job)

    raise HTTPException(404, "No analysis yet for this case - POST /analyze first")


@router.post("/{case_id}/analyze")
async def analyze_case(case_id: str, request: Request, background_tasks: BackgroundTasks, force: bool = False):
    """Write the narrative for this case.

    Small cases (evidence that fits one model call) are answered inline, 200,
    exactly as before. A case with more distinct findings than one call can
    hold is queued instead: N batch calls plus one synthesis call at roughly
    one call's worth of output budget per minute is minutes of wall clock, far
    too long to hold an HTTP request open, so it returns 202 immediately and
    the client polls GET .../analysis.
    """
    manifest = storage.load_manifest(case_id)
    if manifest is None:
        raise HTTPException(404, "Case not found")
    _authorize(request, authz.ANALYZE, manifest.get("company_id"))
    if manifest.get("status") != "ready":
        raise HTTPException(409, f"Case is not ready yet (status: {manifest.get('status')})")

    # A job already in flight wins over any new request, force or not: a
    # second one would race the first for the same per-minute token budget and
    # both would crawl.
    job = storage.load_analysis_job(case_id)
    if analysis_jobs.job_running(job):
        return JSONResponse(dict(analysis_jobs.job_view(job), already_running=True), status_code=202)

    if not force:
        cached = storage.load_analysis(case_id)
        if cached is not None:
            cached["analysis_status"] = "ready"
            return cached

    distinct_total = db.distinct_finding_count(case_id)
    plan = analysis.plan_map_reduce(distinct_total)

    if plan["needed"]:
        job = storage.save_analysis_job(case_id, {
            "status": "running",
            "mode": "map_reduce",
            "step": "queued",
            "chunks_total": plan["chunks"],
            "chunks_done": 0,
            "pool_size": plan["pool_size"],
            "distinct_total": distinct_total,
            "map_reduce_capped": plan["capped"],
            "expected_groq_calls": plan["calls"],
            # ~1 call's worth of output budget a minute, so N+1 calls is
            # roughly N+1 minutes. Stated so the caller knows what to expect
            # from polling rather than inferring it from silence.
            "estimated_seconds": plan["calls"] * 60,
            "started_at": datetime.now(timezone.utc).isoformat(),
            "error": None,
        })
        background_tasks.add_task(analysis_jobs.run_map_reduce_job, case_id, plan)
        return JSONResponse(analysis_jobs.job_view(job), status_code=202)

    # Fast path, unchanged: one SQL query collapses repeats and returns only
    # the most severe distinct findings, and one call writes the narrative.
    events = db.top_distinct_findings(case_id, config.MAX_EVENTS_FOR_ANALYSIS)
    _, flagged = db.counts(case_id)
    graph, profiles, risk = analysis_jobs.sql_context(case_id, events)

    try:
        result = await analysis.run_analysis(
            case_id, events, distinct_total, flagged, graph=graph,
            profiles=profiles, risk=risk, veris=case_views.veris_line(case_id),
            escalations=db.escalation_paths(case_id),
        )
    except analysis.AnalysisNotConfigured as exc:
        raise HTTPException(501, str(exc))
    except analysis.AnalysisRateLimited as exc:
        headers = {"Retry-After": str(int(exc.retry_after) + 1)} if exc.retry_after else None
        raise HTTPException(429, str(exc), headers=headers)
    except analysis.AnalysisError as exc:
        raise HTTPException(502, str(exc))

    storage.save_analysis(case_id, result)
    result["analysis_status"] = "ready"
    return result
