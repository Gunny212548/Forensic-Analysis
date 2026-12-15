import asyncio
import json
import re
import threading
from collections import OrderedDict

from fastapi import APIRouter, Body, HTTPException, Query, Request
from fastapi.responses import JSONResponse

from .. import config
from ..services.access import auth, authz
from ..services.ai import llm_settings, triage
from ..services.case import case_delete, case_flow, case_views, investigation, projects, window
from ..services.detection import profiles
from ..services.findings import lifecycle, review
from ..services.ingest import merge, provenance, universal
from ..services.report import attack_layer, stix_export, veris
from ..services.store import activity_log, custody, db, jobs, storage
from ..services.findings import finding_queries
from ..services.case import event_queries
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
    (manager and analyst; admin has no customer-data permissions)."""
    return [u for u in sorted(auth.load_users().values(), key=lambda u: u["email"])
            if authz.can(u, authz.REVIEW) and not u.get("disabled")]


def _public_manifest(manifest: dict) -> dict:
    """Strip internal server stack traces before returning a case manifest over HTTP."""
    return storage.public_manifest(manifest)


@router.get("")
def list_cases(request: Request, company_id: str | None = None):
    _authorize(request, authz.READ, company_id)
    if company_id is not None:
        if storage.load_company(company_id) is None:
            raise HTTPException(404, "Customer not found")
        return [_public_manifest(m) for m in storage.list_manifests(company_id)]
    user = request.state.user
    return [_public_manifest(m) for m in storage.list_manifests()
            if authz.can(user, authz.READ, m.get("company_id"))]


@router.get("/{case_id}")
def get_case(case_id: str, request: Request):
    _authorize(request, authz.READ)
    manifest = storage.load_manifest(case_id)
    if manifest is None:
        raise HTTPException(404, "Evidence not found")
    _authorize(request, authz.READ, manifest.get("company_id"))
    return _public_manifest(manifest)


# Behaviour profiles (profiles.py): kind -> (one, highest-on-a-fact, the facts it ranks).
_PROFILE_KINDS = {
    "source": (profiles.source, profiles.sources_by, profiles.RANKED),
    "account": (profiles.account, profiles.accounts_by, profiles.RANKED_ACCOUNT),
}


@router.get("/{case_id}/profiles/{kind}")
def list_profiles(
    case_id: str,
    kind: str,
    request: Request,
    by: str = Query("fail_max_10m"),
    limit: int = Query(20, ge=1, le=200),
):
    """Source addresses or accounts highest on one profile fact."""
    manifest = storage.load_manifest(case_id)
    if manifest is None:
        raise HTTPException(404, "Evidence not found")
    _authorize(request, authz.READ, manifest.get("company_id"))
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
def get_profile(case_id: str, kind: str, value: str, request: Request):
    """One source address's or account's behaviour profile - layer C facts,
    not a verdict."""
    manifest = storage.load_manifest(case_id)
    if manifest is None:
        raise HTTPException(404, "Evidence not found")
    _authorize(request, authz.READ, manifest.get("company_id"))
    if kind not in _PROFILE_KINDS:
        raise HTTPException(404, f"No {kind} profiles - kinds are {sorted(_PROFILE_KINDS)}")
    try:
        found = _PROFILE_KINDS[kind][0](case_id, value)
    except LookupError as exc:
        raise HTTPException(409, str(exc))
    if found is None:
        raise HTTPException(404, f"No events for {kind} {value} in this evidence")
    return found


def _raw_file(case_id: str):
    """The preserved original, whatever its extension (.csv, .log.gz, .zip)."""
    return storage.raw_file(case_id)


@router.get("/{case_id}/attack-layer")
def get_attack_layer(case_id: str, request: Request):
    """The case's techniques as an ATT&CK Navigator layer (format 4.5),
    served as a download (services/report/attack_layer.py)."""
    manifest = storage.load_manifest(case_id)
    if manifest is None:
        raise HTTPException(404, "Evidence not found")
    _authorize(request, authz.READ, manifest.get("company_id"))
    # A failed case may still hold findings from an earlier run - including
    # one refused because its evidence changed (custody.py). Exporting those
    # would hand on findings the tool itself no longer stands behind.
    if manifest.get("status") != "ready":
        raise HTTPException(409, f"The evidence is {manifest.get('status')}, not processed - nothing to export")
    if universal.has_inferred(manifest):
        raise HTTPException(409, "Column mapping is inferred and not confirmed yet - confirm or reject before exporting")
    layer = attack_layer.build(case_id, manifest)
    activity_log.record(
        "evidence_exported",
        request.state.user["email"],
        case_id=case_id,
        company_id=manifest.get("company_id"),
        format="attack_layer",
    )
    return JSONResponse(
        layer,
        headers={"Content-Disposition": f'attachment; filename="{case_id}-attack-layer.json"'},
    )


@router.get("/{case_id}/stix")
def get_stix(case_id: str, request: Request):
    """The case as a STIX 2.1 bundle, served as a download
    (services/report/stix_export.py). Ready cases only, as the layer export."""
    manifest = storage.load_manifest(case_id)
    if manifest is None:
        raise HTTPException(404, "Evidence not found")
    _authorize(request, authz.READ, manifest.get("company_id"))
    if manifest.get("status") != "ready":
        raise HTTPException(409, f"The evidence is {manifest.get('status')}, not processed - nothing to export")
    if universal.has_inferred(manifest):
        raise HTTPException(409, "Column mapping is inferred and not confirmed yet - confirm or reject before exporting")
    bundle = stix_export.build(case_id, manifest, case_views.findings_view(case_id, manifest),
                               case_views.created_at(case_id, manifest))
    activity_log.record(
        "evidence_exported",
        request.state.user["email"],
        case_id=case_id,
        company_id=manifest.get("company_id"),
        format="stix",
    )
    return JSONResponse(
        bundle,
        headers={"Content-Disposition": f'attachment; filename="{case_id}-stix21.json"'},
    )


@router.get("/{case_id}/veris")
def get_veris(case_id: str, request: Request, preview: bool = False):
    """The case as a VERIS 1.4 incident record (services/report/veris.py), as a
    download. 409 unless the case is ready and has high/critical findings.
    Pass `?preview=1` from the UI panel so passive previews do not pollute the
    export audit log."""
    manifest = storage.load_manifest(case_id)
    if manifest is None:
        raise HTTPException(404, "Evidence not found")
    _authorize(request, authz.READ, manifest.get("company_id"))
    if manifest.get("status") != "ready":
        raise HTTPException(409, f"The evidence is {manifest.get('status')}, not processed - nothing to export")
    if universal.has_inferred(manifest):
        raise HTTPException(409, "Column mapping is inferred and not confirmed yet - confirm or reject before exporting")
    record = veris.build(case_id, manifest, case_views.findings_view(case_id, manifest))
    if record is None:
        raise HTTPException(409, "No high or critical finding - there is no incident to classify")
    if not preview:
        activity_log.record(
            "evidence_exported",
            request.state.user["email"],
            case_id=case_id,
            company_id=manifest.get("company_id"),
            format="veris",
        )
    headers = {} if preview else {"Content-Disposition": f'attachment; filename="{case_id}-veris.json"'}
    return JSONResponse(record, headers=headers)


@router.get("/{case_id}/custody")
def get_custody(case_id: str, request: Request):
    """The evidence digest and the full chain-of-custody log, with the log's
    own hash chain checked on every read (custody.py)."""
    manifest = storage.load_manifest(case_id)
    if manifest is None:
        raise HTTPException(404, "Evidence not found")
    _authorize(request, authz.READ, manifest.get("company_id"))
    return case_views.custody_view(case_id, manifest)


@router.post("/{case_id}/verify")
async def verify_evidence(case_id: str, request: Request):
    """Re-compute the preserved file's SHA-256 now, on demand, and record the
    check - who asked, when, and whether it matched - in the custody log."""
    manifest = storage.load_manifest(case_id)
    if manifest is None:
        raise HTTPException(404, "Evidence not found")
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
    """Delete the case and its evidence for good (docs/specs/case_delete.md): manager
    only; refused while it is processed or analysed. The deletion
    is recorded, hash-chained, in the customer's deleted/log.jsonl."""
    _authorize(request, authz.DELETE_CASE)
    manifest = storage.load_manifest(case_id)
    if manifest is None:
        raise HTTPException(404, "Evidence not found")
    _authorize(request, authz.DELETE_CASE, manifest.get("company_id"))
    try:
        record = await asyncio.to_thread(case_delete.delete, case_id, request.state.user["email"])
    except case_delete.Busy as exc:
        raise HTTPException(409, str(exc))
    except LookupError:
        raise HTTPException(404, "Evidence not found")
    return {"deleted": case_id, "record": record}


@router.get("/{case_id}/ingest")
def get_ingest(case_id: str, request: Request):
    """What the Ingest step shows beyond custody (story 3): the investigation's
    question, each evidence item's provenance and the time settings its last
    run applied, a duplicate upload, and the reproducibility record."""
    manifest = storage.load_manifest(case_id)
    if manifest is None:
        raise HTTPException(404, "Evidence not found")
    _authorize(request, authz.READ, manifest.get("company_id"))
    return case_views.ingest_view(case_id, manifest)


@router.put("/{case_id}/question")
def put_question(case_id: str, request: Request, body: dict = Body(...)):
    """The question of the investigation this case belongs to - its project's,
    or its own when it has no project (investigation.py). Only the fields sent
    change; each change is a hash-chained line."""
    manifest = storage.load_manifest(case_id)
    if manifest is None:
        raise HTTPException(404, "Evidence not found")
    _authorize(request, authz.QUESTION, manifest.get("company_id"))
    try:
        return investigation.save(case_id, body, request.state.user["email"])
    except ValueError as exc:
        raise HTTPException(400, str(exc))


@router.put("/{case_id}/provenance")
def put_provenance(case_id: str, request: Request, body: dict = Body(...),
                         item: str | None = Query(None, max_length=512)):
    """One evidence item's provenance (provenance.py); `item` names a zip
    member. A changed zone or clock offset applies on the next re-process,
    which the response says is needed - nothing re-processes on its own."""
    manifest = storage.load_manifest(case_id)
    if manifest is None:
        raise HTTPException(404, "Evidence not found")
    _authorize(request, authz.PROVENANCE, manifest.get("company_id"))
    with storage.PROJECT_LOCK:
        manifest = storage.load_manifest(case_id)
        if manifest is None:
            raise HTTPException(404, "Evidence not found")
        closed = projects.closed_reason(manifest)
        if closed:
            raise HTTPException(409, closed)
        try:
            return provenance.save(case_id, item, body, request.state.user["email"])
        except LookupError as exc:
            raise HTTPException(404, str(exc))
        except ValueError as exc:
            raise HTTPException(400, str(exc))


@router.post("/{case_id}/reprocess")
def reprocess(case_id: str, request: Request, body: dict = Body(default={})):
    """Run the pipeline again over the preserved original (ACPO principle 3).
    Review decisions survive: they are keyed by finding, not stored in the
    case DuckDB (gotcha #19)."""
    manifest = storage.load_manifest(case_id)
    if manifest is None:
        raise HTTPException(404, "Evidence not found")
    _authorize(request, authz.REPROCESS, manifest.get("company_id"))
    # Project lock outer to case lock: prevents reprocessing inside a Closed project and serializes
    # concurrent requests in the thread pool (gotcha #87).
    with storage.PROJECT_LOCK, storage.case_lock(case_id):
        manifest = storage.load_manifest(case_id)
        if manifest is None:
            raise HTTPException(404, "Evidence not found")
        closed = projects.closed_reason(manifest)
        if closed:
            raise HTTPException(409, closed)
        if manifest.get("status") in ("queued", "processing"):
            raise HTTPException(409, "The evidence is already queued or processing")
        raw = _raw_file(case_id)
        if raw is None:
            raise HTTPException(409, "The preserved original file is missing")
        prev_status = manifest.get("status")
        if prev_status != "queued":
            storage.update_status(case_id, "queued")
        try:
            jobs.submit(case_id, raw, manifest["file_kind"])
        except jobs.JobActive as exc:
            if prev_status and prev_status != "queued":
                storage.update_status(case_id, prev_status)
            raise HTTPException(409, str(exc))
        reason = str(body.get("reason") or "").strip()[:500] or "analyst request"
        custody.record(case_id, "reprocess_requested", request.state.user["email"], reason=reason)
    return _public_manifest(storage.load_manifest(case_id))


@router.post("/{case_id}/ai-review")
def ai_review_again(case_id: str, request: Request):
    """Send the suggestions that have no AI advice yet - a failed call, a review cut short - to
    the model again (docs/specs/ai_review_coverage.md C-D4, Q103). Nothing else is re-sent."""
    manifest = storage.load_manifest(case_id)
    if manifest is None:
        raise HTTPException(404, "Evidence not found")
    _authorize(request, authz.REPROCESS, manifest.get("company_id"))
    if manifest.get("status") != "ready":
        raise HTTPException(409, "The evidence is not processed yet")
    if (manifest.get("ai_review") or {}).get("status") in ("queued", "running"):
        raise HTTPException(409, "The AI review is already queued or running")
    if not config.TRIAGE_ENABLED:
        raise HTTPException(409, "AI review is switched off (TRIAGE_ENABLED)")
    if llm_settings.active() is None:
        raise HTTPException(409, f"The AI is off: {llm_settings.OFF_REASON}")
    custody.record(case_id, "ai_review_requested", request.state.user["email"])
    triage.enqueue(case_id, again=True)
    return storage.load_manifest(case_id).get("ai_review")


@router.post("/{case_id}/ai-review/stop")
def ai_review_stop(case_id: str, request: Request):
    """Stop a queued or running background AI review for one evidence file, keeping completed advice."""
    manifest = storage.load_manifest(case_id)
    if manifest is None:
        raise HTTPException(404, "Evidence not found")
    _authorize(request, authz.REPROCESS, manifest.get("company_id"))
    if (manifest.get("ai_review") or {}).get("status") not in ("queued", "running"):
        return manifest.get("ai_review") or {"status": "stopped"}
    actor = request.state.user["email"]
    custody.record(case_id, "ai_review_stopped", actor)
    return triage.cancel(case_id, actor=actor)


@router.post("/merge")
async def merge_cases_route(request: Request, body: dict = Body(...)):
    """Concatenate several already-ingested line-log cases into one new case
    and run the normal pipeline over it (rules in services/ingest/merge.py)."""
    if not isinstance(body, dict):
        raise HTTPException(400, "Request body must be a JSON object")
    raw_company_id = body.get("company_id")
    if raw_company_id is not None and not isinstance(raw_company_id, str):
        raise HTTPException(400, "company_id must be a string")
    raw_case_ids = body.get("case_ids")
    if raw_case_ids is not None:
        if not isinstance(raw_case_ids, list) or not all(isinstance(c, str) for c in raw_case_ids):
            raise HTTPException(400, "case_ids must be a list of case ID strings")
    checked_companies: set[str | None] = set()
    if raw_company_id:
        checked_companies.add(raw_company_id)
    if raw_case_ids:
        for cid in raw_case_ids:
            m = storage.load_manifest(cid)
            if m is not None:
                checked_companies.add(m.get("company_id"))
    if not checked_companies:
        _authorize(request, authz.MERGE)
    else:
        for co_id in checked_companies:
            _authorize(request, authz.MERGE, co_id)
    try:
        return _public_manifest(await merge.merge_cases(body, request.state.user["email"]))
    except merge.MergeRefused as exc:
        raise HTTPException(exc.status, exc.message)


_EVENT_FACTS: "OrderedDict[tuple, object]" = OrderedDict()
_EVENT_FACTS_LOCK = threading.Lock()
_EVENT_FACTS_MAX = 256


def _cached(case_id: str, what: tuple, compute):
    """`compute()` once per case file and question: keyed on the DuckDB file's size and
    modification time, so a re-process (a new file) is asked again."""
    try:
        st = db.db_path(case_id).stat()
    except OSError:
        return compute()
    key = (case_id, st.st_mtime_ns, st.st_size, *what)
    with _EVENT_FACTS_LOCK:
        if key in _EVENT_FACTS:
            _EVENT_FACTS.move_to_end(key)
            return _EVENT_FACTS[key]
    value = compute()
    with _EVENT_FACTS_LOCK:
        _EVENT_FACTS[key] = value
        _EVENT_FACTS.move_to_end(key)
        while len(_EVENT_FACTS) > _EVENT_FACTS_MAX:
            _EVENT_FACTS.popitem(last=False)
    return value


@router.get("/{case_id}/events")
def get_case_events(
    case_id: str,
    request: Request,
    only_flagged: bool = True,
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0, le=500_000),
    # "time" for the Timeline step (event time, then row); "row" is file order -
    # for the flagged lines, most severe first.
    order: str = Query("row", pattern="^(row|time)$"),
    # An event-time window, GMT+7 like every stored time: YYYY-MM-DD[THH:MM[:SS]].
    # Both ends inclusive to the precision given - "to 10:15" keeps 10:15:59.
    since: str | None = None,
    until: str | None = None,
    q: str | None = Query(None, max_length=200),
):
    manifest = storage.load_manifest(case_id)
    if manifest is None:
        raise HTTPException(404, "Evidence not found")
    _authorize(request, authz.READ, manifest.get("company_id"))
    try:
        lo, hi = window.window(since, until)
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    q_clean = (q or "").strip() or None

    # Inside a window or search the counts are the filtered ones (an event with no readable time is in no window).
    # Cached per case file: the table fetches a page per screenful as it scrolls, and these
    # full-table scans gave the same answer every time (code review, 2026-11-03).
    total_rows, flagged = _cached(case_id, ("counts", lo, hi, q_clean),
                                  lambda: db.window_counts(case_id, lo, hi, q_clean)
                                  if (lo or hi or q_clean) else db.counts(case_id))
    if only_flagged:
        # `total` is the number of rule-match lines (what is paged through);
        # `flagged_count` stays the number of distinct events flagged.
        page = finding_queries.list_findings(case_id, limit, offset, order="time" if order == "time" else "severity",
                                             since=lo, until=hi, q=q_clean)
        events, total = page["rows"], page["total"]
    else:
        events = event_queries.list_raw(case_id, limit, offset, order=order, since=lo, until=hi, q=q_clean)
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
        "q": q_clean or "",
    }


@router.get("/{case_id}/findings/events")
async def get_finding_events(
    case_id: str,
    request: Request,
    key: str = Query(..., max_length=300, description="finding_key: rid|srcip|username"),
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0, le=500_000),
):
    """The events behind one finding, each with the file it came from: how a
    finding is traced back to its source (FR-4.1). Not the finding's own rows
    only - `total` is how many there are, `rows` is the page asked for."""
    manifest = storage.load_manifest(case_id)
    if manifest is None:
        raise HTTPException(404, "Evidence not found")
    _authorize(request, authz.READ, manifest.get("company_id"))
    # A case refused for integrity still lists its findings, so their events
    # must open too - that is how an analyst checks them against the evidence.
    if manifest.get("status") != "ready" and not case_views.integrity_refused(manifest):
        raise HTTPException(409, f"The evidence is not processed yet (status: {manifest.get('status')})")
    if not re.match(rf"^{RULE_ID_PATTERN}\|", key) or key.count("|") != 2:
        raise HTTPException(400, "key must be a finding key: rid|srcip|username")
    res = await asyncio.to_thread(case_views.finding_sources, case_id, manifest, key, limit, offset)
    if not res["total"]:
        raise HTTPException(404, "No events for this finding in this evidence")
    return res


@router.get("/{case_id}/findings")
def get_case_findings(case_id: str, request: Request):
    """Findings collapsed to the unit an analyst actually reviews, each with
    a computed confidence and its current review status."""
    manifest = storage.load_manifest(case_id)
    if manifest is None:
        raise HTTPException(404, "Evidence not found")
    _authorize(request, authz.READ, manifest.get("company_id"))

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
        # FR-5.6 + universal_ingest.md U8: nothing may be left Unreviewed and no item may
        # remain with an unconfirmed `inferred` mapping when a final report is produced.
        "ready_for_report": (
            counts.get(review.UNREVIEWED, 0) == 0
            and bool(findings)
            and not universal.has_inferred(manifest)
        ),
        "reason_codes": review.REASON_CODES,
        # The Attack timeline's stages: ATT&CK's Enterprise tactics, in its order.
        "tactic_order": [{"id": t, "ta": ta, "name": n} for t, ta, n in rule_meta.TACTIC_ORDER],
        # The detection areas in their order (areas.py), each finding's `area` names one.
        "areas": [{"id": a["id"], "name": a["name"], "about": a["about"]} for a in areas.AREAS],
        # Whether the decision history behind these statuses is untampered.
        "review_chain": review.verify(case_id),
    }


@router.get("/{case_id}/flow")
def get_case_flow(case_id: str, request: Request):
    """The case as six steps and where it stands on each (case_flow.py).
    A plain `def`: it reads the case DuckDB and several logs, so FastAPI runs
    it in its threadpool rather than on the event loop."""
    manifest = storage.load_manifest(case_id)
    if manifest is None:
        raise HTTPException(404, "Evidence not found")
    _authorize(request, authz.READ, manifest.get("company_id"))
    return case_flow.build(case_id, manifest)


@router.get("/{case_id}/graph")
def get_case_graph(case_id: str, request: Request):
    """The attack graph and the risk ranking of the confirmed groups, in SQL -
    no AI involved (gotcha #10). Empty, with
    `undecided`, while a suggestion is not decided (case_views.attack_path)."""
    manifest = storage.load_manifest(case_id)
    if manifest is None:
        raise HTTPException(404, "Evidence not found")
    _authorize(request, authz.READ, manifest.get("company_id"))
    if not case_views.holds_findings(manifest):
        raise HTTPException(409, f"The evidence is not processed yet (status: {manifest.get('status')})")
    return case_views.attack_path(case_id)


@router.get("/{case_id}/graph/edge")
async def get_case_graph_edge(
    case_id: str,
    request: Request,
    src: str = Query(..., min_length=1, max_length=300, description="the edge's `from`, as /graph names it"),
    dst: str = Query(..., min_length=1, max_length=300, description="the edge's `to`, as /graph names it"),
):
    """What happened on one edge of the attack graph: each kind of event on it, in the order it
    first happened (the Explore view's side panel). The confirmed groups only, as /graph; empty,
    with `undecided`, until every suggestion is decided."""
    manifest = storage.load_manifest(case_id)
    if manifest is None:
        raise HTTPException(404, "Evidence not found")
    _authorize(request, authz.READ, manifest.get("company_id"))
    if not case_views.holds_findings(manifest):
        raise HTTPException(409, f"The evidence is not processed yet (status: {manifest.get('status')})")
    return await asyncio.to_thread(case_views.edge_story, case_id, src, dst)


@router.post("/{case_id}/lifecycle")
def change_lifecycle(case_id: str, request: Request, body: dict = Body(...)):
    """One status change or assignment on a tracked finding (lifecycle.py).
    The actor is the signed-in account; the rules are enforced here, not
    only by the UI."""
    manifest = storage.load_manifest(case_id)
    if manifest is None:
        raise HTTPException(404, "Evidence not found")
    _authorize(request, authz.LIFECYCLE, manifest.get("company_id"))
    # The key exactly as sent: a user name can end in a space (a Check Point
    # src_user_name did), and a stripped key then matches no finding.
    key = body.get("finding_key") or ""
    finding = next((f for f in finding_queries.collapsed_findings(case_id) if f["key"] == key), None)
    if finding is None:
        raise HTTPException(404, "Finding not found in this evidence")
    action = body.get("action")
    if not isinstance(action, str) or not action.strip():
        raise HTTPException(400, "action is required")
    action = action.strip()
    # Read, check and append under PROJECT_LOCK -> case_lock: a closed project stays frozen,
    # and two concurrent changes to one finding cannot both pass from the same state (gotcha #87).
    with storage.PROJECT_LOCK, storage.case_lock(case_id):
        manifest = storage.load_manifest(case_id)
        if manifest is None:
            raise HTTPException(404, "Evidence not found")
        closed = projects.closed_reason(manifest)
        if closed:
            raise HTTPException(409, closed)
        if not lifecycle.tracked(finding):
            raise HTTPException(400, "This finding is below the workflow threshold (high) and has no lifecycle")
        current = lifecycle.state(case_id).get(key)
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
def record_review(case_id: str, request: Request, body: dict = Body(...)):
    """Record one review decision. Appends to the case's audit log; never
    overwrites an earlier decision.

    The actor is the signed-in account, not whatever the body says: an audit
    log whose author the client picks is not an audit log (FR-7.6)."""
    manifest = storage.load_manifest(case_id)
    if manifest is None:
        raise HTTPException(404, "Evidence not found")
    _authorize(request, authz.REVIEW, manifest.get("company_id"))

    key = body.get("finding_key") or ""  # as sent, never stripped (see the lifecycle route)
    if not isinstance(key, str) or not key.strip():
        raise HTTPException(400, "finding_key is required")
    action = body.get("action")
    reason_code = body.get("reason_code") or ""
    note = body.get("note") or ""
    if not isinstance(action, str) or not isinstance(reason_code, str) or not isinstance(note, str):
        raise HTTPException(400, "action, reason_code and note must be text")
    if key not in {f["key"] for f in finding_queries.collapsed_findings(case_id)}:
        raise HTTPException(404, f"No finding '{key}' in this evidence")

    # Under the project lock, the one closing takes: a decision cannot slip in between the close's
    # "every suggestion decided" check and the project turning Closed, nor change one after it.
    with storage.PROJECT_LOCK:
        manifest = storage.load_manifest(case_id)
        if manifest is None:
            raise HTTPException(404, "Evidence not found")
        closed = projects.closed_reason(manifest)
        if closed:
            raise HTTPException(409, closed)
        try:
            entry = review.record_review(
                case_id,
                finding_key=key,
                action=action.strip(),
                actor=request.state.user["email"],
                reason_code=reason_code.strip(),
                note=note,
                ai=triage.explanation_of(case_id, key),
            )
        except ValueError as exc:
            raise HTTPException(400, str(exc))
    return entry


BATCH_REVIEW_MAX = 2000


@router.post("/{case_id}/review/batch")
def record_review_batch(case_id: str, request: Request, body: dict = Body(...)):
    """Accept or reject several suggestions the analyst ticked, in one request (the user,
    2026-11-04: on a case of 526 suggestions, one click each was too many). Rejecting in bulk
    still requires a structured reason_code (FR-4.6). All or nothing: every key is checked
    before any is recorded. The review log still holds one hash-chained entry per suggestion,
    each with the signed-in actor, exactly as one at a time would write it."""
    manifest = storage.load_manifest(case_id)
    if manifest is None:
        raise HTTPException(404, "Evidence not found")
    _authorize(request, authz.REVIEW, manifest.get("company_id"))
    raw_action = body.get("action")
    action = raw_action.strip() if isinstance(raw_action, str) else ""
    if action not in ("accept", "reject"):
        raise HTTPException(400, "action must be 'accept' or 'reject' for batch review")
    reason_code = body.get("reason_code") or ""
    note = body.get("note") or ""
    if not isinstance(reason_code, str) or not isinstance(note, str):
        raise HTTPException(400, "reason_code and note must be text")
    reason_code = reason_code.strip()
    if action == "reject" and reason_code not in review.REASON_CODES:
        raise HTTPException(400, "rejecting a batch requires a valid reason_code")
    keys = body.get("finding_keys")
    if not isinstance(keys, list) or not keys or not all(isinstance(k, str) and k.strip() for k in keys):
        raise HTTPException(400, "finding_keys must be a non-empty list of keys")
    if len(keys) > BATCH_REVIEW_MAX:
        raise HTTPException(400, f"at most {BATCH_REVIEW_MAX} suggestions at once")
    keys = list(dict.fromkeys(keys))  # a key ticked twice is recorded once
    known = {f["key"] for f in finding_queries.collapsed_findings(case_id)}
    missing = [k for k in keys if k not in known]
    if missing:
        raise HTTPException(404, f"No finding '{missing[0]}' in this evidence" +
                            (f" (and {len(missing) - 1} more)" if len(missing) > 1 else ""))
    ai = triage.explanations_of(case_id, keys)
    with storage.PROJECT_LOCK:
        manifest = storage.load_manifest(case_id)
        if manifest is None:
            raise HTTPException(404, "Evidence not found")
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
        if action == "accept":
            entries = review.accept_many(case_id, keys, request.state.user["email"], ai)
        else:
            entries = review.reject_many(case_id, keys, request.state.user["email"],
                                         reason_code, note, ai)
    return {"recorded": len(entries), "entries": entries}


@router.post("/{case_id}/events/review")
def record_event_review(case_id: str, request: Request, body: dict = Body(...)):
    """The analyst's decision on events reached by following a lead: "attack" (an attack event,
    drawn on the Attack timeline and path), "unrelated", or "unreview" (docs/specs/attack_tracking.md
    AT-D6). One hash-chained line for the rows given; the actor is the signed-in account. A lead is
    not a suggestion: this never decides one, and no suggestion waits for it (AT-D8)."""
    manifest = storage.load_manifest(case_id)
    if manifest is None:
        raise HTTPException(404, "Evidence not found")
    _authorize(request, authz.REVIEW, manifest.get("company_id"))
    raw_action = body.get("action")
    if not isinstance(raw_action, str):
        raise HTTPException(400, "action must be text")
    rows = body.get("row_ids")
    if (not isinstance(rows, list) or not 0 < len(rows) <= review.EVENT_ROWS_MAX
            or not all(isinstance(r, int) and not isinstance(r, bool) and 0 <= r < (1 << 63) for r in rows)):
        raise HTTPException(400, f"row_ids must be a list of 1 to {review.EVENT_ROWS_MAX} row ids")
    origin = body.get("origin")
    if origin is not None and (not isinstance(origin, dict) or len(json.dumps(origin)) > 4000):
        raise HTTPException(400, "origin must be a small object")
    rows = sorted(set(rows))
    if not db.db_path(case_id).exists():
        raise HTTPException(409, "This evidence has no events yet")
    con = db.connect(case_id, read_only=True)
    try:
        found = con.execute("SELECT count(*) FROM raw_events WHERE row_id IN "
                            "(SELECT unnest(from_json(?, '[\"BIGINT\"]')))", [json.dumps(rows)]).fetchone()[0]
    finally:
        con.close()
    if found != len(rows):
        raise HTTPException(404, "Some of these events are not in this evidence")
    with storage.PROJECT_LOCK:
        manifest = storage.load_manifest(case_id)
        if manifest is None:
            raise HTTPException(404, "Evidence not found")
        closed = projects.closed_reason(manifest)
        if closed:
            raise HTTPException(409, closed)
        try:
            entry = review.record_events(case_id, rows, raw_action.strip(),
                                         request.state.user["email"], origin)
        except ValueError as exc:
            raise HTTPException(400, str(exc))
    return {"entry": entry}


@router.get("/{case_id}/review-log")
def get_review_log(case_id: str, request: Request):
    """The full decision history for this case, oldest first (audit trail)."""
    manifest = storage.load_manifest(case_id)
    if manifest is None:
        raise HTTPException(404, "Evidence not found")
    _authorize(request, authz.READ, manifest.get("company_id"))
    return {"case_id": case_id, "entries": review.log(case_id), "chain": review.verify(case_id)}
