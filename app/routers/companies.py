import asyncio
import json
import re

from fastapi import APIRouter, Body, HTTPException, Query, Request
from fastapi.responses import Response
from pydantic import BaseModel

from ..services.access import authz
from ..services.case import case_flow, customer_delete, overview, projects, retention, task_iocs, task_views, tracking, window
from ..services.store import activity_log, storage

router = APIRouter(prefix="/api/companies", tags=["companies"])
# Every customer's projects at once - the Tasks page (2026-11-23: a project is a "task" on screen).
tasks_router = APIRouter(prefix="/api/projects", tags=["projects"])


def _require_read(request: Request, company_id: str | None = None) -> None:
    try:
        authz.require(request.state.user, authz.READ, company_id)
    except authz.Forbidden as exc:
        raise HTTPException(403, str(exc))


@tasks_router.get("")
def list_all_projects(request: Request):
    """Every customer's projects with what each holds and its customer's name, Open first,
    then the latest activity (projects.summary_all). Sync: it reads case DuckDBs (cached)."""
    _require_read(request)
    user = request.state.user
    return [r for r in projects.summary_all() if authz.can(user, authz.READ, r.get("company_id"))]


class CompanyIn(BaseModel):
    name: str


@router.get("")
def list_companies(request: Request):
    _require_read(request)
    user = request.state.user
    return [c for c in storage.list_companies() if authz.can(user, authz.READ, c.get("company_id"))]


# The Customers page (FR-6.1). Separate from the plain list above because it
# opens case DuckDBs, and the upload form only needs names. Sync on purpose,
# like /api/overview: FastAPI runs a plain `def` in its threadpool.
@router.get("/summary")
def company_summary(request: Request):
    _require_read(request)
    user = request.state.user
    data = overview.customers()
    visible = [c for c in data["customers"] if authz.can(user, authz.READ, c.get("company_id"))]
    return {
        **data,
        "customers": visible,
        "total_cases": sum(c.get("cases", 0) for c in visible),
        "accounts": sum(1 for c in visible if c.get("company_id")),
    }


@router.post("")
def create_company(payload: CompanyIn, request: Request):
    name = payload.name.strip()
    if not name:
        raise HTTPException(400, "Company name is required")
    try:
        authz.require(request.state.user, authz.CUSTOMERS)  # a new customer is a manager's (IAI-14)
    except authz.Forbidden as exc:
        raise HTTPException(403, str(exc))
    # Idempotent by name (case-insensitive) so re-submitting the same
    # company from the upload form's inline "add new" doesn't fork it.
    # Found and made under one lock: in the thread pool two submits of one name would otherwise
    # both miss and make two customers (gotcha #87).
    with storage.CREATE_LOCK:
        existing = storage.find_company_by_name(name)
        if existing:
            _require_read(request, existing["company_id"])
            return existing
        company = storage.create_company(name)
        activity_log.record(
            "company_created",
            request.state.user["email"],
            company_id=company["company_id"],
            company_name=company["name"],
        )
        return company


def _may_delete(request: Request, company_id: str) -> None:
    try:
        authz.require(request.state.user, authz.DELETE_CUSTOMER, company_id)
    except authz.Forbidden as exc:
        raise HTTPException(403, str(exc))


# What deleting the customer would remove, for the confirmation, and the cases
# that block it now (docs/specs/customer_delete.md D1). Sync: it opens case DuckDBs.
@router.get("/{company_id}/deletion")
def deletion_preview(company_id: str, request: Request):
    _may_delete(request, company_id)
    try:
        return customer_delete.preview(company_id)
    except LookupError:
        raise HTTPException(404, "Company not found")


@router.delete("/{company_id}")
async def delete_company(company_id: str, request: Request):
    """Delete the customer with every case it holds, for good (docs/specs/customer_delete.md):
    admin and manager; refused while one of its cases is processed or analysed. The
    deletion is recorded, hash-chained, in DATA_DIR/deleted/customers.jsonl."""
    _may_delete(request, company_id)
    try:
        record = await asyncio.to_thread(customer_delete.delete, company_id, request.state.user["email"])
    except customer_delete.Busy as exc:
        raise HTTPException(409, str(exc))
    except LookupError:
        raise HTTPException(404, "Company not found")
    return {"deleted": company_id, "record": record}


# Each project with its status and what its cases hold (docs/specs/projects.md P1), Open
# first. Sync: it reads case DuckDBs (cached, overview._case_facts).
@router.get("/{company_id}/projects")
def list_projects(company_id: str, request: Request):
    _require_read(request, company_id)
    if storage.load_company(company_id) is None:
        raise HTTPException(404, "Company not found")
    return projects.summary(company_id)


async def _project_change(request: Request, action: str, company_id: str, change, *args):
    """Run one change to a project as the signed-in account: 403 without `action`,
    409 when it cannot be made now, 404 for no such project or case, 400 for a bad value."""
    try:
        authz.require(request.state.user, action, company_id)
    except authz.Forbidden as exc:
        raise HTTPException(403, str(exc))
    try:
        return await asyncio.to_thread(change, *args, request.state.user["email"])
    except projects.Refused as exc:
        raise HTTPException(409, str(exc))
    except LookupError:
        raise HTTPException(404, "Task or evidence not found")
    except ValueError as exc:
        raise HTTPException(400, str(exc))


# Close or reopen a project (docs/specs/projects.md P1, Q110 / Q113): manager / superadmin only;
# closing is refused while a case of it is not processed or a suggestion not decided.
# Accepts optional per-task retention settings {retention_days, legal_hold, legal_hold_reason}
# agreed with the customer so they are applied atomically on close.
@router.post("/{company_id}/projects/{project_id}/close")
async def close_project(
    company_id: str,
    project_id: str,
    request: Request,
    body: dict | None = Body(default=None),
):
    payload = body or {}
    kwargs = {}
    if "retention_days" in payload:
        kwargs["retention_days"] = payload["retention_days"]
    if "legal_hold" in payload:
        kwargs["legal_hold"] = payload["legal_hold"]
    if "legal_hold_reason" in payload:
        kwargs["legal_hold_reason"] = payload["legal_hold_reason"]

    def _do_close(cid: str, pid: str, actor: str) -> dict:
        proj = projects.close(cid, pid, actor, **kwargs)
        return {**proj, "retention": retention.schedule_for(proj)}

    return await _project_change(request, authz.CUSTOMERS, company_id, _do_close, company_id, project_id)


@router.post("/{company_id}/projects/{project_id}/reopen")
async def reopen_project(company_id: str, project_id: str, request: Request):
    return await _project_change(request, authz.CUSTOMERS, company_id, projects.reopen, company_id, project_id)


class ProjectIn(BaseModel):
    name: str


@router.put("/{company_id}/projects/{project_id}")
async def rename_project(company_id: str, project_id: str, payload: ProjectIn, request: Request):
    """Rename a project, on it and on every case of it (P3): manager and admin."""
    return await _project_change(request, authz.CUSTOMERS, company_id, projects.rename,
                                 company_id, project_id, payload.name)


class MoveIn(BaseModel):
    case_id: str


@router.post("/{company_id}/projects/{project_id}/cases")
async def move_case(company_id: str, project_id: str, payload: MoveIn, request: Request):
    """Move one of the customer's cases into this project (P3): manager and admin; never
    across customers, into or out of a Closed project, or while the case is processed."""
    try:
        authz.require(request.state.user, authz.CUSTOMERS, company_id)
    except authz.Forbidden as exc:
        raise HTTPException(403, str(exc))
    manifest = storage.load_manifest(payload.case_id) if storage.valid_case_id(payload.case_id) else None
    if manifest is None or manifest.get("company_id") != company_id:
        raise HTTPException(404, "Evidence not found for this customer")
    moved = await _project_change(request, authz.CUSTOMERS, company_id, projects.move_case,
                                  payload.case_id, project_id)
    return storage.public_manifest(moved)


# The whole investigation (P4), read-only for every role: the confirmed groups of every
# case in time order, and the cases' attack graphs and risk ranking joined. Sync: they
# read case DuckDBs.
@router.get("/{company_id}/projects/{project_id}/timeline")
def project_timeline(company_id: str, project_id: str, request: Request):
    _require_read(request, company_id)
    try:
        return projects.timeline(company_id, project_id)
    except LookupError:
        raise HTTPException(404, "Task not found")


@router.get("/{company_id}/projects/{project_id}/graph")
def project_graph(company_id: str, project_id: str, request: Request):
    _require_read(request, company_id)
    try:
        return projects.graph(company_id, project_id)
    except LookupError:
        raise HTTPException(404, "Task not found")


# The task page (docs/specs/task_flow.md): every case of the task read as one. Read-only for every
# role; decisions are still sent to each case (POST /api/cases/{id}/review). Sync: case DuckDBs.
@router.get("/{company_id}/projects/{project_id}/flow")
def task_flow(company_id: str, project_id: str, request: Request):
    """The task's six steps and where it stands on each, over every case (case_flow.build_task)."""
    _require_read(request, company_id)
    try:
        return case_flow.build_task(company_id, project_id)
    except LookupError:
        raise HTTPException(404, "Task not found")


@router.get("/{company_id}/projects/{project_id}/findings")
def task_findings(company_id: str, project_id: str, request: Request):
    """Every suggestion of every case of the task, each naming its case (task_views.findings)."""
    _require_read(request, company_id)
    try:
        return task_views.findings(company_id, project_id)
    except LookupError:
        raise HTTPException(404, "Task not found")


@router.get("/{company_id}/projects/{project_id}/events")
def task_events(
    company_id: str,
    project_id: str,
    request: Request,
    only_flagged: bool = False,
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0, le=500_000),
    since: str | None = None,
    until: str | None = None,
    q: str | None = Query(None, max_length=200),
    case_id: str | None = Query(None, max_length=128),
):
    """The task's Timeline: the events of every case in event time, each naming its case and
    file (task_views.events). `since` / `until` as on a case's /events, GMT+7; optional `q`
    and `case_id` filter events across or within evidence files."""
    _require_read(request, company_id)
    try:
        lo, hi = window.window(since, until)
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    try:
        return task_views.events(company_id, project_id, only_flagged, limit, offset, lo, hi,
                                 q=q, case_id=case_id)
    except LookupError:
        raise HTTPException(404, "Task not found")


@router.post("/{company_id}/projects/{project_id}/leads")
def task_leads(company_id: str, project_id: str, request: Request, body: dict = Body(...)):
    """The leads from a starting point - what happened next (`direction` forward) or how it got
    there (backward) - over every case of the task (tracking.task_leads, docs/specs/attack_tracking.md).
    `start`: {case_id, key} for an accepted suggestion, or {events: [{case_id, row_id}]} for Timeline
    rows or a confirmed lead; `side` "peer" follows a lead from where it went. A read: POST only
    because a lead's events do not fit in a query string."""
    _require_read(request, company_id)
    start = body.get("start")
    direction = body.get("direction") or "forward"
    side = body.get("side") or "all"
    if direction not in ("forward", "backward") or side not in ("all", "peer"):
        raise HTTPException(400, "direction is forward or backward; side is all or peer")
    if not isinstance(start, dict):
        raise HTTPException(400, "start is required")
    if start.get("key") is not None:
        if not isinstance(start.get("key"), str) or not isinstance(start.get("case_id"), str):
            raise HTTPException(400, "start needs case_id and key")
    else:
        events = start.get("events")
        if (not isinstance(events, list) or not 0 < len(events) <= tracking.ROW_LIMIT * 10
                or not all(isinstance(e, dict) and isinstance(e.get("case_id"), str)
                           and isinstance(e.get("row_id"), int) and not isinstance(e.get("row_id"), bool)
                           and 0 <= e["row_id"] < 1 << tracking._SHIFT for e in events)):
            raise HTTPException(400, "start needs a key or a list of events {case_id, row_id}")
    try:
        return tracking.task_leads(company_id, project_id, start, direction, side)
    except LookupError:
        raise HTTPException(404, "Task or evidence not found")
    except ValueError as exc:
        raise HTTPException(400, str(exc))


@router.post("/{company_id}/projects/{project_id}/leads/events")
def task_lead_events(company_id: str, project_id: str, request: Request, body: dict = Body(...)):
    """A page of a lead's events, described as the Timeline shows them, each with the analyst's
    decision (tracking.describe_events): {events: [{case_id, row_id}]}, at most 200 at once."""
    _require_read(request, company_id)
    events = body.get("events")
    if (not isinstance(events, list) or not 0 < len(events) <= 200
            or not all(isinstance(e, dict) and isinstance(e.get("case_id"), str)
                       and isinstance(e.get("row_id"), int) and not isinstance(e.get("row_id"), bool)
                       and 0 <= e["row_id"] < 1 << tracking._SHIFT for e in events)):
        raise HTTPException(400, "events must be a list of 1 to 200 {case_id, row_id}")
    try:
        return {"events": tracking.describe_events(company_id, project_id, events)}
    except LookupError:
        raise HTTPException(404, "Task or evidence not found")


@router.get("/{company_id}/projects/{project_id}/graph/edge")
def task_graph_edge(
    company_id: str,
    project_id: str,
    request: Request,
    src: str = Query(..., min_length=1, max_length=300),
    dst: str = Query(..., min_length=1, max_length=300),
):
    """What happened on one edge of the task's attack path, over every case (task_views.edge_story)."""
    _require_read(request, company_id)
    try:
        return task_views.edge_story(company_id, project_id, src, dst)
    except LookupError:
        raise HTTPException(404, "Task not found")


@router.get("/{company_id}/projects/{project_id}/iocs")
def get_task_iocs(
    company_id: str,
    project_id: str,
    request: Request,
    scope: str = Query("confirmed"),
):
    """Deduplicated IOCs extracted directly in SQL from the task's evidence files."""
    _require_read(request, company_id)
    try:
        return task_iocs.extract(company_id, project_id, scope=scope)
    except LookupError:
        raise HTTPException(404, "Task not found")
    except ValueError as exc:
        raise HTTPException(400, str(exc))


@router.get("/{company_id}/projects/{project_id}/iocs/export")
def export_task_iocs(
    company_id: str,
    project_id: str,
    request: Request,
    format: str = Query("csv"),
    scope: str = Query("confirmed"),
    kind: str | None = Query(None),
    defang: bool = Query(False),
):
    """Download the task's extracted IOCs as CSV, plain/defanged TXT, or OASIS STIX 2.1 Bundle."""
    _require_read(request, company_id)
    fmt = format.strip().lower()
    if fmt not in ("csv", "txt", "stix"):
        raise HTTPException(400, "format must be csv, txt, or stix")
    norm_kind = kind.strip().lower() if kind and kind.strip() else None
    try:
        data = task_iocs.extract(company_id, project_id, scope=scope)
        if fmt == "csv":
            body = task_iocs.export_csv(data, kind=norm_kind, defang_values=defang)
            media_type = "text/csv; charset=utf-8"
            ext = "csv"
        elif fmt == "txt":
            body = task_iocs.export_txt(data, kind=norm_kind, defang_values=defang)
            media_type = "text/plain; charset=utf-8"
            ext = "txt"
        else:
            bundle = task_iocs.export_stix(data, kind=norm_kind)
            body = json.dumps(bundle, indent=2)
            media_type = "application/stix+json; charset=utf-8"
            ext = "stix.json"
    except LookupError:
        raise HTTPException(404, "Task not found")
    except ValueError as exc:
        raise HTTPException(400, str(exc))

    activity_log.record(
        "ioc_exported",
        request.state.user["email"],
        company_id=company_id,
        project_id=project_id,
        format=fmt,
        scope=scope,
        kind=norm_kind or "all",
        defang=defang,
    )
    safe_pj = re.sub(r"[^A-Za-z0-9._-]", "_", project_id)
    kind_part = f"-{norm_kind}" if norm_kind else ""
    fname = f"iocs-{safe_pj}-{scope}{kind_part}.{ext}"
    return Response(
        content=body,
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="{fname}"',
            "Cache-Control": "no-store",
        },
    )


@router.put("/{company_id}/projects/{project_id}/retention")
def put_project_retention(company_id: str, project_id: str, request: Request, body: dict = Body(...)):
    """Set or clear per-task retention days override and/or Legal Hold (manager & superadmin)."""
    try:
        authz.require(request.state.user, authz.CUSTOMERS, company_id)
    except authz.Forbidden as exc:
        raise HTTPException(403, str(exc))
    body = body or {}
    kwargs = {}
    if "retention_days" in body:
        kwargs["retention_days"] = body["retention_days"]
    if "legal_hold" in body:
        kwargs["legal_hold"] = body["legal_hold"]
    if "legal_hold_reason" in body:
        kwargs["legal_hold_reason"] = body["legal_hold_reason"]
    if not kwargs:
        raise HTTPException(400, "provide retention_days, legal_hold, and/or legal_hold_reason")
    try:
        return retention.set_task_retention(company_id, project_id, request.state.user["email"], **kwargs)
    except LookupError:
        raise HTTPException(404, "Task not found")
    except ValueError as exc:
        raise HTTPException(400, str(exc))


# What deleting the project would remove, and the cases that block it now (P3).
@router.get("/{company_id}/projects/{project_id}/deletion")
def project_deletion_preview(company_id: str, project_id: str, request: Request):
    _may_delete(request, company_id)
    try:
        return projects.preview_delete(company_id, project_id)
    except LookupError:
        raise HTTPException(404, "Task not found")


@router.delete("/{company_id}/projects/{project_id}")
async def delete_project(company_id: str, project_id: str, request: Request):
    """Delete the project with every case in it, for good (P3): admin and manager, as a
    customer; recorded in the customer's deleted/log.jsonl."""
    record = await _project_change(request, authz.DELETE_CUSTOMER, company_id, projects.delete,
                                   company_id, project_id)
    return {"deleted": project_id, "record": record}
