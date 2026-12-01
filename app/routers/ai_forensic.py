"""API routes for the AI Forensic Suite (docs/specs/ai_forensic_suite.md).

All routes here are read-only analytical endpoints protected by session middleware (`main.py`)
and explicit RBAC (`authz.require`). Plain `def` routes run in FastAPI's thread pool (gotcha #87)
so DuckDB and LLM I/O never block the event loop.
"""
from fastapi import APIRouter, Body, HTTPException, Request

from ..services.access import authz
from ..services.ai import cluster_triage, command_analyzer, copilot, peer_review, rule_optimizer
from ..services.store import storage

router = APIRouter(prefix="/api")


def _authorize(request: Request, action: str, company_id: str | None = None) -> None:
    try:
        authz.require(request.state.user, action, company_id)
    except authz.Forbidden as exc:
        raise HTTPException(403, str(exc))


def _ensure_task(company_id: str, project_id: str) -> None:
    if storage.load_project(company_id, project_id) is None:
        raise HTTPException(404, "Task not found")


@router.post("/companies/{company_id}/projects/{project_id}/ai/peer-review")
def post_peer_review(company_id: str, project_id: str, request: Request, body: dict = Body(default={})):
    """Adversarial peer review over confirmed Attack Path, Timeline & Evidence Gaps (#5)."""
    _authorize(request, authz.ANALYZE, company_id)
    _ensure_task(company_id, project_id)
    use_llm = bool((body or {}).get("use_llm", True))
    try:
        return peer_review.review_task(company_id, project_id, use_llm=use_llm)
    except LookupError:
        raise HTTPException(404, "Task not found")
    except ValueError as exc:
        raise HTTPException(409, str(exc))


@router.post("/companies/{company_id}/projects/{project_id}/ai/commands")
def post_rare_commands(company_id: str, project_id: str, request: Request, body: dict = Body(default={})):
    """Extract, deduplicate, decode and semantically tag rare commands across a task (#2)."""
    _authorize(request, authz.ANALYZE, company_id)
    _ensure_task(company_id, project_id)
    body = body or {}
    limit = body.get("limit", command_analyzer.MAX_RARE_DEFAULT)
    if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= command_analyzer.MAX_RARE_CAP:
        raise HTTPException(400, f"limit must be an integer between 1 and {command_analyzer.MAX_RARE_CAP}")
    use_llm = bool(body.get("use_llm", True))
    try:
        return command_analyzer.analyze_task_commands(company_id, project_id, limit=limit, use_llm=use_llm)
    except LookupError:
        raise HTTPException(404, "Task not found")


@router.post("/cases/{case_id}/ai/explain-command")
def post_explain_command(case_id: str, request: Request, body: dict = Body(...)):
    """Decode and explain one specific command row on demand (#2)."""
    manifest = storage.load_manifest(case_id)
    if manifest is None:
        raise HTTPException(404, "Evidence not found")
    _authorize(request, authz.ANALYZE, manifest.get("company_id"))
    row_id = (body or {}).get("row_id")
    if not isinstance(row_id, int) or isinstance(row_id, bool) or row_id < 0:
        raise HTTPException(400, "row_id must be a non-negative integer")
    use_llm = bool((body or {}).get("use_llm", True))
    try:
        return command_analyzer.explain_single_command(case_id, row_id, use_llm=use_llm)
    except LookupError as exc:
        raise HTTPException(404, str(exc))


@router.post("/companies/{company_id}/projects/{project_id}/ai/clusters")
def post_cluster_triage(company_id: str, project_id: str, request: Request, body: dict = Body(default={})):
    """Group undecided suggestions into behavioral clusters with customer history + LLM advice (#3)."""
    _authorize(request, authz.ANALYZE, company_id)
    _ensure_task(company_id, project_id)
    use_llm = bool((body or {}).get("use_llm", True))
    try:
        return cluster_triage.triage_clusters(company_id, project_id, use_llm=use_llm)
    except LookupError:
        raise HTTPException(404, "Task not found")


@router.post("/companies/{company_id}/ai/rule-optimize")
def post_rule_optimize(company_id: str, request: Request, body: dict = Body(...)):
    """Propose declarative exclusion filters for one rule with mandatory TP-preservation dry-run (#6)."""
    _authorize(request, authz.CUSTOMERS, company_id)
    body = body or {}
    rid = body.get("rid")
    if not isinstance(rid, str) or not rid.strip():
        raise HTTPException(400, "rid is required")
    use_llm = bool(body.get("use_llm", True))
    try:
        return rule_optimizer.optimize_rule(company_id, rid.strip(), use_llm=use_llm)
    except LookupError:
        raise HTTPException(404, "Customer not found")
    except ValueError as exc:
        raise HTTPException(400, str(exc))


@router.post("/companies/{company_id}/projects/{project_id}/ai/investigate")
def post_investigate(company_id: str, project_id: str, request: Request, body: dict = Body(...)):
    """Bounded read-only forensic copilot returning a verified Proposed Attack Chain Draft (#4)."""
    _authorize(request, authz.ANALYZE, company_id)
    _ensure_task(company_id, project_id)
    body = body or {}
    start = body.get("start")
    if not isinstance(start, dict) or (not start.get("key") and not start.get("events")):
        raise HTTPException(400, "start must name a finding {case_id, key} or {events: [{case_id, row_id}]}")
    max_steps = body.get("max_steps", copilot.MAX_STEPS_DEFAULT)
    if not isinstance(max_steps, int) or isinstance(max_steps, bool) or not 1 <= max_steps <= copilot.MAX_STEPS_CAP:
        raise HTTPException(400, f"max_steps must be an integer between 1 and {copilot.MAX_STEPS_CAP}")
    use_llm = bool(body.get("use_llm", True))
    try:
        return copilot.investigate(
            company_id, project_id, start,
            actor=request.state.user["email"],
            max_steps=max_steps,
            use_llm=use_llm,
        )
    except LookupError as exc:
        raise HTTPException(404, str(exc))
    except ValueError as exc:
        raise HTTPException(400, str(exc))
