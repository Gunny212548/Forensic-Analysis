from fastapi import APIRouter, HTTPException, Request

from ..services.access import authz
from ..services.case import overview
from ..services.store import storage

router = APIRouter(prefix="/api", tags=["overview"])


VALID_SCOPES = {"all", "open", "auto"}


# Sync on purpose: it may open several case DuckDBs, and FastAPI runs a plain
# `def` in its threadpool instead of on the event loop.
@router.get("/overview")
def get_overview(
    request: Request,
    company_id: str | None = None,
    project_id: str | None = None,
    scope: str | None = None,
):
    if scope is not None and scope not in VALID_SCOPES:
        raise HTTPException(400, "scope must be 'all', 'open', or 'auto'")
    try:
        authz.require(request.state.user, authz.READ, company_id)
    except authz.Forbidden as exc:
        raise HTTPException(403, str(exc))
    if company_id is not None and storage.load_company(company_id) is None:
        raise HTTPException(404, "Customer not found")
    # One investigation's dashboard (docs/specs/projects.md P2): a project is a customer's.
    if project_id is not None and (company_id is None or storage.load_project(company_id, project_id) is None):
        raise HTTPException(404, "Task not found for this customer")
    user = request.state.user
    allowed_fn = (lambda cid: authz.can(user, authz.READ, cid)) if company_id is None else None
    return overview.build(company_id, project_id, scope=scope, company_allowed=allowed_fn)
