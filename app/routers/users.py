"""Accounts, for an administrator (IAI-14, Q59): the Users page.

Every route needs `account:manage` (authz.py - admin only). Every change is a
hash-chained line in AUTH_DIR/audit/accounts.jsonl, written before the change
(auth.py); the history is served back with its chain checked.
"""

from fastapi import APIRouter, Body, HTTPException, Request

from .. import config
from ..services.access import auth, authz, google_login
from ..services.case import retention
from ..services.store import hashchain

router = APIRouter(prefix="/api/users", tags=["users"])
settings_router = APIRouter(prefix="/api/settings", tags=["settings"])


def _admin(request: Request) -> str:
    try:
        authz.require(request.state.user, authz.ACCOUNTS)
    except authz.Forbidden as exc:
        raise HTTPException(403, str(exc))
    return request.state.user["email"]


def _require_superadmin_for(request: Request, target_role: str | None) -> None:
    """Prevent privilege escalation: an admin without customer-data access may not
    create, promote into, modify, reset, or remove a superadmin account."""
    if target_role == authz.SUPERADMIN and authz.role(request.state.user) != authz.SUPERADMIN:
        raise HTTPException(403, "Only a Superadmin may create, modify, reset, or remove a Superadmin account")


def _view(user: dict) -> dict:
    # How the account signs in - never Google's `sub` itself.
    return {**auth.public(user), "created_at": user.get("created_at"), "created_by": user.get("created_by"),
            "has_password": auth.has_password(user), "google": bool(user.get("google_sub"))}


@router.get("")
def list_users(request: Request):
    _admin(request)
    return {"users": [_view(u) for u in sorted(auth.load_users().values(), key=lambda u: u["email"])],
            "roles": list(authz.ROLES),
            # What each role may do - the page shows it beside the role picker.
            "permissions": {r: sorted(authz.PERMISSIONS[r]) for r in authz.ROLES},
            "min_password": auth.MIN_PASSWORD,
            # Whose people may sign in with Google and get an account by doing so -
            # removing one of them does not keep them out, disabling does.
            "google_domains": list(config.GOOGLE_ALLOWED_DOMAINS) if google_login.enabled() else []}


# Sync: scrypt (~50 ms) runs in FastAPI's threadpool, not on the event loop.
@router.post("")
def create_user(request: Request, body: dict = Body(...)):
    actor = _admin(request)
    email, name, role, password = (
        body.get("email"), body.get("name"), body.get("role"), body.get("password"),
    )
    if any(v is not None and not isinstance(v, str) for v in (email, name, role, password)):
        raise HTTPException(400, "email, name, role and password must be text")
    _require_superadmin_for(request, role)
    try:
        user = auth.create_account(actor, email or "", name or "", role or "", password or "")
    except auth.AccountError as exc:
        raise HTTPException(400, str(exc))
    return _view(user)


@router.patch("/{email}")
def update_user(email: str, request: Request, body: dict = Body(...)):
    actor = _admin(request)
    name, role, disabled = body.get("name"), body.get("role"), body.get("disabled")
    if (name is not None and not isinstance(name, str)) or (role is not None and not isinstance(role, str)):
        raise HTTPException(400, "name and role must be text")
    if disabled is not None and not isinstance(disabled, bool):
        raise HTTPException(400, "disabled must be a boolean")
    existing = auth.load_users().get(auth.normalize_email(email))
    _require_superadmin_for(request, existing.get("role") if existing else None)
    _require_superadmin_for(request, role)
    try:
        user = auth.update_account(actor, email, name=name, role=role, disabled=disabled)
    except LookupError as exc:
        raise HTTPException(404, str(exc))
    except auth.AccountError as exc:
        raise HTTPException(400, str(exc))
    return _view(user)


@router.post("/{email}/password")
def reset_password(email: str, request: Request, body: dict = Body(...)):
    actor = _admin(request)
    password = body.get("password")
    if password is not None and not isinstance(password, str):
        raise HTTPException(400, "password must be text")
    existing = auth.load_users().get(auth.normalize_email(email))
    _require_superadmin_for(request, existing.get("role") if existing else None)
    try:
        auth.reset_password(actor, email, password or "")
    except LookupError as exc:
        raise HTTPException(404, str(exc))
    except auth.AccountError as exc:
        raise HTTPException(400, str(exc))
    return {"ok": True}


@router.delete("/{email}")
def remove_user(email: str, request: Request):
    actor = _admin(request)
    existing = auth.load_users().get(auth.normalize_email(email))
    _require_superadmin_for(request, existing.get("role") if existing else None)
    try:
        auth.remove_account(actor, email)
    except LookupError as exc:
        raise HTTPException(404, str(exc))
    except auth.AccountError as exc:
        raise HTTPException(400, str(exc))
    return {"ok": True}


@router.get("/audit")
def account_audit(request: Request, limit: int = 100):
    """The newest account changes, and whether their chain is intact."""
    _admin(request)
    path = auth.accounts_audit_path()
    entries = hashchain.entries(path) if path.exists() else []
    return {"entries": entries[-max(1, min(limit, 1000)):][::-1], "chain": hashchain.verify(path)}


def _sanitize_retention_audit(audit_data: dict, user: dict | None) -> dict:
    """Keep customer/project IDs out of admin-only views (NIST AC-5 / AC-6 separation of duties)."""
    if authz.can(user, authz.READ):
        return audit_data
    clean_entries = []
    for e in audit_data.get("entries") or []:
        if e.get("action") == "retention_sweep_purged":
            clean_entries.append({k: v for k, v in e.items() if k != "purged"})
        else:
            clean_entries.append(e)
    return {**audit_data, "entries": clean_entries}


@settings_router.get("/retention")
def get_retention_policy(request: Request):
    """Global post-close task data retention policy and hash-chained history (admin & superadmin)."""
    _admin(request)
    return {
        "policy": retention.load_policy(),
        "limits": {"min_days": retention.MIN_DAYS, "max_days": retention.MAX_DAYS},
        "audit": _sanitize_retention_audit(retention.audit(), request.state.user),
    }


@settings_router.put("/retention")
def put_retention_policy(request: Request, body: dict = Body(...)):
    """Update the global post-close task data retention policy (admin & superadmin)."""
    actor = _admin(request)
    body = body or {}
    enabled = body.get("enabled", retention._UNSET)
    default_days = body.get("default_days", retention._UNSET)
    if enabled is retention._UNSET and default_days is retention._UNSET:
        raise HTTPException(400, "provide enabled and/or default_days")
    try:
        policy = retention.save_policy(actor, enabled=enabled, default_days=default_days)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    return {
        "policy": policy,
        "limits": {"min_days": retention.MIN_DAYS, "max_days": retention.MAX_DAYS},
        "audit": _sanitize_retention_audit(retention.audit(), request.state.user),
    }


@settings_router.post("/retention/sweep")
def post_retention_sweep(request: Request, body: dict = Body(default={})):
    """Run one retention purge sweep immediately (superadmin only — touches customer tasks)."""
    _admin(request)
    try:
        authz.require(request.state.user, authz.DELETE_CUSTOMER)
    except authz.Forbidden as exc:
        raise HTTPException(403, str(exc))
    dry_run = bool((body or {}).get("dry_run", False))
    return retention.sweep_once(dry_run=dry_run)
