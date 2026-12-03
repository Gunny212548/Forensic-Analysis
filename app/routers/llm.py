"""The LLM page: the AI's model profiles (docs/specs/manage_llm.md, llm_settings.py, gotcha #89).

Admin only, as the report skeleton is. A key goes in and never comes out: a profile says only
whether one is set. Activating a profile off this PC and its network - or moving the active one
there - needs `confirm_remote` (409 without it, naming the host): customer log lines would leave
the PC. No profile active is the AI off (`POST /api/llm/off`, M-D9).
"""

import logging
from fastapi import APIRouter, HTTPException, Request

log = logging.getLogger("forensic.llm")
from pydantic import BaseModel

from ..services.access import authz
from ..services.ai import llm_settings

router = APIRouter(tags=["llm"])


def _require(request: Request) -> dict:
    try:
        authz.require(request.state.user, authz.ACCOUNTS)
    except authz.Forbidden as exc:
        raise HTTPException(403, str(exc))
    return request.state.user


def _http(exc: Exception) -> HTTPException:
    if isinstance(exc, llm_settings.NotFound):
        return HTTPException(404, str(exc))
    if isinstance(exc, (llm_settings.RemoteNotConfirmed, llm_settings.Conflict)):
        return HTTPException(409, str(exc))
    return HTTPException(400, str(exc))


class Profile(BaseModel):
    name: str = ""
    kind: str
    base_url: str = ""              # blank: the format's own (llm_settings.default_base_url); an Ollama has none
    model: str = ""
    api_key: str | None = None      # blank on the same endpoint: keep the saved key
    clear_key: bool = False
    num_ctx: int | None = None
    max_tokens: int | None = None
    think: bool = False
    confirm_remote: bool = False
    profile_id: str | None = None   # test / models: whose saved key stands in for a blank one


class Activate(BaseModel):
    confirm_remote: bool = False


@router.get("/api/llm")
def llm_page(request: Request):
    _require(request)
    return {**llm_settings.view(),
            "kinds": [{"id": k, "name": llm_settings.KIND_NAMES[k], "default_base_url": llm_settings.default_base_url(k)}
                      for k in llm_settings.KINDS],
            "history": llm_settings.history()[::-1][:50]}


@router.post("/api/llm/profiles")
def llm_create(body: Profile, request: Request):
    user = _require(request)
    try:
        return llm_settings.create(user["email"], body.model_dump())
    except llm_settings.Refused as exc:
        raise _http(exc)


@router.put("/api/llm/profiles/{pid}")
def llm_update(pid: str, body: Profile, request: Request):
    user = _require(request)
    try:
        return llm_settings.update(user["email"], pid, body.model_dump(), confirm_remote=body.confirm_remote)
    except llm_settings.Refused as exc:
        raise _http(exc)


@router.delete("/api/llm/profiles/{pid}")
def llm_delete(pid: str, request: Request):
    user = _require(request)
    try:
        llm_settings.delete(user["email"], pid)
    except llm_settings.Refused as exc:
        raise _http(exc)
    return {"deleted": pid}


@router.post("/api/llm/profiles/{pid}/activate")
def llm_activate(pid: str, body: Activate, request: Request):
    user = _require(request)
    try:
        return llm_settings.activate(user["email"], pid, confirm_remote=body.confirm_remote)
    except llm_settings.Refused as exc:
        raise _http(exc)


@router.post("/api/llm/off")
def llm_off(request: Request):
    """No profile active: the AI is off - no model is called until one is made active again
    (M-D9; it was `/use-env`, back to `.env`'s model, until 2026-11-27)."""
    user = _require(request)
    return llm_settings.activate(user["email"], None)


@router.post("/api/llm/test")
async def llm_test(body: Profile, request: Request):
    """One tiny request ("Reply with the word OK.", no customer data) to the endpoint typed in the
    editor, saved or not; a saved profile's result becomes its health."""
    _require(request)
    try:
        s = llm_settings.candidate(body.model_dump())
    except llm_settings.Refused as exc:
        raise _http(exc)
    return await llm_settings.test(s)


@router.post("/api/llm/models")
async def llm_models(body: Profile, request: Request):
    """The endpoint's own model list (Ollama's /api/tags, Anthropic's /v1/models, or /models)."""
    _require(request)
    try:
        s = llm_settings.candidate(body.model_dump())
        return {"models": await llm_settings.models(s)}
    except llm_settings.Refused as exc:
        raise _http(exc)
    except llm_settings.EndpointError as exc:
        raise HTTPException(502, str(exc)[:300])
    except Exception as exc:  # unexpected internal error - log full detail server-side only
        log.warning("LLM /models call failed: %s: %s", type(exc).__name__, exc)
        raise HTTPException(502, f"Could not reach the model endpoint ({type(exc).__name__})")
