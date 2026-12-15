"""API routes for the AI Forensic Suite (docs/specs/ai_forensic_suite.md).

All routes here are read-only analytical endpoints protected by session middleware (`main.py`)
and explicit RBAC (`authz.require`). Plain `def` routes run in FastAPI's thread pool (gotcha #87)
so DuckDB and LLM I/O never block the event loop.
"""
from fastapi import APIRouter, Body, HTTPException, Request

from ..services.access import authz
from ..services.ai import (
    cluster_triage,
    command_analyzer,
    copilot,
    enrichment,
    llm,
    parser_gen,
    peer_review,
    rule_optimizer,
    triage,
)
from ..services.case import projects
from ..services.ingest import custom_profiles, mapping_actions
from ..services.store import custody, jobs, storage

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


@router.get("/ai/queue")
def get_ai_queue(request: Request):
    """Live snapshot of the centralized LLM priority queue, background AI review queue, and ingest queue."""
    _authorize(request, authz.READ)
    triage_snap = triage.queue_status()
    scoped = (request.state.user or {}).get("companies")
    if scoped is not None:
        allowed = set(scoped)
        def _visible(cid: str | None) -> bool:
            if not cid:
                return False
            m = storage.load_manifest(cid)
            return bool(m and m.get("company_id") in allowed)
        triage_snap = {
            "running_case": triage_snap["running_case"] if _visible(triage_snap["running_case"]) else None,
            "queued": triage_snap["queued"],
            "queued_cases": [cid for cid in triage_snap["queued_cases"] if _visible(cid)],
        }
    return {
        "llm": llm.queue_status(),
        "triage": triage_snap,
        "ingest": jobs.stats(),
    }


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


@router.post("/companies/{company_id}/projects/{project_id}/ai/commands/tag")
def post_tag_command_batch(company_id: str, project_id: str, request: Request, body: dict = Body(...)):
    """Semantically tag one small batch (1..15) of already-extracted rare commands without re-scanning DuckDB."""
    _authorize(request, authz.ANALYZE, company_id)
    _ensure_task(company_id, project_id)
    commands = (body or {}).get("commands")
    if not isinstance(commands, list) or not 1 <= len(commands) <= command_analyzer.MAX_TAG_BATCH:
        raise HTTPException(400, f"commands must be a list of 1 to {command_analyzer.MAX_TAG_BATCH} command templates")
    if not all(isinstance(c, dict) and str(c.get("template_id") or "").strip() for c in commands):
        raise HTTPException(400, "each command entry must be an object with a non-empty template_id")
    return command_analyzer.tag_command_batch(commands)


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


def _raw_file(case_id: str):
    return storage.raw_file(case_id)


@router.post("/cases/{case_id}/parser/draft")
def post_parser_draft(case_id: str, request: Request, body: dict = Body(default={})):
    """Draft a declarative parser profile from the first 30 lines and dry-run it on 1,000 lines (#1)."""
    manifest = storage.load_manifest(case_id)
    if manifest is None:
        raise HTTPException(404, "Evidence not found")
    _authorize(request, authz.REPROCESS, manifest.get("company_id"))
    if manifest.get("file_kind") == "zip":
        raise HTTPException(400, "Custom parser profiles apply to single log files, not zip archives")
    raw = _raw_file(case_id)
    if raw is None:
        raise HTTPException(409, "The preserved original file is missing")
    body = body or {}
    # Allow re-testing an analyst-edited profile directly via dry-run
    custom_profile = body.get("profile")
    if custom_profile is not None:
        try:
            res = custom_profiles.dry_run(raw, custom_profile)
            return {"case_id": case_id, "source": "edited", "dry_run": res,
                    "ai_meta": {"status": "skipped", "reason": "dry-run of edited profile"}}
        except ValueError as exc:
            raise HTTPException(400, str(exc))
    use_llm = bool(body.get("use_llm", False))
    if use_llm and not body.get("confirm_external_llm"):
        raise HTTPException(
            409,
            "Sending sample log values to an external LLM requires explicit confirmation "
            "(set confirm_external_llm=true, gotcha #93 / U13)",
        )
    try:
        return parser_gen.draft_for_case(case_id, raw, use_llm=use_llm)
    except LookupError as exc:
        raise HTTPException(404, str(exc))
    except ValueError as exc:
        raise HTTPException(400, str(exc))


@router.post("/cases/{case_id}/parser/apply")
def post_parser_apply(case_id: str, request: Request, body: dict = Body(...)):
    """Save an analyst-approved custom parser profile after mandatory dry-run and re-process (#1)."""
    manifest = storage.load_manifest(case_id)
    if manifest is None:
        raise HTTPException(404, "Evidence not found")
    _authorize(request, authz.REPROCESS, manifest.get("company_id"))
    if manifest.get("file_kind") == "zip":
        raise HTTPException(400, "Custom parser profiles apply to single log files, not zip archives")
    profile_in = (body or {}).get("profile")
    if not isinstance(profile_in, dict):
        raise HTTPException(400, "profile object is required")
    raw = _raw_file(case_id)
    if raw is None:
        raise HTTPException(409, "The preserved original file is missing")
    try:
        dry = custom_profiles.dry_run(raw, profile_in)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    if dry["parsed_rows"] == 0:
        raise HTTPException(400, "Profile matched 0 rows in the 1,000-line dry-run; refusing to apply")

    actor = request.state.user["email"]
    # Project lock outer to case lock (S6): refuse Closed projects and serialize with reprocess.
    with storage.PROJECT_LOCK, storage.case_lock(case_id):
        manifest = storage.load_manifest(case_id)
        if manifest is None:
            raise HTTPException(404, "Evidence not found")
        closed = projects.closed_reason(manifest)
        if closed:
            raise HTTPException(409, closed)
        if manifest.get("status") in ("queued", "processing"):
            raise HTTPException(409, "The evidence is already queued or processing")
        saved = custom_profiles.save_profile(manifest["company_id"], dry["profile"], actor, case_id=case_id)
        prev_status = manifest.get("status")
        storage.update_case(case_id, custom_profile_id=saved["profile_id"], status="queued")
        try:
            jobs.submit(case_id, raw, manifest["file_kind"])
        except jobs.JobActive as exc:
            if prev_status and prev_status != "queued":
                storage.update_status(case_id, prev_status)
            raise HTTPException(409, str(exc))
        custody.record(case_id, "custom_parser_applied", actor,
                       profile_id=saved["profile_id"], profile_name=saved["name"], kind=saved["kind"])
    return {"profile": saved, "dry_run": dry, "manifest": storage.public_manifest(storage.load_manifest(case_id))}


# ----------------------------------------- Universal Ingest: Confirm / Correct / Reject / Profiles

@router.post("/cases/{case_id}/mapping/confirm")
def post_mapping_confirm(case_id: str, request: Request, body: dict = Body(default={})):
    """Confirm an `inferred` mapping -> `confirmed` customer profile + fingerprint (U9)."""
    manifest = storage.load_manifest(case_id)
    if manifest is None:
        raise HTTPException(404, "Evidence not found")
    _authorize(request, authz.REPROCESS, manifest.get("company_id"))
    body = body or {}
    try:
        return mapping_actions.confirm(
            case_id,
            request.state.user["email"],
            member=body.get("member"),
            name=body.get("name"),
            save_for_customer=bool(body.get("save_for_customer", True)),
        )
    except mapping_actions.ActionError as exc:
        raise HTTPException(exc.status_code, exc.detail)
    except ValueError as exc:
        raise HTTPException(400, str(exc))


@router.post("/cases/{case_id}/mapping/correct")
def post_mapping_correct(case_id: str, request: Request, body: dict = Body(...)):
    """Edit/correct an inferred mapping or apply a near-match profile and re-process (U10)."""
    manifest = storage.load_manifest(case_id)
    if manifest is None:
        raise HTTPException(404, "Evidence not found")
    _authorize(request, authz.REPROCESS, manifest.get("company_id"))
    body = body or {}
    try:
        if body.get("profile_id"):
            return mapping_actions.apply_existing(
                case_id, request.state.user["email"], str(body["profile_id"]), member=body.get("member"),
            )
        return mapping_actions.correct(
            case_id,
            request.state.user["email"],
            body.get("profile") or {},
            member=body.get("member"),
            save_for_customer=bool(body.get("save_for_customer", True)),
        )
    except mapping_actions.ActionError as exc:
        raise HTTPException(exc.status_code, exc.detail)
    except ValueError as exc:
        raise HTTPException(400, str(exc))


@router.post("/cases/{case_id}/mapping/reject")
def post_mapping_reject(case_id: str, request: Request, body: dict = Body(default={})):
    """Reject an `inferred` mapping: drop findings (zero burned FD-IDs) and keep file as evidence (U10)."""
    manifest = storage.load_manifest(case_id)
    if manifest is None:
        raise HTTPException(404, "Evidence not found")
    _authorize(request, authz.REPROCESS, manifest.get("company_id"))
    body = body or {}
    try:
        return mapping_actions.reject(
            case_id,
            request.state.user["email"],
            member=body.get("member"),
            reason=str(body.get("reason") or ""),
        )
    except mapping_actions.ActionError as exc:
        raise HTTPException(exc.status_code, exc.detail)


@router.get("/companies/{company_id}/custom-profiles")
def list_customer_profiles(company_id: str, request: Request, include_revoked: bool = False):
    """List saved customer profiles & fingerprints for `company_id` (customer-isolated, #40)."""
    _authorize(request, authz.READ, company_id)
    if storage.load_company(company_id) is None:
        raise HTTPException(404, "Company not found")
    return {"company_id": company_id, "profiles": custom_profiles.list_profiles(company_id, include_revoked=include_revoked)}


@router.delete("/companies/{company_id}/custom-profiles/{profile_id}")
def delete_customer_profile(company_id: str, profile_id: str, request: Request, reason: str = ""):
    """Revoke a customer profile so future uploads stop matching its fingerprint (manager/admin)."""
    _authorize(request, authz.CUSTOMERS, company_id)
    if storage.load_company(company_id) is None:
        raise HTTPException(404, "Company not found")
    rec = custom_profiles.revoke_profile(company_id, profile_id, request.state.user["email"], reason=reason)
    if rec is None:
        raise HTTPException(404, "Customer profile not found")
    return {"revoked": True, "profile": rec}


@router.post("/cases/{case_id}/mapping/ask-ai")
def post_mapping_ask_ai(case_id: str, request: Request, body: dict = Body(default={})):
    """Ask the active LLM to disambiguate low-confidence columns using <= 20 samples/column (U13-U15)."""
    manifest = storage.load_manifest(case_id)
    if manifest is None:
        raise HTTPException(404, "Evidence not found")
    _authorize(request, authz.REPROCESS, manifest.get("company_id"))
    body = body or {}
    if not body.get("confirm_external_llm"):
        raise HTTPException(
            409,
            "Sending up to 20 sample values per ambiguous column to the external LLM requires "
            "explicit confirmation (confirm_external_llm=true, gotcha #93 / U13)",
        )
    raw = _raw_file(case_id)
    if raw is None:
        raise HTTPException(409, "The preserved original file is missing")
    try:
        mp, mem_idx = mapping_actions._find_target_mapping(manifest, body.get("member"))
    except mapping_actions.ActionError as exc:
        raise HTTPException(exc.status_code, exc.detail)
    if mem_idx is not None:
        raise HTTPException(400, "Ask-AI disambiguation currently supports single-file evidence items")
    try:
        return parser_gen.disambiguate_ambiguous(case_id, raw, mp, max_samples=20)
    except ValueError as exc:
        raise HTTPException(400, str(exc))


# ----------------------------------------- External Threat Enrichment (VT / AbuseIPDB)

@router.get("/enrichment/status")
def get_enrichment_status(request: Request):
    """Non-sensitive provider enabled status for analysts (never reveals keys or history)."""
    _authorize(request, authz.ANALYZE)
    return enrichment.view_settings()


@router.get("/enrichment/settings")
def get_enrichment_settings(request: Request):
    """Admin view of external threat-enrichment settings + hash-chained audit history."""
    _authorize(request, authz.ACCOUNTS)
    return {**enrichment.view_settings(), "history": enrichment.history(40)}


@router.put("/enrichment/settings")
def put_enrichment_settings(request: Request, body: dict = Body(...)):
    """Save VirusTotal / AbuseIPDB API keys, toggles, and cache TTL (admin only)."""
    _authorize(request, authz.ACCOUNTS)
    body = body or {}
    try:
        return enrichment.update_settings(
            request.state.user["email"],
            body,
            confirm_remote=bool(body.get("confirm_remote", False)),
        )
    except enrichment.RemoteNotConfirmed as exc:
        raise HTTPException(409, str(exc))
    except enrichment.Refused as exc:
        raise HTTPException(400, str(exc))


@router.post("/enrichment/test")
def post_enrichment_test(request: Request, body: dict = Body(...)):
    """Test a VirusTotal or AbuseIPDB API key against public DNS 8.8.8.8 (admin only)."""
    _authorize(request, authz.ACCOUNTS)
    body = body or {}
    provider = str(body.get("provider") or "").strip().lower()
    api_key = body.get("api_key")
    try:
        return enrichment.test_provider(provider, api_key=api_key)
    except enrichment.Refused as exc:
        raise HTTPException(400, str(exc))


@router.post("/enrichment/cache/clear")
def post_enrichment_cache_clear(request: Request):
    """Clear the local enrichment cache (admin only)."""
    _authorize(request, authz.ACCOUNTS)
    removed = enrichment.clear_cache(request.state.user["email"])
    return {"cleared": removed}


@router.post("/enrichment/lookup")
def post_enrichment_lookup(request: Request, body: dict = Body(...)):
    """On-demand VirusTotal / AbuseIPDB lookup for a public IP, file hash, or external domain."""
    body = body or {}
    company_id = body.get("company_id")
    case_id = body.get("case_id")
    if company_id is not None and not isinstance(company_id, str):
        raise HTTPException(400, "company_id must be a string")
    if case_id is not None and not isinstance(case_id, str):
        raise HTTPException(400, "case_id must be a string")
    if case_id:
        man = storage.load_manifest(case_id)
        if man is not None:
            case_company = man.get("company_id")
            _authorize(request, authz.ANALYZE, case_company)
            if company_id and company_id != case_company:
                raise HTTPException(403, "case_id does not belong to company_id")
            company_id = company_id or case_company
    _authorize(request, authz.ANALYZE, company_id)
    indicator = body.get("indicator")
    if not isinstance(indicator, str) or not indicator.strip():
        raise HTTPException(400, "indicator is required")
    providers = body.get("providers")
    if providers is not None and not isinstance(providers, list):
        raise HTTPException(400, "providers must be a list of provider ids")
    bypass_cache = bool(body.get("bypass_cache", False))
    try:
        return enrichment.enrich_indicator(
            indicator.strip(),
            actor=request.state.user["email"],
            providers=providers,
            bypass_cache=bypass_cache,
            context={"source": "ui", "case_id": case_id} if case_id else {"source": "ui"},
        )
    except enrichment.Refused as exc:
        raise HTTPException(400, str(exc))
