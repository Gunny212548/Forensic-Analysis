"""Confirm, Correct, Reject, and Near-Match actions for Universal Ingest mappings
(docs/specs/universal_ingest.md Rev 2, U9-U12).

Lock order everywhere: `storage.PROJECT_LOCK` outer to `storage.case_lock(case_id)` (gotcha #87 / S6).
Every state change appends a custody line so custody, overview cache, and findings_index stamps
stay synchronized automatically.
"""
from __future__ import annotations

import os
import tempfile
from pathlib import Path

from ... import config
from ..case import projects
from ..findings import finding_ids
from ..store import custody, db, jobs, storage
from . import archive, custom_profiles, universal


class ActionError(Exception):
    def __init__(self, status_code: int, detail: str):
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


def _raw_file(case_id: str) -> Path | None:
    return storage.raw_file(case_id)


def _find_target_mapping(manifest: dict, member: str | None) -> tuple[dict, int | None]:
    """Return `(mapping_dict, member_index_or_None)` for a single file or zip member."""
    members = manifest.get("members") or []
    if members:
        if not member:
            # If only one member is inferred, allow omitting `member` for convenience.
            inf_idxs = [i for i, m in enumerate(members) if universal.item_basis(m.get("mapping")) == universal.BASIS_INFERRED]
            if len(inf_idxs) == 1:
                idx = inf_idxs[0]
                return members[idx].get("mapping") or {}, idx
            raise ActionError(400, "member name is required for multi-member zip cases")
        for i, m in enumerate(members):
            if m.get("name") == member:
                return m.get("mapping") or {}, i
        raise ActionError(404, f"Zip member '{member}' not found in case")
    return manifest.get("mapping") or {}, None


def _dry_run_item(raw: Path, file_kind: str, member: str | None, profile_in: dict) -> dict:
    if file_kind != "zip":
        return custom_profiles.dry_run(raw, profile_in)
    if not member:
        raise ActionError(400, "member name is required for zip cases")
    members, _ = archive.plan_zip(raw)
    target = next((m for m in members if m.name == member), None)
    if target is None:
        raise ActionError(404, f"Zip member '{member}' not found in archive")
    stage_dir = Path(config.DATA_DIR) / "tmp"
    stage_dir.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(suffix=f".{target.kind}", dir=str(stage_dir))
    os.close(fd)
    tmp = Path(tmp_name)
    try:
        archive.extract_member(raw, target, tmp, config.MAX_UPLOAD_BYTES)
        return custom_profiles.dry_run(tmp, profile_in)
    finally:
        tmp.unlink(missing_ok=True)


def confirm(
    case_id: str,
    actor: str,
    *,
    member: str | None = None,
    name: str | None = None,
    save_for_customer: bool = True,
) -> dict:
    """Confirm an `inferred` mapping without re-processing (U9).
    Saves a customer-scoped profile + fingerprint, updates basis to `confirmed`,
    appends `mapping_confirmed` custody entry, mints FD-IDs, and enqueues AI triage."""
    with storage.PROJECT_LOCK, storage.case_lock(case_id):
        manifest = storage.load_manifest(case_id)
        if manifest is None:
            raise ActionError(404, "Evidence not found")
        closed = projects.closed_reason(manifest)
        if closed:
            raise ActionError(409, closed)
        if manifest.get("status") in ("queued", "processing"):
            raise ActionError(409, "The evidence is currently queued or processing")

        mp, mem_idx = _find_target_mapping(manifest, member)
        if universal.item_basis(mp) != universal.BASIS_INFERRED:
            raise ActionError(400, "This evidence item does not have an unconfirmed inferred mapping")

        prof_src = dict(mp.get("inferred_profile") or {})
        if not prof_src:
            prof_src = {
                "name": mp.get("name") or "Confirmed log format",
                "kind": mp.get("kind") or "csv",
                "field_map": mp.get("fields") or {},
            }
        if name and str(name).strip():
            prof_src["name"] = str(name).strip()[:120]

        fp = mp.get("fingerprint") if save_for_customer else None
        fp_keys = mp.get("fingerprint_keys") if save_for_customer else None
        saved = custom_profiles.save_profile(
            manifest["company_id"], prof_src, actor, case_id=case_id,
            fingerprint=fp, fingerprint_keys=fp_keys,
        )

        # Flip mapping to `confirmed` in place (no re-processing needed when mapping unchanged).
        new_mp = dict(mp)
        new_mp["basis"] = universal.BASIS_CONFIRMED
        new_mp["method"] = "custom_profile"
        new_mp["profile"] = saved["profile_id"]
        new_mp["name"] = saved["name"]
        new_mp["confirmed_by"] = actor
        new_mp["confirmed_at"] = saved["approved_at"]
        notes = [n for n in (new_mp.get("notes") or []) if "before reporting" not in n.lower()]
        notes.insert(0, f"Confirmed by {actor} as customer profile '{saved['name']}' ({saved['profile_id']}).")
        new_mp["notes"] = notes

        updates: dict = {}
        if mem_idx is not None:
            members = [dict(m) for m in (manifest.get("members") or [])]
            members[mem_idx]["mapping"] = new_mp
            updates["members"] = members
            mprofs = dict(manifest.get("member_profiles") or {})
            mprofs[members[mem_idx]["name"]] = saved["profile_id"]
            updates["member_profiles"] = mprofs
            member_name = members[mem_idx]["name"]
        else:
            updates["mapping"] = new_mp
            updates["custom_profile_id"] = saved["profile_id"]
            member_name = None

        storage.update_case(case_id, **updates)
        # Custody entry records confirmation AND invalidates overview / findings_index caches!
        custody.record(
            case_id, "mapping_confirmed", actor,
            member=member_name,
            profile_id=saved["profile_id"],
            profile_name=saved["name"],
            fingerprint=saved.get("fingerprint"),
            fields=sorted(saved["field_map"].keys()),
        )
        updated = storage.load_manifest(case_id) or {}

        # Mint FD-IDs and enqueue AI triage once ALL items in the case are confirmed!
        if not universal.has_inferred(updated):
            try:
                finding_ids.ensure(case_id)
            except Exception:  # noqa: BLE001
                pass
            if updated.get("flagged_count"):
                from ..ai import triage
                triage.enqueue(case_id)

    return {"profile": saved, "manifest": storage.public_manifest(updated), "reprocessed": False}


def correct(
    case_id: str,
    actor: str,
    profile_in: dict,
    *,
    member: str | None = None,
    save_for_customer: bool = True,
    sync: bool = False,
) -> dict:
    """Correct a mapping (or apply a new declarative profile), save it as a confirmed
    customer profile, and re-process from preserved `raw/` (U10)."""
    if not isinstance(profile_in, dict):
        raise ActionError(400, "profile object is required")
    raw = _raw_file(case_id)
    if raw is None:
        raise ActionError(409, "The preserved original file is missing")

    manifest_pre = storage.load_manifest(case_id)
    if manifest_pre is None:
        raise ActionError(404, "Evidence not found")
    mp_pre, mem_idx_pre = _find_target_mapping(manifest_pre, member)
    member_name = (manifest_pre.get("members") or [])[mem_idx_pre]["name"] if mem_idx_pre is not None else None

    try:
        dry = _dry_run_item(raw, manifest_pre.get("file_kind") or "log", member_name, profile_in)
    except ValueError as exc:
        raise ActionError(400, str(exc))
    if dry["parsed_rows"] == 0:
        raise ActionError(400, "Profile matched 0 rows in the 1,000-line dry-run; refusing to apply")

    with storage.PROJECT_LOCK, storage.case_lock(case_id):
        manifest = storage.load_manifest(case_id)
        if manifest is None:
            raise ActionError(404, "Evidence not found")
        closed = projects.closed_reason(manifest)
        if closed:
            raise ActionError(409, closed)
        if manifest.get("status") in ("queued", "processing"):
            raise ActionError(409, "The evidence is already queued or processing")

        mp, mem_idx = _find_target_mapping(manifest, member_name)
        fp = mp.get("fingerprint") if save_for_customer else None
        fp_keys = mp.get("fingerprint_keys") if save_for_customer else None
        saved = custom_profiles.save_profile(
            manifest["company_id"], dry["profile"], actor, case_id=case_id,
            fingerprint=fp, fingerprint_keys=fp_keys,
        )

        updates: dict = {"mapping_rejected": False}
        if mem_idx is not None:
            mprofs = dict(manifest.get("member_profiles") or {})
            mprofs[member_name] = saved["profile_id"]
            updates["member_profiles"] = mprofs
            rej = [r for r in (manifest.get("rejected_members") or []) if r != member_name]
            updates["rejected_members"] = rej
        else:
            updates["custom_profile_id"] = saved["profile_id"]

        storage.update_case(case_id, **updates)
        custody.record(
            case_id, "mapping_corrected", actor,
            member=member_name,
            profile_id=saved["profile_id"],
            profile_name=saved["name"],
            kind=saved["kind"],
            fingerprint=saved.get("fingerprint"),
        )
        if sync:
            from . import pipeline
            pipeline.process_case(case_id, raw, manifest["file_kind"])
        else:
            prev_status = manifest.get("status")
            if prev_status != "queued":
                storage.update_status(case_id, "queued")
            try:
                jobs.submit(case_id, raw, manifest["file_kind"])
            except jobs.JobActive as exc:
                if prev_status and prev_status != "queued":
                    storage.update_status(case_id, prev_status)
                raise ActionError(409, str(exc))

    return {"profile": saved, "dry_run": dry, "manifest": storage.public_manifest(storage.load_manifest(case_id)), "reprocessed": True}


def reject(
    case_id: str,
    actor: str,
    *,
    member: str | None = None,
    reason: str = "",
    sync: bool = False,
) -> dict:
    """Reject an `inferred` mapping: discard rows/findings (leaving zero burned FD-IDs)
    and keep the raw file as unanalysed evidence (U10)."""
    with storage.PROJECT_LOCK, storage.case_lock(case_id):
        manifest = storage.load_manifest(case_id)
        if manifest is None:
            raise ActionError(404, "Evidence not found")
        closed = projects.closed_reason(manifest)
        if closed:
            raise ActionError(409, closed)
        if manifest.get("status") in ("queued", "processing"):
            raise ActionError(409, "The evidence is currently queued or processing")

        mp, mem_idx = _find_target_mapping(manifest, member)
        if universal.item_basis(mp) != universal.BASIS_INFERRED:
            raise ActionError(400, "Only unconfirmed inferred mappings can be rejected")

        if mem_idx is None:
            # Single-file case: drop DuckDB & triage directly, keep raw file as evidence.
            db.drop(case_id)
            from ..ai import triage
            triage.path(case_id).unlink(missing_ok=True)
            found = mp.get("logsource") or {"status": "unrecognised", "sigma": {}, "custom": None, "name": None}
            new_mp = {
                "method": found.get("status") or "unrecognised",
                "basis": universal.BASIS_UNREADABLE,
                "profile": None,
                "name": found.get("name"),
                "fields": {},
                "heuristic_fields": [],
                "docs": [],
                "notes": [f"Inferred mapping rejected by {actor}; file kept as evidence and not analysed."],
                "logsource": found,
            }
            storage.update_case(
                case_id,
                status="ready",
                total_rows=0,
                flagged_count=0,
                rules_matched={},
                severity={},
                escalations={},
                ai_review=None,
                mapping=new_mp,
                mapping_rejected=True,
                custom_profile_id=None,
            )
            custody.record(case_id, "mapping_rejected", actor, reason=reason[:200])
            return {"manifest": storage.public_manifest(storage.load_manifest(case_id)), "reprocessed": False}

        # Zip case: mark member rejected and re-process archive without that member.
        raw = _raw_file(case_id)
        if raw is None:
            raise ActionError(409, "The preserved original archive is missing")
        member_name = (manifest.get("members") or [])[mem_idx]["name"]
        rej = list(dict.fromkeys(list(manifest.get("rejected_members") or []) + [member_name]))
        mprofs = {k: v for k, v in (manifest.get("member_profiles") or {}).items() if k != member_name}
        storage.update_case(case_id, rejected_members=rej, member_profiles=mprofs)
        custody.record(case_id, "mapping_rejected", actor, member=member_name, reason=reason[:200])
        if sync:
            from . import pipeline
            pipeline.process_case(case_id, raw, manifest["file_kind"])
        else:
            prev_status = manifest.get("status")
            if prev_status != "queued":
                storage.update_status(case_id, "queued")
            try:
                jobs.submit(case_id, raw, manifest["file_kind"])
            except jobs.JobActive as exc:
                if prev_status and prev_status != "queued":
                    storage.update_status(case_id, prev_status)
                raise ActionError(409, str(exc))
        return {"manifest": storage.public_manifest(storage.load_manifest(case_id)), "reprocessed": True}


def apply_existing(
    case_id: str,
    actor: str,
    profile_id: str,
    *,
    member: str | None = None,
    sync: bool = False,
) -> dict:
    """Apply an existing confirmed profile of the SAME customer (e.g. a near-match suggestion)."""
    manifest = storage.load_manifest(case_id)
    if manifest is None:
        raise ActionError(404, "Evidence not found")
    prof = custom_profiles.load_profile(manifest["company_id"], profile_id)
    if prof is None or prof.get("revoked"):
        raise ActionError(404, "Customer profile not found or revoked")
    return correct(case_id, actor, prof, member=member, save_for_customer=True, sync=sync)
