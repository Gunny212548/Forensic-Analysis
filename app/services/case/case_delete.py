"""Deleting a case (docs/specs/case_delete.md, the user's Q72-Q75 of 2026-10-22).

An administrator or a manager deletes a case for good: its manifest, DuckDB,
raw evidence, the AI's review of its suggestions, review and lifecycle log, chain of custody and job
file - every file `storage.case_files` names, in the case's own customer store
and nowhere else (gotcha #40). No reason is asked (Q73).

The case's custody log goes with it, so the deletion is recorded *outside* the
case, in its customer's hash-chained `deleted/log.jsonl` (hashchain.py): who,
when, the case, its file and customer, the evidence's SHA-256 at acquisition,
its rows and findings and the FD ids it held. That line is the chain of
custody's last entry - the evidence's disposal - and outlives the case. FD ids
are never handed out again: the registry (finding_ids.py) is append-only and
untouched.

The report kept at deletion (Q74, a PDF - Q76) is not built yet.
"""

import logging
import secrets
import shutil
from pathlib import Path

from . import customer_index
from ..findings import finding_ids
from ..store import db, hashchain, storage

log = logging.getLogger(__name__)

BUSY = ("queued", "processing")


class Busy(Exception):
    """The case is being processed; deleting it now would race it."""


def log_path(company_id: str) -> Path:
    return storage.customer_dir(company_id) / "deleted" / "log.jsonl"


def records(company_id: str) -> list[dict]:
    path = log_path(company_id)
    return hashchain.entries(path) if path.exists() else []


def busy(manifests: list[dict]) -> list[dict]:
    """The cases among `manifests` that cannot be deleted now, and why - the rule
    delete() applies, asked first by whatever deletes many cases at once (a
    customer, a project), so nothing goes unless everything can."""
    out = []
    for m in manifests:
        if m.get("status") in BUSY:
            out.append({"case_id": m["case_id"], "file": m.get("original_filename"),
                        "reason": f"the evidence is {m.get('status')}"})
        elif (m.get("ai_review") or {}).get("status") in ("queued", "running"):
            out.append({"case_id": m["case_id"], "file": m.get("original_filename"),
                        "reason": f"the AI review is {(m.get('ai_review') or {}).get('status')}"})
    return out


def delete(case_id: str, actor: str) -> dict:
    """Delete one case; returns the deletion record. Raises Busy, or
    LookupError for a case that does not exist."""
    with storage.PROJECT_LOCK, storage.case_lock(case_id):
        manifest = storage.load_manifest(case_id)
        company_id = storage.case_company(case_id)
        if manifest is None or company_id is None:
            raise LookupError(case_id)
        if manifest.get("status") in BUSY:
            raise Busy(f"the evidence is {manifest.get('status')} - wait until it is done")
        ai_status = (manifest.get("ai_review") or {}).get("status")
        if ai_status in ("queued", "running"):
            raise Busy(f"the AI review is {ai_status} - wait until it is done")

        total_rows, flagged = db.counts(case_id)
        fd_ids = sorted(finding_ids.lookup(case_id).values())
        store = storage.customer_dir(company_id)
        files = storage.case_files(store, case_id)
        removed = [path.relative_to(store).as_posix() for path in files]

        # Stage/rename case files out of live locations BEFORE appending to the
        # immutable hash chain so an open-handle failure (e.g. PermissionError)
        # rolls back cleanly without writing a false deletion record; if the
        # audit append itself fails, staged files are moved back verbatim.
        staging = store / f".deleting-{case_id}-{secrets.token_hex(4)}"
        staged: list[tuple[Path, Path]] = []

        def _rollback_staged() -> None:
            for src, dst in reversed(staged):
                try:
                    if dst.exists() and not src.exists():
                        dst.rename(src)
                except OSError:
                    log.warning("case_delete rollback could not restore %s", src)
            try:
                shutil.rmtree(staging, ignore_errors=True)
            except OSError:
                pass

        try:
            staging.mkdir(parents=True, exist_ok=True)
            for idx, path in enumerate(files):
                if not path.exists():
                    continue
                dst = staging / f"{idx}-{path.name}"
                path.rename(dst)
                staged.append((path, dst))
        except Exception:
            _rollback_staged()
            raise

        evidence = manifest.get("evidence") or {}
        log_file = log_path(company_id)
        log_file.parent.mkdir(parents=True, exist_ok=True)
        try:
            record = hashchain.append(log_file, {
                "action": "case_deleted",
                "actor": actor,
                "case_id": case_id,
                "original_filename": manifest.get("original_filename"),
                "company_id": company_id,
                "company_name": manifest.get("company_name"),
                "project_id": manifest.get("project_id"),
                "uploaded_at": manifest.get("uploaded_at"),
                "evidence_sha256": evidence.get("sha256"),
                "size_bytes": manifest.get("size_bytes"),
                "rows": total_rows,
                "flagged": flagged,
                "fd_ids": fd_ids,
                "files_removed": removed,
            })
        except Exception:
            _rollback_staged()
            raise

        try:
            shutil.rmtree(staging)
        except OSError as exc:
            log.warning("case_delete left behind %s: %s: %s", staging.name, type(exc).__name__, exc)
        storage.forget_case(case_id)
        customer_index.remove(company_id, case_id)
        from . import findings_index, overview
        overview.evict(case_id)
        findings_index.evict(case_id)
        return record
