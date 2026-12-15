"""Post-close Incident Task data retention & automatic disposal policy.

Policy rules:
- Default retention is 30 days after a task is Closed (`closed_at`), configurable globally
  by admin / superadmin (`AUTH_DIR/retention/policy.json`, outside customer data per #41).
- Manager / superadmin can configure per-task retention overrides (1..3650 days) or toggle
  a Legal Hold (`legal_hold: true`) to suspend automatic deletion on a specific task.
- Reopening a Closed task clears `closed_at` (projects.py), which automatically cancels any
  pending deletion countdown until the task is closed again.
- When a Closed task reaches its purge timestamp (and is not on Legal Hold), the scheduler
  deletes all data of the task via `projects.delete(..., reason="retention_policy")`, leaving
  only the tamper-evident hash-chained disposal audit record in `deleted/log.jsonl`.
"""
from __future__ import annotations

import json
import logging
import math
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

from ... import config
from ..store import hashchain, storage

log = logging.getLogger("forensic.retention")

MIN_DAYS = 1
MAX_DAYS = 3650
MAX_HOLD_REASON = 300
_UNSET = object()

LOCK = threading.RLock()
_stop_event = threading.Event()
_worker: threading.Thread | None = None


def _dir() -> Path:
    return Path(config.AUTH_DIR) / "retention"


def policy_path() -> Path:
    return _dir() / "policy.json"


def audit_log_path() -> Path:
    return _dir() / "log.jsonl"


def _now_utc() -> datetime:
    return datetime.now(timezone.utc)


def _parse_iso(ts: str | None) -> datetime | None:
    if not ts or not isinstance(ts, str):
        return None
    text = ts.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _validate_days(value, *, allow_none: bool = False) -> int | None:
    if value is None:
        if allow_none:
            return None
        raise ValueError(f"retention days must be an integer between {MIN_DAYS} and {MAX_DAYS}")
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"retention days must be an integer between {MIN_DAYS} and {MAX_DAYS}")
    if not (MIN_DAYS <= value <= MAX_DAYS):
        raise ValueError(f"retention days must be between {MIN_DAYS} and {MAX_DAYS}")
    return value


def load_policy() -> dict:
    """Return the active global retention policy (defaults to enabled=True, 30 days)."""
    default = {
        "enabled": True,
        "default_days": config.RETENTION_DEFAULT_DAYS,
        "updated_at": None,
        "updated_by": None,
    }
    path = policy_path()
    with LOCK:
        if not path.exists():
            return dict(default)
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return dict(default)
        if not isinstance(raw, dict):
            return dict(default)
        enabled = bool(raw.get("enabled", True))
        raw_days = raw.get("default_days", config.RETENTION_DEFAULT_DAYS)
        try:
            days = _validate_days(raw_days)
        except ValueError:
            days = config.RETENTION_DEFAULT_DAYS
        return {
            "enabled": enabled,
            "default_days": days,
            "updated_at": raw.get("updated_at"),
            "updated_by": raw.get("updated_by"),
        }


def save_policy(actor: str, *, enabled: bool | object = _UNSET, default_days: int | object = _UNSET) -> dict:
    """Update the global retention policy and append a hash-chained audit entry."""
    with LOCK:
        before = load_policy()
        new_enabled = before["enabled"] if enabled is _UNSET else bool(enabled)
        if enabled is not _UNSET and not isinstance(enabled, bool):
            raise ValueError("enabled must be a boolean")
        new_days = before["default_days"] if default_days is _UNSET else _validate_days(default_days)
        now_iso = _now_utc().isoformat()
        after = {
            "enabled": new_enabled,
            "default_days": new_days,
            "updated_at": now_iso,
            "updated_by": actor,
        }
        _dir().mkdir(parents=True, exist_ok=True)
        # Audit log first: if the chain append fails, policy is not silently changed.
        hashchain.append(audit_log_path(), {
            "action": "retention_policy_updated",
            "actor": actor,
            "before": {"enabled": before["enabled"], "default_days": before["default_days"]},
            "after": {"enabled": after["enabled"], "default_days": after["default_days"]},
        })
        storage.atomic_write_text(policy_path(), json.dumps(after, indent=2))
        return after


def audit(limit: int = 50) -> dict:
    """Return recent global retention audit entries and hash-chain verification."""
    path = audit_log_path()
    if not path.exists():
        return {"entries": [], "chain": {"intact": True, "entries": 0}}
    entries = hashchain.entries(path)
    chain = hashchain.verify(path)
    return {
        "entries": list(reversed(entries[-max(1, limit):])),
        "chain": chain,
    }


def schedule_for(project: dict, policy: dict | None = None, *, now: datetime | None = None) -> dict:
    """Compute the retention / auto-deletion schedule for one project."""
    pol = policy or load_policy()
    now_dt = (now or _now_utc()).astimezone(timezone.utc)
    override_days = project.get("retention_days")
    if isinstance(override_days, bool) or not isinstance(override_days, int) or not (MIN_DAYS <= override_days <= MAX_DAYS):
        override_days = None
    effective_days = override_days if override_days is not None else pol["default_days"]
    legal_hold = bool(project.get("legal_hold"))
    hold_reason = (project.get("legal_hold_reason") or "").strip() or None
    status = storage.project_status(project)
    closed_at = project.get("closed_at")

    base = {
        "enabled": bool(pol["enabled"]),
        "policy_default_days": pol["default_days"],
        "effective_days": effective_days,
        "override_days": override_days,
        "legal_hold": legal_hold,
        "legal_hold_reason": hold_reason,
        "legal_hold_by": project.get("legal_hold_by"),
        "legal_hold_at": project.get("legal_hold_at"),
        "closed_at": closed_at,
        "purge_at": None,
        "days_remaining": None,
        "due": False,
    }

    if legal_hold:
        return {**base, "state": "legal_hold"}
    if status != storage.PROJECT_CLOSED or not closed_at:
        return {**base, "state": "open"}
    if not pol["enabled"]:
        return {**base, "state": "disabled"}

    closed_dt = _parse_iso(closed_at)
    if closed_dt is None:
        return {**base, "state": "open"}

    purge_dt = closed_dt + timedelta(days=effective_days)
    remaining_sec = (purge_dt - now_dt).total_seconds()
    due = remaining_sec <= 0
    days_remaining = 0 if due else max(1, math.ceil(remaining_sec / 86400.0))
    return {
        **base,
        "state": "due" if due else "scheduled",
        "purge_at": purge_dt.isoformat(),
        "days_remaining": days_remaining,
        "due": due,
    }


def set_task_retention(
    company_id: str,
    project_id: str,
    actor: str,
    *,
    retention_days=_UNSET,
    legal_hold=_UNSET,
    legal_hold_reason=_UNSET,
) -> dict:
    """Set or clear per-task retention days and/or Legal Hold on a project."""
    with storage.PROJECT_LOCK:
        project = storage.load_project(company_id, project_id)
        if project is None:
            raise LookupError(project_id)

        before = {
            "retention_days": project.get("retention_days"),
            "legal_hold": bool(project.get("legal_hold")),
            "legal_hold_reason": project.get("legal_hold_reason"),
        }

        if retention_days is not _UNSET:
            validated = _validate_days(retention_days, allow_none=True)
            if validated is None:
                project.pop("retention_days", None)
            else:
                project["retention_days"] = validated

        if legal_hold is not _UNSET:
            if not isinstance(legal_hold, bool):
                raise ValueError("legal_hold must be a boolean")
            if legal_hold:
                project["legal_hold"] = True
                project["legal_hold_by"] = actor
                project["legal_hold_at"] = _now_utc().isoformat()
            else:
                project.pop("legal_hold", None)
                project.pop("legal_hold_by", None)
                project.pop("legal_hold_at", None)
                project.pop("legal_hold_reason", None)

        if legal_hold_reason is not _UNSET:
            if legal_hold_reason is None:
                project.pop("legal_hold_reason", None)
            elif isinstance(legal_hold_reason, str):
                cleaned = legal_hold_reason.strip()
                if len(cleaned) > MAX_HOLD_REASON:
                    raise ValueError(f"legal_hold_reason is at most {MAX_HOLD_REASON} characters")
                if cleaned and bool(project.get("legal_hold")):
                    project["legal_hold_reason"] = cleaned
                else:
                    project.pop("legal_hold_reason", None)
            else:
                raise ValueError("legal_hold_reason must be a string or null")

        after = {
            "retention_days": project.get("retention_days"),
            "legal_hold": bool(project.get("legal_hold")),
            "legal_hold_reason": project.get("legal_hold_reason"),
        }

        if after != before:
            hashchain.append(storage.project_log_path(company_id, project_id), {
                "action": "retention_updated",
                "actor": actor,
                "before": before,
                "after": after,
            })
            storage.save_project(project)

        return {
            "project_id": project_id,
            "company_id": company_id,
            "retention": schedule_for(project),
        }


def sweep_once(*, now: datetime | None = None, dry_run: bool = False) -> dict:
    """Scan every closed task across all customers and delete those past their retention period."""
    from . import projects

    pol = load_policy()
    now_dt = (now or _now_utc()).astimezone(timezone.utc)
    checked = 0
    due_list: list[dict] = []
    purged: list[dict] = []
    skipped: list[dict] = []

    for company in storage.list_companies():
        cid = company["company_id"]
        for proj in storage.list_projects(cid):
            checked += 1
            sched = schedule_for(proj, pol, now=now_dt)
            if not sched["due"]:
                continue
            item = {
                "company_id": cid,
                "project_id": proj["project_id"],
                "closed_at": sched["closed_at"],
                "effective_days": sched["effective_days"],
                "purge_at": sched["purge_at"],
            }
            due_list.append(item)
            if dry_run:
                continue
            try:
                rec = projects.delete(
                    cid,
                    proj["project_id"],
                    actor="system:retention-policy",
                    reason="retention_policy",
                    retention_meta={
                        "closed_at": sched["closed_at"],
                        "retention_days": sched["effective_days"],
                        "purge_at": sched["purge_at"],
                        "policy_default_days": pol["default_days"],
                        "override": sched["override_days"] is not None,
                    },
                )
                purged.append({**item, "cases_deleted": len(rec.get("cases") or [])})
                log.info(
                    "retention purged task %s/%s (closed %s, %d days, %d cases)",
                    cid, proj["project_id"], sched["closed_at"], sched["effective_days"],
                    len(rec.get("cases") or []),
                )
            except projects.Refused as exc:
                skipped.append({**item, "reason": str(exc)})
                log.warning("retention skipped busy task %s/%s: %s", cid, proj["project_id"], exc)
            except LookupError:
                pass
            except Exception as exc:  # noqa: BLE001
                skipped.append({**item, "reason": f"{type(exc).__name__}: {exc}"})
                log.exception("retention failed on task %s/%s", cid, proj["project_id"])

    if purged and not dry_run:
        try:
            with LOCK:
                _dir().mkdir(parents=True, exist_ok=True)
                hashchain.append(audit_log_path(), {
                    "action": "retention_sweep_purged",
                    "actor": "system:retention-policy",
                    "purged_count": len(purged),
                    "purged": [
                        {
                            "company_id": p["company_id"],
                            "project_id": p["project_id"],
                            "retention_days": p["effective_days"],
                            "cases_deleted": p["cases_deleted"],
                        }
                        for p in purged
                    ],
                })
        except OSError:
            log.exception("retention could not append global sweep audit record")

    return {
        "checked": checked,
        "due": due_list,
        "purged": purged,
        "skipped": skipped,
        "dry_run": dry_run,
        "ran_at": now_dt.isoformat(),
    }


def _loop(interval: float, initial_delay: float) -> None:
    if _stop_event.wait(initial_delay):
        return
    while not _stop_event.is_set():
        try:
            sweep_once()
        except Exception:  # noqa: BLE001
            log.exception("retention sweep crashed")
        if _stop_event.wait(interval):
            return


def start(*, interval: float | None = None, initial_delay: float = 15.0) -> None:
    """Start the background retention sweeper thread (idempotent)."""
    global _worker
    if not config.RETENTION_ENABLED:
        return
    with LOCK:
        if _worker is not None and _worker.is_alive():
            return
        _stop_event.clear()
        iv = float(interval if interval is not None else config.RETENTION_SWEEP_INTERVAL_SECONDS)
        _worker = threading.Thread(target=_loop, args=(iv, initial_delay), name="retention-sweep", daemon=True)
        _worker.start()


def stop(timeout: float = 5.0) -> None:
    """Stop the background retention sweeper cleanly."""
    global _worker
    with LOCK:
        worker = _worker
        _stop_event.set()
    if worker is not None and worker.is_alive():
        worker.join(timeout=timeout)
    with LOCK:
        _worker = None
