"""Customer-isolated JSON persistence & hash-chained audit log for custom parser profiles."""
from __future__ import annotations

import json
import os
import re
import secrets
import threading
from datetime import datetime, timezone
from pathlib import Path

from ..store import hashchain, storage

_SAFE_ID_RE = re.compile(r"^cp-[a-f0-9]{12}$")
_PROFILE_LOCK = threading.Lock()

def _dir(company_id: str) -> Path:
    return storage.customer_dir(company_id) / "custom_profiles"


def _log_path(company_id: str) -> Path:
    return _dir(company_id) / "log.jsonl"

def list_profiles(company_id: str, *, include_revoked: bool = False) -> list[dict]:
    """List saved customer profiles for `company_id` (customer-isolated, gotcha #40)."""
    pdir = _dir(company_id)
    if not pdir.is_dir():
        return []
    out = []
    for p in sorted(pdir.glob("cp-*.json")):
        try:
            rec = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if rec.get("company_id") != company_id:
            continue
        if not include_revoked and rec.get("revoked"):
            continue
        out.append(rec)
    out.sort(key=lambda r: r.get("approved_at") or "", reverse=True)
    return out


def save_profile(company_id: str, profile: dict, actor: str, case_id: str | None = None,
                 fingerprint: str | None = None, fingerprint_keys: list[str] | None = None) -> dict:
    """Save an analyst-approved custom profile to the customer's store with lock, fingerprint
    deduplication, and hash-chained audit."""
    from .custom_profiles import validate_profile
    clean = validate_profile(profile)
    fp = fingerprint or clean.get("fingerprint")
    fp_keys = fingerprint_keys if fingerprint_keys is not None else clean.get("fingerprint_keys")
    if fp:
        clean["fingerprint"] = fp
    if fp_keys:
        clean["fingerprint_keys"] = list(fp_keys)[:200]

    with _PROFILE_LOCK:
        pdir = _dir(company_id)
        pdir.mkdir(parents=True, exist_ok=True)
        # Deduplicate active profile with the same fingerprint for this customer.
        pid = None
        if fp:
            for existing in list_profiles(company_id, include_revoked=False):
                if existing.get("fingerprint") == fp:
                    pid = existing["profile_id"]
                    break
        if pid is None:
            pid = f"cp-{secrets.token_hex(6)}"
        rec = {
            **clean,
            "profile_id": pid,
            "company_id": company_id,
            "approved_by": actor,
            "approved_at": datetime.now(timezone.utc).isoformat(),
            "case_id": case_id,
            "revoked": False,
        }
        path = pdir / f"{pid}.json"
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(rec, indent=2, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, path)
        hashchain.append(_log_path(company_id), {
            "action": "custom_profile_saved",
            "actor": actor,
            "profile_id": pid,
            "case_id": case_id,
            "name": clean["name"],
            "kind": clean["kind"],
            "fingerprint": fp,
            "fields": sorted(clean["field_map"].keys()),
        })
        return rec


def revoke_profile(company_id: str, profile_id: str, actor: str, reason: str = "") -> dict | None:
    """Disable a customer profile so future uploads stop matching its fingerprint."""
    if not profile_id or not _SAFE_ID_RE.match(profile_id):
        return None
    with _PROFILE_LOCK:
        p = _dir(company_id) / f"{profile_id}.json"
        if not p.exists():
            return None
        rec = json.loads(p.read_text(encoding="utf-8"))
        if rec.get("company_id") != company_id:
            return None
        rec["revoked"] = True
        rec["revoked_by"] = actor
        rec["revoked_at"] = datetime.now(timezone.utc).isoformat()
        rec["revoked_reason"] = reason[:200]
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps(rec, indent=2, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, p)
        hashchain.append(_log_path(company_id), {
            "action": "custom_profile_revoked",
            "actor": actor,
            "profile_id": profile_id,
            "fingerprint": rec.get("fingerprint"),
            "reason": reason[:200],
        })
        return rec


def load_profile(company_id: str, profile_id: str) -> dict | None:
    if not profile_id or not _SAFE_ID_RE.match(profile_id):
        return None
    p = _dir(company_id) / f"{profile_id}.json"
    if not p.exists():
        return None
    rec = json.loads(p.read_text(encoding="utf-8"))
    if rec.get("company_id") != company_id:
        return None
    return rec


def for_case(case_id: str) -> dict | None:
    """Return the analyst-approved custom profile linked to `case_id`, or None."""
    return for_item(case_id, None)


def for_item(case_id: str, member: str | None = None) -> dict | None:
    """Return the analyst-approved custom profile linked to a case or specific zip member."""
    man = storage.load_manifest(case_id)
    if not man or not man.get("company_id"):
        return None
    pid = None
    if member:
        by_member = man.get("member_profiles") or {}
        pid = by_member.get(member)
    if not pid:
        pid = man.get("custom_profile_id")
    if not pid:
        return None
    rec = load_profile(man["company_id"], pid)
    if rec and rec.get("revoked"):
        return None
    return rec
