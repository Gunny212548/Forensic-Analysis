"""Structure fingerprinting & near-match lookup for customer-scoped profile reuse
(docs/specs/universal_ingest.md Rev 2, U11-U12).

Security invariants:
  - Structure only (headers / key sets / delimiter), NEVER row values.
  - Strictly scoped to one `company_id` (gotcha #40).
  - Headerless tables and free-text Drain templates are NEVER auto-fingerprinted.
  - Exact SHA-256 matches auto-apply as `confirmed`; near matches (Jaccard >= 0.8) are
    returned as suggestions only, never auto-applied.
"""
from __future__ import annotations

import hashlib
import json
from collections import Counter

from . import custom_profiles

_DISCRIMINATOR_KEYS = ("event_simpleName", "EventType", "category", "log_type", "type")
NEAR_MATCH_JACCARD = 0.8


def _sha256(payload) -> str:
    raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return "fp-" + hashlib.sha256(raw).hexdigest()[:24]


def compute(sniffed: dict) -> tuple[str | None, list[str]]:
    """Return `(fingerprint_id, structural_keys)` for a sniffed file, or `(None, [])`
    when the structure cannot safely be auto-fingerprinted (headerless CSV, free text)."""
    struct = sniffed.get("structure")
    if struct == "csv":
        header = [str(h).strip().lower() for h in (sniffed.get("header") or []) if str(h).strip()]
        if len(header) < 2:
            return None, []
        delim = sniffed.get("delimiter") or ","
        return _sha256(["table", delim, header]), sorted(set(header))

    if struct == "json":
        recs = sniffed.get("records") or []
        if not recs:
            return None, []
        n = len(recs)
        counts = Counter(k for r in recs for k in r if k)
        # Keys present in >= 20% of head records capture heterogeneous schemas cleanly
        # (CrowdStrike / OTRF Windows JSON) without collapsing to empty like >= 90%.
        keys = sorted(k for k, cnt in counts.items() if (cnt / n) >= 0.20)
        if not keys:
            keys = sorted(counts.keys())[:100]
        disc = None
        for dk in _DISCRIMINATOR_KEYS:
            vals = {str(r.get(dk)).strip() for r in recs if r.get(dk)}
            if len(vals) == 1:
                disc = f"{dk}={next(iter(vals))[:64]}"
                break
        return _sha256(["json", disc, keys]), keys

    if struct == "kv":
        recs = sniffed.get("records") or []
        if not recs:
            return None, []
        n = len(recs)
        counts = Counter(k for r in recs for k in r if k)
        keys = sorted(k for k, cnt in counts.items() if (cnt / n) >= 0.50)
        if len(keys) < 3:
            return None, []
        return _sha256(["kv", keys]), keys

    if struct == "xml":
        recs = sniffed.get("records") or []
        if not recs:
            return None, []
        n = len(recs)
        counts = Counter(k for r in recs for k in r if k)
        keys = sorted(k for k, cnt in counts.items() if (cnt / n) >= 0.20)
        if len(keys) < 2:
            return None, []
        return _sha256(["xml", keys]), keys

    # Headerless CSV, CEF/LEEF, and free-text Drain templates are never auto-fingerprinted.
    return None, []


def jaccard(a: list[str] | set[str], b: list[str] | set[str]) -> float:
    sa, sb = set(a), set(b)
    if not sa or not sb:
        return 0.0
    return len(sa & sb) / len(sa | sb)


def match(company_id: str | None, fp: str | None, keys: list[str]) -> tuple[dict | None, dict | None]:
    """Look up active customer profiles for `company_id`.
    Returns `(exact_profile, near_match_info)` where `near_match_info` is a suggestion only."""
    if not company_id:
        return None, None
    profiles = custom_profiles.list_profiles(company_id, include_revoked=False)
    if not profiles:
        return None, None

    if fp:
        for prof in profiles:
            if prof.get("fingerprint") == fp:
                return prof, None

    if keys:
        best_score = 0.0
        best_prof = None
        for prof in profiles:
            pkeys = prof.get("fingerprint_keys") or []
            if not pkeys:
                continue
            sc = jaccard(keys, pkeys)
            if sc >= NEAR_MATCH_JACCARD and sc > best_score:
                best_score = sc
                best_prof = prof
        if best_prof is not None:
            return None, {
                "profile_id": best_prof["profile_id"],
                "name": best_prof.get("name"),
                "similarity": round(best_score, 3),
            }
    return None, None
