"""Deterministic, offline retrieval for AI triage (docs/OPEN.md "Retrieval for the AI").

Hands the model grounded context by exact lookup — no network calls, no vector DB,
no guessing:

1. **Rule context:** ADS goal and blind spots for in-house rules, and SigmaHQ's own
   description, logsource, and any local filter for SigmaHQ rules (stripped of
   developer `(gotcha #N)` pointers).
2. **MITRE ATT&CK STIX 2.1 context:** O(1) lookup of each finding's ATT&CK technique
   IDs against the offline KB (`app/data/attack_techniques.json`, built by
   `tools/build_attack_kb.py`), following official `revoked-by` aliases and falling
   back to the parent technique if a sub-technique is absent.
3. **Customer-scoped prior analyst decisions:** Replays ONLY the current customer's
   own `customers/<company_id>/review/case-*.jsonl` logs (gotcha #40 isolation),
   excluding the current case and any `Unreviewed` entries, matching on
   `(rule_id, srcip_lower, normalized_account)`. Formatted strictly as historical
   fact — never advice or a verdict (gotcha #72) — with analyst notes quoted and
   truncated against prompt injection.
"""

from collections import Counter
from functools import lru_cache
import json
from pathlib import Path

from ..detection import rule_meta, sigma, sigma_generic
from ..findings import review
from ..store import hashchain, storage

KB_PATH = Path(__file__).resolve().parents[2] / "data" / "attack_techniques.json"

RULE_TEXT_MAX = 320
NOTE_MAX = 100
MAX_NOTES = 2
ATTACK_LIMIT = 3

_DECIDED_STATUSES = (review.ACCEPTED, review.MODIFIED, review.REJECTED)


def _clip(text: str, limit: int) -> str:
    s = " ".join(str(text or "").split())
    if len(s) <= limit:
        return s
    cut = s[: limit - 3].rsplit(" ", 1)[0].rstrip(",;:")
    return (cut or s[: limit - 3]) + "..."


def _norm_src(src: str | None) -> str:
    return (src or "").strip().lower()


def norm_account(user: str | None) -> str:
    """Normalize an account name the same way triage SQL does: lowercase, no DOMAIN\\, no @realm."""
    if not user:
        return ""
    s = str(user).strip().split("@", 1)[0]
    if "\\" in s:
        s = s.rsplit("\\", 1)[-1]
    return s.lower()


@lru_cache(maxsize=1)
def attack_kb() -> dict:
    """Load the offline MITRE ATT&CK STIX 2.1 lookup table once per process."""
    try:
        data = json.loads(KB_PATH.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("techniques"), dict):
            return {
                "provenance": data.get("provenance") or {},
                "aliases": data.get("aliases") or {},
                "techniques": data["techniques"],
            }
    except (OSError, ValueError):
        pass
    return {"provenance": {}, "aliases": {}, "techniques": {}}


def attack_context(techniques: list[str] | None, limit: int = ATTACK_LIMIT) -> list[str]:
    """Short ATT&CK definitions for a finding's technique IDs (at most `limit`)."""
    if not techniques:
        return []
    kb = attack_kb()
    techs = kb["techniques"]
    aliases = kb["aliases"]
    out: list[str] = []
    seen: set[str] = set()
    for raw in techniques:
        tid = str(raw or "").strip().upper()
        if not tid or tid in seen:
            continue
        seen.add(tid)
        entry = techs.get(tid)
        label = tid
        if entry is None and tid in aliases:
            target = aliases[tid]
            entry = techs.get(target)
            if entry is not None:
                label = f"{tid} (now {target})"
        if entry is None and "." in tid:
            parent = tid.split(".", 1)[0]
            entry = techs.get(parent)
            if entry is not None:
                label = f"{tid} (parent {parent})"
        if not entry:
            continue
        name = entry.get("name") or ""
        summary = entry.get("summary") or ""
        head = f"ATT&CK {label} ({name})" if name else f"ATT&CK {label}"
        out.append(f"{head}: {summary}" if summary else f"{head}.")
        if len(out) >= limit:
            break
    return out


def rule_summary(rid: str) -> str:
    """Short plain-language summary of what the rule looks for."""
    meta = rule_meta.RULE_META.get(rid, {})
    raw = (meta.get("ads") or {}).get("goal") or meta.get("description") or ""
    if not raw and meta.get("origin") == "SigmaHQ":
        r = sigma.by_rid().get(rid)
        if r:
            raw = r.get("description") or ""
    return _clip(rule_meta._plain(raw), RULE_TEXT_MAX)


def rule_context(rid: str) -> list[str]:
    """Static context beyond the one-line summary: ADS blind spots or SigmaHQ scope/filter."""
    meta = rule_meta.RULE_META.get(rid, {})
    out: list[str] = []
    if meta.get("origin") == "SigmaHQ":
        r = sigma.by_rid().get(rid)
        ls = (r or {}).get("logsource") or {}
        parts = [f"{k}={ls[k]}" for k in ("product", "category", "service") if ls.get(k)]
        if not parts and meta.get("category"):
            parts = [f"category={meta['category']}"]
        lf = (sigma.local_filter(r) or sigma_generic.local_filter(r)) if r else None
        line = f"SigmaHQ rule scope: {', '.join(parts)}" if parts else ""
        if lf:
            filt = f"local filter excludes {_clip(lf.get('what') or '', 120)}"
            if lf.get("why"):
                filt += f" ({_clip(lf['why'], 120)})"
            line = f"{line}; {filt}" if line else f"SigmaHQ {filt}"
        if line:
            out.append(line if line.endswith(".") else line + ".")
    else:
        blind = (meta.get("ads") or {}).get("blind_spots") or ""
        if blind:
            text = _clip(rule_meta._plain(blind), RULE_TEXT_MAX)
            out.append(f"Rule blind spots: {text}")
    return out


def customer_decision_history(
    company_id: str | None,
    exclude_case_id: str | None = None,
) -> dict[tuple[str, str, str], list[dict]]:
    """Index finalized analyst decisions across ONLY `company_id`'s other cases.

    Strictly reads `customers/<company_id>/review/case-*.jsonl` (never another
    customer's directory). Replays each case's append-only log so undone
    (`Unreviewed`) decisions are excluded and superseded decisions reflect the
    latest state.
    """
    if not company_id or not storage.valid_company_id(company_id):
        return {}
    review_dir = storage.customer_dir(company_id) / "review"
    if not review_dir.is_dir():
        return {}

    index: dict[tuple[str, str, str], list[dict]] = {}
    for path in sorted(review_dir.glob("case-*.jsonl")):
        cid = path.stem
        if not storage.valid_case_id(cid) or cid == exclude_case_id:
            continue
        state: dict[str, dict] = {}
        for entry in hashchain.entries(path):
            key = entry.get("finding_key")
            action = entry.get("action")
            if not key or action not in review.ACTIONS:
                continue
            state[key] = {
                "status": review.ACTIONS[action],
                "reason_code": entry.get("reason_code") or "",
                "note": entry.get("note") or "",
                "ts": entry.get("ts") or "",
            }
        for key, st in state.items():
            if st["status"] not in _DECIDED_STATUSES:
                continue
            parts = key.split("|", 2)
            if len(parts) != 3:
                continue
            rid_, src_, user_ = parts
            src_norm, user_norm = _norm_src(src_), norm_account(user_)
            if not rid_ or (not src_norm and not user_norm):
                continue
            index.setdefault((rid_, src_norm, user_norm), []).append({
                "case_id": cid,
                "status": st["status"],
                "reason_code": st["reason_code"],
                "note": st["note"],
                "ts": st["ts"],
            })
    return index


def format_prior_decisions(
    prior_index: dict[tuple[str, str, str], list[dict]] | None,
    rid: str,
    src: str | None,
    user: str | None,
) -> str | None:
    """Render matching prior decisions in this customer as historical fact, never advice."""
    if not prior_index:
        return None
    src_norm, user_norm = _norm_src(src), norm_account(user)
    if not src_norm and not user_norm:
        return None
    rows = prior_index.get((rid, src_norm, user_norm))
    if not rows:
        return None

    ordered = sorted(rows, key=lambda r: (str(r.get("ts") or ""), r.get("case_id") or ""), reverse=True)
    status_counts = Counter(r["status"] for r in ordered)
    reason_counts = Counter(
        r["reason_code"] for r in ordered if r["status"] == review.REJECTED and r.get("reason_code")
    )

    parts: list[str] = []
    for st in _DECIDED_STATUSES:
        cnt = status_counts.get(st, 0)
        if not cnt:
            continue
        if st == review.REJECTED and reason_counts:
            reasons = ", ".join(f"{code} x{n}" for code, n in reason_counts.most_common())
            parts.append(f"{cnt} {st} ({reasons})")
        else:
            parts.append(f"{cnt} {st}")

    n_cases = len({r["case_id"] for r in ordered})
    latest = str(ordered[0].get("ts") or "")[:10]
    when = f" (latest {latest})" if latest else ""

    notes: list[str] = []
    seen_notes: set[str] = set()
    for r in ordered:
        note = " ".join(str(r.get("note") or "").split())
        if not note or note in seen_notes:
            continue
        seen_notes.add(note)
        notes.append(json.dumps(_clip(note, NOTE_MAX), ensure_ascii=False))
        if len(notes) >= MAX_NOTES:
            break

    line = (
        "Earlier analyst decisions in this customer on the same rule and entity "
        "(historical record only, not a verdict or recommendation): "
        f"{', '.join(parts)} across {n_cases} prior {'case' if n_cases == 1 else 'cases'}{when}"
    )
    if notes:
        line += f"; analyst notes: {', '.join(notes)}"
    return line + "."
