"""Closed-Loop Rule & Filter Optimizer (#6): compare Accepted (TP) vs Rejected (Benign TP / FP)
groups for one rule inside a customer's store, propose declarative exclusion filters (never raw SQL),
and prove impact via a mandatory deterministic dry-run.

Strict invariants:
  - Customer isolation (gotcha #40): reads ONLY `company_id`'s cases and review logs.
  - No raw SQL / no code execution: filters use only whitelisted fields and operators.
  - TP-preservation gate: a filter that hides ANY accepted TP group is flagged `safe: false`
    and never recommended.
  - Never mutates global detection rules automatically: produces a verified proposal for review.
"""
from __future__ import annotations

import json
from collections import Counter

from ..detection import rule_meta, rules
from ..findings import finding_queries, review
from ..store import db, storage
from . import json_call, llm

ALLOWED_FIELDS = ("srcip", "dstip", "dstport", "username", "hostname", "image", "command", "program")
ALLOWED_OPS = ("equals", "in", "startswith", "contains")


def _sample_group_attrs(con, tables: set[str], rid: str, src: str, usr: str) -> dict:
    """Read representative attributes for one collapsed finding group from its case DuckDB."""
    has_win = "win_events" in tables
    if has_win:
        rows = con.execute(
            """SELECT r.srcip, r.dstip, r.dstport, r.username, r.hostname, r.program,
                      coalesce(w.data['Image'], w.data['NewProcessName'], '') AS image,
                      coalesce(w.data['CommandLine'], '') AS cmd
               FROM findings f
               JOIN raw_events r USING (row_id)
               LEFT JOIN win_events w USING (row_id)
               WHERE f.rid = ?
                 AND coalesce(f.entity_src, r.srcip, '') = ?
                 AND coalesce(f.entity_user, r.username, '') = ?
               LIMIT 40""",
            [rid, src, usr],
        ).fetchall()
    else:
        rows = con.execute(
            """SELECT r.srcip, r.dstip, r.dstport, r.username, r.hostname, r.program,
                      '' AS image, '' AS cmd
               FROM findings f
               JOIN raw_events r USING (row_id)
               WHERE f.rid = ?
                 AND coalesce(f.entity_src, r.srcip, '') = ?
                 AND coalesce(f.entity_user, r.username, '') = ?
               LIMIT 40""",
            [rid, src, usr],
        ).fetchall()

    attrs: dict[str, set[str]] = {k: set() for k in ALLOWED_FIELDS}
    for r_src, r_dst, r_port, r_usr, r_host, r_prog, r_img, r_cmd in rows:
        for k, v in (
            ("srcip", r_src), ("dstip", r_dst), ("dstport", r_port), ("username", r_usr),
            ("hostname", r_host), ("program", r_prog), ("image", r_img), ("command", r_cmd),
        ):
            if v is not None and str(v).strip():
                attrs[k].add(str(v).strip()[:200])
    if src:
        attrs["srcip"].add(src)
    if usr:
        attrs["username"].add(usr)
    return {k: sorted(v)[:10] for k, v in attrs.items() if v}


def _collect_decided_groups(company_id: str, rid: str) -> tuple[list[dict], list[dict]]:
    """Collect all Accepted (TP) and Rejected (Benign TP / FP) groups for `rid` in `company_id`."""
    tp_groups: list[dict] = []
    noise_groups: list[dict] = []
    for m in storage.list_manifests(company_id):
        cid = m.get("case_id")
        if not cid or not db.db_path(cid).exists():
            continue
        state = review.current(cid)
        if not state:
            continue
        collapsed = [f for f in finding_queries.collapsed_findings(cid) if f["rid"] == rid]
        if not collapsed:
            continue
        con = db.connect(cid, read_only=True)
        try:
            tables = {r[0] for r in con.execute("SHOW TABLES").fetchall()}
            for f in collapsed:
                entry = state.get(f["key"])
                if not entry:
                    continue
                st = entry.get("status")
                if st not in (review.ACCEPTED, review.MODIFIED, review.REJECTED):
                    continue
                attrs = _sample_group_attrs(con, tables, rid, f.get("srcip") or "", f.get("username") or "")
                rec = {
                    "case_id": cid,
                    "case_file": m.get("original_filename"),
                    "key": f["key"],
                    "status": st,
                    "reason_code": entry.get("reason_code") or "",
                    "note": (entry.get("note") or "")[:120],
                    "cnt": f.get("cnt") or 0,
                    "attrs": attrs,
                }
                if st in (review.ACCEPTED, review.MODIFIED):
                    tp_groups.append(rec)
                else:
                    noise_groups.append(rec)
        finally:
            con.close()
    return tp_groups, noise_groups


def _matches_filter(group: dict, flt: dict) -> bool:
    """Evaluate one declarative filter against a finding group's observed attributes."""
    field = flt.get("field")
    op = flt.get("op")
    vals = [str(v).strip().lower() for v in (flt.get("values") or []) if str(v).strip()]
    if field not in ALLOWED_FIELDS or op not in ALLOWED_OPS or not vals:
        return False
    observed = [str(x).lower() for x in (group.get("attrs") or {}).get(field, [])]
    if not observed:
        return False
    if op == "equals":
        return any(o == vals[0] for o in observed)
    if op == "in":
        vset = set(vals)
        return any(o in vset for o in observed)
    if op == "startswith":
        return any(any(o.startswith(v) for v in vals) for o in observed)
    if op == "contains":
        return any(any(v in o for v in vals) for o in observed)
    return False


def evaluate_filter(flt: dict, tp_groups: list[dict], noise_groups: list[dict]) -> dict:
    """Mandatory deterministic dry-run gate: measure exact TP retention vs noise reduction."""
    tp_hidden = [g["key"] for g in tp_groups if _matches_filter(g, flt)]
    noise_hit = [g["key"] for g in noise_groups if _matches_filter(g, flt)]
    tp_total = len(tp_groups)
    noise_total = len(noise_groups)
    tp_preserved = tp_total - len(tp_hidden)
    return {
        "tp_total": tp_total,
        "tp_preserved": tp_preserved,
        "tp_hidden_count": len(tp_hidden),
        "tp_hidden_sample": tp_hidden[:5],
        "tp_preserved_pct": round((tp_preserved / tp_total) * 100, 1) if tp_total else 100.0,
        "noise_total": noise_total,
        "noise_eliminated": len(noise_hit),
        "noise_eliminated_pct": round((len(noise_hit) / noise_total) * 100, 1) if noise_total else 0.0,
        "safe": len(tp_hidden) == 0 and len(noise_hit) > 0,
    }


def _deterministic_candidates(tp_groups: list[dict], noise_groups: list[dict]) -> list[dict]:
    """Derive exact zero-TP-loss exclusion candidates directly from observed attributes."""
    candidates: list[dict] = []
    for field in ("dstip", "srcip", "username", "hostname", "image", "program"):
        tp_vals = {v.lower() for g in tp_groups for v in (g["attrs"].get(field) or [])}
        noise_counts: Counter = Counter()
        canonical: dict[str, str] = {}
        for g in noise_groups:
            seen_in_group = set()
            for v in (g["attrs"].get(field) or []):
                low = v.lower()
                if low not in tp_vals and low not in seen_in_group:
                    noise_counts[low] += 1
                    canonical.setdefault(low, v)
                    seen_in_group.add(low)
        if not noise_counts:
            continue
        top_vals = [canonical[k] for k, _ in noise_counts.most_common(6)]
        flt = {
            "source": "deterministic",
            "field": field,
            "op": "equals" if len(top_vals) == 1 else "in",
            "values": top_vals,
            "rationale": f"Observed in rejected noise groups for {field} and in 0 accepted attack groups",
        }
        impact = evaluate_filter(flt, tp_groups, noise_groups)
        if impact["safe"]:
            candidates.append({**flt, "dry_run": impact})
    candidates.sort(key=lambda c: (-c["dry_run"]["noise_eliminated"], len(c["values"]), c["field"]))
    return candidates[:6]


_SCHEMA = {
    "type": "object",
    "properties": {
        "analysis": {"type": "string"},
        "filters": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "field": {"type": "string", "enum": list(ALLOWED_FIELDS)},
                    "op": {"type": "string", "enum": list(ALLOWED_OPS)},
                    "values": {"type": "array", "items": {"type": "string"}},
                    "rationale": {"type": "string"},
                },
                "required": ["field", "op", "values", "rationale"],
            },
        },
    },
    "required": ["analysis", "filters"],
}

_SYSTEM = """You are a detection engineering assistant optimizing a forensic detection rule for one customer.
You are given sample attributes of ACCEPTED (true attack) groups vs REJECTED (benign TP / false positive)
groups for one rule, plus the rule's documented false positives.
Propose declarative exclusion filters (field + op + values) that suppress the rejected noise WITHOUT
matching any accepted attack group.

Rules:
- NEVER propose raw SQL or regexes; use only the schema's field and op enums.
- Use ONLY attribute values that appear in the rejected samples (never invent IPs or usernames).
- Prefer narrow, specific exclusions (e.g. a known backup destination IP or scanner account)."""


def optimize_rule(company_id: str, rid: str, use_llm: bool = True) -> dict:
    """Analyze TP vs Noise for `rid` inside `company_id`, propose filters, and prove dry-run impact."""
    if storage.load_company(company_id) is None:
        raise LookupError(company_id)
    rid = (rid or "").strip()
    if not rid:
        raise ValueError("rid is required")

    tp_groups, noise_groups = _collect_decided_groups(company_id, rid)
    det = _deterministic_candidates(tp_groups, noise_groups)
    btp_n = sum(1 for g in noise_groups if g["reason_code"] == "benign_true_positive")
    fp_n = len(noise_groups) - btp_n

    summary = {
        "rid": rid,
        "rule_label": rules.RULE_LABELS.get(rid, rid),
        "tp_groups": len(tp_groups),
        "benign_tp_groups": btp_n,
        "false_positive_groups": fp_n,
    }
    if not noise_groups:
        return {
            "summary": summary,
            "proposals": [],
            "ai_analysis": None,
            "ai_meta": {"status": "empty", "reason": "no rejected noise groups recorded for this rule yet"},
        }

    proposals = list(det)
    ai_analysis = None
    ai_meta: dict = {"status": "skipped", "reason": "deterministic only"}

    if use_llm:
        meta = rule_meta.RULE_META.get(rid) or {}
        payload = {
            "rule": {"rid": rid, "label": summary["rule_label"],
                     "documented_false_positives": (meta.get("falsepositives") or [])[:5]},
            "accepted_tp_samples": [{"key": g["key"], "attrs": g["attrs"]} for g in tp_groups[:12]],
            "rejected_noise_samples": [
                {"key": g["key"], "reason_code": g["reason_code"], "note": g["note"], "attrs": g["attrs"]}
                for g in noise_groups[:15]
            ],
        }
        with llm.call_priority(llm.PRIORITY_INTERACTIVE, "Rule optimizer"):
            parsed, ai_meta = json_call.call_json(
                _SYSTEM,
                "Propose safe exclusion filters and return JSON:\n" + json.dumps(payload, ensure_ascii=False),
                _SCHEMA,
                max_tokens=1400,
            )
        if parsed is not None:
            ai_analysis = str(parsed.get("analysis") or "").strip()[:600]
            seen_sigs = {(p["field"], p["op"], tuple(sorted(v.lower() for v in p["values"]))) for p in proposals}
            for item in (parsed.get("filters") or [])[:6]:
                if not isinstance(item, dict):
                    continue
                field = item.get("field")
                op = item.get("op")
                vals = [str(v).strip()[:160] for v in (item.get("values") or []) if str(v).strip()][:10]
                if field not in ALLOWED_FIELDS or op not in ALLOWED_OPS or not vals:
                    continue
                sig = (field, op, tuple(sorted(v.lower() for v in vals)))
                if sig in seen_sigs:
                    continue
                seen_sigs.add(sig)
                flt = {
                    "source": "ai",
                    "field": field,
                    "op": op,
                    "values": vals,
                    "rationale": str(item.get("rationale") or "").strip()[:300],
                }
                flt["dry_run"] = evaluate_filter(flt, tp_groups, noise_groups)
                proposals.append(flt)

    # Safe zero-TP-loss filters always rank first, ordered by noise eliminated
    proposals.sort(key=lambda p: (
        not p["dry_run"]["safe"],
        -p["dry_run"]["noise_eliminated"],
        p["dry_run"]["tp_hidden_count"],
    ))
    return {
        "summary": summary,
        "proposals": proposals,
        "ai_analysis": ai_analysis,
        "ai_meta": ai_meta,
    }
