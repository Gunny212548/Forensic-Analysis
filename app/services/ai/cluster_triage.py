"""Cluster-Level Triage (#3): group behaviorally identical undecided suggestions + attach
same-customer historical review context so the LLM runs once per cluster instead of once per card.

Example (chain-C): 163 internet SSH brute-forcers failing against web01 with zero follow-on
successes collapse into 1 cluster (95%+ reduction in LLM calls).

Strict invariants:
  - Customer isolation (gotcha #40): historical decision counts read ONLY `company_id`'s store.
  - Human-in-the-loop (gotcha #72): never decides Accept/Reject; returns cluster member IDs so
    the analyst can review the cluster and tick/decide in `ReviewPanel`.
  - Grounding gate: checks every IPv4 mentioned by the LLM against the cluster's SQL facts.
"""
from __future__ import annotations

import json
from collections import Counter, defaultdict

from ..case import case_views, projects
from ..detection import rule_meta, rules
from ..findings import review
from ..store import db, storage
from . import json_call, llm


def _customer_rule_history(company_id: str, exclude_case_ids: set[str]) -> dict[str, dict]:
    """Summarize prior analyst decisions per rule_id strictly within ONE customer's store."""
    hist: dict[str, dict] = defaultdict(lambda: {
        "accepted": 0, "benign_tp": 0, "false_positive": 0, "benign_notes": Counter(),
    })
    for m in storage.list_manifests(company_id):
        cid = m.get("case_id")
        if not cid or cid in exclude_case_ids:
            continue
        state = review.current(cid)
        for key, entry in state.items():
            rid = key.split("|", 1)[0]
            st = entry.get("status")
            h = hist[rid]
            if st in (review.ACCEPTED, review.MODIFIED):
                h["accepted"] += 1
            elif st == review.REJECTED:
                rc = entry.get("reason_code") or ""
                if rc == "benign_true_positive":
                    h["benign_tp"] += 1
                    note = (entry.get("note") or "").strip()[:100]
                    if note:
                        h["benign_notes"][note] += 1
                else:
                    h["false_positive"] += 1
    out: dict[str, dict] = {}
    for rid, h in hist.items():
        total = h["accepted"] + h["benign_tp"] + h["false_positive"]
        if total:
            out[rid] = {
                "prior_decided": total,
                "accepted": h["accepted"],
                "benign_tp": h["benign_tp"],
                "false_positive": h["false_positive"],
                "top_benign_notes": [n for n, _ in h["benign_notes"].most_common(3)],
            }
    return out


def _follow_on_map(case_id: str, undecided_items: list[dict]) -> dict[str, bool]:
    """For each undecided suggestion in a case, check in SQL if its srcip/username ever achieved
    `auth_success` in that case at or after `ts_first`."""
    if not undecided_items or not db.db_path(case_id).exists():
        return {}
    srcs = sorted({str(f["srcip"]) for f in undecided_items if f.get("srcip")})
    users = sorted({str(f["username"]) for f in undecided_items if f.get("username")})
    con = db.connect(case_id, read_only=True)
    try:
        src_max_ok: dict[str, str] = {}
        if srcs:
            for ip, mx in con.execute(
                "SELECT srcip, strftime(max(ts), '%Y-%m-%d %H:%M:%S') FROM raw_events "
                "WHERE action = 'auth_success' AND srcip IN (SELECT UNNEST(?)) GROUP BY 1",
                [srcs],
            ).fetchall():
                if ip and mx:
                    src_max_ok[str(ip)] = str(mx)
        user_max_ok: dict[str, str] = {}
        if users:
            for u, mx in con.execute(
                "SELECT username, strftime(max(ts), '%Y-%m-%d %H:%M:%S') FROM raw_events "
                "WHERE action = 'auth_success' AND username IN (SELECT UNNEST(?)) GROUP BY 1",
                [users],
            ).fetchall():
                if u and mx:
                    user_max_ok[str(u)] = str(mx)
    finally:
        con.close()

    out: dict[str, bool] = {}
    for f in undecided_items:
        t0 = str(f.get("ts_first") or "")[:19]
        src = str(f.get("srcip") or "")
        usr = str(f.get("username") or "")
        hit = False
        if src and src in src_max_ok and (not t0 or src_max_ok[src] >= t0):
            hit = True
        elif not src and usr and usr in user_max_ok and (not t0 or user_max_ok[usr] >= t0):
            hit = True
        out[f["key"]] = hit
    return out


def build_clusters(company_id: str, project_id: str) -> dict:
    """Group all undecided suggestions of a task into behavioral clusters with customer history."""
    cases = [m for m in projects.cases_of(company_id, project_id) if case_views.holds_findings(m)]
    task_case_ids = {m["case_id"] for m in cases}
    history = _customer_rule_history(company_id, exclude_case_ids=task_case_ids)

    undecided: list[dict] = []
    for m in cases:
        cid = m["case_id"]
        found = case_views.findings_view(cid, m, assign_ids=False)
        mine = [f for f in found if f["review"]["status"] == review.UNREVIEWED]
        if not mine:
            continue
        follow = _follow_on_map(cid, mine)
        for f in mine:
            undecided.append({
                "case_id": cid,
                "case_file": m.get("original_filename"),
                "id": f"{cid}|{f['key']}",
                "key": f["key"],
                "rid": f["rid"],
                "area": f.get("area"),
                "level": f.get("level") or "medium",
                "lvl": f.get("lvl") or 0,
                "cnt": f.get("cnt") or 0,
                "srcip": f.get("srcip") or "",
                "username": f.get("username") or "",
                "descr": f.get("descr") or "",
                "ts_first": f.get("ts_first"),
                "ts_last": f.get("ts_last"),
                "follow_on_auth_success": bool(follow.get(f["key"], False)),
            })

    groups: dict[tuple, list[dict]] = defaultdict(list)
    for item in undecided:
        sig = (
            item["rid"],
            item["area"] or "",
            item["level"],
            item["follow_on_auth_success"],
        )
        groups[sig].append(item)

    clusters: list[dict] = []
    for (rid, area, level, follow_on), members in groups.items():
        members.sort(key=lambda x: (-x["cnt"], x["id"]))
        srcs = sorted({m["srcip"] for m in members if m["srcip"]})
        users = sorted({m["username"] for m in members if m["username"]})
        times = [t for m in members for t in (m.get("ts_first"), m.get("ts_last")) if t]
        meta = rule_meta.RULE_META.get(rid) or {}
        clusters.append({
            "rid": rid,
            "rule_label": rules.RULE_LABELS.get(rid, rid),
            "area": area or None,
            "level": level,
            "max_lvl": max(m["lvl"] for m in members),
            "follow_on_auth_success": follow_on,
            "size": len(members),
            "total_events": sum(m["cnt"] for m in members),
            "sample_sources": srcs[:10],
            "distinct_sources": len(srcs),
            "sample_accounts": users[:10],
            "distinct_accounts": len(users),
            "first_ts": min(times) if times else None,
            "last_ts": max(times) if times else None,
            "sample_descr": members[0]["descr"][:240],
            "rule_false_positives": (meta.get("falsepositives") or [])[:4],
            "customer_history": history.get(rid),
            "member_ids": [m["id"] for m in members],
            "members_by_case": {
                cid: [m["key"] for m in members if m["case_id"] == cid]
                for cid in sorted({m["case_id"] for m in members})
            },
        })

    # Order clusters: highest risk & follow-on activity first, then largest clusters
    clusters.sort(key=lambda c: (-int(c["follow_on_auth_success"]), -c["max_lvl"], -c["size"], c["rid"]))
    for i, c in enumerate(clusters, 1):
        c["cluster_id"] = f"CL{i}"

    total_u = len(undecided)
    n_cl = len(clusters)
    reduction_pct = round((1.0 - n_cl / total_u) * 100, 1) if total_u > 0 else 0.0
    return {
        "stats": {
            "undecided_suggestions": total_u,
            "clusters": n_cl,
            "call_reduction_pct": reduction_pct,
        },
        "clusters": clusters,
    }


_CLUSTER_SCHEMA = {
    "type": "object",
    "properties": {
        "clusters": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "cluster_id": {"type": "string"},
                    "summary": {"type": "string"},
                    "attack_indicators": {"type": "string"},
                    "benign_indicators": {"type": "string"},
                    "check_next": {"type": "string"},
                },
                "required": ["cluster_id", "summary", "attack_indicators", "benign_indicators", "check_next"],
            },
        }
    },
    "required": ["clusters"],
}

_CLUSTER_SYSTEM = """You are a digital forensics triage assistant explaining CLUSTERS of undecided
suggestions to an analyst (Heuer ACH). Each cluster groups suggestions with the same detection rule,
severity, and whether any source/account in the group achieved a subsequent successful sign-in.

Rules:
- NEVER tell the analyst to Accept or Reject, and NEVER label a cluster "likely attack" or "safe".
- Explain concisely: what this group did, facts fitting an attack, facts fitting benign/background
  activity (including any customer history given), and what the analyst should check next.
- Cite ONLY IP addresses and counts present in the input JSON."""


def triage_clusters(company_id: str, project_id: str, use_llm: bool = True) -> dict:
    """Cluster undecided suggestions of a task and optionally explain each cluster with the LLM."""
    built = build_clusters(company_id, project_id)
    clusters = built["clusters"]
    if not use_llm or not clusters:
        return {
            "stats": built["stats"],
            "clusters": clusters,
            "ai_meta": {"status": "skipped" if not use_llm else "empty",
                        "reason": "no undecided suggestions" if not clusters else "deterministic only"},
            "warnings": [],
        }

    by_id = {c["cluster_id"]: c for c in clusters}
    last_meta: dict = {"status": "off"}
    warnings: list[str] = []

    for i in range(0, len(clusters), 6):
        chunk = clusters[i:i + 6]
        payload = [
            {
                "cluster_id": c["cluster_id"],
                "rule": f"{c['rid']} ({c['rule_label']})",
                "level": c["level"],
                "size": c["size"],
                "total_events": c["total_events"],
                "follow_on_auth_success": c["follow_on_auth_success"],
                "sample_sources": c["sample_sources"][:6],
                "distinct_sources": c["distinct_sources"],
                "sample_accounts": c["sample_accounts"][:6],
                "sample_descr": c["sample_descr"],
                "documented_false_positives": c["rule_false_positives"],
                "customer_history": c["customer_history"],
            }
            for c in chunk
        ]
        with llm.call_priority(llm.PRIORITY_INTERACTIVE, "Cluster triage"):
            parsed, meta = json_call.call_json(
                _CLUSTER_SYSTEM,
                "Explain each cluster of undecided suggestions and return JSON:\n"
                + json.dumps(payload, ensure_ascii=False),
                _CLUSTER_SCHEMA,
                max_tokens=1800,
            )
        last_meta = meta
        if parsed is None:
            break
        for ans in parsed.get("clusters") or []:
            if not isinstance(ans, dict):
                continue
            cid = str(ans.get("cluster_id") or "")
            target = by_id.get(cid)
            if target is None:
                continue
            allowed_ips = set()
            for s in target["sample_sources"]:
                allowed_ips.update(json_call._IPV4_RE.findall(s))
            allowed_ips.update(json_call._IPV4_RE.findall(target["sample_descr"]))
            ai_obj = {
                "summary": str(ans.get("summary") or "").strip()[:400],
                "attack_indicators": str(ans.get("attack_indicators") or "").strip()[:400],
                "benign_indicators": str(ans.get("benign_indicators") or "").strip()[:400],
                "check_next": str(ans.get("check_next") or "").strip()[:300],
            }
            bad = json_call.find_ungrounded_ips(" ".join(ai_obj.values()), allowed_ips)
            if bad:
                ai_obj["ungrounded_ips"] = bad
                warnings.append(f"{cid} referenced ungrounded IP(s): {', '.join(bad)}")
            target["ai"] = ai_obj

    return {"stats": built["stats"], "clusters": clusters, "ai_meta": last_meta, "warnings": warnings}
