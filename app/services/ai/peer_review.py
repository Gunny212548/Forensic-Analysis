"""Adversarial Peer Reviewer over confirmed Attack Path, Timeline & Evidence Gaps (#5).

Reads ONLY confirmed findings, confirmed lead events, the merged Attack Path graph, and
Evidence Gaps for a task (never undecided or rejected items, gotcha #10).

Two layers:
  1. Deterministic forensic pre-checks (always run, even with LLM off):
     - Clock / sequence anomalies: outbound edge starts before earliest confirmed inbound arrival.
     - Unexplained credential switches: outbound edge uses a new account with no confirmed
       credential-access or discovery action on that host.
     - Isolated confirmed host actions: host has confirmed local actions but no inbound/outbound edge.
     - Evidence gaps: summarizes no_host_log, coverage_starts_late, coverage_ends_early, missing_days.
  2. Fresh-context adversarial LLM critique (when an LLM profile is active):
     - Acts as an independent senior peer reviewer (Tsegai et al. Finding 4: fresh context avoids
       same-context confirmation bias; Heuer Ch. 8 ACH: competing hypotheses; ACPO §6: limitations).
     - Grounding gate checks every IPv4 and step #N cited by the LLM against the confirmed graph.
"""
from __future__ import annotations

import json
import re
from collections import defaultdict

from ..case import projects
from . import json_call, llm

_CRED_KEYWORDS = ("lsass", "procdump", "ntds", "kerberoast", "credential", "shadow", "mimikatz",
                  "secretsdump", "sam", "hash", "dump", "4688", "env", "key", "password")
_CRED_TACTICS = {"credential-access", "discovery", "collection"}
_CRED_RIDS = {"WIN-HOST-1", "WIN-HOST-2", "WIN-LAT-3"}
_STEP_RE = re.compile(r"#(\d+)\b")
_IGNORE_ACCOUNTS = {"system", "nt authority\\system", "local service", "network service"}


def _clean_accounts(accounts: list[str] | None) -> set[str]:
    out = set()
    for a in accounts or []:
        s = (a or "").strip()
        if not s:
            continue
        low = s.lower()
        if low in _IGNORE_ACCOUNTS or low.endswith("$"):
            continue
        out.add(s)
    return out


def _host_has_cred_or_disc(node: dict, host_findings: list[dict]) -> bool:
    for a in node.get("actions") or []:
        rid = str(a.get("rid") or "")
        if rid in _CRED_RIDS:
            return True
        if any(str(t).startswith(("T1003", "T1558", "T1552", "T1087", "T1069", "T1018")) for t in (a.get("mitre") or [])):
            return True
        txt = f"{a.get('label', '')} {a.get('rid', '')}".lower()
        if any(k in txt for k in _CRED_KEYWORDS):
            return True
    for f in host_findings:
        if any(t in _CRED_TACTICS for t in (f.get("tactics") or [])):
            return True
        if any(str(m).startswith(("T1003", "T1558", "T1552", "T1087")) for m in (f.get("mitre") or [])):
            return True
        descr = str(f.get("descr") or "").lower()
        if any(k in descr for k in _CRED_KEYWORDS):
            return True
    return False


def deterministic_checks(graph: dict, timeline_data: dict) -> dict:
    """Run deterministic forensic consistency & completeness checks over confirmed graph + timeline."""
    nodes = graph.get("nodes") or []
    edges = graph.get("edges") or []
    gaps = graph.get("gaps") or []

    by_id = {n["id"]: n for n in nodes}
    inbound: dict[str, list[dict]] = defaultdict(list)
    outbound: dict[str, list[dict]] = defaultdict(list)
    for e in edges:
        inbound[e["to"]].append(e)
        outbound[e["from"]].append(e)

    # Index confirmed findings by normalized short hostname for credential-access check
    findings_by_host: dict[str, list[dict]] = defaultdict(list)
    for f in timeline_data.get("findings") or []:
        for h in (f.get("hostname"), f.get("host"), f.get("dstip"), f.get("srcip")):
            if h:
                findings_by_host[str(h).split(".", 1)[0].lower()].append(f)

    clock_anomalies: list[dict] = []
    causal_gaps: list[dict] = []

    for n in nodes:
        nid = n["id"]
        if n.get("external") or n.get("kind") == "account":
            continue
        ins = inbound.get(nid, [])
        outs = outbound.get(nid, [])
        short = nid.split(".", 1)[0].lower()

        # 1. Clock / causal order anomaly: outbound starts before earliest confirmed inbound
        in_firsts = [e["first"][:19] for e in ins if e.get("first")]
        if in_firsts and outs:
            earliest_in = min(in_firsts)
            for oe in outs:
                if oe.get("first") and oe["first"][:19] < earliest_in:
                    clock_anomalies.append({
                        "host": nid,
                        "step": oe.get("step"),
                        "detail": (
                            f"Outbound step #{oe.get('step')} ({nid} -> {oe['to']}) starts at "
                            f"{oe['first'][:16]}, before earliest confirmed inbound activity on {nid} "
                            f"({earliest_in[:16]}) - check for clock skew or an earlier unconfirmed entry"
                        ),
                    })

        # 2. Credential switch without confirmed credential-access/discovery action on this host
        in_accts = set()
        for ie in ins:
            in_accts |= _clean_accounts(ie.get("accounts"))
        out_accts = set()
        for oe in outs:
            out_accts |= _clean_accounts(oe.get("accounts"))
        new_accts = sorted(out_accts - in_accts)
        if in_accts and new_accts and not _host_has_cred_or_disc(n, findings_by_host.get(short, [])):
            causal_gaps.append({
                "kind": "unexplained_credential_switch",
                "host": nid,
                "detail": (
                    f"Outbound activity from {nid} switches to account(s) {', '.join(new_accts)} "
                    f"(inbound used {', '.join(sorted(in_accts))}), but no confirmed credential-access "
                    f"or discovery action on {nid} explains how those credentials were obtained"
                ),
            })

        # 3. Isolated host node (confirmed actions but no confirmed lateral edge)
        if (n.get("actions") or []) and not ins and not outs:
            rids = ", ".join(a.get("rid", "") for a in (n.get("actions") or [])[:4])
            causal_gaps.append({
                "kind": "isolated_host_actions",
                "host": nid,
                "detail": (
                    f"{nid} has {len(n['actions'])} confirmed local action(s) ({rids}) with no confirmed "
                    f"inbound or outbound link on the Attack Path - verify how the attacker reached {nid} "
                    f"or whether it only validated credentials"
                ),
            })

    # 4. Deterministic scope & limitations summary from evidence gaps
    limitations: list[str] = []
    no_log_nodes = sorted({g["node"] for g in gaps if g.get("kind") == "no_host_log"})
    early_end_nodes = sorted({g["node"] for g in gaps if g.get("kind") == "coverage_ends_early"})
    late_start_nodes = sorted({g["node"] for g in gaps if g.get("kind") == "coverage_starts_late"})
    missing_day_nodes = sorted({g["node"] for g in gaps if g.get("kind") == "missing_days"})
    if no_log_nodes:
        limitations.append(
            f"No host-side logs were uploaded for {len(no_log_nodes)} internal node(s) "
            f"({', '.join(no_log_nodes[:8])}) - local process execution and file access on them cannot be verified."
        )
    if early_end_nodes:
        limitations.append(
            f"Host logs stopped early on {len(early_end_nodes)} node(s) "
            f"({', '.join(early_end_nodes[:10])}) - activity after their last recorded event cannot be observed."
        )
    if late_start_nodes:
        limitations.append(
            f"Host logs started after initial confirmed activity on {len(late_start_nodes)} node(s) "
            f"({', '.join(late_start_nodes[:8])})."
        )
    if missing_day_nodes:
        limitations.append(
            f"Internal silent day gaps exist inside the attack window on {len(missing_day_nodes)} node(s) "
            f"({', '.join(missing_day_nodes[:8])})."
        )

    return {
        "clock_anomalies": clock_anomalies,
        "causal_gaps": causal_gaps,
        "evidence_gaps": gaps,
        "limitations": limitations,
        "stats": {
            "nodes": len(nodes),
            "edges": len(edges),
            "confirmed_findings": len(timeline_data.get("findings") or []),
            "confirmed_events": len(timeline_data.get("events") or []),
            "gaps_count": len(gaps),
        },
    }


_SCHEMA = {
    "type": "object",
    "properties": {
        "causal_gaps": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "title": {"type": "string"},
                    "detail": {"type": "string"},
                    "steps": {"type": "array", "items": {"type": "integer"}},
                },
                "required": ["title", "detail", "steps"],
            },
        },
        "alternative_hypotheses": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "hypothesis": {"type": "string"},
                    "counter_evidence_needed": {"type": "string"},
                },
                "required": ["hypothesis", "counter_evidence_needed"],
            },
        },
        "verification_questions": {
            "type": "array",
            "items": {"type": "string"},
        },
        "scope_limitations_prose": {"type": "string"},
    },
    "required": ["causal_gaps", "alternative_hypotheses", "verification_questions", "scope_limitations_prose"],
}

_SYSTEM = """You are an independent senior digital forensics peer reviewer (devil's advocate).
You are given ONLY the confirmed attack graph, confirmed host-local actions, deterministic pre-checks,
and evidence gaps for an investigation. Your job is to challenge completeness and prevent over-claiming
before a formal report is finalized (ACPO Principle 3/4, NIST SP 800-86, Heuer ACH).

Rules:
- Cite ONLY hosts, IP addresses, accounts, and step numbers (#1, #2, ...) that appear in the input JSON.
- NEVER invent new IP addresses, hosts, commands, or attacker motives not shown in the input.
- Be concise, factual, and operational. Write clear English prose."""


def _ground_llm_review(parsed: dict, allowed_ips: set[str], max_step: int) -> tuple[dict, list[str]]:
    """Verify every IPv4 and step #N cited by the LLM against the confirmed graph."""
    warnings: list[str] = []

    def _check_text(label: str, text: str) -> None:
        bad_ips = json_call.find_ungrounded_ips(text, allowed_ips)
        if bad_ips:
            warnings.append(f"{label} referenced ungrounded IP(s): {', '.join(bad_ips)}")
        bad_steps = sorted({int(m) for m in _STEP_RE.findall(text or "") if int(m) < 1 or int(m) > max_step})
        if bad_steps:
            warnings.append(f"{label} referenced out-of-range step(s): {', '.join(f'#{s}' for s in bad_steps)}")

    out_gaps = []
    for item in (parsed.get("causal_gaps") or [])[:8]:
        if not isinstance(item, dict):
            continue
        title = str(item.get("title") or "").strip()[:160]
        detail = str(item.get("detail") or "").strip()[:500]
        steps = [int(s) for s in (item.get("steps") or []) if isinstance(s, int) and 1 <= s <= max_step]
        if title and detail:
            _check_text(f"causal_gap '{title}'", f"{title} {detail}")
            out_gaps.append({"title": title, "detail": detail, "steps": steps})

    out_hyps = []
    for item in (parsed.get("alternative_hypotheses") or [])[:6]:
        if not isinstance(item, dict):
            continue
        hyp = str(item.get("hypothesis") or "").strip()[:300]
        need = str(item.get("counter_evidence_needed") or "").strip()[:400]
        if hyp and need:
            _check_text("alternative_hypothesis", f"{hyp} {need}")
            out_hyps.append({"hypothesis": hyp, "counter_evidence_needed": need})

    out_qs = [str(q).strip()[:300] for q in (parsed.get("verification_questions") or [])[:8] if str(q).strip()]
    for q in out_qs:
        _check_text("verification_question", q)

    prose = str(parsed.get("scope_limitations_prose") or "").strip()[:1200]
    _check_text("scope_limitations_prose", prose)

    return {
        "causal_gaps": out_gaps,
        "alternative_hypotheses": out_hyps,
        "verification_questions": out_qs,
        "scope_limitations_prose": prose,
    }, warnings


def review_task(company_id: str, project_id: str, use_llm: bool = True) -> dict:
    """Run adversarial peer review on a task whose suggestions are all decided."""
    gres = projects.graph(company_id, project_id)
    if gres.get("undecided"):
        raise ValueError(
            f"{gres['undecided']} suggestion(s) are not decided yet - decide every suggestion before peer review"
        )
    tl = projects.timeline(company_id, project_id)
    graph = gres["graph"]
    pre = deterministic_checks(graph, tl)

    if not use_llm:
        return {
            "deterministic": pre,
            "ai": None,
            "ai_meta": {"status": "skipped", "reason": "deterministic checks only"},
            "warnings": [],
        }

    # Build compact, grounded snapshot for fresh-context LLM review
    snapshot = {
        "stats": pre["stats"],
        "edges": [
            {
                "step": e.get("step"),
                "from": e.get("from"),
                "to": e.get("to"),
                "first": e.get("first"),
                "last": e.get("last"),
                "count": e.get("count"),
                "accounts": (e.get("accounts") or [])[:6],
                "rules": (e.get("rules") or [])[:5],
                "mitre": (e.get("mitre") or [])[:4],
            }
            for e in (graph.get("edges") or [])[:24]
        ],
        "host_actions": [
            {
                "host": n["id"],
                "actions": [
                    {"rid": a.get("rid"), "label": a.get("label"), "first": a.get("first"),
                     "count": a.get("count"), "mitre": (a.get("mitre") or [])[:3]}
                    for a in (n.get("actions") or [])[:8]
                ],
            }
            for n in (graph.get("nodes") or [])
            if n.get("actions")
        ],
        "deterministic_prechecks": {
            "clock_anomalies": pre["clock_anomalies"][:10],
            "causal_gaps": pre["causal_gaps"][:10],
            "limitations": pre["limitations"],
        },
    }

    # Collect every IPv4 present in the confirmed graph for grounding verification
    allowed_ips: set[str] = set()
    for n in graph.get("nodes") or []:
        allowed_ips.update(json_call._IPV4_RE.findall(str(n.get("id") or "")))
    for e in graph.get("edges") or []:
        allowed_ips.update(json_call._IPV4_RE.findall(f"{e.get('from', '')} {e.get('to', '')}"))

    with llm.call_priority(llm.PRIORITY_INTERACTIVE, "Peer review"):
        parsed, meta = json_call.call_json(
            _SYSTEM,
            "Review this confirmed investigation snapshot and return JSON matching the schema:\n"
            + json.dumps(snapshot, ensure_ascii=False),
            _SCHEMA,
            max_tokens=1800,
        )
    if parsed is None:
        return {"deterministic": pre, "ai": None, "ai_meta": meta, "warnings": []}

    grounded, warnings = _ground_llm_review(parsed, allowed_ips, len(graph.get("edges") or []))
    return {"deterministic": pre, "ai": grounded, "ai_meta": meta, "warnings": warnings}
