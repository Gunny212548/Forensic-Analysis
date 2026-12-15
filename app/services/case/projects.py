"""A project is one investigation of one customer (docs/specs/projects.md, the user's
Q110-Q113 of 2026-10-28): the unit an engagement is opened, worked and closed in.

P1: a project is Open or Closed. It closes only when every suggestion in its cases
is decided - the report gate a case already has (gotcha #73), so "Closed" means
nothing is left to answer - and only when every case of it is processed. It may be
reopened at any time. Each change is a line in the project's own hash-chained log
(`projects/<pj-id>.log.jsonl`, beside its question's history). A Closed project takes
no new case (Q111). Manager and admin (Q113, `customer:manage`).

P3: a project is renamed (its name is copied onto each case's manifest, so both
change), a case is moved to another project of the same customer - never across
customers (gotcha #40), never into or out of a Closed project, never while it is
processed - and a project is deleted with every case in it, as a customer is
(docs/specs/customer_delete.md); deletion is `customer:delete`.

P4: the picture of the whole investigation, read-only, built from the analyst's
decisions in each case: the attack timeline of every confirmed group of every case,
and the attack graph and risk ranking of its cases joined - a host or an account is
the same node in every case of one customer (one network).
"""

import shutil

from . import case_delete, case_views, overview, retention
from ..detection import rule_meta
from ..findings import review
from ..ingest import universal
from ..store import custody, hashchain, storage
from . import graph_queries, tracking
from ..detection.severity import level_of

CONFIRMED = (review.ACCEPTED, review.MODIFIED)
GRAPH_EDGES = 24  # the project graph's budget: the most severe edges of all its cases

MAX_NAME = 200


class Refused(Exception):
    """The change cannot be made now; the message says why."""


def cases_of(company_id: str, project_id: str | None) -> list[dict]:
    """The project's cases - with None, the customer's cases in no project."""
    return [m for m in storage.list_manifests(company_id) if m.get("project_id") == project_id]


def _facts(manifests: list[dict]) -> dict:
    """What the project's cases hold: cases, processed, suggestions and those not
    decided, the worst not decided, and the cases that are not processed."""
    out = {"cases": len(manifests), "ready": 0, "reviewable": 0, "unreviewed": 0,
           "open_max_lvl": None, "not_ready": [], "inferred": universal.inferred_in_task(manifests)}
    for m in manifests:
        if m.get("status") == "ready":
            out["ready"] += 1
        else:
            out["not_ready"].append({"case_id": m["case_id"], "file": m.get("original_filename"),
                                     "status": m.get("status")})
        if not case_views.holds_findings(m):
            continue
        f = overview._case_facts(m["case_id"])
        out["reviewable"] += f["findings"]
        out["unreviewed"] += f["unreviewed"]
        lvl = f["open_max_lvl"]
        if lvl is not None and (out["open_max_lvl"] is None or lvl > out["open_max_lvl"]):
            out["open_max_lvl"] = lvl
    return out


def summary(company_id: str) -> list[dict]:
    """The customer's projects with what each holds, Open first, then the newest."""
    policy = retention.load_policy()
    rows = []
    for p in storage.list_projects(company_id):
        manifests = cases_of(company_id, p["project_id"])
        f = _facts(manifests)
        rows.append({**{k: p.get(k) for k in ("project_id", "company_id", "name", "created_at", "created_by",
                                               "closed_at", "closed_by")},
                     "status": storage.project_status(p),
                     "cases": f["cases"], "ready": f["ready"], "reviewable": f["reviewable"],
                     "unreviewed": f["unreviewed"], "inferred_count": len(f.get("inferred") or []),
                     "highest": level_of(f["open_max_lvl"]),
                     "can_close": _close_blocker(f) is None, "close_blocker": _close_blocker(f),
                     "retention": retention.schedule_for(p, policy),
                     # The Tasks page's columns (2026-11-23): what the investigation asks, and when
                     # anything last happened to it - its newest upload, or its own creation.
                     "question": ((p.get("question") or {}).get("question")) or None,
                     "last_activity": max([m.get("uploaded_at") or "" for m in manifests]
                                          + [p.get("created_at") or ""]) or None})
    rows.sort(key=lambda r: r.get("created_at") or "", reverse=True)
    rows.sort(key=lambda r: r["status"] != storage.PROJECT_OPEN)
    return rows


def summary_all() -> list[dict]:
    """Every customer's projects in one list, each naming its customer - the Tasks page
    (2026-11-23). Open first, then the latest activity."""
    rows = []
    for c in storage.list_companies():
        rows += [{**r, "company_name": c.get("name")} for r in summary(c["company_id"])]
    rows.sort(key=lambda r: r.get("last_activity") or "", reverse=True)
    rows.sort(key=lambda r: r["status"] != storage.PROJECT_OPEN)
    return rows


def _close_blocker(f: dict) -> str | None:
    """Why the project cannot close now, or None (Q110 + universal_ingest.md U8)."""
    if f["not_ready"]:
        n = len(f["not_ready"])
        return f"{n} {'evidence item is' if n == 1 else 'evidence items are'} not processed ({f['not_ready'][0]['file']}, " \
               f"{f['not_ready'][0]['status']}) - wait, re-process or delete {'it' if n == 1 else 'them'}"
    inferred = f.get("inferred") or []
    if inferred:
        n = len(inferred)
        return (f"{n} {'evidence item has' if n == 1 else 'evidence items have'} an unconfirmed inferred mapping "
                f"({inferred[0]}) - confirm or reject before closing")
    if f["unreviewed"]:
        n = f["unreviewed"]
        return f"{n} {'suggestion is' if n == 1 else 'suggestions are'} not decided"
    return None


def _change(
    company_id: str,
    project_id: str,
    actor: str,
    to: str,
    *,
    retention_days=retention._UNSET,
    legal_hold=retention._UNSET,
    legal_hold_reason=retention._UNSET,
) -> dict:
    with storage.PROJECT_LOCK:
        project = storage.load_project(company_id, project_id)
        if project is None:
            raise LookupError(project_id)
        if storage.project_status(project) == to:
            raise Refused(f"the task is already {to}")
        if to == storage.PROJECT_CLOSED:
            blocker = _close_blocker(_facts(cases_of(company_id, project_id)))
            if blocker:
                raise Refused(f"the task cannot close: {blocker}")
            # Validate optional per-task retention settings BEFORE writing to the hash chain.
            validated_days = (
                retention._validate_days(retention_days, allow_none=True)
                if retention_days is not retention._UNSET
                else retention._UNSET
            )
            if legal_hold is not retention._UNSET and not isinstance(legal_hold, bool):
                raise ValueError("legal_hold must be a boolean")
            cleaned_reason = retention._UNSET
            if legal_hold_reason is not retention._UNSET:
                if legal_hold_reason is None:
                    cleaned_reason = None
                elif isinstance(legal_hold_reason, str):
                    cleaned_reason = legal_hold_reason.strip() or None
                    if cleaned_reason and len(cleaned_reason) > retention.MAX_HOLD_REASON:
                        raise ValueError(f"legal_hold_reason is at most {retention.MAX_HOLD_REASON} characters")
                else:
                    raise ValueError("legal_hold_reason must be a string or null")
            if validated_days is not retention._UNSET:
                if validated_days is None:
                    project.pop("retention_days", None)
                else:
                    project["retention_days"] = validated_days
            if legal_hold is not retention._UNSET:
                if legal_hold:
                    project["legal_hold"] = True
                    project["legal_hold_by"] = actor
                else:
                    project.pop("legal_hold", None)
                    project.pop("legal_hold_by", None)
                    project.pop("legal_hold_at", None)
                    project.pop("legal_hold_reason", None)
            if cleaned_reason is not retention._UNSET:
                if cleaned_reason and bool(project.get("legal_hold")):
                    project["legal_hold_reason"] = cleaned_reason
                else:
                    project.pop("legal_hold_reason", None)

        log_payload = {"action": "closed" if to == storage.PROJECT_CLOSED else "reopened", "actor": actor}
        if to == storage.PROJECT_CLOSED:
            if project.get("retention_days") is not None:
                log_payload["retention_days"] = project["retention_days"]
            if project.get("legal_hold"):
                log_payload["legal_hold"] = True
                if project.get("legal_hold_reason"):
                    log_payload["legal_hold_reason"] = project["legal_hold_reason"]
        entry = hashchain.append(storage.project_log_path(company_id, project_id), log_payload)
        project["status"] = to
        if to == storage.PROJECT_CLOSED:
            project.update(closed_at=entry["ts"], closed_by=actor)
            if project.get("legal_hold") and not project.get("legal_hold_at"):
                project["legal_hold_at"] = entry["ts"]
        else:
            project.pop("closed_at", None)
            project.pop("closed_by", None)
        storage.save_project(project)
        return project


def close(
    company_id: str,
    project_id: str,
    actor: str,
    *,
    retention_days=retention._UNSET,
    legal_hold=retention._UNSET,
    legal_hold_reason=retention._UNSET,
) -> dict:
    return _change(
        company_id,
        project_id,
        actor,
        storage.PROJECT_CLOSED,
        retention_days=retention_days,
        legal_hold=legal_hold,
        legal_hold_reason=legal_hold_reason,
    )


def reopen(company_id: str, project_id: str, actor: str) -> dict:
    return _change(company_id, project_id, actor, storage.PROJECT_OPEN)


def history(company_id: str, project_id: str) -> list[dict]:
    """The project's status changes, renames and moves, oldest first."""
    path = storage.project_log_path(company_id, project_id)
    if not path.exists():
        return []
    return [e for e in hashchain.entries(path)
            if e.get("action") in ("closed", "reopened", "renamed", "case_moved_in", "case_moved_out", "retention_updated")]


def _open_project(company_id: str, project_id: str, what: str) -> dict:
    project = storage.load_project(company_id, project_id)
    if project is None:
        raise LookupError(project_id)
    if storage.project_status(project) == storage.PROJECT_CLOSED:
        raise Refused(f"task \"{project['name']}\" is closed - reopen it to {what}")
    return project


def closed_reason(manifest: dict) -> str | None:
    """Why a decision on this case may not change now: its project is Closed (gotcha #75 -
    a project closes only once every suggestion is decided, so a change after it would leave
    a Closed project with a suggestion not decided). None when the case may be decided."""
    co, pj = manifest.get("company_id"), manifest.get("project_id")
    if not (co and pj):
        return None
    project = storage.load_project(co, pj)
    if project is None or storage.project_status(project) != storage.PROJECT_CLOSED:
        return None
    return f"task \"{project['name']}\" is closed - reopen it to change a decision"


def rename(company_id: str, project_id: str, name: str, actor: str) -> dict:
    """A new name for the project, on it and on every case of it. Refused when another
    project of the customer already has that name (names are how upload finds one)."""
    name = (name or "").strip()
    if not name:
        raise ValueError("a task needs a name")
    if len(name) > MAX_NAME:
        raise ValueError(f"a task name is at most {MAX_NAME} characters")
    with storage.PROJECT_LOCK:
        project = storage.load_project(company_id, project_id)
        if project is None:
            raise LookupError(project_id)
        same = storage.find_project_by_name(company_id, name)
        if same is not None and same["project_id"] != project_id:
            raise Refused(f"the customer already has a task named \"{same['name']}\"")
        if project["name"] == name:
            return project
        hashchain.append(storage.project_log_path(company_id, project_id),
                         {"action": "renamed", "actor": actor, "from": project["name"], "to": name})
        project["name"] = name
        storage.save_project(project)
        for m in cases_of(company_id, project_id):
            storage.update_case(m["case_id"], project_name=name)
        return project


def move_case(case_id: str, project_id: str, actor: str) -> dict:
    """Move a case into another project of its customer. Recorded on the case's chain of
    custody and in both projects' logs. Returns the case's manifest."""
    with storage.PROJECT_LOCK, storage.case_lock(case_id):
        manifest = storage.load_manifest(case_id)
        if manifest is None:
            raise LookupError(case_id)
        company_id = manifest["company_id"]
        if manifest.get("status") in case_delete.BUSY:
            raise Refused(f"the evidence is {manifest.get('status')} - wait until it is done")
        target = _open_project(company_id, project_id, "move evidence into it")
        source_id = manifest.get("project_id")
        if source_id == project_id:
            raise Refused(f"the evidence is already in \"{target['name']}\"")
        source = storage.load_project(company_id, source_id) if source_id else None
        if source is not None and storage.project_status(source) == storage.PROJECT_CLOSED:
            raise Refused(f"task \"{source['name']}\" is closed - reopen it to move evidence out of it")
        moved = {"from_project": source_id, "to_project": project_id}
        custody.record(case_id, "moved", actor, **moved,
                       from_name=(source or {}).get("name"), to_name=target["name"])
        if source is not None:
            hashchain.append(storage.project_log_path(company_id, source_id),
                             {"action": "case_moved_out", "actor": actor, "case_id": case_id, **moved})
        hashchain.append(storage.project_log_path(company_id, project_id),
                         {"action": "case_moved_in", "actor": actor, "case_id": case_id, **moved})
        storage.update_case(case_id, project_id=project_id, project_name=target["name"])
        return storage.load_manifest(case_id)


def preview_delete(company_id: str, project_id: str) -> dict:
    """What deleting the project would remove, and the cases that block it now."""
    project = storage.load_project(company_id, project_id)
    if project is None:
        raise LookupError(project_id)
    manifests = cases_of(company_id, project_id)
    f = _facts(manifests)
    return {"project_id": project_id, "name": project["name"], "status": storage.project_status(project),
            "cases": len(manifests), "suggestions": f["reviewable"],
            "decisions": f["reviewable"] - f["unreviewed"], "busy": case_delete.busy(manifests)}


def delete(
    company_id: str,
    project_id: str,
    actor: str,
    *,
    reason: str = "manual",
    retention_meta: dict | None = None,
) -> dict:
    """Delete the project with every case, report, and task artifact in it. Each case goes as a
    deleted case does (case_delete.py, a line each in the customer's deleted/log.jsonl), then the
    project, its reports/copilot log, and its own log, recorded on one more line there that
    carries the project's log (leaving only the tamper-evident disposal record)."""
    with storage.PROJECT_LOCK:
        project = storage.load_project(company_id, project_id)
        if project is None:
            raise LookupError(project_id)
        manifests = cases_of(company_id, project_id)
        busy = case_delete.busy(manifests)
        if busy:
            raise Refused("wait until this evidence is done: "
                          + "; ".join(f"{b['file'] or b['case_id']} ({b['reason']})" for b in busy))
        try:
            cases = [case_delete.delete(m["case_id"], actor)["case_id"] for m in manifests]
        except case_delete.Busy as exc:
            raise Refused(str(exc)) from exc
        store = storage.customer_dir(company_id)
        reports_dir = store / "reports" / project_id
        reports_removed: list[str] = []
        if reports_dir.exists() and reports_dir.is_dir():
            reports_removed = sorted(
                p.relative_to(reports_dir).as_posix()
                for p in reports_dir.rglob("*")
                if p.is_file()
            )
        copilot_log = store / "analysis" / f"{project_id}.copilot.log.jsonl"
        log = storage.project_log_path(company_id, project_id)
        project_log = hashchain.entries(log) if log.exists() else []
        deleted_log = case_delete.log_path(company_id)
        deleted_log.parent.mkdir(parents=True, exist_ok=True)  # a project with no case made none
        payload = {
            "action": "project_deleted",
            "reason": reason,
            "actor": actor,
            "company_id": company_id,
            "project_id": project_id,
            "project_name": project["name"],
            "created_at": project.get("created_at"),
            "closed_at": project.get("closed_at"),
            "status": storage.project_status(project),
            "question": project.get("question"),
            "cases": cases,
            "reports_removed": reports_removed,
            "project_log": project_log,
        }
        if retention_meta:
            payload["retention"] = retention_meta
        record = hashchain.append(deleted_log, payload)
        if reports_dir.exists() and reports_dir.is_dir():
            shutil.rmtree(reports_dir, ignore_errors=True)
        copilot_log.unlink(missing_ok=True)
        storage.project_path(company_id, project_id).unlink(missing_ok=True)
        log.unlink(missing_ok=True)
        return record



def _analysed(company_id: str, project_id: str) -> list[dict]:
    """The project's cases whose findings can be read, oldest upload first."""
    project = storage.load_project(company_id, project_id)
    if project is None:
        raise LookupError(project_id)
    cases = [m for m in cases_of(company_id, project_id) if case_views.holds_findings(m)]
    return sorted(cases, key=lambda m: m.get("uploaded_at") or "")


def timeline(company_id: str, project_id: str) -> dict:
    """Every confirmed group (accepted or modified) of every case of the project, in the
    order its first event happened, each naming its case - the case page's Attack
    timeline, project-wide - and how many suggestions are still not decided. Empty while
    any is: a suggestion not decided is not proven either way (the user, 2026-10-28)."""
    rows, undecided, cases, events = [], 0, [], []
    analysed = _analysed(company_id, project_id)
    inferred = universal.inferred_in_task(analysed)
    for m in analysed:
        found = case_views.findings_view(m["case_id"], m, assign_ids=False)
        undecided += sum(1 for f in found if f["review"]["status"] == review.UNREVIEWED)
        mine = [{**f, "case_id": m["case_id"], "case_file": m.get("original_filename")}
                for f in found if f["review"]["status"] in CONFIRMED]
        cases.append({"case_id": m["case_id"], "file": m.get("original_filename"), "confirmed": len(mine)})
        rows += mine
        # The events the analyst confirmed while following a lead (attack_tracking.md AT-D7).
        events += tracking.confirmed_events(m["case_id"], m)
    if undecided or inferred:
        rows, events = [], []
    # ts_first is zone-stamped text, so it sorts as written; a group with no time goes last.
    rows.sort(key=lambda f: (f.get("ts_first") or "\uffff", f["case_id"], f["key"]))
    events.sort(key=lambda e: (e.get("ts") or "\uffff", e["case_id"], e["row_id"]))
    return {"findings": rows, "events": events, "undecided": undecided, "cases": cases,
            "inferred_blocked": inferred,
            "tactic_order": [{"id": t, "ta": ta, "name": n} for t, ta, n in rule_meta.TACTIC_ORDER]}


def graph(company_id: str, project_id: str) -> dict:
    """The attack graph and the risk ranking of the project's cases joined. An edge
    between the same two entities in several cases is one edge naming each case; a
    risk score is summed over the cases, as the Overview sums it per customer. Drawn
    from the confirmed groups only, and empty while any case of the project has a
    suggestion not decided - as on the case's Attack path step (the user, 2026-10-28)."""
    edges: dict[tuple, dict] = {}
    tallies: dict[tuple, dict] = {}        # (from, to) -> account -> spelling -> events
    about: dict[str, dict] = {}
    node_actions: dict[str, dict[str, dict]] = {}  # node_id -> rid -> merged host action
    risk: dict[str, dict] = {}
    cases = _analysed(company_id, project_id)
    inferred = universal.inferred_in_task(cases)
    decisions = {m["case_id"]: case_views.decided(m["case_id"]) for m in cases}
    undecided = sum(n for _, n in decisions.values())
    confirmed = sum(len(keys) for keys, _ in decisions.values())
    if undecided or inferred:
        return {"graph": {"nodes": [], "edges": []}, "risk": {}, "undecided": undecided,
                "confirmed": confirmed, "inferred_blocked": inferred}
    # Cross-case IP <-> host ties + per-host log coverage in one attached DuckDB pass so
    # firewall and host logs converge on the same node and missing host logs are flagged as gaps.
    ties, host_cov = tracking.task_graph_context([m["case_id"] for m in cases])
    for m in cases:
        keys = decisions[m["case_id"]][0]
        # By id: two cases may carry the same file name (two exports both "log.csv").
        case = {"case_id": m["case_id"], "file": m.get("original_filename")}
        graph = graph_queries.build_graph(m["case_id"], limit=None, keys=keys, tally_out=True,
                                          events=review.attack_events(m["case_id"]), extra_hosts=ties)
        # A node's facts (IAI-61): the case that says most - one where a feed lists the address,
        # or the node is a target (an account), beats one that does not.
        for node in graph["nodes"]:
            have = about.get(node["id"])
            if have is None or len(node.get("about") or "") > len(have.get("about") or ""):
                about[node["id"]] = {k: node.get(k) for k in ("kind", "external", "listed_by", "about")}
            for act in node.get("actions") or []:
                bucket = node_actions.setdefault(node["id"], {})
                refs = [{"case_id": m["case_id"], "key": k} for k in act.get("keys") or []]
                prev = bucket.get(act["rid"])
                times = [t for t in (act.get("first"), act.get("last"), (prev or {}).get("first"),
                                     (prev or {}).get("last")) if t]
                span = {"first": min(times), "last": max(times)} if times else {}
                if prev is None:
                    bucket[act["rid"]] = {
                        **{k: v for k, v in act.items() if k != "keys"},
                        "refs": refs, **span,
                    }
                else:
                    prev["count"] += act["count"]
                    if act["lvl"] > prev["lvl"]:
                        prev["lvl"], prev["level"] = act["lvl"], act["level"]
                    prev["mitre"] = list(dict.fromkeys((prev.get("mitre") or []) + (act.get("mitre") or [])))[:4]
                    prev["refs"] = prev.get("refs", []) + refs
                    prev.update(span)
        for e in graph["edges"]:
            k = (e["from"], e["to"])
            have = edges.get(k)
            # `keys` are one case's finding groups; the task's edge names each as (case, key) in
            # `refs` - the Explore panel lists them. Its first / last span every case.
            refs = [{"case_id": m["case_id"], "key": fk} for fk in e.get("keys") or []]
            # Each account's spellings over every case, so the same account in two cases is one
            # (2026-11-24: it was the most severe case's accounts alone).
            joined = tallies.setdefault(k, {})
            for acct, spellings in (e.get("account_tally") or {}).items():
                for name, n in spellings.items():
                    joined.setdefault(acct, {})[name] = joined.get(acct, {}).get(name, 0) + n
            e = {x: v for x, v in e.items() if x not in ("keys", "account_tally", "step")}
            times = [t for t in (e.get("first"), e.get("last"), (have or {}).get("first"), (have or {}).get("last")) if t]
            span = {"first": min(times), "last": max(times)} if times else {}
            merged_mitre = list(dict.fromkeys(((have or {}).get("mitre") or []) + (e.get("mitre") or [])))[:4]
            if have is None or e["lvl"] > have["lvl"]:
                merged = {**e, "cases": (have or {}).get("cases", []),
                          "count": e["count"] + ((have or {}).get("count") or 0),
                          "rules": sorted(set(e["rules"]) | set((have or {}).get("rules", []))),
                          "mitre": merged_mitre,
                          "refs": (have or {}).get("refs", []) + refs, **span}
                edges[k] = merged
            else:
                have["count"] += e["count"]
                have["refs"] = have.get("refs", []) + refs
                have["rules"] = sorted(set(have["rules"]) | set(e["rules"]))
                have["mitre"] = merged_mitre
                have.update(span)
            if case not in edges[k]["cases"]:
                edges[k]["cases"].append(case)
        for role, items in graph_queries.risk_scores(m["case_id"], keys=keys).items():
            for i in items:
                r = risk.setdefault(role, {}).setdefault(i["entity"], {
                    "entity": i["entity"], "score": 0, "findings": 0, "max_lvl": 0, "rules": set(), "cases": 0})
                r["score"] += i["score"] or 0
                r["findings"] += i["findings"] or 0
                r["max_lvl"] = max(r["max_lvl"], i["max_lvl"] or 0)
                r["rules"] |= set(i["rules"] or [])
                r["cases"] += 1
    kept = sorted(edges.values(), key=lambda e: (-e["lvl"], -e["count"], e["from"], e["to"]))[:GRAPH_EDGES]
    for step_no, e in enumerate(
        sorted(kept, key=lambda x: (x.get("first") is None, x.get("first") or "", -x["lvl"], x["from"], x["to"])), 1
    ):
        e["step"] = step_no
    for e in kept:
        accounts = graph_queries.tally_accounts(tallies.get((e["from"], e["to"]), {}))
        e["accounts"], e["account_count"] = accounts[:10], len(accounts)
        e["label"] = e.pop("rule_label") + graph_queries.accounts_label(accounts)
        if len(e["cases"]) > 1:
            e["label"] = f"{e['label']} - in {len(e['cases'])} cases"
    names: list[str] = []
    for e in kept:
        for n in (e["from"], e["to"]):
            if n not in names:
                names.append(n)
    for host in sorted(node_actions):
        if host not in names:
            names.append(host)
    from datetime import date as _date, datetime as _dt, timedelta as _td
    # Peer host reference end time (75th percentile when >= 2 hosts are logged): resists single-host
    # clock skew while surfacing hosts whose logs stopped >= 24h early (e.g. ransomware encryption or
    # disabled logging, NIST SP 800-92 §2.3 / SP 800-86 fn 107).
    host_lasts = sorted(c["last"][:19] for c in host_cov.values() if c.get("last"))
    ref_idx = 1 if len(host_lasts) == 2 else ((len(host_lasts) - 1) * 3) // 4
    ref_end = host_lasts[ref_idx] if len(host_lasts) >= 2 else None
    ref_end_dt = _dt.fromisoformat(ref_end) if ref_end else None
    nodes = []
    all_gaps: list[dict] = []
    for n in names:
        node = {"id": n, "label": n, "type": "ip" if graph_queries._IP_LIKE.match(n) else "entity",
                **about.get(n, {})}
        if node_actions.get(n):
            node["actions"] = sorted(
                node_actions[n].values(),
                key=lambda a: (-a["lvl"], a.get("first") is None, a.get("first") or "", a["rid"]),
            )
        # Evidence gap awareness (NIST SP 800-92 §2.3): distinguish "no host log collected" or
        # "log gap during attack window" from "nothing happened on this internal computer".
        if not node.get("external") and node.get("kind") != "account":
            short = n.split(".", 1)[0].lower()
            cov = host_cov.get(short)
            node_gaps: list[dict] = []
            if cov is None:
                node_gaps.append({
                    "kind": "no_host_log",
                    "reason": f"No host log uploaded for {n} in this task - activity on this computer cannot be seen",
                })
            else:
                touching = [e for e in kept if e["from"] == n or e["to"] == n]
                node_times = [t[:19] for e in touching for t in (e.get("first"), e.get("last")) if t]
                node_times += [t[:19] for a in (node.get("actions") or []) for t in (a.get("first"), a.get("last")) if t]
                if node_times and cov.get("first") and min(node_times) < cov["first"][:19]:
                    node_gaps.append({
                        "kind": "coverage_starts_late",
                        "reason": f"Host log for {n} starts at {cov['first'][:16]}, after activity at {min(node_times)[:16]}",
                    })
                ended_before_activity = bool(node_times and cov.get("last") and max(node_times) > cov["last"][:19])
                if ended_before_activity:
                    node_gaps.append({
                        "kind": "coverage_ends_early",
                        "reason": f"Host log for {n} ends at {cov['last'][:16]}, before activity at {max(node_times)[:16]}",
                    })
                elif ref_end_dt and cov.get("last"):
                    silence = ref_end_dt - _dt.fromisoformat(cov["last"][:19])
                    if silence >= _td(hours=24):
                        days_s = silence.days
                        hours_s = int(silence.total_seconds() // 3600)
                        gap_str = f"{days_s} day(s)" if days_s >= 2 else f"{hours_s} hour(s)"
                        node_gaps.append({
                            "kind": "coverage_ends_early",
                            "reason": (f"Host log for {n} stops at {cov['last'][:16]}, {gap_str} before other host "
                                       f"logs in this task end ({ref_end[:16]}) - later activity cannot be seen"),
                        })
                if node_times and cov.get("days"):
                    d0, d1 = _date.fromisoformat(min(node_times)[:10]), _date.fromisoformat(max(node_times)[:10])
                    if d1 > d0:
                        present = set(cov["days"])
                        missing = [_date.fromordinal(o).isoformat()
                                   for o in range(d0.toordinal(), d1.toordinal() + 1)
                                   if _date.fromordinal(o).isoformat() not in present]
                        if missing:
                            span = missing[0] if len(missing) == 1 else f"{missing[0]}..{missing[-1]}"
                            node_gaps.append({
                                "kind": "missing_days",
                                "reason": f"Host log for {n} has {len(missing)} silent day(s) during the attack window ({span})",
                            })
            if node_gaps:
                node["evidence_gaps"] = node_gaps
                all_gaps.extend({"node": n, **g} for g in node_gaps)
        nodes.append(node)
    ranked = {role: sorted(({**r, "rules": sorted(r["rules"]), "max_level": graph_queries.level_of(r["max_lvl"])}
                            for r in by.values()),
                           key=lambda r: (-r["score"], r["entity"]))[:8]
              for role, by in risk.items()}
    return {"graph": {"nodes": nodes, "edges": kept, "gaps": all_gaps}, "risk": ranked,
            "undecided": 0, "confirmed": confirmed}
