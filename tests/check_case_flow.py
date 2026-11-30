"""The case flow (IAI-89, then story 1 - docs/specs/story1_case_flow_steps.md), end to
end through the API.

    python tests/check_case_flow.py <scratch dir> [--repo DIR]

Builds a throwaway store, uploads gen_usecase's planted attack (both files in
one zip, and the firewall alone) and walks a case through its six steps -
Ingest, Timeline, Attack events, Attack timeline, Attack path, Report:

- the steps and their order, and that every step cites a standard that was
  read - one listed under "Read" in docs/standards/SOURCES.md (R4);
- no Respond step: no status workflow and no assignee in the flow (revisions 2
  and 3 of the case flow design);
- states computed from the case's own records: Ingest and Timeline done,
  Attack events waiting on the undecided suggestions, Attack timeline waiting
  for a confirmed one, Report's gate closed until all are decided;
- confirming every suggestion completes Attack events, fills the Attack
  timeline and opens the Report; rejecting them all leaves an empty timeline
  that says so;
- the Timeline step's events come in event-time order;
- an evidence problem blocks Ingest;
- the attack graph and risk ranking are served without the AI (/graph).

stdlib + the app's own dependencies (fastapi TestClient); no network, no model.
"""

import argparse
import os
import subprocess
import sys
import zipfile
from pathlib import Path
os.environ.setdefault("TRIAGE_ENABLED", "0")  # rules are measured here, not the AI review (triage.py)

REPO = Path(__file__).resolve().parent.parent
FAILED: list[str] = []
EMAIL, PW = "analyst@flow.local", "flow-throwaway-pw-1"
ORDER = ["ingest", "timeline", "attack-events", "attack-timeline", "attack-path", "report"]


def check(ok: bool, what: str) -> None:
    print(f"  {'ok  ' if ok else 'FAIL'} {what}")
    if not ok:
        FAILED.append(what)


def read_sources(repo: Path) -> list[str]:
    """The first cell of every row in SOURCES.md's "## Read" table."""
    text = (repo / "docs" / "standards" / "SOURCES.md").read_text(encoding="utf-8")
    section = text.split("## Read", 1)[1].split("\n## ", 1)[0].split("\n### ", 1)[0]
    rows = [ln for ln in section.splitlines() if ln.startswith("| ") and not ln.startswith("| Document")]
    return [r.split("|")[1].strip() for r in rows if not set(r.replace("|", "").strip()) <= {"-"}]


def unit_standards(repo: Path) -> None:
    sys.path.insert(0, str(repo))
    from app.services.case import case_flow

    print("steps and their standards")
    check([s["id"] for s in case_flow.STEPS] == ORDER, "six steps, in the order of the design")
    read = read_sources(repo)
    check(len(read) >= 8, f"SOURCES.md lists the documents that were read ({len(read)})")
    for s in case_flow.STEPS:
        cited = [st["source"] for st in s["standards"]]
        backed = [c for c in cited if any(c in doc for doc in read)]
        check(bool(backed), f"{s['id']}: cites a standard that was read ({', '.join(backed) or 'none'})")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("scratch")
    ap.add_argument("--repo", default=str(REPO))
    args = ap.parse_args()
    scratch, repo = Path(args.scratch), Path(args.repo)
    store, uc = scratch / "store", scratch / "usecase"
    store.mkdir(parents=True, exist_ok=True)
    subprocess.run([sys.executable, str(Path(__file__).with_name("gen_usecase.py")), str(uc)],
                   check=True, capture_output=True)
    with zipfile.ZipFile(uc / "nightfall.zip", "w") as z:
        z.write(uc / "nightfall-auth.log", "nightfall-auth.log")
        z.write(uc / "nightfall-firewall.csv", "nightfall-firewall.csv")
    os.environ["DATA_DIR"] = str(store)
    subprocess.run([sys.executable, str(repo / "tools" / "create_user.py"), "add", EMAIL,
                    "--name", "analyst", "--role", "manager", "--password-stdin"],
                   input=PW + "\n", text=True, capture_output=True, check=True)
    unit_standards(repo)

    from fastapi.testclient import TestClient

    from app.main import app
    from app.services.detection import areas
    from app.services.store import custody, jobs

    c = TestClient(app)
    with c:
        c.post("/api/auth/login", json={"email": EMAIL, "password": PW})

        def upload(path: Path) -> dict:
            with open(path, "rb") as fh:
                return c.post("/api/upload", files={"file": (path.name, fh)},
                              data={"company_name": "Flow Co", "project_name": "Flow"}).json()

        Z = upload(uc / "nightfall.zip")["case_id"]
        F = upload(uc / "nightfall-firewall.csv")["case_id"]
        jobs.wait_idle(180)

        def flow(cid: str) -> dict:
            r = c.get(f"/api/cases/{cid}/flow")
            return r.json() if r.status_code == 200 else {"status": r.status_code}

        def step(fl: dict, sid: str) -> dict:
            return next(s for s in fl["steps"] if s["id"] == sid)

        def findings(cid: str) -> list[dict]:
            return c.get(f"/api/cases/{cid}/findings").json()["findings"]

        print("a fresh case")
        fl = flow(Z)
        check([s["id"] for s in fl.get("steps", [])] == ORDER, "/flow returns the six steps in order")
        check(not any(s["id"] in ("respond", "triage", "investigate", "analyse") for s in fl["steps"]),
              "no Respond, Triage, Investigate or Analyse step")
        check(all(s["standards"] for s in fl["steps"]), "each step carries its standards")
        check(step(fl, "ingest")["state"] == "done", f"Ingest is done ({step(fl, 'ingest')['reason']})")
        check(step(fl, "timeline")["state"] == "done", "Timeline is a view and never blocks")
        fs = findings(Z)
        ae = step(fl, "attack-events")
        check(bool(fs) and ae["state"] == "active" and ae["remaining"] == len(fs) == ae["total"],
              f"Attack events waits on every suggestion ({ae['remaining']} of {ae['total']})")
        check(fl["recommended"] == "attack-events", "the recommended step is Attack events")
        body = c.get(f"/api/cases/{Z}/findings").json()
        area_ids = [a["id"] for a in body.get("areas", [])]
        check(area_ids == list(areas.AREA_IDS), "/findings lists the detection areas in areas.py's order")
        check(all(f.get("area") == areas.AREA_OF.get(f["rid"]) and f["area"] in area_ids for f in fs),
              "every suggestion names its rule's area - Attack events groups by it")
        check(step(fl, "attack-timeline")["state"] == "not_started",
              "Attack timeline waits for a confirmed event")
        check(step(fl, "attack-path")["state"] == "not_started",
              f"Attack path is not done while nothing is confirmed ({step(fl, 'attack-path')['reason']})")

        print("one suggestion confirmed, the rest undecided")
        c.post(f"/api/cases/{Z}/review", json={"finding_key": fs[0]["key"], "action": "accept"})
        fl = flow(Z)
        at = step(fl, "attack-timeline")
        check(at["state"] == "not_started" and "every suggestion is decided" in at["reason"],
              f"Attack timeline waits for every decision ({at['reason']})")
        ap = step(fl, "attack-path")
        check(ap["state"] == "not_started" and ap["total"] == 1 and "every suggestion is decided" in ap["reason"],
              f"Attack path waits for every decision ({ap['reason']})")
        g = c.get(f"/api/cases/{Z}/graph").json()
        check(not g["graph"]["edges"] and not any(g["risk"].values())
              and g["undecided"] == len(fs) - 1 and g["confirmed"] == 1,
              "...and /graph draws nothing while a suggestion is not decided")
        check(step(fl, "report")["state"] == "blocked", f"Report is blocked: {step(fl, 'report')['reason']}")

        print("every suggestion confirmed")
        for f_ in fs:
            c.post(f"/api/cases/{Z}/review", json={"finding_key": f_["key"], "action": "accept"})
        fl = flow(Z)
        check(step(fl, "attack-events")["state"] == "done", "Attack events is done when nothing is undecided")
        at = step(fl, "attack-timeline")
        check(at["state"] == "done" and at["total"] == len(fs),
              f"Attack timeline holds the {len(fs)} confirmed groups ({at['reason']})")
        check(step(fl, "attack-path")["state"] == "done", "Attack path is done once every suggestion is decided")
        check(step(fl, "report")["state"] == "active", "the report gate opens")
        check(fl["recommended"] == "report", "the recommended step is Report")

        print("every suggestion rejected")
        ff = findings(F)
        for f_ in ff:
            c.post(f"/api/cases/{F}/review",
                   json={"finding_key": f_["key"], "action": "reject", "reason_code": "misinterpretation"})
        fl = flow(F)
        at = step(fl, "attack-timeline")
        check(step(fl, "attack-events")["state"] == "done" and at["total"] == 0
              and "No attack event was confirmed" in at["reason"],
              f"nothing confirmed, and the attack timeline says so ({at['reason']})")
        ap = step(fl, "attack-path")
        check(ap["state"] == "done" and "no path" in ap["reason"],
              f"...and the attack path says there is no path ({ap['reason']})")
        g = c.get(f"/api/cases/{F}/graph").json()
        check(not g["graph"]["edges"] and not any(g["risk"].values()) and g["undecided"] == 0,
              "...and /graph draws no rejected suggestion")

        print("the timeline is in event-time order")
        r = c.get(f"/api/cases/{Z}/events", params={"only_flagged": "false", "order": "time", "limit": 1000})
        times = [e["ts"] for e in r.json()["events"]]
        parsed = [t for t in times if t]
        check(r.status_code == 200 and parsed == sorted(parsed) and times[:len(parsed)] == parsed,
              f"{len(times)} events, ordered by time, unparsed last")
        check(c.get(f"/api/cases/{Z}/events", params={"order": "bogus"}).status_code == 422,
              "an unknown order is refused")

        print("flagged only: every rule match reachable, in time order on the Timeline")
        # gen_usecase's auth log has events two rules matched (R2000 + R2009): the
        # pager used to stop at the distinct-event count and hide the last lines.
        for order in ("time", "row"):
            seen, off, d = [], 0, {}
            while True:
                d = c.get(f"/api/cases/{Z}/events", params={"only_flagged": "true", "order": order,
                                                           "limit": 7, "offset": off}).json()
                seen += [(e["row_id"], e["rid"]) for e in d["events"]]
                off += 7
                if off >= d["total"]:
                    break
            check(d["total"] > d["flagged_count"] and len(seen) == d["total"] == len(set(seen)),
                  f"order={order}: {len(seen)} of {d['total']} rule matches paged, on {d['flagged_count']} events")
            if order == "time":
                ts = [t for t in (c.get(f"/api/cases/{Z}/events", params={
                    "only_flagged": "true", "order": "time", "limit": 1000}).json()["events"]) if t["ts"]]
                check([t["ts"] for t in ts] == sorted(t["ts"] for t in ts), "...by event time")
                check(all(k in ts[0] for k in ("hostname", "srcip", "dstip", "username", "raw")),
                      "...each with where, who and the record")

        print("a time window (since / until, GMT+7, both ends inclusive to the precision written)")
        every = c.get(f"/api/cases/{Z}/events", params={"only_flagged": "false", "order": "time",
                                                       "limit": 1000}).json()
        timed = [e for e in every["events"] if e["ts"]]
        sec = lambda e: e["ts"][:19]  # "YYYY-MM-DD HH:MM:SS" of "...+07:00"
        mid = sec(timed[len(timed) // 2])
        ev = lambda **p: c.get(f"/api/cases/{Z}/events", params={"only_flagged": "false", "order": "time",
                                                                  "limit": 1000, **p})
        got = ev(since=mid.replace(" ", "T"), until=mid.replace(" ", "T")).json()
        want = [e["row_id"] for e in timed if sec(e) == mid]
        check([e["row_id"] for e in got["events"]] == want and got["total"] == len(want) and got["windowed"],
              f"one second, {mid}: {len(want)} events, the whole second kept")
        day = mid[:10]
        got = ev(since=day, until=day).json()
        want = [e["row_id"] for e in timed if e["ts"][:10] == day]
        check([e["row_id"] for e in got["events"]] == want, f"a whole day, {day}: {len(want)} events")
        got = ev(since=mid.replace(" ", "T")).json()
        check(got["total"] == sum(1 for e in timed if sec(e) >= mid)
              and got["ts_first"] == every["ts_first"] and got["ts_last"] == every["ts_last"],
              "open-ended, and the case's own first / last time still reported")
        fl = c.get(f"/api/cases/{Z}/events", params={"only_flagged": "true", "order": "time", "limit": 1000,
                                                     "since": day, "until": day}).json()
        check(all(e["ts"][:10] == day for e in fl["events"]) and fl["flagged_count"] <= got["total"] + len(timed),
              "flagged only keeps the window")
        check(all(ev(since=bad).status_code == 422 for bad in ("yesterday", f"{day}T05:10:00+07:00", "2026-02-30")),
              "not a date, an offset (never guessed) and an impossible date are refused")
        zm = c.get(f"/api/cases/{Z}").json()
        tl = f"/api/companies/{zm['company_id']}/projects/{zm['project_id']}/events"
        check(all(c.get(tl, params={"since": bad}).status_code == 422
                  for bad in ("yesterday", f"{day}T05:10:00+07:00", "2026-02-30"))
              and c.get(tl, params={"since": day, "until": day}).status_code == 200,
              "the task's Timeline reads the window with the same parser (case/window.py)")
        check(ev(since=f"{day}T23:59:59", until=f"{day}T00:00:00").json()["total"] == 0,
              "a reversed window holds nothing")

        print("evidence problem")
        custody.record(F, "integrity_failed", EMAIL, sha256="0" * 64, expected="1" * 64, purpose="test")
        ing = step(flow(F), "ingest")
        check(ing["state"] == "blocked" and "digest" in ing["reason"], f"Ingest is blocked: {ing['reason']}")

        print("graph without the AI")
        g = c.get(f"/api/cases/{Z}/graph")
        body = g.json() if g.status_code == 200 else {}
        check(g.status_code == 200 and body.get("graph", {}).get("edges") and body.get("undecided") == 0,
              "/graph returns the attack graph once every suggestion is decided")
        check(bool(body.get("risk")), "...and the risk ranking")
        # IAI-61: each node says what the evidence says about it - an address internal or external
        # (RFC 1918, not ipaddress.is_private, which calls the RFC 5737 attackers private), else
        # an account or a host (with the addresses its own Sysmon gives it); never a role nobody
        # recorded.
        nodes = body.get("graph", {}).get("nodes") or []
        ok = bool(nodes)
        for n in nodes:
            if n["type"] == "ip":
                internal = n["id"].startswith(("10.", "192.168.", "127.")) or \
                    (n["id"].startswith("172.") and 16 <= int(n["id"].split(".")[1]) <= 31)
                ok &= n.get("kind") == "address" and n.get("external") is (not internal) and \
                    n.get("about", "").startswith("internal address" if internal else "external address")
            else:
                ok &= n.get("kind") in ("account", "host") and \
                    (n.get("about") or "").split(" · ")[0] == n.get("kind")
        check(ok, f"every node names its kind and, for an address, internal or external ({nodes[:3]})")

        print("what happened on one edge (/graph/edge, the Explore view's panel)")
        edges = body.get("graph", {}).get("edges") or []
        keys = {f_["key"] for f_ in fs}
        check(all(e.get("first") and e.get("last") and e["first"] <= e["last"] and e.get("keys")
                  and set(e["keys"]) <= keys for e in edges),
              "every edge says when it happened and names the confirmed groups behind it")
        e0 = edges[0]
        page = c.get(f"/api/cases/{Z}/graph/edge", params={"src": e0["from"], "dst": e0["to"]}).json()
        # The edge's own events, each once: a finding row per rule, so an event two rules matched
        # counts twice in the edge's `count` and once here.
        flagged = c.get(f"/api/cases/{Z}/events", params={"only_flagged": "true", "limit": 1000}).json()["events"]
        once = {r["row_id"] for r in flagged if r["rid"] in e0["rules"]}
        check(page["undecided"] == 0 and 0 < page["total"] <= e0["count"] and page["total"] <= len(once),
              f"{e0['from']} -> {e0['to']}: {page['total']} events, each once ({e0['count']} rule matches)")
        check(sum(s["count"] for s in page["summary"]) == page["total"]
              and [s["first"] for s in page["summary"]] == sorted(s["first"] for s in page["summary"])
              and page["summary"][0]["first"] == e0["first"]
              and max(s["last"] for s in page["summary"]) == e0["last"],
              f"...summed up by kind of event, in the order each first happened ({[s['event'] for s in page['summary']]})")
        check("rows" not in page, "...and no event list (the user, 2026-11-23: no events section)")
        none = c.get(f"/api/cases/{Z}/graph/edge", params={"src": e0["from"], "dst": "no-such-node"}).json()
        check(none["total"] == 0 and not none["summary"], "an edge that is not drawn holds nothing")
        check(c.get(f"/api/cases/{Z}/graph/edge", params={"src": e0["from"]}).status_code == 422,
              "an edge needs both ends")
        check(c.get("/api/cases/nope/graph/edge", params={"src": "a", "dst": "b"}).status_code == 404,
              "/graph/edge of an unknown case is 404")
        check(c.get("/api/cases/nope/flow").status_code == 404, "/flow of an unknown case is 404")
        check(c.get("/api/cases/nope/graph").status_code == 404, "/graph of an unknown case is 404")

    print()
    if FAILED:
        print(f"{len(FAILED)} FAILED")
        return 1
    print("CASE FLOW OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
