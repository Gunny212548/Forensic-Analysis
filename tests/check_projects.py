"""Projects as investigations (docs/specs/projects.md): P1 status and a required project.

    python tests/check_projects.py [repo dir] [--scratch DIR]

A throwaway DATA_DIR and AUTH_DIR, the real app through FastAPI's TestClient. Cases
are made in storage with a few findings written straight into their DuckDB, so no
pipeline or model runs.
"""
import argparse
import io
import os
import shutil
import sys
import tempfile
from pathlib import Path

ap = argparse.ArgumentParser()
ap.add_argument("repo", nargs="?", default=str(Path(__file__).resolve().parents[1]))
ap.add_argument("--scratch", default=None)
args = ap.parse_args()
scratch = Path(args.scratch or tempfile.mkdtemp(prefix="projects-"))
shutil.rmtree(scratch, ignore_errors=True)
(scratch / "data").mkdir(parents=True)
(scratch / "auth").mkdir(parents=True)
os.environ["DATA_DIR"] = str(scratch / "data")
os.environ["AUTH_DIR"] = str(scratch / "auth")
os.environ.setdefault("TRIAGE_ENABLED", "0")
sys.path.insert(0, args.repo)

from fastapi.testclient import TestClient  # noqa: E402

from app.services.access import auth, authz  # noqa: E402
from app.services.case import projects  # noqa: E402
from app.services.store import db, hashchain, storage  # noqa: E402
from app.services.findings import finding_queries

failures = 0


def check(name: str, ok: bool) -> None:
    global failures
    print(("  ok   " if ok else "  FAIL ") + name)
    failures += 0 if ok else 1


PW = "correct horse battery"
for email, role in (("manager@x.test", authz.MANAGER), ("analyst@x.test", authz.ANALYST)):
    auth.create_account("check", email, role, role, PW)

from app.main import app  # noqa: E402


def client(email: str) -> TestClient:
    c = TestClient(app)
    assert c.post("/api/auth/login", json={"email": email, "password": PW}).status_code == 200
    return c


manager, analyst = client("manager@x.test"), client("analyst@x.test")
co = storage.create_company("Acme")
CO = co["company_id"]


def upload(c: TestClient, **form):
    return c.post("/api/upload", data=form,
                  files={"file": ("t.log", io.BytesIO(b"Oct 1 00:00:00 h sshd[1]: x\n"), "text/plain")})


def case_with_findings(project: dict | None, keys: list[tuple[str, str, str]]) -> str:
    """A ready case whose findings collapse to `keys` (rid, srcip, user)."""
    cid_co = project["company_id"] if project else CO
    cid = storage.create_case("f.log", "log", 1, company_id=cid_co, project=project)["case_id"]
    con = db.init(cid)
    for i, (rid, src, user) in enumerate(keys):
        con.execute("INSERT INTO raw_events (row_id, srcip, username) VALUES (?, ?, ?)", [i, src, user])
        con.execute("INSERT INTO findings (row_id, rid, lvl, descr, mitre) VALUES (?, ?, 3, 'x', ['T1041'])",
                    [i, rid])
    con.close()
    storage.raw_path(cid, "log").write_text("Oct 1 00:00:00 h sshd[1]: x\n", encoding="utf-8")
    storage.update_case(cid, status="ready")
    return cid


print("P1: every new case is in a project")
before = {c["company_id"] for c in storage.list_companies()}
r = upload(manager, company_name="Brand new Co")
check(f"an upload naming no project is refused (400, {r.status_code})", r.status_code == 400)
check("and no customer was created on the way", {c["company_id"] for c in storage.list_companies()} == before)
r = upload(manager, company_id=CO, project_name="Q3 breach")
check("an upload into a new project files the case in it",
      r.status_code == 200 and r.json().get("project_name") == "Q3 breach")
q3 = storage.find_project_by_name(CO, "Q3 breach")
check("a new project is Open", q3 is not None and storage.project_status(q3) == storage.PROJECT_OPEN)
check("a project from before statuses is Open", storage.project_status({"name": "old"}) == storage.PROJECT_OPEN)

print("P1: closing only when every suggestion is decided (Q110)")
pj = storage.create_project(CO, "Ransomware 2026", "check")
PJ = pj["project_id"]
c1 = case_with_findings(pj, [("R3001", "10.0.0.5", "eve"), ("R2002", "10.0.0.6", "")])
rows = {p["project_id"]: p for p in manager.get(f"/api/companies/{CO}/projects").json()}
check("the list says what the project holds and that it cannot close yet",
      rows[PJ]["cases"] == 1 and rows[PJ]["unreviewed"] == 2 and rows[PJ]["can_close"] is False
      and "2 suggestions are not decided" in rows[PJ]["close_blocker"])
check("an analyst may not close a project (403)",
      analyst.post(f"/api/companies/{CO}/projects/{PJ}/close").status_code == 403)
r = manager.post(f"/api/companies/{CO}/projects/{PJ}/close")
check(f"closing with suggestions not decided is refused (409, {r.status_code})", r.status_code == 409)
busy = storage.create_case("b.log", "log", 1, company_id=CO, project=pj)["case_id"]
storage.raw_path(busy, "log").write_text("Oct 1 00:00:01 h sshd[1]: y\n", encoding="utf-8")
storage.update_case(busy, status="processing")
print("Accepting several ticked suggestions at once (2026-11-04)")
keys = [f["key"] for f in finding_queries.collapsed_findings(c1)]
B = f"/api/cases/{c1}/review/batch"
check("a batch that rejects is refused (400) - a rejection needs its reason",
      manager.post(B, json={"finding_keys": keys, "action": "reject"}).status_code == 400)
r = manager.post(B, json={"finding_keys": keys + ["R0|no|such"], "action": "accept"})
check(f"one unknown key refuses the whole batch (404, {r.status_code})", r.status_code == 404)
check("and nothing of it was recorded",
      all(f["review"]["status"] == "Unreviewed" for f in manager.get(f"/api/cases/{c1}/findings").json()["findings"]))
r = analyst.post(B, json={"finding_keys": keys + keys[:1], "action": "accept"})
check(f"an analyst accepts them all in one request ({r.status_code}, {r.json().get('recorded')})",
      r.status_code == 200 and r.json()["recorded"] == len(keys))
log = manager.get(f"/api/cases/{c1}/review-log").json()
check("one hash-chained entry per suggestion, a key ticked twice once, each by the signed-in analyst",
      len([e for e in log["entries"] if e.get("action") == "accept"]) == len(keys)
      and all(e.get("actor") == "analyst@x.test" for e in log["entries"] if e.get("action") == "accept")
      and log["chain"]["intact"])
n_log = len(log["entries"])
r = manager.post(B, json={"finding_keys": keys, "action": "accept"})
check(f"a batch naming one already decided is refused (409, {r.status_code}) and records nothing",
      r.status_code == 409 and len(manager.get(f"/api/cases/{c1}/review-log").json()["entries"]) == n_log)
check(f"and says which was decided, not to reload - the page reloads itself ({r.json().get('detail')!r})",
      "decided meanwhile" in r.json().get("detail", "") and "reload" not in r.json().get("detail", ""))
for key in keys:
    manager.post(f"/api/cases/{c1}/review", json={"finding_key": key, "action": "accept"})
r = manager.post(f"/api/companies/{CO}/projects/{PJ}/close")
check(f"a case still processing blocks it too (409, {r.status_code})",
      r.status_code == 409 and "not processed" in r.json()["detail"])
storage.update_case(busy, status="ready")
r = manager.post(f"/api/companies/{CO}/projects/{PJ}/close")
check("every suggestion decided and every case processed: a manager closes it",
      r.status_code == 200 and r.json()["status"] == "closed" and r.json()["closed_by"] == "manager@x.test")
check("closing twice is refused (409)", manager.post(f"/api/companies/{CO}/projects/{PJ}/close").status_code == 409)

print("P1: a closed project takes no new evidence (Q111)")
r = upload(manager, company_id=CO, project_id=PJ)
check(f"an upload into it by id is refused (409, {r.status_code})", r.status_code == 409 and "closed" in r.json()["detail"])
r = upload(manager, company_id=CO, project_name="ransomware 2026")
check(f"and by name (409, {r.status_code})", r.status_code == 409)
check("no case was made", len(projects.cases_of(CO, PJ)) == 2)
r = manager.post("/api/cases/merge", json={"case_ids": [c1, busy]})
check(f"nor merged into it (409, {r.status_code})", r.status_code == 409 and "closed" in r.json()["detail"])
# UX audit 2026-11-04: an Undo on a Closed project was taken (200) and left it Closed with a
# suggestion not decided.
k1 = finding_queries.collapsed_findings(c1)[0]["key"]
r = manager.post(f"/api/cases/{c1}/review", json={"finding_key": k1, "action": "unreview"})
check(f"nor a decision changed in it (409, {r.status_code})", r.status_code == 409 and "closed" in r.json()["detail"])
check("so every suggestion stays decided",
      all(f["review"]["status"] != "Unreviewed" for f in manager.get(f"/api/cases/{c1}/findings").json()["findings"]))
check("and the findings say why their buttons are off",
      "closed" in (manager.get(f"/api/cases/{c1}/findings").json().get("decisions_locked") or ""))
check("nor reprocessed in a closed project (409)",
      analyst.post(f"/api/cases/{c1}/reprocess", json={}).status_code == 409)
check("nor provenance changed in a closed project (409)",
      analyst.put(f"/api/cases/{c1}/provenance", json={"source_timezone": "UTC"}).status_code == 409)
check("nor lifecycle changed in a closed project (409)",
      manager.post(f"/api/cases/{c1}/lifecycle", json={"finding_key": k1, "action": "assign",
                                                       "assignee": "manager@x.test"}).status_code == 409)

print("P1: reopening")
check("an analyst may not reopen (403)", analyst.post(f"/api/companies/{CO}/projects/{PJ}/reopen").status_code == 403)
r = manager.post(f"/api/companies/{CO}/projects/{PJ}/reopen")
check("a manager reopens it", r.status_code == 200 and r.json()["status"] == "open" and "closed_at" not in r.json())
check("and it takes evidence again", upload(manager, company_id=CO, project_id=PJ).status_code == 200)
check("and decisions again", manager.post(f"/api/cases/{c1}/review", json={"finding_key": k1, "action": "accept"}).status_code == 200
      and manager.get(f"/api/cases/{c1}/findings").json().get("decisions_locked") is None)
log = storage.project_log_path(CO, PJ)
check("every change is in the project's hash-chained log",
      [e["action"] for e in projects.history(CO, PJ)] == ["closed", "reopened"]
      and hashchain.verify(log).get("intact"))
check("an unknown action or project is 404",
      manager.post(f"/api/companies/{CO}/projects/{PJ}/archive").status_code == 404
      and manager.post(f"/api/companies/{CO}/projects/pj-000000000000/close").status_code == 404)

print("P1: the project list")
manager.post(f"/api/companies/{CO}/projects/{q3['project_id']}/close")
listed = manager.get(f"/api/companies/{CO}/projects").json()
check("Open first, then Closed", [p["status"] for p in listed] == sorted((p["status"] for p in listed),
                                                                           key=lambda s: s != "open"))
other = storage.create_project(CO, "Phishing", "check")
c2 = case_with_findings(other, [("R3001", "10.0.0.9", "bob")])
r = manager.post("/api/cases/merge", json={"case_ids": [c1, c2]})
check(f"cases of different projects are not merged (409, {r.status_code})",
      r.status_code == 409 and "different projects" in r.json()["detail"])

print("P2: a dashboard per project")
from app.services.store import jobs  # noqa: E402

jobs.wait_idle(120)  # the uploads above are processed, so every count below is settled
whole = manager.get("/api/overview", params={"company_id": CO}).json()
one = manager.get("/api/overview", params={"company_id": CO, "project_id": PJ}).json()
mine = projects.cases_of(CO, PJ)
check("scoped to a project, the Overview counts that project's cases only",
      one["project_id"] == PJ and one["totals"]["cases"] == len(mine) < whole["totals"]["cases"])
check("its suggestions are the project's",
      one["totals"]["reviewable"] == next(p for p in projects.summary(CO) if p["project_id"] == PJ)["reviewable"])
check("the customer's own Overview lists every project, Open first, and none when one is chosen",
      {p["project_id"] for p in whole["by_project"]} == {p["project_id"] for p in storage.list_projects(CO)}
      and one["by_project"] == [] and {p["project_id"] for p in one["project_options"]} >= {PJ})
check("a project of no customer, or of another, is 404",
      manager.get("/api/overview", params={"project_id": PJ}).status_code == 404
      and manager.get("/api/overview", params={"company_id": storage.create_company("Other")["company_id"],
                                               "project_id": PJ}).status_code == 404)
fall = manager.get("/api/findings", params={"company_id": CO}).json()
fpj = manager.get("/api/findings", params={"company_id": CO, "project_id": PJ}).json()
check("Findings filtered by project lists only that project's cases",
      all(r["case_id"] in {m["case_id"] for m in mine} for r in fpj["rows"])
      and fpj["scope_total"] <= fall["scope_total"])
check("and a project without its customer is 404",
      manager.get("/api/findings", params={"project_id": PJ}).status_code == 404)

print("P3: rename")
from app.services.case import case_delete  # noqa: E402
from app.services.store import custody  # noqa: E402

check("an analyst may not rename (403)",
      analyst.put(f"/api/companies/{CO}/projects/{PJ}", json={"name": "x"}).status_code == 403)
check("a name another project has is refused (409), an empty one is 400",
      manager.put(f"/api/companies/{CO}/projects/{PJ}", json={"name": "phishing"}).status_code == 409
      and manager.put(f"/api/companies/{CO}/projects/{PJ}", json={"name": "  "}).status_code == 400)
r = manager.put(f"/api/companies/{CO}/projects/{PJ}", json={"name": "Ransomware 2026 (Lockbit)"})
check("a manager renames it", r.status_code == 200 and r.json()["name"] == "Ransomware 2026 (Lockbit)")
check("and every case of it carries the new name",
      {m["project_name"] for m in projects.cases_of(CO, PJ)} == {"Ransomware 2026 (Lockbit)"})
check("the rename is in the project's log", projects.history(CO, PJ)[-1]["action"] == "renamed")

print("P3: moving a case")
OTHER = other["project_id"]
legacy = case_with_findings(None, [("R3001", "10.0.0.7", "kim")])  # a case from before (Q112)
check("an analyst may not move a case (403)",
      analyst.post(f"/api/companies/{CO}/projects/{OTHER}/cases", json={"case_id": legacy}).status_code == 403)
r = manager.post(f"/api/companies/{CO}/projects/{OTHER}/cases", json={"case_id": legacy})
check("a case in no project is moved into one",
      r.status_code == 200 and r.json()["project_id"] == OTHER and r.json()["project_name"] == "Phishing")
check("the move is on the case's chain of custody and in the project's log",
      custody.entries(legacy)[-1]["action"] == "moved" and projects.history(CO, OTHER)[-1]["action"] == "case_moved_in")
r = manager.post(f"/api/companies/{CO}/projects/{PJ}/cases", json={"case_id": legacy})
check("and on to another project", r.status_code == 200 and r.json()["project_id"] == PJ
      and projects.history(CO, OTHER)[-1]["action"] == "case_moved_out")
foreign_co = storage.create_company("Foreign")
foreign = storage.create_case("x.log", "log", 1, company_id=foreign_co["company_id"],
                              project=storage.create_project(foreign_co["company_id"], "F", "check"))["case_id"]
check("another customer's case is not moved in (404)",
      manager.post(f"/api/companies/{CO}/projects/{PJ}/cases", json={"case_id": foreign}).status_code == 404)

print("the Tasks page: every customer's projects in one list (2026-11-23)")
everyone = analyst.get("/api/projects")
rows_all = everyone.json() if everyone.status_code == 200 else []
want = {(c["company_id"], p["project_id"]) for c in storage.list_companies() for p in storage.list_projects(c["company_id"])}
check(f"an analyst reads it, and it holds every project of every customer ({everyone.status_code}, {len(rows_all)})",
      everyone.status_code == 200 and {(r["company_id"], r["project_id"]) for r in rows_all} == want)
check("each row names its customer and carries its question and last activity",
      all(r["company_name"] == storage.load_company(r["company_id"])["name"] and "question" in r
          and r["last_activity"] for r in rows_all))
check("Open first, then the latest activity",
      [r["status"] for r in rows_all] == sorted((r["status"] for r in rows_all), key=lambda s: s != "open")
      and all(a["last_activity"] >= b["last_activity"] for a, b in zip(rows_all, rows_all[1:]) if a["status"] == b["status"]))
check("a row is the customer page's row for that project, plus the customer's name",
      all({k: v for k, v in r.items() if k != "company_name"}
          == next(p for p in projects.summary(r["company_id"]) if p["project_id"] == r["project_id"]) for r in rows_all))
check("signed out it is refused", TestClient(app).get("/api/projects").status_code == 401)
for key in [f["key"] for f in finding_queries.collapsed_findings(c2)]:
    manager.post(f"/api/cases/{c2}/review", json={"finding_key": key, "action": "accept"})
check("(Phishing closes once its case is decided)",
      manager.post(f"/api/companies/{CO}/projects/{OTHER}/close").status_code == 200)
r = manager.post(f"/api/companies/{CO}/projects/{OTHER}/cases", json={"case_id": legacy})
check(f"a case is not moved into a closed project (409, {r.status_code})", r.status_code == 409)
r = manager.post(f"/api/companies/{CO}/projects/{PJ}/cases", json={"case_id": c2})
check(f"nor out of one (409, {r.status_code})", r.status_code == 409 and "closed" in r.json()["detail"])
manager.post(f"/api/companies/{CO}/projects/{OTHER}/reopen")
storage.update_case(c2, status="processing")
check("nor while it is processed (409)",
      manager.post(f"/api/companies/{CO}/projects/{PJ}/cases", json={"case_id": c2}).status_code == 409)
storage.update_case(c2, status="ready")

print("P3: deleting a project")
doomed = storage.create_project(CO, "Doomed", "check")
DP = doomed["project_id"]
d1 = case_with_findings(doomed, [("R3001", "10.0.0.8", "zed")])
keep_cases = {m["case_id"] for m in storage.list_manifests(CO)} - {d1}
check("an analyst may not see or delete (403)",
      analyst.get(f"/api/companies/{CO}/projects/{DP}/deletion").status_code == 403
      and analyst.delete(f"/api/companies/{CO}/projects/{DP}").status_code == 403)
pre = manager.get(f"/api/companies/{CO}/projects/{DP}/deletion").json()
check(f"the preview counts what goes {pre}", pre["cases"] == 1 and pre["suggestions"] == 1 and pre["busy"] == [])
storage.update_case(d1, status="processing")
check("refused while a case of it is processed (409), nothing goes",
      manager.delete(f"/api/companies/{CO}/projects/{DP}").status_code == 409
      and storage.load_manifest(d1) is not None and storage.load_project(CO, DP) is not None)
storage.update_case(d1, status="ready")
r = manager.delete(f"/api/companies/{CO}/projects/{DP}")
check("a manager deletes it", r.status_code == 200 and r.json()["deleted"] == DP)
check("the project and its case are gone, every other case stays",
      storage.load_project(CO, DP) is None and storage.load_manifest(d1) is None
      and keep_cases <= {m["case_id"] for m in storage.list_manifests(CO)})
rec = case_delete.records(CO)
check("the customer's deletion record has the case, then the project carrying its log",
      [e["action"] for e in rec[-2:]] == ["case_deleted", "project_deleted"]
      and rec[-1]["cases"] == [d1] and rec[-1]["project_name"] == "Doomed"
      and hashchain.verify(case_delete.log_path(CO)).get("intact"))
empty = storage.create_project(CO, "Empty", "check")
check("an empty project is deleted too",
      manager.delete(f"/api/companies/{CO}/projects/{empty['project_id']}").status_code == 200)

print("P4: the whole investigation")
inv = storage.create_project(CO, "Intrusion", "check")
IV = inv["project_id"]


def timed_case(rows: list[tuple], project: dict | None = None) -> str:
    """A ready case of the Intrusion project (or `project`): rows of
    (ts, rid, srcip, dstip, mitre[, username])."""
    cid = storage.create_case("t.log", "log", 1, company_id=CO, project=project or inv)["case_id"]
    con = db.init(cid)
    for i, (ts, rid, src, dst, mitre, *user) in enumerate(rows):
        con.execute("INSERT INTO raw_events (row_id, ts, srcip, dstip, username) VALUES (?, ?, ?, ?, ?)",
                    [i, ts, src, dst, user[0] if user else None])
        con.execute("INSERT INTO findings (row_id, rid, lvl, descr, mitre) VALUES (?, ?, 5, 'x', ?)", [i, rid, mitre])
    con.close()
    storage.update_case(cid, status="ready")
    return cid


firewall = timed_case([("2026-05-02 10:00:00", "R2002", "203.0.113.9", "10.0.0.20", ["T1046"])])
hosts = timed_case([("2026-05-01 09:00:00", "R3001", "203.0.113.9", "10.0.0.20", ["T1041"]),
                    ("2026-05-03 11:00:00", "R2007", "10.0.0.20", "198.51.100.4", ["T1071"])])
for cid in (firewall, hosts):
    for f in finding_queries.collapsed_findings(cid):
        if f["rid"] != "R2007":  # left undecided
            manager.post(f"/api/cases/{cid}/review", json={"finding_key": f["key"], "action": "accept"})
tl = analyst.get(f"/api/companies/{CO}/projects/{IV}/timeline").json()
check("the project timeline is empty while a suggestion of any of its cases is not decided",
      tl["findings"] == [] and tl["undecided"] == 1)
gr = analyst.get(f"/api/companies/{CO}/projects/{IV}/graph").json()
check("...and so is its path",
      not gr["graph"]["edges"] and not gr["risk"] and gr["undecided"] == 1 and gr["confirmed"] == 2)
beacon = next(f for f in finding_queries.collapsed_findings(hosts) if f["rid"] == "R2007")
manager.post(f"/api/cases/{hosts}/review",
             json={"finding_key": beacon["key"], "action": "reject", "reason_code": "misinterpretation"})
tl = analyst.get(f"/api/companies/{CO}/projects/{IV}/timeline").json()
check("once all are decided the timeline holds the confirmed groups of both cases, and every role reads it",
      {f["case_id"] for f in tl["findings"]} == {firewall, hosts} and len(tl["findings"]) == 2
      and tl["undecided"] == 0)
check("in the order their first event happened, across cases, the rejected group left out",
      [f["case_id"] for f in tl["findings"]] == [hosts, firewall]
      and [f["ts_first"][:10] for f in tl["findings"]] == ["2026-05-01", "2026-05-02"])
check("each names its file, and the stages are ATT&CK's",
      all(f["case_file"] for f in tl["findings"]) and tl["tactic_order"][0]["id"] == "reconnaissance")
gr = analyst.get(f"/api/companies/{CO}/projects/{IV}/graph").json()
check("once every suggestion is decided it is drawn from the confirmed groups only",
      gr["undecided"] == 0 and gr["graph"]["edges"]
      and not any(e["to"] == "198.51.100.4" for e in gr["graph"]["edges"])
      and "198.51.100.4" not in {r["entity"] for r in gr["risk"].get("destinations", [])})
shared = [e for e in gr["graph"]["edges"] if (e["from"], e["to"]) == ("203.0.113.9", "10.0.0.20")]
check("the same two hosts in two cases are one edge naming both cases",
      len(shared) == 1 and len(shared[0]["cases"]) == 2 and set(shared[0]["rules"]) == {"R2002", "R3001"})
check("a host is one node however many cases it is in",
      [n["id"] for n in gr["graph"]["nodes"]].count("203.0.113.9") == 1)
src = {r["entity"]: r for r in gr["risk"].get("sources", [])}
check("its risk is summed over the cases", src.get("203.0.113.9", {}).get("cases") == 2)
check("an unknown project is 404",
      manager.get(f"/api/companies/{CO}/projects/pj-000000000000/timeline").status_code == 404
      and manager.get(f"/api/companies/{CO}/projects/pj-000000000000/graph").status_code == 404)

print("the task page: every case of a task read as one (docs/specs/task_flow.md)")
fl = analyst.get(f"/api/companies/{CO}/projects/{IV}/flow").json()
check("the task's seven steps, Cases first and IOCs before Report, every role reads them",
      [s["id"] for s in fl["steps"]] == ["cases", "timeline", "attack-events", "attack-timeline", "attack-path", "iocs", "report"])
st = {s["id"]: s for s in fl["steps"]}
check(f"over both cases: 3 suggestions, all decided, 2 confirmed ({st['attack-events']['reason']!r})",
      st["attack-events"]["total"] == 3 and st["attack-events"]["remaining"] == 0
      and st["attack-path"]["total"] == 2 and st["cases"]["state"] == "done" and st["cases"]["total"] == 2)
check("an unknown task's flow is 404", manager.get(f"/api/companies/{CO}/projects/pj-000000000000/flow").status_code == 404)
tf = analyst.get(f"/api/companies/{CO}/projects/{IV}/findings").json()
check("its Attack events list every suggestion of every case, each naming its case and file",
      len(tf["findings"]) == 3 and {f["case_id"] for f in tf["findings"]} == {firewall, hosts}
      and all(f["case_file"] for f in tf["findings"]) and tf["review_summary"]["Rejected"] == 1
      and tf["review_summary"]["Accepted"] == 2 and len(tf["cases"]) == 2 and tf["decisions_locked"] is None)
ev = analyst.get(f"/api/companies/{CO}/projects/{IV}/events", params={"limit": 2}).json()
check("its Timeline is every event of both cases in event time, across cases",
      ev["total"] == 3 and [(e["case_id"], e["ts"][:10]) for e in ev["events"]]
      == [(hosts, "2026-05-01"), (firewall, "2026-05-02")])
ev2 = analyst.get(f"/api/companies/{CO}/projects/{IV}/events", params={"limit": 2, "offset": 2}).json()
check("the next page goes on where the first stopped",
      [(e["case_id"], e["ts"][:10]) for e in ev2["events"]] == [(hosts, "2026-05-03")])
win = analyst.get(f"/api/companies/{CO}/projects/{IV}/events",
                  params={"since": "2026-05-02", "until": "2026-05-02"}).json()
check("a time window keeps the events inside it, of whichever case",
      win["total"] == 1 and [e["case_id"] for e in win["events"]] == [firewall] and win["windowed"])
fe = analyst.get(f"/api/companies/{CO}/projects/{IV}/events", params={"only_flagged": True}).json()
check("flagged only: the rule-match lines of both cases, each with its rule",
      fe["total"] == 3 and [e["rid"] for e in fe["events"]] == ["R3001", "R2002", "R2007"])
check("a bad window is refused (422)",
      analyst.get(f"/api/companies/{CO}/projects/{IV}/events", params={"since": "May 2"}).status_code == 422)
# Timeline search (q) and file filter (case_id) on task events & single-case events.
sq = analyst.get(f"/api/companies/{CO}/projects/{IV}/events", params={"q": "203.0.113.9"}).json()
check(f"timeline search q filters across cases ({sq['total']})",
      sq["total"] == 2 and all(e["srcip"] == "203.0.113.9" for e in sq["events"]) and len(sq["cases"]) == 2)
sf = analyst.get(f"/api/companies/{CO}/projects/{IV}/events", params={"case_id": firewall}).json()
check(f"timeline file filter scopes to one case while keeping all cases listed ({sf['total']})",
      sf["total"] == 1 and [e["case_id"] for e in sf["events"]] == [firewall] and len(sf["cases"]) == 2)
fq = analyst.get(f"/api/companies/{CO}/projects/{IV}/events", params={"only_flagged": True, "q": "R2007"}).json()
check(f"timeline flagged search matches by rule id ({fq['total']})",
      fq["total"] == 1 and [e["rid"] for e in fq["events"]] == ["R2007"])
cq = analyst.get(f"/api/cases/{hosts}/events", params={"only_flagged": False, "q": "198.51.100.4"}).json()
check(f"single-case events search q filters rows ({cq['total']})",
      cq["total"] == 1 and cq["events"][0]["dstip"] == "198.51.100.4")

# Batch reject with structured reason_code (FR-4.6).
br_pj = storage.create_project(CO, "Batch Reject", "check")
br_case = timed_case([("2026-05-05 10:00:00", "R2002", "203.0.113.50", "10.0.0.40", ["T1046"]),
                      ("2026-05-05 10:01:00", "R2007", "203.0.113.51", "10.0.0.41", ["T1071"])], br_pj)
br_keys = [f["key"] for f in finding_queries.collapsed_findings(br_case)]
BR = f"/api/cases/{br_case}/review/batch"
check("batch reject with unknown reason_code is refused (400)",
      analyst.post(BR, json={"finding_keys": br_keys, "action": "reject", "reason_code": "nope"}).status_code == 400)
r_br = analyst.post(BR, json={"finding_keys": br_keys, "action": "reject",
                              "reason_code": "benign_true_positive", "note": "scheduled scanner"})
check(f"batch reject with valid reason_code records all ({r_br.status_code}, {r_br.json().get('recorded')})",
      r_br.status_code == 200 and r_br.json()["recorded"] == len(br_keys))
br_log = manager.get(f"/api/cases/{br_case}/review-log").json()
check("batch reject writes one hash-chained entry per key with reason_code and note",
      len(br_log["entries"]) == len(br_keys)
      and all(e["action"] == "reject" and e["reason_code"] == "benign_true_positive"
              and e["note"] == "scheduled scanner" for e in br_log["entries"])
      and br_log["chain"]["intact"])
check("batch reject on already-decided keys is refused (409)",
      analyst.post(BR, json={"finding_keys": br_keys, "action": "reject",
                             "reason_code": "other"}).status_code == 409)
edge = analyst.get(f"/api/companies/{CO}/projects/{IV}/graph/edge",
                   params={"src": "203.0.113.9", "dst": "10.0.0.20"}).json()
check(f"an edge of the task's path says what happened on it in every case ({edge.get('total')})",
      edge["undecided"] == 0 and edge["total"] == 2 and {c["case_id"] for c in edge["cases"]} == {firewall, hosts})
check("and its finding groups are named by case",
      {(r["case_id"], r["key"].split("|")[0]) for r in shared[0]["refs"]} == {(firewall, "R2002"), (hosts, "R3001")})

# An edge's accounts over two cases (2026-11-24): a Windows sign-in is logged on the host and on
# the DC, spelled DOMAIN\user in one and user@REALM in the other. The panel summed each case's
# count (here 3) and the edge kept the first case's accounts alone (here 1).
acc = storage.create_project(CO, "Accounts", "check")
acc_cases = [timed_case([("2026-05-04 10:00:00", "R2002", "203.0.113.7", "10.0.0.30", ["T1110"], "CORP\\adm.hd")], acc),
             timed_case([("2026-05-04 10:05:00", "R2002", "203.0.113.7", "10.0.0.30", ["T1110"], "adm.hd@corp.local"),
                         ("2026-05-04 10:06:00", "R2002", "203.0.113.7", "10.0.0.30", ["T1110"], "svc_sql")], acc)]
for cid in acc_cases:
    for f in finding_queries.collapsed_findings(cid):
        manager.post(f"/api/cases/{cid}/review", json={"finding_key": f["key"], "action": "accept"})
ag = analyst.get(f"/api/companies/{CO}/projects/{acc['project_id']}/graph").json()["graph"]["edges"]
ae = next((e for e in ag if (e["from"], e["to"]) == ("203.0.113.7", "10.0.0.30")), {})
check(f"an edge's accounts are joined over its cases, one account however it is spelled ({ae.get('accounts')})",
      ae.get("accounts") == ["adm.hd", "svc_sql"] and ae.get("account_count") == 2
      and "· as adm.hd +1 accounts" in ae.get("label", "")
      and "account_tally" not in ae and "rule_label" not in ae)
ap = analyst.get(f"/api/companies/{CO}/projects/{acc['project_id']}/graph/edge",
                 params={"src": "203.0.113.7", "dst": "10.0.0.30"}).json()
check(f"...and the edge panel counts them the same ({[s.get('account_count') for s in ap['summary']]})",
      [s["account_count"] for s in ap["summary"]] == [2] and "account_keys" not in ap["summary"][0])
whole = manager.get("/api/overview", params={"company_id": CO}).json()
row = next(p for p in whole["by_project"] if p["project_id"] == IV)
one = manager.get("/api/overview", params={"company_id": CO, "project_id": IV}).json()
check("a project's row carries its own areas and evidence, as its Overview counts them",
      row["areas"] == {a["id"]: sum(a["total"].values()) for a in one["areas"] if sum(a["total"].values())}
      and [(c["product"], c["days"]) for c in row["coverage"]]
      == [(c["product"], c["days"]) for c in one["coverage"] if "days" in c])

print("\nCustomer Dashboard task scope (open / all / auto / single task)")
check("invalid scope is 400",
      manager.get("/api/overview", params={"company_id": CO, "scope": "bogus"}).status_code == 400)
# Create a dedicated customer with 1 Open task and 1 Closed task so counts are deterministic.
SCO = storage.create_company("Scope Test Co")["company_id"]
sp_open = storage.create_project(SCO, "Open Incident", "check")
sp_closed = storage.create_project(SCO, "Old Closed Incident", "check")
c_open = case_with_findings(sp_open, [("R3001", "198.51.100.11", "alice")])
c_closed = case_with_findings(sp_closed, [("R3002", "198.51.100.22", "bob")])
for f in analyst.get(f"/api/cases/{c_closed}/findings").json()["findings"]:
    manager.post(f"/api/cases/{c_closed}/review", json={"finding_key": f["key"], "action": "accept"})
check("close Old Closed Incident",
      manager.post(f"/api/companies/{SCO}/projects/{sp_closed['project_id']}/close").status_code == 200)
ov_open = manager.get("/api/overview", params={"company_id": SCO, "scope": "open"}).json()
ov_auto = manager.get("/api/overview", params={"company_id": SCO, "scope": "auto"}).json()
ov_all = manager.get("/api/overview", params={"company_id": SCO, "scope": "all"}).json()
check("scope=open excludes closed task's cases/confirmed attacks while listing all tasks in project_options",
      ov_open["task_scope"] == "open"
      and ov_open["totals"]["cases"] == 1
      and ov_open["totals"]["confirmed"] == 0
      and [p["project_id"] for p in ov_open["by_project"]] == [sp_open["project_id"]]
      and {p["project_id"] for p in ov_open["project_options"]} == {sp_open["project_id"], sp_closed["project_id"]})
check("scope=auto picks open when an open task exists",
      ov_auto["task_scope"] == "open" and ov_auto["totals"]["cases"] == 1)
check("scope=all includes both open and closed tasks",
      ov_all["task_scope"] == "all" and ov_all["totals"]["cases"] == 2 and ov_all["totals"]["confirmed"] == 1)
for f in analyst.get(f"/api/cases/{c_open}/findings").json()["findings"]:
    manager.post(f"/api/cases/{c_open}/review", json={"finding_key": f["key"], "action": "accept"})
check("close Open Incident too",
      manager.post(f"/api/companies/{SCO}/projects/{sp_open['project_id']}/close").status_code == 200)
ov_auto_all = manager.get("/api/overview", params={"company_id": SCO, "scope": "auto"}).json()
check("scope=auto falls back to all when 0 open tasks remain",
      ov_auto_all["task_scope"] == "all" and ov_auto_all["totals"]["cases"] == 2)

print("\nPer-task IOC extraction & exports (/iocs, /iocs/export)")
ioc_pj = storage.create_project(CO, "IOC Extraction Test", "check")
IOC_PJ = ioc_pj["project_id"]
ioc_cid = storage.create_case("edr.log", "log", 1, company_id=CO, project=ioc_pj)["case_id"]
sha256_val = "a" * 64
md5_val = "b" * 32
sha1_val = "c" * 40
con = db.init(ioc_cid)
# Row 0: Accepted finding with public IP, internal IP, external domain, URL, SHA256, Sysmon MD5+SHA1, user, host
con.execute(
    "INSERT INTO raw_events (row_id, ts, srcip, dstip, dstport, username, hostname, domain, url, file_hash) "
    "VALUES (0, TIMESTAMP '2026-06-01 08:00:00', '1.2.3.4', '10.0.0.20', 443, 'alice', 'web-01', "
    "'c2.badhost.net', 'https://c2.badhost.net/drop.exe', ?)",
    [sha256_val],
)
con.execute(
    "INSERT INTO findings (row_id, rid, lvl, descr, mitre) VALUES (0, 'R3001', 3, 'c2', ['T1071'])"
)
con.execute(
    "INSERT INTO win_events (row_id, channel, event_id, data) VALUES (0, 'Sysmon', 1, map(['Hashes'], [?]))",
    [f"MD5={md5_val.upper()},SHA1={sha1_val.upper()}"],
)
# Row 1: Unreviewed finding with internal domain & distinct IP (only visible under scope=flagged)
con.execute(
    "INSERT INTO raw_events (row_id, ts, srcip, dstip, dstport, username, hostname, domain, url, file_hash) "
    "VALUES (1, TIMESTAMP '2026-06-01 09:00:00', '203.0.113.99', '10.0.0.21', 22, 'bob', 'app-02', "
    "'dc01.corp.local', NULL, NULL)"
)
con.execute(
    "INSERT INTO findings (row_id, rid, lvl, descr, mitre) VALUES (1, 'R2002', 2, 'scan', ['T1046'])"
)
# Row 2: Unflagged event manually confirmed as an attack lead
con.execute(
    "INSERT INTO raw_events (row_id, ts, srcip, dstip, dstport, username, hostname, domain, url, file_hash) "
    "VALUES (2, TIMESTAMP '2026-06-01 10:00:00', '8.8.4.4', '10.0.0.20', 8443, 'svc_lead', 'web-01', "
    "'lead.badhost.net', NULL, NULL)"
)
con.close()
storage.raw_path(ioc_cid, "log").write_text("dummy\n", encoding="utf-8")
storage.update_case(ioc_cid, status="ready")

# Accept row 0 finding only (leaving row 1 unreviewed) and mark row 2 as a confirmed lead event
ioc_findings = finding_queries.collapsed_findings(ioc_cid)
r3001_key = next(f["key"] for f in ioc_findings if f["rid"] == "R3001")
check("accept R3001 for IOC test",
      analyst.post(f"/api/cases/{ioc_cid}/review", json={"finding_key": r3001_key, "action": "accept"}).status_code == 200)
check("mark row 2 as confirmed lead event",
      analyst.post(f"/api/cases/{ioc_cid}/events/review",
                   json={"row_ids": [2], "action": "attack"}).status_code == 200)

ioc_fl = analyst.get(f"/api/companies/{CO}/projects/{IOC_PJ}/flow").json()
ioc_step = next(s for s in ioc_fl["steps"] if s["id"] == "iocs")
check("IOCs step waits (not_started) while a suggestion is undecided",
      ioc_step["state"] == "not_started" and "All flagged" in ioc_step["reason"])

ioc_conf = analyst.get(f"/api/companies/{CO}/projects/{IOC_PJ}/iocs").json()
by_key = {(x["type"], x["value"]): x for x in ioc_conf["iocs"]}
check("scope=confirmed extracts accepted finding + lead event and excludes unreviewed finding",
      ioc_conf["scope"] == "confirmed"
      and ioc_conf["undecided"] == 1
      and ("ip", "1.2.3.4") in by_key
      and ("ip", "8.8.4.4") in by_key
      and ("ip", "203.0.113.99") not in by_key
      and ("domain", "dc01.corp.local") not in by_key)
check("extracts IP external/internal, enrichable flag, domain, URL defang, Sysmon+raw hashes, account, host",
      by_key[("ip", "1.2.3.4")]["subtype"] == "external"
      and by_key[("ip", "1.2.3.4")]["enrichable"] is True
      and by_key[("ip", "10.0.0.20")]["subtype"] == "internal"
      and by_key[("ip", "10.0.0.20")]["enrichable"] is False
      and by_key[("domain", "c2.badhost.net")]["subtype"] == "external"
      and by_key[("domain", "c2.badhost.net")]["defanged"] == "c2[.]badhost[.]net"
      and by_key[("url", "https://c2.badhost.net/drop.exe")]["defanged"] == "hxxps://c2[.]badhost[.]net/drop.exe"
      and ("hash", sha256_val) in by_key and by_key[("hash", sha256_val)]["subtype"] == "SHA256"
      and ("hash", md5_val) in by_key and by_key[("hash", md5_val)]["subtype"] == "MD5"
      and ("hash", sha1_val) in by_key and by_key[("hash", sha1_val)]["subtype"] == "SHA1"
      and ("account", "alice") in by_key and ("account", "svc_lead") in by_key
      and by_key[("account", "svc_lead")]["from_lead"] is True
      and ("host", "web-01") in by_key)

ioc_flag = analyst.get(f"/api/companies/{CO}/projects/{IOC_PJ}/iocs", params={"scope": "flagged"}).json()
flag_keys = {(x["type"], x["value"]): x for x in ioc_flag["iocs"]}
check("scope=flagged includes unreviewed RFC 5737 external IP & internal domain",
      ("ip", "203.0.113.99") in flag_keys
      and flag_keys[("ip", "203.0.113.99")]["subtype"] == "external"
      and ("domain", "dc01.corp.local") in flag_keys
      and flag_keys[("domain", "dc01.corp.local")]["subtype"] == "internal"
      and flag_keys[("domain", "dc01.corp.local")]["enrichable"] is False)

csv_resp = analyst.get(f"/api/companies/{CO}/projects/{IOC_PJ}/iocs/export",
                       params={"format": "csv", "scope": "confirmed", "defang": "true"})
check("CSV export succeeds with defanged values and attachment header",
      csv_resp.status_code == 200
      and "text/csv" in csv_resp.headers.get("content-type", "")
      and "attachment;" in csv_resp.headers.get("content-disposition", "")
      and "1[.]2[.]3[.]4" in csv_resp.text
      and "hxxps://c2[.]badhost[.]net/drop.exe" in csv_resp.text)

txt_resp = analyst.get(f"/api/companies/{CO}/projects/{IOC_PJ}/iocs/export",
                       params={"format": "txt", "scope": "confirmed", "kind": "ip", "defang": "true"})
txt_lines = [ln for ln in txt_resp.text.splitlines() if ln.strip()]
check("TXT export with kind=ip&defang=true returns only defanged IPs",
      txt_resp.status_code == 200
      and set(txt_lines) == {"1[.]2[.]3[.]4", "8[.]8[.]4[.]4", "10[.]0[.]0[.]20"})

stix_resp = analyst.get(f"/api/companies/{CO}/projects/{IOC_PJ}/iocs/export",
                        params={"format": "stix", "scope": "confirmed"})
stix_body = stix_resp.json() if stix_resp.status_code == 200 else {}
stix_types = {o.get("type") for o in stix_body.get("objects", [])}
check("STIX 2.1 export returns valid bundle with indicators, SCOs, and report",
      stix_resp.status_code == 200
      and stix_body.get("type") == "bundle"
      and {"identity", "indicator", "report", "ipv4-addr", "domain-name", "url", "file", "user-account"} <= stix_types)

check("invalid IOC query params return 400 and unknown task returns 404",
      analyst.get(f"/api/companies/{CO}/projects/{IOC_PJ}/iocs", params={"scope": "bogus"}).status_code == 400
      and analyst.get(f"/api/companies/{CO}/projects/{IOC_PJ}/iocs/export", params={"format": "xml"}).status_code == 400
      and analyst.get(f"/api/companies/{CO}/projects/{IOC_PJ}/iocs/export", params={"format": "csv", "kind": "bogus"}).status_code == 400
      and analyst.get(f"/api/companies/{CO}/projects/pj-000000000000/iocs").status_code == 404
      and analyst.get(f"/api/companies/{CO}/projects/pj-000000000000/iocs/export").status_code == 404)

print("\nsync routes run side by side in the thread pool (gotcha #87)")
from concurrent.futures import ThreadPoolExecutor  # noqa: E402

with ThreadPoolExecutor(8) as pool:
    made = list(pool.map(lambda _: manager.post("/api/companies", json={"name": "Twin Submit Ltd"}).json(),
                         range(8)))
check("eight creates of one name at once make one customer",
      len({m["company_id"] for m in made}) == 1
      and sum(1 for c in storage.list_companies() if c["name"] == "Twin Submit Ltd") == 1)
TWIN = made[0]["company_id"]
with ThreadPoolExecutor(8) as pool:
    ups = list(pool.map(lambda _: upload(manager, company_id=TWIN, project_name="Twin investigation"), range(8)))
check("eight uploads into one new project name at once make one project",
      all(r.status_code == 200 for r in ups)
      and len({r.json()["project_id"] for r in ups}) == 1
      and sum(1 for p in storage.list_projects(TWIN) if p["name"] == "Twin investigation") == 1)

jobs.wait_idle(120)  # the uploads above queued real processing; let it finish before exit
print("\nPROJECTS OK" if not failures else f"\n{failures} FAILED")
sys.exit(1 if failures else 0)
