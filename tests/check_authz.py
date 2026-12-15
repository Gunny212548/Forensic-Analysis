"""Roles and permissions (IAI-14, docs/specs/IAI-14_rbac.md): the matrix, the
lifecycle rules, and every route answering 403 / 200 by role over HTTP.

    python tests/check_authz.py [repo dir] [--scratch DIR]

A throwaway DATA_DIR and AUTH_DIR, the real app through FastAPI's TestClient.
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
scratch = Path(args.scratch or tempfile.mkdtemp(prefix="authz-"))
shutil.rmtree(scratch, ignore_errors=True)
(scratch / "data").mkdir(parents=True)
(scratch / "auth").mkdir(parents=True)
os.environ["DATA_DIR"] = str(scratch / "data")
os.environ["AUTH_DIR"] = str(scratch / "auth")
sys.path.insert(0, args.repo)

from fastapi.testclient import TestClient  # noqa: E402
os.environ.setdefault("TRIAGE_ENABLED", "0")  # rules are measured here, not the AI review (triage.py)

from app.services.access import auth, authz  # noqa: E402
from app.services.store import hashchain, storage  # noqa: E402

failures = 0


def check(name: str, ok: bool) -> None:
    global failures
    print(("  ok   " if ok else "  FAIL ") + name)
    failures += 0 if ok else 1


print("the matrix (docs/specs/IAI-14_rbac.md)")
S, A, M, N = authz.SUPERADMIN, authz.ADMIN, authz.MANAGER, authz.ANALYST
TABLE = {
    authz.READ: {S, M, N}, authz.UPLOAD: {S, M, N}, authz.CREATE_PROJECT: {S, M, N},
    authz.CUSTOMERS: {S, M}, authz.QUESTION: {S, M},
    authz.PROVENANCE: {S, M, N}, authz.VERIFY: {S, M, N}, authz.REPROCESS: {S, M, N},
    authz.MERGE: {S, M}, authz.ANALYZE: {S, M, N}, authz.REVIEW: {S, M, N}, authz.ASSIGN: {S, M},
    authz.WORK: {S, M}, authz.CLOSE: {S, M}, authz.REOPEN: {S, M}, authz.ACCOUNTS: {S, A},
    authz.LIFECYCLE: {S, M, N}, authz.DELETE_CASE: {S, M}, authz.DELETE_CUSTOMER: {S, M},
}
wrong = [(action, role) for action, roles in TABLE.items() for role in authz.ROLES
         if authz.can({"role": role}, action) != (role in roles)]
check(f"every action x role as the table says {wrong}", not wrong)
check("deny by default: an unknown role, or none, may do nothing",
      not any(authz.can({"role": r}, a) for r in ("viewer", "", None, "Admin") for a in TABLE))
check("superadmin holds every permission across all roles",
      all(set(authz.PERMISSIONS[r]) <= set(authz.PERMISSIONS[S]) for r in authz.ROLES))
check("separation of duties: admin holds only account:manage (zero customer-data permissions)",
      authz.PERMISSIONS[A] == frozenset({authz.ACCOUNTS}))
check("manager cannot manage accounts and shares customer/task close permissions only with superadmin",
      authz.ACCOUNTS not in authz.PERMISSIONS[M]
      and set(authz.NEEDS[authz.CUSTOMERS]) == {S, M}
      and set(authz.NEEDS[authz.CLOSE]) == {S, M}
      and set(authz.NEEDS[authz.REOPEN]) == {S, M})
try:
    authz.require({"email": "a@x", "role": N}, authz.CLOSE)
    check("a refusal names who and what is needed", False)
except authz.Forbidden as exc:
    check("a refusal names who and what is needed", "a@x" in str(exc) and "manager" in str(exc))

print("lifecycle: an analyst works their own findings; a manager closes (Q57)")
me = {"email": "ana@x", "role": N}


def allowed(user, action, current, body=None):
    try:
        authz.require_lifecycle(user, action, current, body or {})
        return True
    except authz.Forbidden:
        return False


cases = [
    ("take an unassigned finding", me, "assign", None, {"assignee": "ana@x"}, True),
    ("assign it to someone else", me, "assign", None, {"assignee": "bob@x"}, False),
    ("take one assigned to someone else", me, "assign", {"assignee": "bob@x"}, {"assignee": "ana@x"}, False),
    ("investigate their own", me, "investigate", {"assignee": "ana@x"}, {}, True),
    ("investigate an unassigned one, taking it", me, "investigate", None, {"assignee": "ana@x"}, True),
    ("investigate someone else's", me, "investigate", {"assignee": "bob@x"}, {}, False),
    ("contain their own", me, "contain", {"assignee": "ana@x"}, {}, True),
    ("resolve their own", me, "resolve", {"assignee": "ana@x"}, {}, False),
    ("reopen", me, "reopen", {"assignee": "ana@x"}, {}, False),
    ("use an unknown lifecycle action (fail-closed)", me, "delete", {"assignee": "ana@x"}, {}, False),
    ("pass a non-string assignee without crashing", me, "assign", None, {"assignee": 123}, False),
]
for name, user, action, current, body, want in cases:
    check(f"analyst may {'' if want else 'not '}{name}", allowed(user, action, current, body) == want)
mgr = {"email": "mgr@x", "role": M}
check("a manager may assign, work, resolve and reopen any",
      all(allowed(mgr, a, {"assignee": "bob@x"}, {"assignee": "bob@x"})
          for a in ("assign", "investigate", "contain", "resolve", "reopen")))
check("a superadmin may make any lifecycle change",
      all(allowed({"email": "sa@x", "role": S}, a, {"assignee": "bob@x"}, {"assignee": "bob@x"})
          for a in ("assign", "investigate", "contain", "resolve", "reopen")))
check("an admin may not make any lifecycle change (no customer-data access)",
      not any(allowed({"email": "adm@x", "role": A}, a, {"assignee": "bob@x"}, {"assignee": "bob@x"})
              for a in ("assign", "investigate", "contain", "resolve", "reopen")))

print("over HTTP")
PW = "correct horse battery"
for email, role in (("superadmin@x.test", S), ("admin@x.test", A), ("manager@x.test", M), ("analyst@x.test", N)):
    auth.create_account("check", email, role, role, PW)
users = auth.load_users()
users["norole@x.test"] = {"email": "norole@x.test", "name": "", "role": "viewer",
                          "password": auth.hash_password(PW)}
auth.save_users(users)
co = storage.create_company("Existing customer")
existing_pj = storage.create_project(co["company_id"], "Existing project", "check")

from app.main import app  # noqa: E402


def client(email: str) -> TestClient:
    c = TestClient(app)
    r = c.post("/api/auth/login", json={"email": email, "password": PW})
    assert r.status_code == 200, (email, r.status_code, r.text)
    return c


superadmin, admin, manager, analyst, norole = (
    client(e) for e in ("superadmin@x.test", "admin@x.test", "manager@x.test", "analyst@x.test", "norole@x.test")
)
me_ = analyst.get("/api/auth/me").json()
check("/me carries the role and its permissions",
      me_["role"] == "analyst" and authz.CLOSE not in me_["permissions"] and authz.REVIEW in me_["permissions"])
check("superadmin, manager and analyst read customer data; admin and no-role get 403 on all customer data",
      all(c.get("/api/cases").status_code == 200 for c in (superadmin, manager, analyst))
      and superadmin.get("/api/users").status_code == 200
      and admin.get("/api/auth/me").status_code == 200
      and all(admin.get(p).status_code == 403 for p in (
          "/api/cases", "/api/companies", "/api/companies/summary", "/api/projects",
          "/api/overview", "/api/findings", "/api/reports", "/api/upload/check",
          f"/api/companies/{co['company_id']}/projects",
      ))
      and norole.get("/api/cases").status_code == 403 and norole.get("/api/auth/me").status_code == 200)
check("a new customer: superadmin and manager 200, analyst and admin 403",
      [c.post("/api/companies", json={"name": f"New Co {i}"}).status_code
       for i, c in enumerate((analyst, admin, manager, superadmin))]
      == [403, 403, 200, 200])
check("close and reopen an incident task: manager/superadmin allowed, admin and analyst 403",
      admin.post(f"/api/companies/{co['company_id']}/projects/{existing_pj['project_id']}/close").status_code == 403
      and analyst.post(f"/api/companies/{co['company_id']}/projects/{existing_pj['project_id']}/close").status_code == 403
      and admin.post(f"/api/companies/{co['company_id']}/projects/{existing_pj['project_id']}/reopen").status_code == 403
      and analyst.post(f"/api/companies/{co['company_id']}/projects/{existing_pj['project_id']}/reopen").status_code == 403
      and manager.post(f"/api/companies/{co['company_id']}/projects/{existing_pj['project_id']}/close").status_code != 403
      and manager.post(f"/api/companies/{co['company_id']}/projects/{existing_pj['project_id']}/reopen").status_code != 403
      and superadmin.post(f"/api/companies/{co['company_id']}/projects/{existing_pj['project_id']}/close").status_code != 403
      and superadmin.post(f"/api/companies/{co['company_id']}/projects/{existing_pj['project_id']}/reopen").status_code != 403)


def upload(c: TestClient, **form) -> int:
    if "project_id" not in form:  # every case is in a project (docs/specs/projects.md P1)
        form.setdefault("project_name", "Existing project")
    return c.post("/api/upload", data=form,
                  files={"file": ("t.log", io.BytesIO(b"Oct 1 00:00:00 h sshd[1]: x\n"), "text/plain")}).status_code


check("upload: an account with no role refused before the body is read",
      upload(norole, company_id=co["company_id"]) == 403)
check("upload: an admin may not upload customer evidence (403)",
      upload(admin, company_id=co["company_id"]) == 403)
check("upload: an analyst into an existing customer", upload(analyst, company_id=co["company_id"]) == 200)
check("upload: an analyst may create a new task under an existing customer, but not a new customer",
      upload(analyst, company_id=co["company_id"], project_name="New project") == 200
      and upload(analyst, company_name="Brand new") == 403)
check("upload: a manager may", upload(manager, company_name="Brand new") == 200)
check("an existing customer named on upload is not a new one",
      upload(analyst, company_name="existing customer") == 200)

print("every case route asks (403 for a role without the action, anything else for one with it)")
# Never processed: the routes that pass authz stop at 409 / 400 / 404, so no
# pipeline or model call runs.
cid = storage.create_case("t.log", "log", 1, company_id=co["company_id"])["case_id"]
ROUTES = [  # (method, path, body, action)
    ("post", f"/api/cases/{cid}/verify", None, authz.VERIFY),
    ("put", f"/api/cases/{cid}/question", {}, authz.QUESTION),
    ("put", f"/api/cases/{cid}/provenance", {}, authz.PROVENANCE),
    ("post", f"/api/cases/{cid}/reprocess", {}, authz.REPROCESS),
    ("post", "/api/cases/merge", {}, authz.MERGE),
    ("post", f"/api/cases/{cid}/lifecycle", {"finding_key": "none"}, authz.LIFECYCLE),
    ("post", f"/api/cases/{cid}/review", {"finding_key": "none"}, authz.REVIEW),
]
sessions = {S: superadmin, A: admin, M: manager, N: analyst, "viewer": norole}
wrong = []
for method, path, body, action in ROUTES:
    for role, c in sessions.items():
        code = getattr(c, method)(path, **({"json": body} if body is not None else {})).status_code
        if (code == 403) == authz.can({"role": role}, action):
            wrong.append((path.rsplit("/", 1)[-1], role, code))
check(f"each route answers 403 exactly where the matrix says no {wrong}", not wrong)

print("accounts (the Users page)")
check("only an admin or superadmin lists accounts",
      [c.get("/api/users").status_code for c in (analyst, manager, admin, superadmin)] == [403, 403, 200, 200])
check("privilege escalation guard: admin cannot create, promote to, modify, reset, or remove superadmin (403)",
      admin.post("/api/users", json={"email": "sa2@x.test", "name": "SA2", "role": "superadmin", "password": PW}).status_code == 403
      and admin.patch("/api/users/analyst@x.test", json={"role": "superadmin"}).status_code == 403
      and admin.patch("/api/users/superadmin@x.test", json={"disabled": True}).status_code == 403
      and admin.post("/api/users/superadmin@x.test/password", json={"password": PW + "!"}).status_code == 403
      and admin.delete("/api/users/superadmin@x.test").status_code == 403)
check("superadmin creates and removes another superadmin, while the last enabled superadmin stays protected",
      superadmin.post("/api/users", json={"email": "sa2@x.test", "name": "SA2", "role": "superadmin", "password": PW}).status_code == 200
      and superadmin.delete("/api/users/sa2@x.test").status_code == 200
      and superadmin.delete("/api/users/superadmin@x.test").status_code == 400
      and superadmin.patch("/api/users/superadmin@x.test", json={"role": "admin"}).status_code == 400)
r = admin.post("/api/users", json={"email": "new@x.test", "name": "New", "role": "analyst", "password": PW})
check("an admin creates an account", r.status_code == 200 and r.json()["role"] == "analyst")
check("a short password or an unknown role is refused",
      admin.post("/api/users", json={"email": "s@x.test", "role": "analyst", "password": "short"}).status_code == 400
      and admin.post("/api/users", json={"email": "s@x.test", "role": "root", "password": PW}).status_code == 400)
newbie = client("new@x.test")
check("the new analyst works", newbie.get("/api/cases").status_code == 200)
check("a change of the wrong type is refused, not coerced",
      admin.patch("/api/users/new@x.test", json={"disabled": "false"}).status_code == 400
      and admin.patch("/api/users/new@x.test", json={"name": 5}).status_code == 400
      and newbie.get("/api/cases").status_code == 200)
check("an admin changes a role", admin.patch("/api/users/new@x.test", json={"role": "manager"}).json()["role"]
      == "manager")
check("disabling an account ends its session and its sign-in",
      admin.patch("/api/users/new@x.test", json={"disabled": True}).status_code == 200
      and newbie.get("/api/cases").status_code == 401
      and TestClient(app).post("/api/auth/login", json={"email": "new@x.test", "password": PW}).status_code == 401)
check("an admin may not demote or disable themself",
      admin.patch("/api/users/admin@x.test", json={"role": "analyst"}).status_code == 400
      and admin.patch("/api/users/admin@x.test", json={"disabled": True}).status_code == 400)
admin2 = TestClient(app)
auth.create_account("check", "admin2@x.test", "Second", A, PW)
admin2.post("/api/auth/login", json={"email": "admin2@x.test", "password": PW})
check("another admin may; the last enabled admin stays one",
      admin2.patch("/api/users/admin@x.test", json={"disabled": True}).status_code == 200
      and admin.get("/api/users").status_code == 401
      and admin2.patch("/api/users/admin2@x.test", json={"role": "manager"}).status_code == 400)
admin2.patch("/api/users/admin@x.test", json={"disabled": False})
admin = client("admin@x.test")
mgr_session = client("manager@x.test")
check("a password reset ends the account's sessions",
      admin.post("/api/users/manager@x.test/password", json={"password": PW + "!"}).status_code == 200
      and mgr_session.get("/api/cases").status_code == 401)
check("an admin removes an account, not themself",
      admin.delete("/api/users/new@x.test").status_code == 200
      and admin.delete("/api/users/admin@x.test").status_code == 400)
audit = admin.get("/api/users/audit").json()
events = [e["event"] for e in audit["entries"]]
check(f"every change is in the hash-chained account log, newest first ({len(events)} lines)",
      audit["chain"].get("intact") and events[0] == "account_removed" and "password_reset" in events
      and not any("password" in str(e.get("changes", "")) or "hash" in e.get("changes", {})
                  for e in audit["entries"]))
check("the log holds no password", PW not in auth.accounts_audit_path().read_text(encoding="utf-8"))
check("the chain verifies on disk", hashchain.verify(auth.accounts_audit_path()).get("intact"))

print("a finding key is used exactly as it is (a user name ending in a space)")
from app.services.store import db  # noqa: E402

spaced = storage.create_case("cp.csv", "csv", 1, company_id=co["company_id"])["case_id"]
con = db.init(spaced)
con.execute("INSERT INTO raw_events (row_id, srcip, username) VALUES (0, '192.168.10.62', 'Ekkachai Suwan (ekkachai.s) ')")
con.execute("INSERT INTO findings (row_id, rid, lvl, descr, mitre) VALUES (0, 'R3001', 1, 'Large outbound transfer', ['T1041'])")
con.close()
storage.update_case(spaced, status="ready")
auth.create_account("check", "manager3@x.test", "Deleter", M, PW)
manager = client("manager3@x.test")  # the accounts section above ended the first one's sessions
key = "R3001|192.168.10.62|Ekkachai Suwan (ekkachai.s) "
check("a reviewer accepts a finding whose key ends in a space",
      manager.post(f"/api/cases/{spaced}/review", json={"finding_key": key, "action": "accept"}).status_code == 200)
check("the same key stripped is another key, and not found",
      manager.post(f"/api/cases/{spaced}/review",
                   json={"finding_key": key.strip(), "action": "accept"}).status_code == 404)
check("an empty or blank key is refused (400)",
      manager.post(f"/api/cases/{spaced}/review", json={"finding_key": "  ", "action": "accept"}).status_code == 400)
check("an admin may not review customer findings (403)",
      admin.post(f"/api/cases/{spaced}/review", json={"finding_key": key, "action": "accept"}).status_code == 403)

print("deleting a case (docs/specs/case_delete.md)")
from app.services.case import case_delete  # noqa: E402

keep = storage.create_case("keep.log", "log", 1, company_id=co["company_id"])["case_id"]
storage.update_case(keep, status="ready")
gone = storage.create_case("gone.log", "log", 1, company_id=co["company_id"])["case_id"]
storage.update_case(gone, status="ready")
storage.raw_path(gone, "log").write_text("evidence\n", encoding="utf-8")
busy = storage.create_case("busy.log", "log", 1, company_id=co["company_id"])["case_id"]
storage.update_case(busy, status="processing")
check("an analyst may not delete a case", analyst.delete(f"/api/cases/{gone}").status_code == 403)
check("a case being processed is not deleted (409)", manager.delete(f"/api/cases/{busy}").status_code == 409)
r = manager.delete(f"/api/cases/{gone}")
check("a manager deletes a case", r.status_code == 200 and r.json()["deleted"] == gone)
store = storage.customer_dir(co["company_id"])
check("every file of it is gone, and only its", not storage.case_files(store, gone)
      and storage.load_manifest(keep) is not None and storage.load_manifest(busy) is not None)
check("it answers 404 afterwards, and leaves the case list",
      manager.get(f"/api/cases/{gone}").status_code == 404
      and gone not in {c["case_id"] for c in manager.get("/api/cases").json()})
storage.update_case(busy, status="ready")
check("an admin may not delete a case (403)", admin.delete(f"/api/cases/{busy}").status_code == 403)
check("a manager deletes a second case", manager.delete(f"/api/cases/{busy}").status_code == 200)
rec = case_delete.records(co["company_id"])
check("each deletion is recorded outside the case: who, what, its files",
      [(e["case_id"], e["actor"]) for e in rec] == [(gone, "manager3@x.test"), (busy, "manager3@x.test")]
      and f"raw/{gone}.log" in rec[0]["files_removed"] and rec[0]["original_filename"] == "gone.log")
check("the deletion log is hash-chained and intact",
      hashchain.verify(case_delete.log_path(co["company_id"])).get("intact"))
check("a deleted case cannot be deleted twice (404)", manager.delete(f"/api/cases/{gone}").status_code == 404)

print("deleting a customer (docs/specs/customer_delete.md)")
from app.services.case import customer_delete  # noqa: E402
from app.services.findings import finding_ids  # noqa: E402

doomed = storage.create_company("Doomed Co")
did = doomed["company_id"]
proj = storage.create_project(did, "Q3 investigation", "check")
c1 = storage.create_case("one.log", "log", 1, company_id=did, project=proj)["case_id"]
storage.update_case(c1, status="ready", evidence={"sha256": "ab" * 32})
storage.raw_path(c1, "log").write_text("evidence one\n", encoding="utf-8")
con = db.init(c1)
con.execute("INSERT INTO raw_events (row_id, srcip, username) VALUES (0, '10.0.0.9', 'eve')")
con.execute("INSERT INTO findings (row_id, rid, lvl, descr, mitre) VALUES (0, 'R3001', 5, 'Large outbound transfer', ['T1041'])")
con.close()
fd_key = "R3001|10.0.0.9|eve"
finding_ids.ensure(c1)
manager.post(f"/api/cases/{c1}/review", json={"finding_key": fd_key, "action": "accept"})
c2 = storage.create_case("two.log", "log", 1, company_id=did)["case_id"]
storage.update_case(c2, status="processing")
old = storage.create_case("old.log", "log", 1, company_id=did)["case_id"]
storage.update_case(old, status="ready")
check("a case of it deleted earlier", manager.delete(f"/api/cases/{old}").status_code == 200)

check("an analyst and an admin may not see what deleting a customer removes, nor delete one",
      analyst.get(f"/api/companies/{did}/deletion").status_code == 403
      and analyst.delete(f"/api/companies/{did}").status_code == 403
      and admin.get(f"/api/companies/{did}/deletion").status_code == 403
      and admin.delete(f"/api/companies/{did}").status_code == 403)
pre = manager.get(f"/api/companies/{did}/deletion").json()
check(f"the preview counts what goes and names the case that blocks it {pre}",
      pre["cases"] == 2 and pre["projects"] == 1 and pre["suggestions"] == 1 and pre["decisions"] == 1
      and [b["case_id"] for b in pre["busy"]] == [c2])
check("a customer with a case being processed is not deleted (409), and nothing of it goes",
      manager.delete(f"/api/companies/{did}").status_code == 409
      and storage.load_company(did) is not None and storage.load_manifest(c1) is not None)
storage.update_case(c2, status="ready")
r = manager.delete(f"/api/companies/{did}")
check("a manager deletes the customer", r.status_code == 200 and r.json()["deleted"] == did)
check("its store is gone, nothing left beside the customers",
      not storage.customer_dir(did).exists()
      and not [p.name for p in storage.customers_dir().iterdir() if p.name.startswith(".deleting")])
check("it leaves every list: customers, summary, cases, overview",
      did not in {x["company_id"] for x in manager.get("/api/companies").json()}
      and did not in {x["company_id"] for x in manager.get("/api/companies/summary").json()["customers"]}
      and not {c1, c2} & {x["case_id"] for x in manager.get("/api/cases").json()}
      and did not in {x["company_id"] for x in manager.get("/api/overview").json()["by_customer"]})
check("its cases answer 404, and the customer does",
      manager.get(f"/api/cases/{c1}").status_code == 404
      and manager.get(f"/api/companies/{did}/projects").status_code == 404
      and manager.delete(f"/api/companies/{did}").status_code == 404)
check("an upload naming it is refused, and creates nothing",
      upload(manager, company_id=did) in (400, 404) and not storage.customer_dir(did).exists())
check("the other customer is untouched", storage.load_company(co["company_id"]) is not None
      and storage.load_manifest(keep) is not None)
rec = customer_delete.records()
last = rec[-1] if rec else {}
check("the deletion is recorded outside every store: who, the customer, each case's evidence digest",
      last.get("actor") == "manager3@x.test" and last.get("company_name") == "Doomed Co"
      and {c["case_id"] for c in last.get("cases", [])} == {c1, c2}
      and next(c for c in last["cases"] if c["case_id"] == c1)["evidence_sha256"] == "ab" * 32
      and [p["name"] for p in last.get("projects", [])] == ["Q3 investigation"])
check("with the case deleted from it before, carried over",
      [e["case_id"] for e in last.get("case_deletions_before", [])] == [old])
check("the customer deletion log is hash-chained and intact",
      hashchain.verify(customer_delete.log_path()).get("intact"))
check("a customer with that name later is a new customer",
      manager.post("/api/companies", json={"name": "Doomed Co"}).json()["company_id"] != did)

from app.services.store import jobs as _jobs  # noqa: E402
_jobs.wait_idle(15)
print("\nAUTHZ OK" if not failures else f"\n{failures} FAILED")
sys.exit(1 if failures else 0)
