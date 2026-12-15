"""Post-close Incident Task data retention policy & automatic disposal tests.

    python tests/check_retention.py [scratch dir]

Checks:
- Global policy defaults to enabled=True, 30 days after Close Task, stored in AUTH_DIR
  with hash-chained audit trail.
- Per-task override (1..3650 days) & Legal Hold (with optional reason), logged in project's
  hash-chained log.
- Reopening a Closed task cancels the deletion countdown automatically.
- Auto-purge sweep deletes expired Closed tasks AND all their data (cases, DuckDB, raw files,
  draft/final reports, copilot logs, project file/log) while leaving an intact hash-chained
  disposal record in `customers/<co>/deleted/log.jsonl` with reason='retention_policy'.
- Open tasks, non-expired Closed tasks, and Legal Hold tasks are never deleted.
- RBAC enforcement via HTTP API:
  - admin: GET/PUT /api/settings/retention (200, customer/project IDs redacted from sweep audit);
    403 on POST /api/settings/retention/sweep and PUT .../projects/{pj}/retention.
  - manager: 403 on /api/settings/retention; 200 on PUT .../projects/{pj}/retention.
  - analyst: 403 on both.
  - superadmin: 200 on all three.
"""
from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

os.environ.setdefault("TRIAGE_ENABLED", "0")
os.environ.setdefault("RETENTION_ENABLED", "0")

REPO = Path(__file__).resolve().parent.parent
FAILED: list[str] = []


def check(ok: bool, what: str) -> None:
    print(f"  {'ok  ' if ok else 'FAIL'} {what}")
    if not ok:
        FAILED.append(what)


def main() -> int:
    scratch = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(tempfile.mkdtemp(prefix="ret_"))
    scratch.mkdir(parents=True, exist_ok=True)
    os.environ["DATA_DIR"] = str(scratch / "data")
    os.environ["AUTH_DIR"] = str(scratch / "auth")
    sys.path.insert(0, str(REPO))

    from fastapi.testclient import TestClient
    from app.main import app
    from app.services.access import auth, authz
    from app.services.case import case_delete, projects, retention
    from app.services.store import db, hashchain, storage

    storage.ensure_root()

    # 1. Global default policy
    print("1. global policy default, update & validation")
    pol0 = retention.load_policy()
    check(pol0["enabled"] is True and pol0["default_days"] == 30,
          f"default policy is enabled=True, 30 days ({pol0})")

    try:
        retention.save_policy("admin@x.test", default_days=0)
        bad_zero = False
    except ValueError:
        bad_zero = True
    check(bad_zero, "rejects 0 days")

    try:
        retention.save_policy("admin@x.test", default_days=5000)
        bad_hi = False
    except ValueError:
        bad_hi = True
    check(bad_hi, "rejects > 3650 days")

    pol1 = retention.save_policy("admin@x.test", enabled=True, default_days=45)
    check(pol1["default_days"] == 45 and pol1["updated_by"] == "admin@x.test", "policy updated to 45 days")
    pol2 = retention.save_policy("admin@x.test", enabled=True, default_days=30)
    check(pol2["default_days"] == 30, "policy restored to 30 days")
    aud = retention.audit()
    check(aud["chain"]["intact"] and len(aud["entries"]) == 2,
          f"global retention audit hash chain intact ({len(aud['entries'])} entries)")

    # 2. Create tasks with cases, reports, and copilot logs
    print("2. schedule calculation, reopen cancel, legal hold, and full sweep disposal")
    co = storage.create_company("Retention Test Co")["company_id"]

    def make_task(name: str, *, close: bool = False, closed_days_ago: int = 0) -> tuple[dict, str]:
        pj = storage.create_project(co, name, "mgr@x.test")
        case = storage.create_case(f"{name}.csv", "csv", 10, company_id=co,
                                   company_name="Retention Test Co", project=pj)
        cid = case["case_id"]
        con = db.init(cid)
        con.execute(
            "INSERT INTO raw_events (row_id, ts, srcip, dstip, username) "
            "VALUES (0, TIMESTAMP '2026-10-01 01:00:00', '10.0.0.1', '10.0.0.2', 'alice')"
        )
        con.close()
        raw_p = storage.customer_dir(co) / "raw" / f"{cid}.csv"
        raw_p.parent.mkdir(parents=True, exist_ok=True)
        raw_p.write_text("ts,srcip\n2026-10-01,10.0.0.1\n", encoding="utf-8")
        storage.update_case(cid, status="ready")

        # Create draft/final report artifacts & copilot audit log to verify full cleanup
        rep_dir = storage.customer_dir(co) / "reports" / pj["project_id"]
        rep_dir.mkdir(parents=True, exist_ok=True)
        (rep_dir / "draft-v1.0-en.docx").write_bytes(b"fake docx content")
        (rep_dir / "final-v1.0-en.pdf").write_bytes(b"fake pdf content")
        cop_log = storage.customer_dir(co) / "analysis" / f"{pj['project_id']}.copilot.log.jsonl"
        cop_log.parent.mkdir(parents=True, exist_ok=True)
        cop_log.write_text('{"seq":1}\n', encoding="utf-8")

        if close:
            projects.close(co, pj["project_id"], "mgr@x.test")
            if closed_days_ago:
                p_loaded = storage.load_project(co, pj["project_id"])
                old_ts = (datetime.now(timezone.utc) - timedelta(days=closed_days_ago)).isoformat()
                p_loaded["closed_at"] = old_ts
                storage.save_project(p_loaded)
        return storage.load_project(co, pj["project_id"]), cid

    pj_open, cid_open = make_task("Open Task", close=False)
    pj_recent, cid_recent = make_task("Recent Closed 10d", close=True, closed_days_ago=10)
    pj_expired, cid_expired = make_task("Expired Closed 35d", close=True, closed_days_ago=35)
    pj_hold, cid_hold = make_task("Expired Legal Hold 60d", close=True, closed_days_ago=60)
    pj_override, cid_override = make_task("Custom Override 7d (closed 10d ago)", close=True, closed_days_ago=10)
    pj_reopen, cid_reopen = make_task("Reopened Task", close=True, closed_days_ago=40)

    retention.set_task_retention(co, pj_hold["project_id"], "mgr@x.test",
                                 legal_hold=True, legal_hold_reason="Litigation hold #42")
    retention.set_task_retention(co, pj_override["project_id"], "mgr@x.test", retention_days=7)

    # Reopen cancels countdown
    projects.reopen(co, pj_reopen["project_id"], "mgr@x.test")
    s_reopen = retention.schedule_for(storage.load_project(co, pj_reopen["project_id"]))
    check(s_reopen["state"] == "open" and s_reopen["purge_at"] is None and not s_reopen["due"],
          "reopening a closed task cancels the deletion countdown")

    s_open = retention.schedule_for(pj_open)
    s_recent = retention.schedule_for(pj_recent)
    s_expired = retention.schedule_for(pj_expired)
    s_hold = retention.schedule_for(storage.load_project(co, pj_hold["project_id"]))
    s_override = retention.schedule_for(storage.load_project(co, pj_override["project_id"]))

    check(s_open["state"] == "open" and not s_open["due"], "open task is not scheduled")
    check(s_recent["state"] == "scheduled" and not s_recent["due"] and 19 <= s_recent["days_remaining"] <= 21,
          f"closed 10d ago has ~20d remaining ({s_recent['days_remaining']})")
    check(s_expired["state"] == "due" and s_expired["due"], "closed 35d ago is due for purge")
    check(s_hold["state"] == "legal_hold" and not s_hold["due"] and s_hold["legal_hold_reason"] == "Litigation hold #42",
          "legal hold prevents purge even after 60 days")
    check(s_override["state"] == "due" and s_override["due"] and s_override["effective_days"] == 7,
          "7-day per-task override makes 10d-old closed task due")

    # Changing global default_days never overwrites a task's own agreed retention_days,
    # while global enabled=False acts as a master kill-switch pausing all auto-deletion.
    s_override_60 = retention.schedule_for(
        storage.load_project(co, pj_override["project_id"]),
        {"enabled": True, "default_days": 60},
    )
    check(s_override_60["effective_days"] == 7 and s_override_60["due"],
          "changing global default_days does not overwrite per-task agreed days")
    s_override_off = retention.schedule_for(
        storage.load_project(co, pj_override["project_id"]),
        {"enabled": False, "default_days": 30},
    )
    check(s_override_off["state"] == "disabled" and not s_override_off["due"],
          "global enabled=False pauses auto-deletion even for tasks with custom days")

    # Summary exposes retention schedule on every task
    sums = {r["project_id"]: r for r in projects.summary(co)}
    check("retention" in sums[pj_recent["project_id"]]
          and sums[pj_hold["project_id"]]["retention"]["state"] == "legal_hold",
          "projects.summary() includes retention schedule")

    # Dry-run sweep deletes nothing
    dry = retention.sweep_once(dry_run=True)
    due_ids = {d["project_id"] for d in dry["due"]}
    check(due_ids == {pj_expired["project_id"], pj_override["project_id"]} and dry["purged"] == [],
          f"dry-run identifies exact due tasks without deleting ({due_ids})")

    # Real sweep deletes expired + custom-override tasks and ALL their artifacts
    res = retention.sweep_once()
    purged_ids = {p["project_id"] for p in res["purged"]}
    check(purged_ids == {pj_expired["project_id"], pj_override["project_id"]},
          f"sweep purged exact expired tasks ({purged_ids})")
    check(storage.load_project(co, pj_expired["project_id"]) is None
          and storage.load_manifest(cid_expired) is None,
          "expired task and its case manifest were deleted")
    check(not (storage.customer_dir(co) / "reports" / pj_expired["project_id"]).exists(),
          "expired task's draft/final reports directory was deleted")
    check(not (storage.customer_dir(co) / "analysis" / f"{pj_expired['project_id']}.copilot.log.jsonl").exists(),
          "expired task's copilot audit log was deleted")
    check(storage.load_project(co, pj_open["project_id"]) is not None
          and storage.load_project(co, pj_recent["project_id"]) is not None
          and storage.load_project(co, pj_hold["project_id"]) is not None
          and storage.load_project(co, pj_reopen["project_id"]) is not None,
          "open, recent, legal-hold, and reopened tasks were all preserved")

    # Hash-chained disposal record intact in deleted/log.jsonl
    del_log = case_delete.log_path(co)
    check(hashchain.verify(del_log)["intact"], "customer deleted/log.jsonl hash chain intact")
    del_entries = case_delete.records(co)
    pj_del = [e for e in del_entries if e.get("action") == "project_deleted" and e.get("project_id") == pj_expired["project_id"]]
    check(len(pj_del) == 1 and pj_del[0].get("reason") == "retention_policy"
          and pj_del[0].get("actor") == "system:retention-policy"
          and sorted(pj_del[0].get("reports_removed") or []) == ["draft-v1.0-en.docx", "final-v1.0-en.pdf"]
          and (pj_del[0].get("retention") or {}).get("retention_days") == 30,
          "disposal audit record captures reason, retention metadata, and removed reports")

    # 3. HTTP API & RBAC enforcement
    print("3. HTTP API & RBAC enforcement")
    pw = "correct horse battery"
    auth.create_account("cli", "super@x.test", "Super", authz.SUPERADMIN, pw)
    auth.create_account("cli", "admin@x.test", "Admin", authz.ADMIN, pw)
    auth.create_account("cli", "mgr@x.test", "Manager", authz.MANAGER, pw)
    auth.create_account("cli", "ana@x.test", "Analyst", authz.ANALYST, pw)

    def login_as(client: TestClient, email: str) -> None:
        r = client.post("/api/auth/login", json={"email": email, "password": pw})
        assert r.status_code == 200, f"login failed for {email}: {r.status_code}"

    with TestClient(app) as client:
        # Admin: can GET/PUT global policy, sees redacted sweep audit (no customer/project IDs), 403 on sweep & task retention
        login_as(client, "admin@x.test")
        r_get = client.get("/api/settings/retention")
        check(r_get.status_code == 200 and r_get.json()["policy"]["default_days"] == 30,
              "admin GET /api/settings/retention -> 200")
        sweep_entries = [e for e in r_get.json()["audit"]["entries"] if e.get("action") == "retention_sweep_purged"]
        check(len(sweep_entries) == 1 and "purged" not in sweep_entries[0],
              "admin retention audit redacts customer/project IDs (separation of duties)")
        r_put = client.put("/api/settings/retention", json={"enabled": True, "default_days": 60})
        check(r_put.status_code == 200 and r_put.json()["policy"]["default_days"] == 60,
              "admin PUT /api/settings/retention -> 200")
        check(client.post("/api/settings/retention/sweep", json={"dry_run": True}).status_code == 403,
              "admin POST /api/settings/retention/sweep -> 403")
        check(client.put(f"/api/companies/{co}/projects/{pj_recent['project_id']}/retention",
                         json={"legal_hold": True}).status_code == 403,
              "admin PUT .../projects/{pj}/retention -> 403")

        # Manager: 403 on global policy, 200 on per-task retention/legal hold
        login_as(client, "mgr@x.test")
        check(client.get("/api/settings/retention").status_code == 403,
              "manager GET /api/settings/retention -> 403")
        check(client.put("/api/settings/retention", json={"default_days": 90}).status_code == 403,
              "manager PUT /api/settings/retention -> 403")
        r_tr = client.put(f"/api/companies/{co}/projects/{pj_recent['project_id']}/retention",
                          json={"retention_days": 90, "legal_hold": True, "legal_hold_reason": "Audit"})
        check(r_tr.status_code == 200 and r_tr.json()["retention"]["override_days"] == 90
              and r_tr.json()["retention"]["legal_hold"] is True,
              "manager PUT .../projects/{pj}/retention -> 200")

        # Analyst: 403 on both
        login_as(client, "ana@x.test")
        check(client.get("/api/settings/retention").status_code == 403,
              "analyst GET /api/settings/retention -> 403")
        check(client.put(f"/api/companies/{co}/projects/{pj_recent['project_id']}/retention",
                         json={"retention_days": 15}).status_code == 403,
              "analyst PUT .../projects/{pj}/retention -> 403")

        # Superadmin: 200 on all three and sees full sweep audit
        login_as(client, "super@x.test")
        r_sg = client.get("/api/settings/retention")
        sa_sweeps = [e for e in r_sg.json()["audit"]["entries"] if e.get("action") == "retention_sweep_purged"]
        check(r_sg.status_code == 200 and len(sa_sweeps) == 1 and "purged" in sa_sweeps[0],
              "superadmin GET /api/settings/retention -> 200 with full audit")
        r_sw = client.post("/api/settings/retention/sweep", json={"dry_run": True})
        check(r_sw.status_code == 200 and "checked" in r_sw.json(),
              "superadmin POST /api/settings/retention/sweep -> 200")
        r_st = client.put(f"/api/companies/{co}/projects/{pj_recent['project_id']}/retention",
                          json={"retention_days": None, "legal_hold": False})
        check(r_st.status_code == 200 and r_st.json()["retention"]["override_days"] is None
              and r_st.json()["retention"]["legal_hold"] is False,
              "superadmin resets per-task override & lifts legal hold -> 200")

        # 4. Per-task retention agreed at New Task upload AND at Close Task time
        print("4. per-task retention on New Task creation & Close Task confirmation")
        login_as(client, "mgr@x.test")
        r_chk = client.get("/api/upload/check")
        check(r_chk.status_code == 200 and r_chk.json().get("default_retention_days") == 60,
              "GET /api/upload/check exposes active global default_retention_days")
        r_up_bad = client.post(
            "/api/upload",
            data={"company_id": co, "project_name": "Bad Ret Task", "retention_days": "0"},
            files={"file": ("bad.csv", b"ts,srcip\n2026-10-01,10.0.0.1\n", "text/csv")},
        )
        check(r_up_bad.status_code == 400, "POST /api/upload rejects invalid retention_days=0 -> 400")
        r_up_ok = client.post(
            "/api/upload",
            data={"company_id": co, "project_name": "SLA 90d Task", "retention_days": "90"},
            files={"file": ("auth.log", b"Oct  1 01:00:00 web01 sshd[123]: Accepted publickey for alice from 10.0.0.1 port 22 ssh2\n", "text/plain")},
        )
        check(r_up_ok.status_code == 200, "POST /api/upload accepts per-task retention_days=90")
        sla_pid = r_up_ok.json()["project_id"]
        from app.services.store import jobs as _jobs
        _jobs.wait_idle(15)
        sla_proj = storage.load_project(co, sla_pid)
        check(sla_proj.get("retention_days") == 90, "new task persisted retention_days=90 on creation")

        # Close Task with custom retention_days=14 agreed at close time (overrides 90)
        r_close_bad = client.post(f"/api/companies/{co}/projects/{sla_pid}/close", json={"retention_days": 0})
        check(r_close_bad.status_code == 400 and storage.project_status(storage.load_project(co, sla_pid)) == "open",
              "POST .../close rejects invalid retention_days=0 without closing task")
        r_close_ok = client.post(f"/api/companies/{co}/projects/{sla_pid}/close", json={"retention_days": 14})
        body_close = r_close_ok.json()
        check(r_close_ok.status_code == 200 and body_close["status"] == "closed"
              and body_close["retention"]["effective_days"] == 14
              and body_close["retention"]["state"] == "scheduled",
              "POST .../close applies per-task retention_days=14 atomically on close")

        # Reopen then close with Legal Hold
        check(client.post(f"/api/companies/{co}/projects/{sla_pid}/reopen").status_code == 200,
              "reopen task succeeds")
        r_close_hold = client.post(
            f"/api/companies/{co}/projects/{sla_pid}/close",
            json={"legal_hold": True, "legal_hold_reason": "Customer legal agreement"},
        )
        body_hold = r_close_hold.json()
        check(r_close_hold.status_code == 200 and body_hold["retention"]["state"] == "legal_hold"
              and body_hold["retention"]["legal_hold_reason"] == "Customer legal agreement",
              "POST .../close applies legal_hold atomically on close")

    if len(sys.argv) <= 1:
        shutil.rmtree(scratch, ignore_errors=True)

    print("FAILED: " + "; ".join(FAILED) if FAILED else "RETENTION OK")
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
