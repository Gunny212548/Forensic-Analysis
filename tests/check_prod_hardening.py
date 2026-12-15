r"""Production hardening regression suite (Phase 2 backend audit fixes):
  1. Multi-case `POST /api/cases/{id}/mapping/correct` & `storage.raw_file()` target the exact case's raw file.
  2. Default 5 MB body-size cap (`413`) on non-upload routes including unauthenticated `POST /api/auth/login`
     (both Content-Length and chunked transfer), while preserving upload/report limits.
  3. CSRF `Origin` / `Referer` validation rejects cross-site cookie-authenticated mutations (`403`)
     and accepts same-origin and non-browser calls.
  4. Logout cookie deletion attributes (`Path=/`, `HttpOnly`, `SameSite=lax`) & `X-Request-ID` header.
  5. SSRF CGNAT/metadata block (`100.64.0.0/10`, `100.100.100.200`) + upstream HTTP response size cap.
  6. Zip member count cap (`archive.MAX_ZIP_MEMBERS`) rejects zip-directory floods (`400` / `BadZipFile`).
  7. `winevent.py` refuses XXE / `<!DOCTYPE>` / `<!ENTITY>` XML payloads safely.
  8. `case_delete` / `customer_delete` refuse deletion while `ai_review` is active and keep intact hash chains.
  9. `/api/ready` readiness checks (`200` ready, `503` when legacy store needs migration) + `storage.sweep_tmp()`.
 10. `Cache-Control` headers on `GET /` (`no-store`) vs `/static/assets/*` (`immutable`).
 11. Untested HTTP routes: `GET /api/upload/check`, `GET /api/rules`, `GET /api/rules/intel-status`,
     `POST /api/cases/{id}/verify` (intact + tampered raw file), and no-role (`viewer`) RBAC on `ai_forensic.py`.

    python tests/check_prod_hardening.py <scratch_dir> [--repo DIR]
"""
from __future__ import annotations

import argparse
import io
import os
import shutil
import sys
import tempfile
import time
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import threading

FAILED: list[str] = []


def check(ok: bool, what: str) -> None:
    print(f"  {'ok  ' if ok else 'FAIL'} {what}")
    if not ok:
        FAILED.append(what)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("scratch", nargs="?")
    ap.add_argument("--repo", default=str(Path(__file__).resolve().parent.parent))
    args = ap.parse_args()
    sys.path.insert(0, args.repo)

    tmp_owned = args.scratch is None
    scratch = Path(args.scratch) if args.scratch else Path(tempfile.mkdtemp(prefix="fa-prod-"))
    scratch.mkdir(parents=True, exist_ok=True)
    data_dir = scratch / "data"
    auth_dir = scratch / "auth"
    os.environ["DATA_DIR"] = str(data_dir)
    os.environ["AUTH_DIR"] = str(auth_dir)
    os.environ["TRIAGE_ENABLED"] = "0"

    try:
        from app import config
        config.DATA_DIR = str(data_dir)
        config.AUTH_DIR = str(auth_dir)
        config.TRIAGE_ENABLED = False

        from fastapi.testclient import TestClient
        from app import mcp_server
        from app.main import app, DEFAULT_BODY_LIMIT, STATIC_DIR
        from app.services.access import auth, authz, ratelimit
        from app.services.ai import enrichment, llm_settings, triage
        from app.services.case import case_delete, customer_delete, tracking
        from app.services.ingest import archive, mapping_actions, pipeline, winevent
        from app.services.report import report_skeleton, veris
        from app.services.store import activity_log, custody, hashchain, jobs, storage

        # Seed accounts: admin, manager, analyst, and a no-role ("viewer") account
        auth.create_account("seed", "admin@prod.test", "Admin", "admin", "prod-admin-pass-123")
        auth.create_account("seed", "manager@prod.test", "Manager", "manager", "prod-manager-pass-123")
        auth.create_account("seed", "analyst@prod.test", "Analyst", "analyst", "prod-analyst-pass-123")
        users = auth.load_users()
        users["viewer@prod.test"] = {
            "email": "viewer@prod.test",
            "name": "No Role Viewer",
            "role": "viewer",
            "password": auth.hash_password("prod-viewer-pass-123"),
        }
        auth.save_users(users)

        def login_as(email: str, password: str) -> TestClient:
            c = TestClient(app, base_url="http://testserver")
            r = c.post("/api/auth/login", json={"email": email, "password": password})
            assert r.status_code == 200, f"login failed for {email}: {r.status_code} {r.text}"
            return c

        admin = login_as("admin@prod.test", "prod-admin-pass-123")
        manager = login_as("manager@prod.test", "prod-manager-pass-123")
        analyst = login_as("analyst@prod.test", "prod-analyst-pass-123")
        viewer = login_as("viewer@prod.test", "prod-viewer-pass-123")

        # --------------------------------------------------------------- 1. P0 Multi-case mapping/correct
        print("1. P0 multi-case storage.raw_file & POST /mapping/correct targeting")
        co = storage.create_company("Acme MultiCase")
        pj = storage.create_project(co["company_id"], "Task A", "admin@prod.test")

        # Case 1 and Case 2: create both before writing raw files so swapping never leaves an orphan .log
        m1 = storage.create_case("first.log", "log", 50, company_id=co["company_id"],
                                 company_name=co["name"], project=pj)
        cid1 = m1["case_id"]
        time.sleep(0.02)
        m2 = storage.create_case("second_custom.csv", "csv", 120, company_id=co["company_id"],
                                 company_name=co["name"], project=pj)
        cid2 = m2["case_id"]
        # Force cid2 > cid1 in case both fell in the same second and random hex inverted order
        if cid2 < cid1:
            cid1, cid2 = cid2, cid1
        r1 = storage.raw_path(cid1, "log")
        r1.write_text("unrelated line one\nunrelated line two\n", encoding="utf-8")
        storage.update_case(cid1, file_kind="log", status="ready")
        r2 = storage.raw_path(cid2, "csv")
        csv2 = (
            "event_time,client_addr,acct,op\n"
            "2026-06-01T10:00:00Z,203.0.113.42,alice,login_fail\n"
            "2026-06-01T10:01:00Z,203.0.113.42,alice,login_fail\n"
        )
        r2.write_text(csv2, encoding="utf-8")
        sha2 = custody.sha256_file(r2)
        storage.update_case(
            cid2,
            file_kind="csv",
            status="ready",
            evidence=custody.evidence(sha2, len(csv2), "admin@prod.test"),
            mapping={"method": "inferred", "basis": "inferred", "kind": "csv", "fields": {"ts": "event_time"}},
        )
        check(storage.raw_file(cid2) == r2, f"storage.raw_file({cid2}) picks exact file {r2.name}")
        check(mapping_actions._raw_file(cid2) == r2, "mapping_actions._raw_file targets second case, not first")
        res_corr = analyst.post(
            f"/api/cases/{cid2}/mapping/correct",
            json={
                "profile": {
                    "name": "Second Case CSV",
                    "kind": "csv",
                    "delimiter": ",",
                    "field_map": {"ts": "event_time", "srcip": "client_addr", "username": "acct", "action": "op"},
                },
                "save_for_customer": True,
            },
        )
        check(res_corr.status_code == 200 and res_corr.json()["dry_run"]["parsed_rows"] == 2,
              f"POST /mapping/correct parsed exact case 2 rows ({res_corr.status_code})")
        check("traceback" not in (res_corr.json().get("manifest") or {}),
              "POST /mapping/correct strips traceback from returned manifest")
        jobs.wait_idle(timeout=15)

        # --------------------------------------------------------------- 2. Default 5 MB body cap
        print("2. Default 5 MB body-size cap on non-upload routes (incl. /api/auth/login)")
        anon = TestClient(app, base_url="http://testserver")
        r_cl = anon.post(
            "/api/auth/login",
            content=b"{}",
            headers={"Content-Type": "application/json", "Content-Length": str(DEFAULT_BODY_LIMIT + 1024)},
        )
        check(r_cl.status_code == 413, f"/api/auth/login Content-Length > 5MB refused with 413 ({r_cl.status_code})")

        def _chunked_big():
            chunk = b"a" * (512 * 1024)
            for _ in range(12):  # 6 MB
                yield chunk

        r_stream = anon.post(
            "/api/auth/login",
            content=_chunked_big(),
            headers={"Content-Type": "application/json"},
        )
        check(r_stream.status_code == 413, f"/api/auth/login chunked > 5MB refused with 413 ({r_stream.status_code})")

        r_authed_big = manager.post(
            "/api/companies",
            content=_chunked_big(),
            headers={"Content-Type": "application/json"},
        )
        check(r_authed_big.status_code == 413,
              f"POST /api/companies chunked > 5MB refused with 413 ({r_authed_big.status_code})")

        # --------------------------------------------------------------- 3. CSRF Origin / Referer
        print("3. CSRF Origin / Referer protection on cookie-authenticated mutations")
        r_evil_origin = manager.post(
            "/api/companies",
            json={"name": "Evil CSRF Co"},
            headers={"Origin": "https://evil.example"},
        )
        check(r_evil_origin.status_code == 403, f"mismatched Origin rejected with 403 ({r_evil_origin.status_code})")

        r_null_origin = manager.post(
            "/api/companies",
            json={"name": "Null CSRF Co"},
            headers={"Origin": "null"},
        )
        check(r_null_origin.status_code == 403, f"Origin: null rejected with 403 ({r_null_origin.status_code})")

        r_evil_ref = manager.post(
            "/api/companies",
            json={"name": "Evil Referer Co"},
            headers={"Referer": "https://evil.example/csrf.html"},
        )
        check(r_evil_ref.status_code == 403, f"mismatched Referer rejected with 403 ({r_evil_ref.status_code})")

        r_same_origin = manager.post(
            "/api/companies",
            json={"name": "Legit Same Origin Co"},
            headers={"Origin": "http://testserver", "X-Requested-With": "fetch"},
        )
        check(r_same_origin.status_code == 200, f"same-origin POST accepted ({r_same_origin.status_code})")

        # --------------------------------------------------------------- 4. Logout cookie & X-Request-ID
        print("4. Logout cookie deletion attributes & X-Request-ID")
        tmp_client = login_as("analyst@prod.test", "prod-analyst-pass-123")
        r_reqid = tmp_client.get("/api/health", headers={"X-Request-ID": "trace-abc-123"})
        check(r_reqid.headers.get("x-request-id") == "trace-abc-123", "echoes valid X-Request-ID")
        r_genid = tmp_client.get("/api/health")
        check(bool(r_genid.headers.get("x-request-id")), "generates X-Request-ID when absent")
        r_out = tmp_client.post("/api/auth/logout")
        sc = r_out.headers.get("set-cookie", "").lower()
        check(r_out.status_code == 200 and "httponly" in sc and "samesite=lax" in sc and "path=/" in sc,
              f"logout delete_cookie sets HttpOnly/SameSite=lax/Path=/ ({sc})")

        # --------------------------------------------------------------- 5. SSRF CGNAT & response cap
        print("5. SSRF 100.64.0.0/10 block & upstream response size cap")
        blocked_ok = True
        for bad_url in ("http://100.100.100.200", "http://100.64.0.1:8080"):
            try:
                llm_settings.candidate({"kind": "ollama", "base_url": bad_url, "model": "m"})
                blocked_ok = False
            except llm_settings.Refused:
                pass
        check(blocked_ok, "100.64.0.0/10 and 100.100.100.200 blocked by llm_settings SSRF guard")

        # Spin up a tiny HTTP server returning a huge response header to test enrichment/llm cap
        class _HugeHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(llm_settings.MAX_RESPONSE_BYTES + 4096))
                self.end_headers()

            def log_message(self, *_args):
                pass

        srv = ThreadingHTTPServer(("127.0.0.1", 0), _HugeHandler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            code, _body, err = enrichment._http_get(f"http://127.0.0.1:{srv.server_address[1]}/big", headers={})
            check(code == 0 and "too large" in err.lower(),
                  f"enrichment._http_get refuses oversized response ({code}, {err})")
        finally:
            srv.shutdown()
            srv.server_close()

        # --------------------------------------------------------------- 6. Zip member count cap
        print("6. Zip member count cap (archive.MAX_ZIP_MEMBERS)")
        big_zip = scratch / "many_entries.zip"
        with zipfile.ZipFile(big_zip, "w", compression=zipfile.ZIP_STORED) as zf:
            for i in range(archive.MAX_ZIP_MEMBERS + 5):
                zf.writestr(f"f{i}.log", "x\n")
        try:
            archive.plan_zip(big_zip)
            zip_rejected = False
        except zipfile.BadZipFile:
            zip_rejected = True
        check(zip_rejected, f"archive.plan_zip rejects >{archive.MAX_ZIP_MEMBERS} entries")

        # --------------------------------------------------------------- 7. winevent XXE refusal
        print("7. winevent.py refuses XXE / DOCTYPE / ENTITY XML")
        xxe_event = (
            '<?xml version="1.0"?>'
            '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
            '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
            '<System><EventID>4625</EventID></System>'
            '<EventData><Data Name="TargetUserName">&xxe;</Data></EventData></Event>'
        )
        check(winevent.parse_event(xxe_event) is None, "winevent.parse_event rejects XXE DOCTYPE/ENTITY")
        check(winevent._nxlog_event_data(xxe_event) is None, "winevent._nxlog_event_data rejects XXE")
        good_event = (
            '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
            '<System><Provider Name="Microsoft-Windows-Security-Auditing"/>'
            '<EventID>4625</EventID><Channel>Security</Channel><Computer>HOST1</Computer></System>'
            '<EventData><Data Name="TargetUserName">bob</Data></EventData></Event>'
        )
        parsed_ev = winevent.parse_event(good_event)
        check(parsed_ev is not None and parsed_ev["event_id"] == 4625 and parsed_ev["data"].get("TargetUserName") == "bob",
              "winevent.parse_event still parses valid Windows event XML via lxml")

        # --------------------------------------------------------------- 8. Delete busy & audit-first
        print("8. case_delete & customer_delete reject active ai_review and maintain intact audit")
        storage.update_case(cid1, ai_review={"status": "running"})
        try:
            case_delete.delete(cid1, "admin@prod.test")
            del_blocked = False
        except case_delete.Busy:
            del_blocked = True
        check(del_blocked, "case_delete refuses deletion while ai_review is running")
        try:
            customer_delete.delete(co["company_id"], "admin@prod.test")
            co_del_blocked = False
        except customer_delete.Busy:
            co_del_blocked = True
        check(co_del_blocked, "customer_delete refuses deletion while a case's ai_review is running")
        storage.update_case(cid1, ai_review={"status": "done"})
        rec = case_delete.delete(cid1, "admin@prod.test")
        check(rec.get("case_id") == cid1 and hashchain.verify(case_delete.log_path(co["company_id"]))["intact"],
              "case_delete succeeds once ai_review done and hash chain is intact")

        # --------------------------------------------------------------- 9. /api/ready & sweep_tmp
        print("9. /api/ready readiness checks & startup temp sweep")
        r_ready = anon.get("/api/ready")
        check(r_ready.status_code == 200 and r_ready.json().get("status") == "ready",
              f"GET /api/ready returns 200 ready ({r_ready.status_code} {r_ready.json()})")

        # Simulate legacy store file -> /api/ready returns 503
        legacy_dir = data_dir / "cases"
        legacy_dir.mkdir(parents=True, exist_ok=True)
        legacy_file = legacy_dir / "case-legacy.json"
        legacy_file.write_text("{}", encoding="utf-8")
        r_not_ready = anon.get("/api/ready")
        check(r_not_ready.status_code == 503 and not r_not_ready.json()["checks"]["migration_ok"],
              f"GET /api/ready returns 503 when legacy records exist ({r_not_ready.status_code})")
        legacy_file.unlink()
        legacy_dir.rmdir()

        # sweep_tmp preserves ioc_indicators.csv and fresh spill files, removing only stale ones
        spill = data_dir / "tmp" / "duckdb_spill"
        spill.mkdir(parents=True, exist_ok=True)
        stale_spill = spill / "stale.tmp"
        stale_spill.write_bytes(b"spill")
        os.utime(stale_spill, (time.time() - 7200, time.time() - 7200))
        fresh_spill = spill / "active.tmp"
        fresh_spill.write_bytes(b"live-spill")
        ioc_csv = data_dir / "tmp" / "ioc_indicators.csv"
        ioc_csv.write_text("1.2.3.4,ip,feed,note\n", encoding="utf-8")
        old_stage = data_dir / "tmp" / "orphan.csv"
        old_stage.write_text("old", encoding="utf-8")
        os.utime(old_stage, (time.time() - 7200, time.time() - 7200))
        swept = storage.sweep_tmp(max_age_seconds=3600)
        check(swept >= 2 and not stale_spill.exists() and fresh_spill.exists()
              and not old_stage.exists() and ioc_csv.exists(),
              f"storage.sweep_tmp cleared stale spill/orphan files and preserved fresh spill + ioc_indicators.csv (swept={swept})")

        # --------------------------------------------------------------- 10. Cache-Control headers
        print("10. Cache-Control headers on GET / vs /static/assets/*")
        if (STATIC_DIR / "index.html").is_file():
            r_idx = anon.get("/")
            cc = r_idx.headers.get("cache-control", "")
            check(r_idx.status_code == 200 and "no-store" in cc and "no-cache" in cc,
                  f"GET / sets no-cache/no-store ({cc})")
            assets_dir = STATIC_DIR / "assets"
            asset = next((p for p in assets_dir.iterdir() if p.is_file()), None) if assets_dir.is_dir() else None
            if asset:
                r_ast = anon.get(f"/static/assets/{asset.name}")
                acc = r_ast.headers.get("cache-control", "")
                check(r_ast.status_code == 200 and "immutable" in acc,
                      f"/static/assets/* sets immutable Cache-Control ({acc})")
            else:
                check(True, "no hashed asset in static/assets to probe (skipped)")
        else:
            r_idx = anon.get("/")
            check(r_idx.status_code == 503, f"GET / returns 503 when static/index.html missing ({r_idx.status_code})")

        # --------------------------------------------------------------- 11. Untested HTTP routes & viewer RBAC
        print("11. HTTP route coverage (upload/check, rules, verify tampered, viewer RBAC)")
        r_uc = analyst.get("/api/upload/check", params={"size": 1024})
        check(r_uc.status_code == 200 and "max_bytes" in r_uc.json(), f"GET /api/upload/check 200 ({r_uc.status_code})")
        r_uc_big = analyst.get("/api/upload/check", params={"size": config.MAX_UPLOAD_BYTES + 1})
        check(r_uc_big.status_code == 413, f"GET /api/upload/check oversized -> 413 ({r_uc_big.status_code})")

        r_rules = analyst.get("/api/rules")
        check(r_rules.status_code == 200 and len(r_rules.json()) > 0, f"GET /api/rules returns rules ({r_rules.status_code})")
        r_intel = analyst.get("/api/rules/intel-status")
        check(r_intel.status_code == 200 and "stale" in r_intel.json(), f"GET /api/rules/intel-status 200 ({r_intel.status_code})")

        # Verify intact vs tampered raw file
        r_v1 = analyst.post(f"/api/cases/{cid2}/verify")
        check(r_v1.status_code == 200 and r_v1.json().get("match") is True,
              f"POST /api/cases/{{id}}/verify intact file -> match=True ({r_v1.status_code})")
        r2.write_text(csv2 + "# tampered\n", encoding="utf-8")
        r_v2 = analyst.post(f"/api/cases/{cid2}/verify")
        check(r_v2.status_code == 200 and r_v2.json().get("match") is False,
              f"POST /api/cases/{{id}}/verify tampered file -> match=False ({r_v2.status_code})")
        c_entries = custody.entries(cid2)
        check(any(e.get("action") == "integrity_failed" for e in c_entries),
              "tampered verify records integrity_failed in custody log")

        # Viewer (no-role) denied on ai_forensic & enrichment routes
        for method, path, payload in (
            ("GET", "/api/enrichment/status", None),
            ("POST", "/api/enrichment/lookup", {"indicator": "8.8.8.8"}),
            ("POST", f"/api/companies/{co['company_id']}/projects/{pj['project_id']}/ai/commands", {}),
            ("GET", f"/api/companies/{co['company_id']}/custom-profiles", None),
        ):
            r_v = viewer.get(path) if method == "GET" else viewer.post(path, json=payload)
            check(r_v.status_code == 403, f"no-role viewer refused 403 on {method} {path} ({r_v.status_code})")

        # --------------------------------------------------------------- 12. Wave 2: Session revocation
        print("12. Wave 2: Server-side session revocation (logout, role change, disable, password change)")
        rev_client = login_as("analyst@prod.test", "prod-analyst-pass-123")
        stolen_cookie = rev_client.cookies.get(auth.COOKIE_NAME)
        check(bool(stolen_cookie), "captured fa_session cookie before logout")
        r_lo = rev_client.post("/api/auth/logout")
        check(r_lo.status_code == 200, f"logout succeeded ({r_lo.status_code})")
        replay = TestClient(app, base_url="http://testserver")
        replay.cookies.set(auth.COOKIE_NAME, stolen_cookie)
        r_rep = replay.get("/api/auth/me")
        check(r_rep.status_code == 401, f"replayed cookie after logout rejected with 401 ({r_rep.status_code})")
        rev_path = auth.revoked_sessions_path()
        check(rev_path.is_file(), "revoked_sessions.json persisted to AUTH_DIR")
        if os.name == "posix":
            mode = rev_path.stat().st_mode & 0o777
            check(mode == 0o600, f"revoked_sessions.json has 0600 permissions ({oct(mode)})")

        # Role change & disable immediately invalidate existing sessions via token_version
        auth.create_account("admin@prod.test", "temp@prod.test", "Temp User", "analyst", "temp-pass-123456")
        temp_c = login_as("temp@prod.test", "temp-pass-123456")
        check(temp_c.get("/api/auth/me").status_code == 200, "temp user session valid before role change")
        r_role = admin.patch("/api/users/temp@prod.test", json={"role": "manager"})
        check(r_role.status_code == 200, f"admin updated temp user role ({r_role.status_code})")
        check(temp_c.get("/api/auth/me").status_code == 401,
              "temp user old session invalidated immediately on role change")

        temp_c2 = login_as("temp@prod.test", "temp-pass-123456")
        check(temp_c2.get("/api/auth/me").status_code == 200, "temp user re-login works with new role")
        r_dis = admin.patch("/api/users/temp@prod.test", json={"disabled": True})
        check(r_dis.status_code == 200, f"admin disabled temp user ({r_dis.status_code})")
        check(temp_c2.get("/api/auth/me").status_code == 401,
              "temp user session invalidated immediately on admin disable")

        # Own password change invalidates other sessions while keeping caller signed in
        admin.patch("/api/users/temp@prod.test", json={"disabled": False})
        pw_c1 = login_as("temp@prod.test", "temp-pass-123456")
        pw_c2 = login_as("temp@prod.test", "temp-pass-123456")
        r_pw = pw_c1.post("/api/auth/password", json={"current": "temp-pass-123456", "new": "temp-new-pass-987"})
        check(r_pw.status_code == 200, f"own password change succeeded ({r_pw.status_code})")
        check(pw_c1.get("/api/auth/me").status_code == 200, "caller session remains valid with refreshed cookie")
        check(pw_c2.get("/api/auth/me").status_code == 401, "other active session invalidated on password change")

        # --------------------------------------------------------------- 13. Wave 2: Reverse-proxy HTTPS/HSTS/Cookie
        print("13. Wave 2: Reverse-proxy HTTPS / HSTS / Secure cookie alignment (TRUSTED_PROXY_IPS)")
        old_public_url = config.PUBLIC_URL
        old_trusted = config.TRUSTED_PROXY_IPS
        config.PUBLIC_URL = ""
        config.TRUSTED_PROXY_IPS = "127.0.0.1,::1"
        try:
            untrusted = TestClient(app, base_url="http://testserver", client=("203.0.113.99", 50000))
            r_spoof_h = untrusted.get("/api/health", headers={"X-Forwarded-Proto": "https"})
            check("strict-transport-security" not in r_spoof_h.headers,
                  "untrusted client spoofing X-Forwarded-Proto: https gets NO HSTS header")
            r_spoof_l = untrusted.post(
                "/api/auth/login",
                json={"email": "analyst@prod.test", "password": "prod-analyst-pass-123"},
                headers={"X-Forwarded-Proto": "https"},
            )
            sc_spoof = r_spoof_l.headers.get("set-cookie", "").lower()
            check(r_spoof_l.status_code == 200 and "; secure" not in sc_spoof,
                  f"untrusted client spoofing X-Forwarded-Proto: https gets NO Secure cookie ({sc_spoof})")

            # Default TestClient host "testclient" is NOT blindly trusted
            tc_spoof = TestClient(app, base_url="http://testserver")
            check("strict-transport-security" not in tc_spoof.get("/api/health", headers={"X-Forwarded-Proto": "https"}).headers,
                  "literal 'testclient' peer is NOT trusted as a proxy")

            for proxy_ip in ("127.0.0.1", "::1", "::ffff:127.0.0.1"):
                trusted = TestClient(app, base_url="http://testserver", client=(proxy_ip, 50000))
                r_tr_h = trusted.get("/api/health", headers={"X-Forwarded-Proto": "https"})
                check("strict-transport-security" in r_tr_h.headers,
                      f"trusted proxy ({proxy_ip}) with X-Forwarded-Proto: https gets HSTS header")
            trusted = TestClient(app, base_url="http://testserver", client=("127.0.0.1", 50000))
            r_tr_l = trusted.post(
                "/api/auth/login",
                json={"email": "analyst@prod.test", "password": "prod-analyst-pass-123"},
                headers={"X-Forwarded-Proto": "https"},
            )
            sc_tr = r_tr_l.headers.get("set-cookie", "").lower()
            check(r_tr_l.status_code == 200 and "; secure" in sc_tr,
                  f"trusted proxy (127.0.0.1) with X-Forwarded-Proto: https gets Secure cookie ({sc_tr})")

            direct_tls = TestClient(app, base_url="https://testserver", client=("203.0.113.99", 50000))
            r_tls_h = direct_tls.get("/api/health")
            r_tls_l = direct_tls.post(
                "/api/auth/login",
                json={"email": "analyst@prod.test", "password": "prod-analyst-pass-123"},
            )
            check("strict-transport-security" in r_tls_h.headers
                  and "; secure" in r_tls_l.headers.get("set-cookie", "").lower(),
                  "direct https:// request gets both HSTS and Secure cookie")

            config.PUBLIC_URL = "https://soc.corp.local"
            r_pub_h = untrusted.get("/api/health")
            r_pub_l = untrusted.post(
                "/api/auth/login",
                json={"email": "analyst@prod.test", "password": "prod-analyst-pass-123"},
            )
            check("strict-transport-security" in r_pub_h.headers
                  and "; secure" in r_pub_l.headers.get("set-cookie", "").lower(),
                  "PUBLIC_URL=https:// enables both HSTS and Secure cookie regardless of client IP")
        finally:
            config.PUBLIC_URL = old_public_url
            config.TRUSTED_PROXY_IPS = old_trusted

        # --------------------------------------------------------------- 14. Wave 2: Rate limiting
        print("14. Wave 2: Rate limiting on expensive & AI routes (429 + Retry-After)")
        old_heavy = config.RATE_LIMIT_HEAVY_PER_MIN
        old_ai = config.RATE_LIMIT_AI_PER_MIN
        config.RATE_LIMIT_HEAVY_PER_MIN = 2
        config.RATE_LIMIT_AI_PER_MIN = 2
        ratelimit.limiter.reset()
        try:
            # Heavy bucket: POST /api/cases/{id}/verify
            rl_h1 = analyst.post(f"/api/cases/{cid2}/verify")
            rl_h2 = analyst.post(f"/api/cases/{cid2}/verify")
            rl_h3 = analyst.post(f"/api/cases/{cid2}/verify")
            ra_h = rl_h3.headers.get("retry-after", "")
            check(rl_h1.status_code == 200 and rl_h2.status_code == 200 and rl_h3.status_code == 429
                  and ra_h.isdigit() and int(ra_h) >= 1,
                  f"heavy route rate-limited on 3rd call with 429 + Retry-After ({rl_h1.status_code}/{rl_h2.status_code}/{rl_h3.status_code}, Retry-After={ra_h})")

            # AI/enrichment bucket: POST /api/enrichment/lookup
            rl_a1 = analyst.post("/api/enrichment/lookup", json={"indicator": "8.8.8.8"})
            rl_a2 = analyst.post("/api/enrichment/lookup", json={"indicator": "8.8.8.8"})
            rl_a3 = analyst.post("/api/enrichment/lookup", json={"indicator": "8.8.8.8"})
            ra_a = rl_a3.headers.get("retry-after", "")
            check(rl_a1.status_code != 429 and rl_a2.status_code != 429 and rl_a3.status_code == 429
                  and ra_a.isdigit() and int(ra_a) >= 1,
                  f"AI/enrichment route rate-limited on 3rd call with 429 + Retry-After ({rl_a1.status_code}/{rl_a2.status_code}/{rl_a3.status_code}, Retry-After={ra_a})")
        finally:
            config.RATE_LIMIT_HEAVY_PER_MIN = old_heavy
            config.RATE_LIMIT_AI_PER_MIN = old_ai
            ratelimit.limiter.reset()

        # --------------------------------------------------------------- 15. Wave 2: ADR-003 company_id seam
        print("15. Wave 2: ADR-003 company_id authorization seam across routers & MCP")
        co_blk = storage.create_company("Restricted Tenant Co")
        pj_blk = storage.create_project(co_blk["company_id"], "Secret Task", "admin@prod.test")
        m_blk = storage.create_case("secret.log", "log", 20, company_id=co_blk["company_id"],
                                    company_name=co_blk["name"], project=pj_blk)
        cid_blk = m_blk["case_id"]
        storage.update_case(cid_blk, status="ready")

        orig_can = authz.can

        def _scoped_can(user, action, company_id=None):
            if user and user.get("email") == "analyst@prod.test" and company_id == co_blk["company_id"]:
                return False
            return orig_can(user, action, company_id)

        authz.can = _scoped_can
        try:
            for label, resp in (
                ("GET /api/cases/{id}", analyst.get(f"/api/cases/{cid_blk}")),
                ("GET /api/cases?company_id=", analyst.get("/api/cases", params={"company_id": co_blk["company_id"]})),
                ("GET /api/companies/{id}/projects", analyst.get(f"/api/companies/{co_blk['company_id']}/projects")),
                ("GET /api/findings?company_id=", analyst.get("/api/findings", params={"company_id": co_blk["company_id"]})),
                ("GET /api/overview?company_id=", analyst.get("/api/overview", params={"company_id": co_blk["company_id"]})),
                ("GET /api/companies/{id}/projects/{pj}/report",
                 analyst.get(f"/api/companies/{co_blk['company_id']}/projects/{pj_blk['project_id']}/report")),
                ("POST /api/upload", analyst.post(
                    "/api/upload",
                    files={"file": ("x.log", b"2026-06-01T00:00:00Z test\n")},
                    data={"company_id": co_blk["company_id"], "project_id": pj_blk["project_id"]},
                )),
            ):
                check(resp.status_code == 403, f"ADR-003 blocks analyst on {label} ({resp.status_code})")

            co_ids = {c["company_id"] for c in analyst.get("/api/companies").json()}
            case_ids = {c["case_id"] for c in analyst.get("/api/cases").json()}
            summary_r = analyst.get("/api/companies/summary")
            summary_j = summary_r.json() if summary_r.status_code == 200 else {}
            sum_ids = {c["company_id"] for c in summary_j.get("customers", [])}
            check(co_blk["company_id"] not in co_ids and co["company_id"] in co_ids,
                  "GET /api/companies filters denied company while keeping allowed company")
            check(summary_r.status_code == 200 and co_blk["company_id"] not in sum_ids
                  and co["company_id"] in sum_ids and summary_j.get("accounts") == len([c for c in summary_j["customers"] if c.get("company_id")]),
                  f"GET /api/companies/summary preserves dict shape and filters denied company ({summary_r.status_code})")
            check(cid_blk not in case_ids and cid2 in case_ids,
                  "GET /api/cases filters denied case while keeping allowed case")

            ov_unscoped = analyst.get("/api/overview").json()
            ov_opt_ids = {c["company_id"] for c in ov_unscoped.get("customer_options", [])}
            ov_by_ids = {c["company_id"] for c in ov_unscoped.get("by_customer", [])}
            check(co_blk["company_id"] not in ov_opt_ids and co_blk["company_id"] not in ov_by_ids
                  and co["company_id"] in ov_opt_ids,
                  "unscoped GET /api/overview filters denied company from customer_options and by_customer")
            f_unscoped = analyst.get("/api/findings").json()
            f_cids = {r.get("company_id") for r in f_unscoped.get("rows", [])}
            check("rows" in f_unscoped and co_blk["company_id"] not in f_cids,
                  "unscoped GET /api/findings filters out denied company")

            srv_mcp = mcp_server.Server("analyst@prod.test")
            r_list = srv_mcp.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                     "params": {"name": "list_cases", "arguments": {}}})
            mcp_cids = {c["case_id"] for c in r_list["result"]["structuredContent"]["cases"]}
            r_get = srv_mcp.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                                    "params": {"name": "get_case", "arguments": {"case_id": cid_blk}}})
            check(cid_blk not in mcp_cids and cid2 in mcp_cids and r_get["result"]["isError"] is True,
                  "MCP server enforces ADR-003 company_id filtering on list_cases and get_case")
        finally:
            authz.can = orig_can

        # --------------------------------------------------------------- 16. Wave 2: Metrics & Activity audit log
        print("16. Wave 2: Admin-only GET /api/metrics & hash-chained activity audit log")
        manager = login_as("temp@prod.test", "temp-new-pass-987")
        check(analyst.get("/api/metrics").status_code == 403, "analyst refused 403 on GET /api/metrics")
        check(manager.get("/api/metrics").status_code == 403, "manager refused 403 on GET /api/metrics")

        r_met = admin.get("/api/metrics")
        mj = r_met.json()
        check(r_met.status_code == 200
              and all(k in mj for k in ("uptime_seconds", "http_requests", "jobs", "storage", "auth", "intel"))
              and mj["auth"]["revoked_sessions"] >= 1,
              f"admin GET /api/metrics returns structured JSON ({r_met.status_code})")

        r_prom = admin.get("/api/metrics?format=prometheus")
        check(r_prom.status_code == 200 and "text/plain" in r_prom.headers.get("content-type", "")
              and "forensic_uptime_seconds" in r_prom.text and "forensic_http_requests_total" in r_prom.text,
              f"GET /api/metrics?format=prometheus returns Prometheus text ({r_prom.status_code})")
        r_prom_hdr = admin.get("/api/metrics", headers={"Accept": "text/plain"})
        check(r_prom_hdr.status_code == 200 and "forensic_uptime_seconds" in r_prom_hdr.text,
              "GET /api/metrics with Accept: text/plain returns Prometheus text")
        r_axios_hdr = admin.get("/api/metrics", headers={"Accept": "application/json, text/plain, */*"})
        check(r_axios_hdr.status_code == 200 and "application/json" in r_axios_hdr.headers.get("content-type", ""),
              "GET /api/metrics prefers JSON when application/json precedes text/plain in Accept")

        # Export audit trail (attack-layer & stix) + company_created audit from step 3
        r_al = analyst.get(f"/api/cases/{cid2}/attack-layer")
        r_st = analyst.get(f"/api/cases/{cid2}/stix")
        check(r_al.status_code == 200 and r_st.status_code == 200,
              f"evidence exports succeeded for audit check ({r_al.status_code}/{r_st.status_code})")
        act_entries = activity_log.entries()
        act_actions = {(e.get("action"), e.get("format")) for e in act_entries}
        check(("company_created", None) in act_actions, "activity_log recorded company_created")
        check(("evidence_exported", "attack_layer") in act_actions
              and ("evidence_exported", "stix") in act_actions,
              "activity_log recorded attack_layer and stix exports")
        act_chain = activity_log.verify()
        check(act_chain["intact"] and act_chain["entries"] >= 3,
              f"activity_log hash chain intact ({act_chain})")

        # --------------------------------------------------------------- 17. Wave 3: Review fix regressions
        print("17. Wave 3: Review fix regressions (jobs.stop, winevent, skeleton XXE, MCP, CSRF, cache, veris preview)")

        # 17a. jobs.stop() / _finish() preserves job file when _stopping and case is still processing,
        # while still cleaning up if the case already settled to ready.
        job_p = jobs._job_path(cid2, create=True)
        jobs._write(cid2, {"case_id": cid2, "state": jobs.QUEUED, "attempts": 0, "running": False})
        old_stopping = jobs._stopping
        storage.update_case(cid2, status="processing")
        jobs._stopping = True
        try:
            jobs._finish(cid2)
            check(job_p.exists(), "jobs._finish preserves job file while _stopping and case is processing")
            storage.update_case(cid2, status="ready")
            jobs._finish(cid2)
            check(not job_p.exists(), "jobs._finish unlinks job file when case settled to ready during stop")
        finally:
            jobs._stopping = old_stopping
            storage.update_case(cid2, status="ready")
            job_p.unlink(missing_ok=True)

        # 17b. winevent lxml: control characters, UserData comments, and UTF-16 XML declaration
        ctrl_xml = (
            '<?xml version="1.0" encoding="UTF-16"?>'
            '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
            '<System><Provider Name="Security"/><EventID>4661</EventID><Computer>DC1</Computer></System>'
            '<EventData><Data Name="PrivilegeList">SeDebug\x07Priv</Data></EventData>'
            '<UserData><EventXML><!-- comment --><CustomKey>ok-val</CustomKey></EventXML></UserData>'
            '</Event>'
        )
        ev_ctrl = winevent.parse_event(ctrl_xml)
        check(ev_ctrl is not None and ev_ctrl["data"].get("PrivilegeList") == "SeDebug\x07Priv"
              and ev_ctrl["data"].get("CustomKey") == "ok-val",
              "winevent.parse_event handles control chars, UserData comments, and UTF-16 decl without crashing")

        # 17c. report_skeleton rejects DOCTYPE/ENTITY in any XML part (including [Content_Types].xml)
        bad_docx = io.BytesIO()
        with zipfile.ZipFile(bad_docx, "w") as zf:
            zf.writestr("[Content_Types].xml",
                        '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "b">]><Types/>')
            zf.writestr("word/document.xml", "<document/>")
        sk_probs, _ = report_skeleton.check(bad_docx.getvalue())
        check(any("DOCTYPE" in p or "ENTITY" in p for p in sk_probs),
              f"report_skeleton.check rejects DOCTYPE/ENTITY in [Content_Types].xml ({sk_probs})")

        # 17d. MCP fail-closed for deleted/unknown actor & non-dict params -> -32602
        srv_ghost = mcp_server.Server("deleted-ghost@prod.test")
        r_gh = srv_ghost.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                 "params": {"name": "list_cases", "arguments": {}}})
        check(r_gh["result"]["isError"] is True, "MCP Server fails closed when actor account no longer exists")
        r_badp = srv_ghost.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": ["not-a-dict"]})
        check(r_badp.get("error", {}).get("code") == -32602,
              f"MCP Server rejects non-dict params with -32602 ({r_badp})")

        # 17e. CSRF malformed Origin port/path -> 403 (not 500) & chunked 413 keeps X-Request-ID and does not bump 5xx
        r_bad_port = manager.post("/api/companies", json={"name": "BadPort"},
                                  headers={"Origin": "https://testserver:99999"})
        r_bad_path = manager.post("/api/companies", json={"name": "BadPath"},
                                  headers={"Origin": "http://testserver/evil"})
        check(r_bad_port.status_code == 403 and r_bad_path.status_code == 403,
              f"malformed Origin port/path rejected 403 without 500 ({r_bad_port.status_code}/{r_bad_path.status_code})")

        five_xx_before = admin.get("/api/metrics").json()["http_requests"]["5xx"]
        r_chunk413 = manager.post(
            "/api/companies",
            content=_chunked_big(),
            headers={"Content-Type": "application/json", "X-Request-ID": "req-chunk-413"},
        )
        five_xx_after = admin.get("/api/metrics").json()["http_requests"]["5xx"]
        check(r_chunk413.status_code == 413 and r_chunk413.headers.get("x-request-id") == "req-chunk-413"
              and five_xx_after == five_xx_before,
              f"chunked 413 preserves X-Request-ID and does not bump 5xx ({r_chunk413.status_code}, 5xx {five_xx_before}->{five_xx_after})")

        # 17f. _revoked_cache does not poison on transient corrupt read
        rev_backup = rev_path.read_text(encoding="utf-8")
        known_jti = next(iter(auth._load_revoked().keys()))
        try:
            rev_path.write_text("{corrupt-json", encoding="utf-8")
            check(auth.is_revoked(known_jti) is True,
                  "_revoked_cache retains prior revocations instead of poisoning on corrupt read")
        finally:
            rev_path.write_text(rev_backup, encoding="utf-8")
        check(auth.is_revoked(known_jti) is True, "_revoked_cache recovers cleanly after valid file restored")

        # 17g. GET /api/cases/{id}/veris?preview=1 skips evidence_exported audit log
        orig_veris_build = veris.build
        veris.build = lambda *_a, **_kw: {"schema_version": "1.4.0", "incident_id": cid2}
        try:
            before_veris = len([e for e in activity_log.entries()
                                if e.get("action") == "evidence_exported" and e.get("format") == "veris"])
            r_vp = analyst.get(f"/api/cases/{cid2}/veris?preview=1")
            mid_veris = len([e for e in activity_log.entries()
                             if e.get("action") == "evidence_exported" and e.get("format") == "veris"])
            r_vd = analyst.get(f"/api/cases/{cid2}/veris")
            after_veris = len([e for e in activity_log.entries()
                               if e.get("action") == "evidence_exported" and e.get("format") == "veris"])
            check(r_vp.status_code == 200 and mid_veris == before_veris
                  and r_vd.status_code == 200 and after_veris == before_veris + 1,
                  f"veris?preview=1 skips audit log while download records it ({before_veris}->{mid_veris}->{after_veris})")
        finally:
            veris.build = orig_veris_build

    finally:
        try:
            triage.stop()
            jobs.stop()
        except Exception:
            pass
        if tmp_owned:
            shutil.rmtree(scratch, ignore_errors=True)

    print(f"\n{'PASS' if not FAILED else 'FAIL'}: {len(FAILED)} failure(s)")
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
