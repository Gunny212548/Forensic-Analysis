r"""Security hardening regression suite (all 12 audit fixes, gotcha #105):
  1. Cross-process file lock integrity on hashchain (`filelock.py` + `hashchain.py`).
  2. ReDoS guard bypasses rejected (`(?:(?:a?){8}){8}`, `\w+x?\w+`, `[^\n]+[^\n]+`)
     + subprocess-isolated regex `dry_run()` timeout.
  3. Upload / gzip / streamed body-limit guards (`archive.GzipCounter.finish()`,
     `StreamBodyLimitMiddleware` chunked body refusal).
  4. LLM SSRF guards (IPv4-mapped IPv6 `[::ffff:169.254.169.254]`, `metadata.google.internal`,
     DNS resolution to link-local blocked).
  5. SVG sanitizer hardening (XML comments in `<style>`, SMIL `<animate>`, CSS hex escapes,
     clean re-serialized bytes returned).
  6. ZIP-bomb checks across non-XML `.docx` members (`report_skeleton.check`) + streaming
     extraction in `tools/refresh_intel.py`.
  7. Worker subprocess env allowlist strips `SESSION_SECRET`, `GOOGLE_CLIENT_SECRET`,
     `AUTH_DIR`, `ABUSECH_AUTH_KEY`.
  8. Threat-enrichment API keys stored in `AUTH_DIR/enrichment` with `0o600` (POSIX).
  9. `/docs`, `/openapi.json`, `/redoc` require authentication (`401` unauthenticated).
 10. `traceback` stripped from `GET /api/cases/{id}` and `GET /api/cases`.
 11. Strict CSP (`script-src 'self'`, `object-src 'none'`), `Permissions-Policy`, HSTS on HTTPS,
     and `0o600` on `users.json`.
 12. Copilot `_SYSTEM` untrusted-data framing + malformed tool-arg type guard (`dispatch`).

    python tests/check_security_hardening.py <scratch_dir> [--repo DIR]
"""
from __future__ import annotations

import argparse
import gzip
import io
import os
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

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
    scratch = Path(args.scratch) if args.scratch else Path(tempfile.mkdtemp(prefix="fa-sec-"))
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

        # --------------------------------------------------------------- 1. Cross-process filelock
        print("1. Cross-process filelock on hashchain")
        chain_file = scratch / "concurrent.jsonl"
        worker_code = (
            "import sys; from pathlib import Path; "
            f"sys.path.insert(0, {args.repo!r}); "
            "from app.services.store import hashchain; "
            "p = Path(sys.argv[1]); wid = sys.argv[2]; "
            "[hashchain.append(p, {'worker': wid, 'i': i}) for i in range(15)]"
        )
        procs = [
            subprocess.Popen([sys.executable, "-c", worker_code, str(chain_file), f"w{k}"])
            for k in range(3)
        ]
        for p in procs:
            p.wait(timeout=30)
        ver = __import__("app.services.store.hashchain", fromlist=["verify"]).verify(chain_file)
        check(
            ver.get("intact") is True and ver.get("entries") == 45,
            f"3 concurrent OS processes wrote 45 intact hash-chained entries ({ver})",
        )

        # --------------------------------------------------------------- 2. ReDoS guard + subprocess dry_run
        print("2. ReDoS AST guard hardening & isolated regex dry_run")
        from app.services.ingest import custom_profiles, regex_guard
        evil_patterns = [
            r"(?P<app>(?:(?:a?){8}){8}Z)",
            r"(?P<app>\w+x?\w+x?\w+Z)",
            r"(?P<app>[^\n]+[^\n]+)",
            r"(?P<app>[\s\S]+[\s\S]+)",
            r"(?P<app>(?:a|ab){2})",
        ]
        rejected = 0
        for pat in evil_patterns:
            try:
                regex_guard.check_regex_safe(pat)
            except ValueError:
                rejected += 1
        check(rejected == len(evil_patterns), f"all {len(evil_patterns)} ReDoS bypass patterns rejected ({rejected}/{len(evil_patterns)})")
        # Valid IPv4 + log regex still passes
        ok_pat = regex_guard.check_regex_safe(r"^(?P<srcip>\d{1,3}(?:\.\d{1,3}){3})\s+(?P<username>\S+)\s+(?P<action>\w+)$")
        check(ok_pat is not None, "valid log regex with bounded IPv4 quantifier still accepted")
        sample = scratch / "rx.log"
        sample.write_text("10.0.0.5 alice auth_failed\n10.0.0.6 bob auth_success\n", encoding="utf-8")
        dr = custom_profiles.dry_run(
            sample,
            {
                "name": "test-rx",
                "kind": "regex",
                "regex": r"^(?P<srcip>\d{1,3}(?:\.\d{1,3}){3})\s+(?P<username>\S+)\s+(?P<action>\w+)$",
                "field_map": {"srcip": "srcip", "username": "username", "action": "action"},
            },
        )
        check(dr["usable"] and dr["parsed_rows"] == 2, f"subprocess-isolated regex dry_run succeeds ({dr['parsed_rows']} rows)")

        # --------------------------------------------------------------- 3. GzipCounter + StreamBodyLimitMiddleware
        print("3. GzipCounter finish limit & chunked stream body limit")
        from app.services.ingest import archive
        gz_payload = gzip.compress(b"A" * 2048)
        gc = archive.GzipCounter(limit=100)
        got_too_large = False
        try:
            gc.feed(gz_payload)
            gc.finish()
        except archive.TooLarge:
            got_too_large = True
        check(got_too_large, "GzipCounter rejects payload exceeding decompressed limit")

        # --------------------------------------------------------------- 4. LLM SSRF & metadata guards
        print("4. LLM SSRF & IPv4-mapped IPv6 & metadata DNS guards")
        from app.services.ai import llm_settings
        check(llm_settings.is_remote("http://metadata.google.internal") is True,
              "metadata.google.internal treated as remote (never local .internal)")
        check(llm_settings.is_remote("http://[::ffff:169.254.169.254]") is True,
              "IPv4-mapped IPv6 link-local treated as remote")
        ssrf_blocked = 0
        for bad_url in (
            "http://169.254.169.254",
            "http://[::ffff:169.254.169.254]",
            "http://[fd00:ec2::254]",
            "http://metadata.google.internal",
            "http://metadata.goog",
        ):
            try:
                llm_settings._kind_and_url({"kind": "openai", "base_url": bad_url})
            except llm_settings.Refused:
                ssrf_blocked += 1
        check(ssrf_blocked == 5, f"all 5 cloud metadata / IPv4-mapped SSRF URLs refused ({ssrf_blocked}/5)")
        # Simulate DNS resolving a hostname to 169.254.169.254
        orig_gai = socket.getaddrinfo
        socket.getaddrinfo = lambda h, p, *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 80))]
        dns_blocked = False
        try:
            llm_settings._kind_and_url({"kind": "openai", "base_url": "https://evil-rebind.example"})
        except llm_settings.Refused:
            dns_blocked = True
        finally:
            socket.getaddrinfo = orig_gai
        check(dns_blocked, "hostname resolving via DNS to 169.254.169.254 refused")

        # --------------------------------------------------------------- 5. SVG Sanitizer
        print("5. SVG sanitizer hardening (XML comments in <style>, SMIL <animate>, CSS escapes)")
        from app.services.report import report
        bad_svgs = [
            b'<svg xmlns="http://www.w3.org/2000/svg"><style><!-- -->@import url(https://evil.test/x.css);</style></svg>',
            b'<svg xmlns="http://www.w3.org/2000/svg"><animate attributeName="style" to="background:url(https://evil.test)"/></svg>',
            b'<svg xmlns="http://www.w3.org/2000/svg"><rect fill="\\75 rl(https://evil.test/a)"/></svg>',
        ]
        svg_rejected = 0
        for s in bad_svgs:
            try:
                report.check_svg(s)
            except report.BadInput:
                svg_rejected += 1
        check(svg_rejected == 3, f"all 3 SVG bypass payloads rejected ({svg_rejected}/3)")
        clean_svg = report.check_svg(b'<svg xmlns="http://www.w3.org/2000/svg"><!-- benign --><rect width="10" height="10"/></svg>')
        check(clean_svg is not None and b"benign" not in clean_svg and b"<rect" in clean_svg,
              "clean SVG re-serialized without XML comments")

        # --------------------------------------------------------------- 6. ZIP-bomb defense
        print("6. ZIP-bomb check across non-XML members & refresh_intel streaming")
        from app.services.report import report_skeleton
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("word/document.xml", "<w:document/>")
            for idx in range(505):
                zf.writestr(f"word/media/f{idx}.txt", "x")
        probs, _ = report_skeleton.check(buf.getvalue())
        check(any("500" in p for p in probs), f"report_skeleton rejects archive with >500 entries ({probs})")

        from tools import refresh_intel
        zbuf = io.BytesIO()
        with zipfile.ZipFile(zbuf, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("feed.csv", "ioc_value\n1.2.3.4\n")
        orig_cap = refresh_intel.MAX_ZIP_EXTRACT_BYTES
        refresh_intel.MAX_ZIP_EXTRACT_BYTES = 5
        zip_capped = False
        try:
            refresh_intel._extract_csv_from_zip(zbuf.getvalue())
        except ValueError:
            zip_capped = True
        finally:
            refresh_intel.MAX_ZIP_EXTRACT_BYTES = orig_cap
        check(zip_capped, "refresh_intel._extract_csv_from_zip enforces streaming byte cap")

        # --------------------------------------------------------------- 7. Worker env secret isolation
        print("7. Worker subprocess environment allowlist")
        from app.services.store import jobs
        os.environ["SESSION_SECRET"] = "super-secret-session"
        os.environ["GOOGLE_CLIENT_SECRET"] = "super-secret-google"
        os.environ["ABUSECH_AUTH_KEY"] = "super-secret-abusech"
        wenv = jobs._subprocess_env()
        check(
            "SESSION_SECRET" not in wenv
            and "GOOGLE_CLIENT_SECRET" not in wenv
            and "ABUSECH_AUTH_KEY" not in wenv
            and "AUTH_DIR" not in wenv
            and wenv.get("DATA_DIR") == str(data_dir),
            "worker subprocess env omits all secrets and AUTH_DIR while keeping DATA_DIR",
        )

        # --------------------------------------------------------------- 8. Enrichment keys in AUTH_DIR
        print("8. Threat-enrichment keys stored in AUTH_DIR with 0o600")
        from app.services.ai import enrichment
        enrichment.update_settings(
            "admin@test.local",
            {"providers": {"virustotal": {"enabled": True, "api_key": "vt-secret-xyz"}}},
            confirm_remote=True,
        )
        ep = enrichment.settings_path()
        check(auth_dir in ep.parents and data_dir not in ep.parents,
              f"enrichment.json stored under AUTH_DIR, not DATA_DIR ({ep})")
        if os.name != "nt":
            mode = stat.S_IMODE(ep.stat().st_mode)
            check(mode == 0o600, f"enrichment.json permissions are 0600 ({oct(mode)})")
        else:
            check(ep.is_file(), "enrichment.json created cleanly on Windows")

        # --------------------------------------------------------------- 9-11. HTTP Auth docs, CSP/HSTS, Traceback strip, users.json 0600
        print("9-11. OpenAPI auth gate, strict CSP/HSTS, traceback strip, users.json 0600")
        from fastapi.testclient import TestClient
        from app.main import app
        from app.services.access import auth
        from app.services.store import storage

        storage.ensure_root()
        auth.create_account("system", "secadmin@test.local", "Sec Admin", "admin", "StrongPass!123456")
        if os.name != "nt":
            umode = stat.S_IMODE((auth_dir / "users.json").stat().st_mode)
            check(umode == 0o600, f"users.json permissions are 0600 ({oct(umode)})")
        else:
            check((auth_dir / "users.json").is_file(), "users.json created cleanly on Windows")

        client = TestClient(app, client=("127.0.0.1", 50000))
        for doc_path in ("/docs", "/openapi.json", "/redoc"):
            r = client.get(doc_path)
            check(r.status_code == 401, f"unauthenticated GET {doc_path} refused with 401 ({r.status_code})")

        r_https = client.get("/api/health", headers={"X-Forwarded-Proto": "https"})
        csp = r_https.headers.get("content-security-policy", "")
        check(
            "script-src 'self'" in csp
            and "object-src 'none'" in csp
            and "frame-ancestors 'none'" in csp
            and "strict-transport-security" in {k.lower() for k in r_https.headers},
            f"strict CSP + HSTS on HTTPS active (csp={csp[:60]}...)",
        )

        # Sign in as admin (cannot see customer cases) and manager (sees case with traceback stripped)
        auth.create_account("system", "secmgr@test.local", "Sec Manager", "manager", "StrongPass!123456")
        r_login = client.post("/api/auth/login", json={"email": "secadmin@test.local", "password": "StrongPass!123456"})
        check(r_login.status_code == 200, f"admin signed in ({r_login.status_code})")
        co = storage.create_company("Sec Corp")
        cid = storage.create_case("bad.log", "log", 10, company_id=co["company_id"], company_name=co["name"])["case_id"]
        storage.update_case(cid, status="failed", error="parse error", traceback="Traceback (most recent call last): ...")
        check(client.get(f"/api/cases/{cid}").status_code == 403,
              "admin is forbidden from GET /api/cases/{id} (separation of duties)")
        mgr_client = TestClient(app, client=("127.0.0.1", 50001))
        mgr_client.post("/api/auth/login", json={"email": "secmgr@test.local", "password": "StrongPass!123456"})
        r_case = mgr_client.get(f"/api/cases/{cid}")
        check(r_case.status_code == 200 and "traceback" not in r_case.json(),
              "GET /api/cases/{id} strips internal traceback from API response")
        # Signed-in user can still access /openapi.json
        r_oa = client.get("/openapi.json")
        check(r_oa.status_code == 200, f"authenticated GET /openapi.json allowed ({r_oa.status_code})")

        # Chunked/oversized multipart POST to report-skeleton (limit = MAX_BYTES + 1 MB) without Content-Length
        def _chunked_multipart():
            boundary = b"----secboundary"
            yield b"--" + boundary + b'\r\nContent-Disposition: form-data; name="file"; filename="big.docx"\r\nContent-Type: application/octet-stream\r\n\r\n'
            for _ in range(25):
                yield b"X" * (1024 * 1024)
            yield b"\r\n--" + boundary + b"--\r\n"

        r_big = client.post(
            "/api/settings/report-skeleton",
            content=_chunked_multipart(),
            headers={"Content-Type": "multipart/form-data; boundary=----secboundary"},
        )
        check(r_big.status_code == 413, f"chunked oversized body refused with 413 by StreamBodyLimitMiddleware ({r_big.status_code})")

        # --------------------------------------------------------------- 12. Copilot prompt framing & arg type guard
        print("12. Copilot untrusted-data framing & tool-argument type guard")
        from app.services.ai import copilot
        check("UNTRUSTED" in copilot._SYSTEM, "copilot._SYSTEM frames log text as UNTRUSTED evidence data")
        tb = copilot._Toolbox(con=None, index={}, case_ids=[], files={})
        r_bad1 = tb.dispatch("get_leads", {"events": [{"case_id": "c1", "row_id": "not-an-int"}], "limit": "bad"})
        r_bad2 = tb.dispatch("get_leads", {"events": "not-a-list"})
        check("error" in r_bad1 and "error" in r_bad2,
              f"copilot._Toolbox.dispatch catches malformed LLM tool arguments safely ({r_bad1}, {r_bad2})")

        print("\nSECURITY HARDENING OK" if not FAILED else f"\n{len(FAILED)} FAILED")
        return 1 if FAILED else 0
    finally:
        if tmp_owned:
            shutil.rmtree(scratch, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
