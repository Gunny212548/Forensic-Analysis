"""External Threat Enrichment tests: VirusTotal v3 + AbuseIPDB v2 + Copilot enrich_ioc tool.

    python tests/check_threat_enrichment.py [repo] --scratch DIR

Offline (mocked HTTP transport, zero external network calls):
1. Data-leak guard refuses private/RFC1918/CGNAT/loopback/link-local IPs, internal domains,
   URLs, CIDR ranges, emails, and raw text; accepts public IPs, MD5/SHA1/SHA256 hashes,
   and public external domains.
2. Admin-only settings with confirm_remote (409 without it), masked keys (never returned),
   hash-chained audit log, local cache hit/miss/bypass/clear, and test_provider on 8.8.8.8.
3. Mocked VirusTotal (IP, hash, domain) and AbuseIPDB (IP only) responses & summary risk.
4. Forensic Copilot `enrich_ioc` tool: works for evidence-present public IOCs, blocks private
   IPs, blocks public IPs absent from task evidence, and enforces MAX_ENRICH_PER_RUN.
5. FastAPI RBAC & endpoint contract via TestClient (admin vs analyst).
"""

import argparse
import hashlib
import json
import os
import subprocess
import sys
import zipfile
from pathlib import Path

FAILED: list[str] = []


def check(ok: bool, what: str) -> None:
    print(f"  {'ok  ' if ok else 'FAIL'} {what}")
    if not ok:
        FAILED.append(what)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("repo", nargs="?", default=str(Path(__file__).resolve().parent.parent))
    ap.add_argument("--scratch", required=True)
    args = ap.parse_args()

    repo, scratch = Path(args.repo), Path(args.scratch)
    store = scratch / "store"
    store.mkdir(parents=True, exist_ok=True)
    os.environ["DATA_DIR"] = str(store)
    os.environ["TRIAGE_ENABLED"] = "0"
    sys.path.insert(0, str(repo))

    from fastapi.testclient import TestClient

    from app.main import app
    from app.services.ai import copilot, enrichment
    from app.services.case import projects
    from app.services.ingest import pipeline
    from app.services.store import db, hashchain, storage

    print("1. data-leak guard (classify_indicator)")
    check(enrichment.classify_indicator("1.1.1.1") == ("ip", "1.1.1.1"), "public IPv4 accepted")
    check(enrichment.classify_indicator("2606:4700:4700::1111") == ("ip", "2606:4700:4700::1111"), "public IPv6 accepted")
    sha256_sample = hashlib.sha256(b"synthetic-payload").hexdigest().upper()
    check(enrichment.classify_indicator(sha256_sample) == ("hash", sha256_sample.lower()), "SHA-256 accepted & lowercased")
    check(enrichment.classify_indicator("d41d8cd98f00b204e9800998ecf8427e")[0] == "hash", "MD5 accepted")
    check(enrichment.classify_indicator("Example-Threat.ORG") == ("domain", "example-threat.org"), "external domain accepted")

    blocked_samples = [
        "10.0.0.5", "172.16.0.1", "192.168.1.50", "127.0.0.1", "169.254.1.1", "100.64.0.1", "224.0.0.1", "0.0.0.0",
        "dc01.corp.local", "db.internal", "files.lan", "hr.corp", "localhost", "server01",
        "https://evil.example.org/payload", "1.1.1.0/24", "alice@company.com", "raw log line 1.1.1.1",
    ]
    blocked_ok = True
    for bad in blocked_samples:
        try:
            enrichment.classify_indicator(bad)
            blocked_ok = False
            print(f"    UNEXPECTED ACCEPT: {bad}")
        except enrichment.Refused:
            pass
    check(blocked_ok, f"all {len(blocked_samples)} private/internal/unsafe inputs refused")

    print("2. settings, confirm_remote, key masking, and mocked VT/AbuseIPDB + cache")
    v0 = enrichment.view_settings()
    check(not v0["any_enabled"] and not v0["providers"]["virustotal"]["has_key"], "off by default (air-gap safe)")
    off_res = enrichment.enrich_indicator("1.1.1.1", actor="analyst@test.local")
    check(off_res["status"] == "off", "lookup returns status=off when no provider enabled")

    try:
        enrichment.update_settings("admin@test.local", {"providers": {"virustotal": {"enabled": True}}}, confirm_remote=True)
        check(False, "enabling without API key refused")
    except enrichment.Refused:
        check(True, "enabling without API key refused")

    try:
        enrichment.update_settings(
            "admin@test.local",
            {"providers": {"virustotal": {"enabled": True, "api_key": "vt-secret-key-123"}}},
            confirm_remote=False,
        )
        check(False, "enabling without confirm_remote refused with RemoteNotConfirmed")
    except enrichment.RemoteNotConfirmed:
        check(True, "enabling without confirm_remote refused with RemoteNotConfirmed")

    v1 = enrichment.update_settings(
        "admin@test.local",
        {
            "cache_ttl_hours": 12,
            "providers": {
                "virustotal": {"enabled": True, "api_key": "vt-secret-key-123"},
                "abuseipdb": {"enabled": True, "api_key": "ab-secret-key-456"},
            },
        },
        confirm_remote=True,
    )
    check(v1["any_enabled"] and v1["cache_ttl_hours"] == 12, "both providers enabled with custom TTL")
    check("vt-secret-key-123" not in json.dumps(v1) and "ab-secret-key-456" not in json.dumps(v1),
          "API keys are never leaked in view_settings()")

    # Mock HTTP transport
    http_calls: list[tuple[str, dict | None]] = []

    def fake_http_get(url: str, headers: dict, params: dict | None = None):
        http_calls.append((url, params))
        if "virustotal.com/api/v3/ip_addresses/" in url:
            return 200, {
                "data": {
                    "attributes": {
                        "last_analysis_stats": {"malicious": 5, "suspicious": 1, "harmless": 60, "undetected": 10},
                        "reputation": -12, "asn": 64512, "as_owner": "Synth Cloud ASN",
                        "country": "US", "network": "1.1.1.0/24", "tags": ["scanner"],
                        "last_analysis_date": 1764547200,
                    }
                }
            }, ""
        if "virustotal.com/api/v3/files/" in url:
            return 200, {
                "data": {
                    "attributes": {
                        "last_analysis_stats": {"malicious": 42, "suspicious": 0, "harmless": 0, "undetected": 25},
                        "meaningful_name": "stage.ps1", "type_description": "PowerShell",
                        "popular_threat_classification": {"suggested_threat_label": "trojan.powershell/downloader"},
                        "tags": ["ps1"], "last_analysis_date": 1764547200,
                    }
                }
            }, ""
        if "virustotal.com/api/v3/domains/" in url:
            return 200, {
                "data": {
                    "attributes": {
                        "last_analysis_stats": {"malicious": 2, "suspicious": 0, "harmless": 70, "undetected": 5},
                        "registrar": "Synth Registrar", "categories": {"EngineA": "malware"},
                        "last_analysis_date": 1764547200,
                    }
                }
            }, ""
        if "api.abuseipdb.com/api/v2/check" in url:
            return 200, {
                "data": {
                    "abuseConfidenceScore": 87, "totalReports": 42, "numDistinctUsers": 15,
                    "isp": "Synth Hosting", "domain": "synth.net", "usageType": "Data Center/Web Hosting/Transit",
                    "countryCode": "US", "isTor": False, "isWhitelisted": False,
                    "lastReportedAt": "2026-12-01T00:00:00+00:00",
                }
            }, ""
        return 404, {}, "not found"

    orig_http = enrichment._http_get
    enrichment._http_get = fake_http_get
    try:
        r_ip = enrichment.enrich_indicator("1.1.1.1", actor="analyst@test.local")
        check(r_ip["status"] == "ok" and r_ip["summary"]["risk"] == "malicious",
              f"IP lookup returned malicious ({r_ip['summary']})")
        check(r_ip["providers"]["virustotal"]["malicious"] == 5 and r_ip["providers"]["abuseipdb"]["abuse_confidence_score"] == 87,
              "both VirusTotal and AbuseIPDB fields parsed cleanly")
        check(len(http_calls) == 2, f"2 live HTTP calls made ({len(http_calls)})")

        # Second lookup must hit local cache (0 extra HTTP calls)
        r_ip_cached = enrichment.enrich_indicator("1.1.1.1", actor="analyst@test.local")
        check(len(http_calls) == 2 and r_ip_cached["providers"]["virustotal"]["cached"] and r_ip_cached["providers"]["abuseipdb"]["cached"],
              "repeat lookup served from local cache (0 live HTTP calls)")

        # Bypass cache triggers live calls again
        r_ip_fresh = enrichment.enrich_indicator("1.1.1.1", actor="analyst@test.local", bypass_cache=True)
        check(len(http_calls) == 4 and not r_ip_fresh["providers"]["virustotal"]["cached"],
              "bypass_cache forces live refresh")

        # Hash lookup -> VT ok, AbuseIPDB unsupported_kind
        r_hash = enrichment.enrich_indicator(sha256_sample, actor="analyst@test.local")
        check(r_hash["providers"]["virustotal"]["threat_label"] == "trojan.powershell/downloader"
              and r_hash["providers"]["abuseipdb"]["status"] == "unsupported_kind",
              "hash lookup queries VT /files and skips AbuseIPDB cleanly")

        # Domain lookup -> VT ok, AbuseIPDB unsupported_kind
        r_dom = enrichment.enrich_indicator("c2-synth.org", actor="analyst@test.local")
        check(r_dom["providers"]["virustotal"]["status"] == "ok"
              and r_dom["providers"]["abuseipdb"]["status"] == "unsupported_kind",
              "domain lookup queries VT /domains and skips AbuseIPDB cleanly")

        # Test provider hits 8.8.8.8
        t_vt = enrichment.test_provider("virustotal")
        check(t_vt["ok"] and "VirusTotal:" in (t_vt["sample"] or ""), f"test_provider(virustotal) OK ({t_vt})")

        # Audit log hash-chain integrity
        v_chain = hashchain.verify(enrichment.log_path())
        check(v_chain["intact"] and v_chain["entries"] >= 4, f"enrichment audit log hash-chain intact ({v_chain})")

        print("3. Forensic Copilot enrich_ioc tool integration & guards")
        co = storage.create_company("Enrich Copilot Co")
        cid_co = co["company_id"]
        proj = storage.create_project(cid_co, "Enrich Task", "analyst@test.local")
        pid = proj["project_id"]

        uc = scratch / "uc"
        subprocess.run([sys.executable, str(repo / "tests" / "gen_usecase.py"), str(uc)], check=True, capture_output=True)
        zpath = scratch / "nightfall.zip"
        with zipfile.ZipFile(zpath, "w") as z:
            z.write(uc / "nightfall-auth.log", "nightfall-auth.log")
            z.write(uc / "nightfall-firewall.csv", "nightfall-firewall.csv")
        case_id = storage.create_case("nightfall.zip", "zip", zpath.stat().st_size, company_id=cid_co)["case_id"]
        pipeline.process_case(case_id, zpath, "zip")
        projects.move_case(case_id, pid, "analyst@test.local")

        # Inject 4 distinct public IPs into raw_events to test evidence-presence & MAX_ENRICH_PER_RUN=3
        con = db.connect(case_id)
        try:
            max_rid = con.execute("SELECT coalesce(max(row_id), 0) FROM raw_events").fetchone()[0]
            for idx, pub_ip in enumerate(("1.1.1.1", "8.8.4.4", "9.9.9.9", "4.2.2.1"), 1):
                con.execute(
                    "INSERT INTO raw_events (row_id, ts, srcip, dstip, raw, product) VALUES (?, '2026-02-15 06:00:00', ?, '10.10.1.5', 'ext test', 'paloalto')",
                    [max_rid + idx, pub_ip],
                )
        finally:
            con.close()

        # Test _Toolbox.enrich_ioc directly via tracking.open_task
        from app.services.case import tracking
        tcon, tindex = tracking.open_task([case_id])
        try:
            tb = copilot._Toolbox(tcon, tindex, [case_id], {case_id: "nightfall.zip"}, actor="analyst@test.local", project_id=pid)
            res_priv = tb.dispatch("enrich_ioc", {"indicator": "10.10.1.5"})
            check("error" in res_priv, f"Copilot enrich_ioc blocks private IP ({res_priv.get('error')})")
            res_absent = tb.dispatch("enrich_ioc", {"indicator": "8.8.8.8"})
            check("error" in res_absent and "does not appear" in res_absent["error"],
                  f"Copilot enrich_ioc blocks public IP absent from evidence ({res_absent.get('error')})")
            r1 = tb.dispatch("enrich_ioc", {"indicator": "1.1.1.1"})
            r2 = tb.dispatch("enrich_ioc", {"indicator": "8.8.4.4"})
            r3 = tb.dispatch("enrich_ioc", {"indicator": "9.9.9.9"})
            r4 = tb.dispatch("enrich_ioc", {"indicator": "4.2.2.1"})
            check(r1.get("status") == "ok" and r2.get("status") == "ok" and r3.get("status") == "ok",
                  "Copilot enrich_ioc enriches up to 3 evidence-present public IPs")
            check("error" in r4 and "limit" in r4["error"],
                  f"Copilot enrich_ioc enforces MAX_ENRICH_PER_RUN=3 ({r4.get('error')})")
            check(len(tb.enrichments) == 3, f"tb.enrichments collected 3 entries ({len(tb.enrichments)})")
        finally:
            tcon.close()

        print("4. FastAPI routes & RBAC (admin vs analyst)")
        for email, role, pw in (
            ("admin@enrich.local", "admin", "enrich-admin-pw-1"),
            ("analyst@enrich.local", "analyst", "enrich-analyst-pw-1"),
        ):
            subprocess.run(
                [sys.executable, str(repo / "tools" / "create_user.py"), "add", email,
                 "--name", role, "--role", role, "--password-stdin"],
                input=pw + "\n", text=True, check=True, capture_output=True,
                env={**os.environ, "DATA_DIR": str(store)},
            )

        admin_client = TestClient(app)
        admin_client.post("/api/auth/login", json={"email": "admin@enrich.local", "password": "enrich-admin-pw-1"})
        analyst_client = TestClient(app)
        analyst_client.post("/api/auth/login", json={"email": "analyst@enrich.local", "password": "enrich-analyst-pw-1"})

        check(analyst_client.get("/api/enrichment/settings").status_code == 403, "analyst forbidden on GET /api/enrichment/settings")
        check(analyst_client.put("/api/enrichment/settings", json={"cache_ttl_hours": 10}).status_code == 403,
              "analyst forbidden on PUT /api/enrichment/settings")
        check(analyst_client.post("/api/enrichment/test", json={"provider": "virustotal"}).status_code == 403,
              "analyst forbidden on POST /api/enrichment/test")
        check(analyst_client.get("/api/enrichment/status").status_code == 200, "analyst can read GET /api/enrichment/status")

        r_admin_get = admin_client.get("/api/enrichment/settings")
        check(r_admin_get.status_code == 200 and r_admin_get.json()["any_enabled"], "admin reads enrichment settings")
        check("vt-secret-key-123" not in r_admin_get.text, "API key masked in HTTP response")

        r_bad_ip = analyst_client.post("/api/enrichment/lookup", json={"indicator": "192.168.1.1"})
        check(r_bad_ip.status_code == 400, f"HTTP lookup refuses private IP with 400 ({r_bad_ip.status_code})")

        r_ok_ip = analyst_client.post("/api/enrichment/lookup", json={"indicator": "1.1.1.1", "case_id": case_id})
        check(r_ok_ip.status_code == 200 and r_ok_ip.json()["summary"]["risk"] == "malicious",
              f"analyst HTTP lookup returns malicious VT+AbuseIPDB result ({r_ok_ip.status_code})")

        r_clr = admin_client.post("/api/enrichment/cache/clear")
        check(r_clr.status_code == 200 and r_clr.json()["cleared"] >= 1, f"admin clears cache ({r_clr.json()})")
    finally:
        enrichment._http_get = orig_http

    print("\nTHREAT ENRICHMENT OK" if not FAILED else f"\n{len(FAILED)} FAILED")
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
