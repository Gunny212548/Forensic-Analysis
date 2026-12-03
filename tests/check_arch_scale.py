"""Architecture scale & structure refactor verification (Step 2 + Step 3):
  1. DuckDB memory_limit & temp_directory resource guards (`db.connect`).
  2. Isolated worker subprocess (`app.services.ingest.worker` + `jobs._subprocess_runner`)
     and graceful failure marking on non-zero worker exit without crashing parent.
  3. Pipeline per-stage `timings_ms` observability on case manifest.
  4. Offline Threat Intel freshness `intel.status()` + `/api/rules/intel-status` route.
  5. Per-customer persistent SQLite summary index (`customer_index.py`):
     cold-start hit after clearing `overview._cache`, automatic invalidation on review,
     indexed cross-case `search_entity()`, and cleanup on `case_delete`.
  6. Structural split integrity (`rules_generic`, `sigma_common`, `meta_*`,
     `regex_guard`, `field_cleaners`, `profile_store`, `csv_sql_ingest`).

    python tests/check_arch_scale.py <scratch_dir> [--repo DIR]
"""
from __future__ import annotations

import argparse
import os
import shutil
import sys
import tempfile
import time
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
    scratch = Path(args.scratch) if args.scratch else Path(tempfile.mkdtemp(prefix="fa-arch-"))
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

        from app.services.case import case_delete, customer_index, overview, projects
        from app.services.detection import (
            common, intel, meta_auth_supa, meta_firewall, meta_generic, meta_windows,
            rule_meta, rules, rules_generic, sigma, sigma_common, sigma_generic,
        )
        from app.services.findings import review
        from app.services.ingest import (
            csv_sql_ingest, custom_profiles, field_cleaners, pipeline, profile_store, regex_guard,
        )
        from app.services.store import custody, db, jobs, storage

        storage.ensure_root()

        # ------------------------------------------------------------------ 1. DuckDB memory guard
        print("1. DuckDB memory_limit & temp_directory guard")
        co = storage.create_company("Arch Corp")
        pj = storage.create_project(co["company_id"], "Arch Test", "admin@test")
        raw_log = scratch / "sample-auth.log"
        lines = [
            "2026-08-01T09:00:01Z host1 sshd[10]: Failed password for root from 203.0.113.55 port 50001 ssh2",
            "2026-08-01T09:00:05Z host1 sshd[11]: Failed password for root from 203.0.113.55 port 50002 ssh2",
            "2026-08-01T09:00:10Z host1 sshd[12]: Failed password for root from 203.0.113.55 port 50003 ssh2",
            "2026-08-01T09:00:15Z host1 sshd[13]: Failed password for root from 203.0.113.55 port 50004 ssh2",
            "2026-08-01T09:00:20Z host1 sshd[14]: Accepted password for root from 203.0.113.55 port 50005 ssh2",
        ]
        raw_log.write_text("\n".join(lines) + "\n", encoding="utf-8")

        cid1 = storage.create_case(
            "sample-auth.log", "log", raw_log.stat().st_size,
            company_id=co["company_id"], company_name=co["name"], project=pj,
        )["case_id"]
        raw_dest = storage.case_dir(cid1, "raw") / f"{cid1}.log"
        raw_dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(raw_log, raw_dest)
        ev = custody.evidence(custody.sha256_file(raw_dest), raw_dest.stat().st_size, "admin@test")
        storage.update_case(cid1, evidence=ev)

        con = db.init(cid1)
        try:
            mem_val = con.execute("SELECT current_setting('memory_limit')").fetchone()[0]
            tmp_val = con.execute("SELECT current_setting('temp_directory')").fetchone()[0]
        finally:
            con.close()
        check(bool(mem_val), f"DuckDB memory_limit is active ({mem_val})")
        check("duckdb_spill" in str(tmp_val), f"DuckDB temp_directory points to spill dir ({tmp_val})")

        # ------------------------------------------------------------------ 2. Isolated Worker Subprocess + Timings
        print("2. Isolated worker subprocess + manifest timings_ms")
        prev_sub = config.JOB_SUBPROCESS
        try:
            config.JOB_SUBPROCESS = True
            jobs._subprocess_runner(cid1, raw_dest, "log")
        finally:
            config.JOB_SUBPROCESS = prev_sub
        m1 = storage.load_manifest(cid1)
        check(m1 is not None and m1.get("status") == "ready",
              f"worker subprocess processed case to ready ({m1 and m1.get('status')}, err={m1 and m1.get('error')})")
        timings = (m1 or {}).get("timings_ms") or {}
        req_keys = {"verify", "ingest", "time_and_products", "intel", "rules", "sigma_marks", "escalations", "profiles", "total"}
        check(req_keys <= set(timings) and all(isinstance(timings[k], int) and timings[k] >= 0 for k in req_keys),
              f"manifest carries complete stage timings_ms ({sorted(timings.items())})")

        # 2b. Verify parent survives a failing worker subprocess (bad path -> non-zero or failed manifest)
        cid_bad = storage.create_case(
            "missing.log", "log", 10,
            company_id=co["company_id"], company_name=co["name"], project=pj,
        )["case_id"]
        jobs._subprocess_runner(cid_bad, scratch / "does-not-exist.log", "log")
        m_bad = storage.load_manifest(cid_bad)
        check(m_bad is not None and m_bad.get("status") == "failed",
              f"failing worker subprocess marks case failed without crashing parent ({m_bad and m_bad.get('status')})")

        # ------------------------------------------------------------------ 3. Offline Threat Intel Freshness
        print("3. Offline Threat Intel freshness (intel.status + /api/rules/intel-status)")
        st_empty = intel.status()
        check(st_empty["file_count"] == 0 and st_empty["stale"] is True and st_empty["counts"]["total"] == 0,
              f"empty intel dir reports 0 files and stale=True ({st_empty['counts']})")
        idir = intel.intel_dir()
        idir.mkdir(parents=True, exist_ok=True)
        (idir / "fresh_iocs.csv").write_text(
            "ioc_value,ioc_type,malware\n"
            "185.220.101.55,ip,TorExit\n"
            "evil-c2.example.org,domain,CobaltStrike\n"
            "https://evil-c2.example.org/stage.bin,url,Beacon\n"
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855,sha256,TestMal\n",
            encoding="utf-8",
        )
        st_fresh = intel.status()
        check(
            st_fresh["file_count"] == 1
            and st_fresh["stale"] is False
            and st_fresh["counts"] == {"ip": 1, "domain": 1, "url": 1, "hash": 1, "total": 4},
            f"fresh intel feed counts all 4 IOC types and stale=False ({st_fresh['counts']})",
        )
        # Age the file past INTEL_STALE_DAYS (30 days old) -> stale=True!
        old_ts = time.time() - 30 * 86400
        os.utime(idir / "fresh_iocs.csv", (old_ts, old_ts))
        st_old = intel.status()
        check(st_old["stale"] is True and (st_old["oldest_age_days"] or 0) >= 29.0,
              f"30-day-old intel feed flagged stale=True ({st_old['oldest_age_days']}d)")

        from app.routers import rules as rules_router
        r_status = rules_router.intel_status()
        check(r_status["file_count"] == 1 and r_status["counts"]["total"] == 4,
              f"/api/rules/intel-status returns feed inventory ({r_status['counts']})")

        # ------------------------------------------------------------------ 4. Per-Customer Persistent Index
        print("4. Per-customer persistent summary index (cold start, invalidation, entity search, delete)")
        idx_file = customer_index.index_path(co["company_id"])
        # Warm index (also warmed by pipeline)
        f1 = overview._case_facts(cid1)
        check(idx_file.is_file(), f"per-customer index.sqlite created inside customer store ({idx_file.name})")
        # Simulate cold start by clearing in-memory cache; patch db.connect to fail if touched!
        with overview._lock:
            overview._cache.clear()
        orig_connect = db.connect
        opened = []
        def _spy_connect(*a, **kw):
            opened.append(a)
            return orig_connect(*a, **kw)
        db.connect = _spy_connect
        try:
            f2 = overview._case_facts(cid1)
        finally:
            db.connect = orig_connect
        check(len(opened) == 0 and f2["findings"] == f1["findings"] and f2["techniques"] == f1["techniques"],
              f"cold-start overview._case_facts served from SQLite index without opening case DuckDB (opens={len(opened)})")
        # Entity search hits 203.0.113.55 across customer store
        hits = customer_index.search_entity(co["company_id"], "203.0.113.55")
        check(any(h["case_id"] == cid1 for h in hits),
              f"customer_index.search_entity locates 203.0.113.55 in indexed case ({hits})")
        # Recording a review decision must automatically invalidate the stamp and update unreviewed count
        from app.services.findings import finding_queries
        collapsed = finding_queries.collapsed_findings(cid1)
        check(bool(collapsed), f"case has collapsed findings to review ({len(collapsed)})")
        review.record_review(cid1, collapsed[0]["key"], "accept", "analyst@test", note="confirmed")
        f3 = overview._case_facts(cid1)
        check(f3["unreviewed"] == f1["unreviewed"] - 1,
              f"index auto-refreshes when review log changes (unreviewed {f1['unreviewed']} -> {f3['unreviewed']})")
        # Deleting the case removes its rows from the index
        case_delete.delete(cid1, "admin@test")
        hits_after = customer_index.search_entity(co["company_id"], "203.0.113.55")
        check(not any(h["case_id"] == cid1 for h in hits_after),
              f"case_delete removes deleted case from customer_index ({hits_after})")

        # ------------------------------------------------------------------ 5. Structural Split Integrity
        print("5. Structural monolith split & deduplication integrity")
        check(
            rules.SPRAY_MIN_ACCOUNTS == rules_generic.SPRAY_MIN_ACCOUNTS
            and len(rules_generic.RULES) >= 20
            and rules._WEB_EXPLOIT_RE == common.WEB_EXPLOIT_RE,
            "rules.py / rules_generic.py / common.py exports match cleanly",
        )
        check(
            sigma._lit is sigma_common.lit
            and sigma_generic._lit is sigma_common.lit
            and sigma.author is sigma_common.author
            and sigma_generic.author is sigma_common.author,
            "sigma.py and sigma_generic.py share sigma_common helpers",
        )
        check(
            {k for k in rule_meta.RULE_META if not k.startswith("SIGMA-")} == (
                set(meta_generic.META) | set(meta_firewall.META)
                | set(meta_windows.META) | set(meta_auth_supa.META)
            )
            and rule_meta.problems() == [],
            f"rule_meta.py cleanly assembles all 4 meta_* modules ({len(rule_meta.RULE_META)} rules, 0 problems)",
        )
        check(
            custom_profiles.check_regex_safe is regex_guard.check_regex_safe
            and custom_profiles.stage_24_row is field_cleaners.stage_24_row
            and custom_profiles.save_profile is profile_store.save_profile
            and custom_profiles._ingest_csv_sql_declarative is csv_sql_ingest._ingest_csv_sql_declarative,
            "custom_profiles.py facade cleanly delegates to regex_guard, field_cleaners, profile_store, csv_sql_ingest",
        )

        print("\nARCH & SCALE OK" if not FAILED else f"\n{len(FAILED)} FAILED")
        return 1 if FAILED else 0
    finally:
        if tmp_owned:
            shutil.rmtree(scratch, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
