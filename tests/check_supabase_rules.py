"""Supabase HTTP / Storage access log support (docs/specs/supabase_rules.md).

    python tests/check_supabase_rules.py <scratch> [--repo DIR]

Synthetic ground truth using RFC 5737 documentation IPs and synthetic UUIDs/paths only:
- identification of the 5-column Supabase CSV (`ip,method,status,timestamp,url`) and
  rejection of incomplete CSV headers;
- GMT+7 timestamp handling (zone-less as GMT+7, explicit Z converted to GMT+7),
  SQL vs Python decoder parity, and derived service `hostname`;
- positive detection for all 8 rules (`SUPA-SCAN-1`, `SUPA-SCAN-2`, `SUPA-SCAN-3`,
  `SUPA-AUTH-1`, `SUPA-MAL-1`, `SUPA-DATA-1`, `SUPA-DATA-2`, `SUPA-INTEL-1`) with
  0 false positives on 26 ordinary sources + genuinely public `public-assets` bucket
  (exercising `evidence-line` with >= 20 benign sources);
- distributed /24 rotation roll-up via `entity_src` for `SUPA-SCAN-3`, `SUPA-DATA-1`,
  and `SUPA-DATA-2`;
- superseding of generic rules, `products.matrix` coverage (5 rule areas + 3 honest
  `n/a` areas), and attack graph `srcip -> supabase-*` edges.
"""

import argparse
import csv
import os
import sys
from datetime import datetime, timedelta
from pathlib import Path

FAILED: list[str] = []


def check(ok: bool, what: str) -> None:
    print(f"  {'ok  ' if ok else 'FAIL'} {what}")
    if not ok:
        FAILED.append(what)


def _ts(base: datetime, secs: float) -> str:
    return (base + timedelta(seconds=secs)).strftime("%Y-%m-%dT%H:%M:%S.%f")


def build_synthetic_csv(path: Path) -> None:
    """Write a synthetic Supabase CSV covering normal traffic + 8 attack patterns."""
    t0 = datetime(2026, 12, 1, 10, 0, 0)
    rows: list[tuple[str, str, str, str, str]] = []

    # 24 ordinary users (198.51.100.1..24) placed on distinct /24s? Wait: keep them in
    # 198.51.100.0/24 with ONLY 1 shared public asset + spread >1h apart across users
    # (or 2 private objects per user >2 hours apart) so normal users don't look like a
    # coordinated /24 burst on one bucket within 1 hour.
    for i in range(1, 25):
        ip = f"198.51.100.{i}"
        uid = f"00000000-0000-4000-8000-{i:012d}"
        base_s = i * 7200  # 2 hours apart per normal user -> realistic multi-day spread
        rows.append((ip, "POST", "200", _ts(t0, base_s + 0.1), f"/object/sign/docs-bucket/users/{uid}/doc-1.png"))
        rows.append((ip, "POST", "200", _ts(t0, base_s + 1.2), f"/object/sign/docs-bucket/users/{uid}/doc-2.png"))
        rows.append((ip, "GET", "200", _ts(t0, base_s + 2.0), "/object/public/public-assets/banner.webp"))
        rows.append((ip, "GET", "200", _ts(t0, base_s + 2.5), "/object/info/public/public-assets/banner.webp"))
        rows.append((ip, "GET", "200", _ts(t0, base_s + 3.0), "/rest/v1/profiles"))
        rows.append((ip, "GET", "200", _ts(t0, base_s + 4.0), "/auth/v1/user"))

    # 1 ordinary user with a single expired-token 401 on a different resource + 4 normal 200s
    ip_retry = "198.51.100.25"
    rows.append((ip_retry, "GET", "401", _ts(t0, 300.0), "/rest/v1/session-check"))
    rows.append((ip_retry, "GET", "200", _ts(t0, 302.0), "/rest/v1/profiles"))
    rows.append((ip_retry, "GET", "200", _ts(t0, 303.0), "/auth/v1/user"))
    rows.append((ip_retry, "GET", "200", _ts(t0, 304.0), "/object/public/public-assets/banner.webp"))
    rows.append((ip_retry, "POST", "200", _ts(t0, 305.0), "/object/sign/docs-bucket/users/00000000-0000-4000-8000-000000000025/a.png"))

    # Explicit UTC timestamp row to verify timezone conversion to GMT+7 (03:05:10Z -> 10:05:10).
    rows.append(("198.51.100.26", "GET", "200", "2026-12-01T03:05:10.500000Z", "/functions/v1/ping"))

    # Attacker A (203.0.113.10): path / object enumeration (6 distinct 404/400 paths -> SUPA-SCAN-1).
    for k in range(1, 7):
        status = "400" if k % 2 else "404"
        rows.append(("203.0.113.10", "HEAD", status, _ts(t0, 400 + k * 2),
                     f"/object/public/docs-bucket/probe/item-{k}.png"))

    # Attacker B (203.0.113.20): probe /object/public/... (HEAD 400) then /object/sign/... (POST 200)
    # on the same Storage object within 1 second -> SUPA-SCAN-2 (high).
    target_obj = "docs-bucket/records/11111111-1111-4111-8111-111111111111/scan-01.png"
    rows.append(("203.0.113.20", "POST", "200", _ts(t0, 500.000), f"/object/sign/{target_obj}"))
    rows.append(("203.0.113.20", "HEAD", "400", _ts(t0, 500.302), f"/object/public/{target_obj}"))
    rows.append(("203.0.113.20", "POST", "200", _ts(t0, 500.384), f"/object/sign/{target_obj}"))

    # Attacker C (203.0.113.30): 5x HTTP 401/403 then 200 OK within 5 minutes -> SUPA-AUTH-1 (high).
    for k in range(5):
        rows.append(("203.0.113.30", "POST", "401" if k < 3 else "403", _ts(t0, 600 + k * 5),
                     f"/auth/v1/token?grant_type=password&try={k}"))
    rows.append(("203.0.113.30", "POST", "200", _ts(t0, 635.0), "/auth/v1/token?grant_type=password"))

    # Attacker D (203.0.113.40): web exploit / traversal / sensitive file probes -> SUPA-MAL-1.
    rows.append(("203.0.113.40", "GET", "200", _ts(t0, 700.0), "/object/public/public-assets/../../etc/passwd"))
    rows.append(("203.0.113.40", "GET", "404", _ts(t0, 705.0), "/.env"))

    # Attacker E (203.0.113.50): single-IP bulk Storage object harvesting (18 distinct 200 OK objects)
    # -> SUPA-DATA-1 (medium, entity_src = 203.0.113.50).
    for k in range(1, 19):
        rows.append(("203.0.113.50", "POST", "200", _ts(t0, 800 + k * 15),
                     f"/object/sign/docs-bucket/records/22222222-2222-4222-8222-222222222222/doc-{k:02d}.png"))

    # Attacker F (203.0.113.60): threat-intel listed source -> 200 triggers SUPA-INTEL-1, 403 does not.
    rows.append(("203.0.113.60", "GET", "200", _ts(t0, 900.0), "/rest/v1/items"))
    rows.append(("203.0.113.60", "GET", "403", _ts(t0, 905.0), "/rest/v1/admin"))

    # Attacker G (203.0.113.70): single-IP bucket listing burst (14x POST 200 /object/list/docs-bucket)
    # -> SUPA-SCAN-3 (medium, entity_src = 203.0.113.70).
    for k in range(14):
        rows.append(("203.0.113.70", "POST", "200", _ts(t0, 1200 + k * 2), "/object/list/docs-bucket"))

    # Attacker H (192.0.2.0/24 rotating campaign):
    # - 5 IPs (192.0.2.11..15) issue 25x POST 200 /object/list/docs-bucket within 3 min -> SUPA-SCAN-3 (192.0.2.0/24)
    # - 4 IPs (192.0.2.21..24) fetch 12 distinct 200 OK objects across /object/info/, direct /object/<bucket>/,
    #   and /object/public/docs-bucket/ -> SUPA-DATA-1 (192.0.2.0/24) + SUPA-DATA-2 (192.0.2.0/24, high)!
    for k in range(25):
        ip = f"192.0.2.{11 + (k % 5)}"
        rows.append((ip, "POST", "200", _ts(t0, 2000 + k * 3), "/object/list/docs-bucket"))
    for k in range(12):
        ip = f"192.0.2.{21 + (k % 4)}"
        if k < 4:
            url = f"/object/public/docs-bucket/leaked/file-{k:02d}.jpg"
        elif k < 8:
            url = f"/object/info/public/docs-bucket/leaked/file-{k:02d}.jpg"
        else:
            url = f"/object/docs-bucket/leaked/file-{k:02d}.jpg"
        rows.append((ip, "GET", "200", _ts(t0, 2200 + k * 5), url))

    with open(path, "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["ip", "method", "status", "timestamp", "url"])
        w.writerows(rows)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("scratch")
    ap.add_argument("--repo", default=str(Path(__file__).resolve().parent.parent))
    args = ap.parse_args()
    scratch, repo = Path(args.scratch), Path(args.repo)
    store = scratch / "store"
    store.mkdir(parents=True, exist_ok=True)
    os.environ["DATA_DIR"] = str(store)
    os.environ["TRIAGE_ENABLED"] = "0"
    sys.path.insert(0, str(repo))

    from app.services.case import graph_queries
    from app.services.detection import areas, rule_meta, rules, severity
    from app.services.ingest import decode, identify, logsources, pipeline, products
    from app.services.store import db, storage

    print("1. identification & decoder parity")
    csv_path = scratch / "supabase-access.csv"
    build_synthetic_csv(csv_path)
    ident = identify.identify(csv_path, "csv")
    check(ident["status"] == "supported" and ident["profile"] == "supabase-access-csv",
          f"identified as supabase-access-csv ({ident['status']}, {ident['profile']})")
    check(ident["sigma"] == {"category": "webserver"} and ident["custom"] == "supabase_access",
          f"Sigma logsource webserver + custom supabase_access ({ident['sigma']}, {ident['custom']})")

    bad_csv = scratch / "incomplete.csv"
    bad_csv.write_text("ip,method,url\n198.51.100.1,GET,/rest/v1/items\n", encoding="utf-8")
    bad_ident = identify.identify(bad_csv, "csv")
    check(bad_ident["status"] == "unrecognised", f"incomplete CSV stays unrecognised ({bad_ident['status']})")

    mapping = logsources.resolve(["ip", "method", "status", "timestamp", "url"])
    dec = decode.decode_row(
        {"ip": "198.51.100.1", "method": "POST", "status": "200",
         "timestamp": "2026-12-01T10:00:10.100000", "url": "/object/sign/docs-bucket/a.png"},
        "csv", mapping,
    )
    check(dec["program"] == "200" and dec["verdict"] == "allow"
          and dec["category"] == "POST" and dec["app"] == "/object/sign/docs-bucket/a.png",
          f"Python decoder maps status->program+verdict, method->category, url->app ({dec['program']}, {dec['verdict']})")

    print("2. end-to-end ingest, timestamps, hostnames, and all 8 rules")
    company = storage.create_company("Supabase Synth Co")
    cid = storage.create_case(
        "supabase-access.csv", "csv", csv_path.stat().st_size,
        company_id=company["company_id"],
    )["case_id"]

    pipeline.process_case(cid, csv_path, "csv")
    man = storage.load_manifest(cid)
    check(man["status"] == "ready", f"case processed cleanly ({man.get('status')}: {man.get('error')})")
    check(man.get("products") == ["supabase"], f"manifest products == ['supabase'] ({man.get('products')})")

    con = db.connect(cid)
    try:
        ts_local = con.execute(
            "SELECT ts FROM raw_events WHERE srcip = '198.51.100.1' ORDER BY row_id LIMIT 1"
        ).fetchone()[0]
        check(ts_local.hour == 12 and ts_local.minute == 0, f"zone-less ISO timestamp stays GMT+7 ({ts_local})")
        ts_utc = con.execute(
            "SELECT ts FROM raw_events WHERE srcip = '198.51.100.26'"
        ).fetchone()[0]
        check(ts_utc.hour == 10 and ts_utc.minute == 5, f"explicit Z timestamp converts to GMT+7 ({ts_utc})")

        hosts = {r[0] for r in con.execute("SELECT DISTINCT hostname FROM raw_events").fetchall()}
        check({"supabase-storage", "supabase-auth", "supabase-rest", "supabase-functions"} <= hosts,
              f"derived service hostnames populated ({sorted(h for h in hosts if h)})")

        con.execute("DELETE FROM findings")
        con.execute("INSERT INTO ioc (type, value, source, note) VALUES ('ip', '203.0.113.60', 'synth-feed', 'test listed scanner')")
        lines_out: dict = {}
        matched = rules.apply_rules(con, lines=lines_out)
        print(f"  matched rules: {matched}")

        k_src, _k_user = db.entity_sql(con, "f", "e")
        by_rule: dict[str, list[tuple]] = {}
        for rid, srcip, entity, lvl, descr, mitre in con.execute(
            f"""
            SELECT f.rid, e.srcip, {k_src}, f.lvl, f.descr, f.mitre
            FROM findings f JOIN raw_events e ON e.row_id = f.row_id
            ORDER BY f.rid, e.row_id
            """
        ).fetchall():
            by_rule.setdefault(rid, []).append((srcip, entity, lvl, descr, mitre))

        generic_fired = [r for r in by_rule if r.startswith("R")]
        check(not generic_fired, f"no generic R-rules fired on Supabase rows ({generic_fired})")

        benign_hits = [(rid, r[0], r[1]) for rid, rows in by_rule.items() for r in rows
                       if (r[0] or "").startswith("198.51.100.")]
        check(not benign_hits, f"0 false positives on 26 ordinary sources + public-assets bucket ({benign_hits})")

        # SUPA-SCAN-1: Attacker A
        scan1 = by_rule.get("SUPA-SCAN-1", [])
        check({r[0] for r in scan1} == {"203.0.113.10"} and len(scan1) == 6,
              f"SUPA-SCAN-1 flags Attacker A's 6 denied probe rows ({len(scan1)})")
        check(all(r[2] == severity.WEIGHT["low"] for r in scan1), "SUPA-SCAN-1 stays low")

        # SUPA-SCAN-2: Attacker B
        scan2 = by_rule.get("SUPA-SCAN-2", [])
        check("203.0.113.20" in {r[0] for r in scan2}, f"SUPA-SCAN-2 flags Attacker B probe-then-sign ({len(scan2)})")
        check(all(r[2] == severity.WEIGHT["high"] for r in scan2 if r[0] == "203.0.113.20"),
              "SUPA-SCAN-2 on 200 OK stays high")
        check(lines_out.get("SUPA-SCAN-2", {}).get("method") == "evidence-line",
              f"SUPA-SCAN-2 used evidence-line from >=20 benign sources")

        # SUPA-SCAN-3: Attacker G (single IP) + Attacker H (/24 distributed burst)
        scan3 = by_rule.get("SUPA-SCAN-3", [])
        scan3_entities = {r[1] for r in scan3}
        check(scan3_entities == {"203.0.113.70", "192.0.2.0/24"},
              f"SUPA-SCAN-3 flags single-IP burst and rolls /24 rotation into 192.0.2.0/24 ({sorted(scan3_entities)})")
        check(len(scan3) == 14 + 25, f"SUPA-SCAN-3 matched all 14 + 25 listing rows ({len(scan3)})")

        # SUPA-AUTH-1: Attacker C
        auth1 = by_rule.get("SUPA-AUTH-1", [])
        check({r[0] for r in auth1} == {"203.0.113.30"} and len(auth1) == 1,
              f"SUPA-AUTH-1 flags Attacker C's 200 after 5x 401/403 ({len(auth1)})")
        check(auth1[0][2] == severity.WEIGHT["high"] and auth1[0][4] == ["T1110"],
              f"SUPA-AUTH-1 is high + T1110")

        # SUPA-MAL-1: Attacker D (200 high, 404 capped to medium)
        mal1 = by_rule.get("SUPA-MAL-1", [])
        check({r[0] for r in mal1} == {"203.0.113.40"} and len(mal1) == 2,
              f"SUPA-MAL-1 flags Attacker D's 2 exploit/probe URLs ({len(mal1)})")
        lvls = sorted(r[2] for r in mal1)
        check(lvls == sorted([severity.WEIGHT["medium"], severity.WEIGHT["high"]]),
              f"SUPA-MAL-1 keeps 200 high and caps 404 to medium ({lvls})")

        # SUPA-DATA-1: Attacker E (single IP, 18 objects) + Attacker H (/24 distributed, 12 objects)
        data1 = by_rule.get("SUPA-DATA-1", [])
        data1_entities = {r[1] for r in data1}
        check(data1_entities == {"203.0.113.50", "192.0.2.0/24"},
              f"SUPA-DATA-1 flags single-IP & /24 distributed Storage harvesting ({sorted(data1_entities)})")
        check(len(data1) == 18 + 12, f"SUPA-DATA-1 matched 18 single-IP + 12 distributed rows ({len(data1)})")
        check(lines_out.get("SUPA-DATA-1", {}).get("method") == "evidence-line",
              f"SUPA-DATA-1 used evidence-line with Tukey outlier guard")

        # SUPA-DATA-2: Private bucket (docs-bucket) exposed via /object/public & /object/info/public (8 rows)
        # Rolled up under 192.0.2.0/24, HIGH, T1530; 0 hits on genuinely public `public-assets`!
        data2 = by_rule.get("SUPA-DATA-2", [])
        check({r[1] for r in data2} == {"192.0.2.0/24"} and len(data2) == 8,
              f"SUPA-DATA-2 flags 8 private-bucket /public/ hits rolled into 192.0.2.0/24 ({len(data2)}, {set(r[1] for r in data2)})")
        check(all(r[2] == severity.WEIGHT["high"] and r[4] == ["T1530"] for r in data2),
              "SUPA-DATA-2 is high + T1530")

        # SUPA-INTEL-1: Attacker F (200 only, not 403)
        intel1 = by_rule.get("SUPA-INTEL-1", [])
        check({r[0] for r in intel1} == {"203.0.113.60"} and len(intel1) == 1,
              f"SUPA-INTEL-1 flags Attacker F's 200 OK only, not 403 ({len(intel1)})")
    finally:
        con.close()

    print("3. attack graph, detection matrix & metadata")
    graph = graph_queries.build_graph(cid, limit=30)
    targets = {e["to"] for e in graph.get("edges", [])}
    check("supabase-storage" in targets and "supabase-auth" in targets,
          f"attack graph draws edges to derived Supabase service hosts ({sorted(targets)})")

    cells = {c["area"]: c for c in products.matrix(["supabase"], rules.RULE_PRODUCT, rules.RULE_SUPERSEDED)[0]["areas"]}
    rule_areas = {a for a, c in cells.items() if c["status"] == "rules"}
    na_areas = {a for a, c in cells.items() if c["status"] == "n/a"}
    check(rule_areas == {"authentication", "scanning-policy", "malware-c2", "data-apps", "threat-intel"},
          f"5 rule areas active for supabase ({sorted(rule_areas)})")
    check(na_areas == {"account-attacks", "lateral-movement", "host-activity"},
          f"3 honest n/a areas for supabase ({sorted(na_areas)})")
    check(all(not c.get("generic") for c in cells.values() if c["status"] == "rules"),
          "no generic rules remain in supabase's detection matrix")

    supa_rids = {
        "SUPA-SCAN-1", "SUPA-SCAN-2", "SUPA-SCAN-3",
        "SUPA-AUTH-1", "SUPA-MAL-1", "SUPA-DATA-1", "SUPA-DATA-2", "SUPA-INTEL-1",
    }
    check(all(r in areas.AREA_OF for r in supa_rids), "every SUPA-* rule placed in areas.AREA_OF")
    check(not rule_meta.problems(), f"rule_meta.problems() is empty ({rule_meta.problems()})")

    print("\nSUPABASE RULES OK" if not FAILED else f"\n{len(FAILED)} FAILED")
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
