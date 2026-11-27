"""Firewall rules: Palo Alto, Check Point and FortiGate (rules_firewall.py, rules_paloalto.py,
rules_checkpoint.py, rules_fortigate.py; docs/specs/per_product_rules.md stories 2, 3 and 7).

    python tests/check_firewall_rules.py [--repo DIR]

In-memory DuckDB with hand-built Palo Alto rows whose every expected finding is
known: a horizontal scanner TRW decides after 4 refused hosts, benign sources
it decides after 4 allowed ones, a vertical scan above the line measured on the
benign pairs, a source refused on one port many times (not a scan), an allow
after refusals within the hour (and one two hours later, not flagged), a
malicious PAN-DB category and grayware (not flagged), and Check Point rows
the Palo Alto rules must never touch. Also: the no-line case under 20
legitimate members, and each line's record. Needs duckdb only.
"""

import argparse
import sys
from datetime import datetime, timedelta
from pathlib import Path

FAILED: list[str] = []


def check(ok: bool, what: str) -> None:
    print(f"  {'ok  ' if ok else 'FAIL'} {what}")
    if not ok:
        FAILED.append(what)


def build(con, benign: int):
    from app.services.detection import intel
    from app.services.store import db

    con.execute(db.SCHEMA)
    intel.create_table(con)
    con.execute("ALTER TABLE raw_events ADD COLUMN product VARCHAR")
    t0 = datetime(2026, 3, 1, 9, 0, 0)
    rows = []
    updates = []   # row ids that are Check Point update logs

    def ev(src, dst, port, verdict, sec, product="paloalto", category="any", app=None, raw=None):
        rows.append((len(rows), t0 + timedelta(seconds=sec), src, dst,
                     None if port is None else str(port), verdict, category, product, app, raw))

    # Benign internal sources: each reaches 5 hosts, all allowed (TRW: benign after 4).
    for i in range(benign):
        for h in range(5):
            ev(f"10.0.{i}.1", f"10.9.0.{h}", 443, "allow", i * 60 + h)
    # Horizontal scanner from outside: 6 hosts, all refused (TRW: scanner after 4).
    for h in range(6):
        ev("198.51.100.7", f"10.9.1.{h}", 22, "deny", 5000 + h)
    # Vertical scan: one source refused on 10 ports of one host within 10 minutes.
    for p in range(10):
        ev("203.0.113.5", "10.9.2.1", 1000 + p, "deny", 6000 + p * 60)
    # Not a scan: refused 30 times on one port.
    for k in range(30):
        ev("203.0.113.6", "10.9.2.2", 3389, "deny", 7000 + k * 30)
    # Allowed after probing 3 services within the hour; refusals on 2 services then
    # an allow 2 h later; one service refused 3 times then an allow (a retry, Q71).
    for k in range(3):
        ev("203.0.113.8", "10.9.2.3", 8080 + k, "deny", 9000 + k * 60)
    ev("203.0.113.8", "10.9.2.3", 443, "allow", 9000 + 1200)
    ev("203.0.113.9", "10.9.2.4", 8080, "deny", 9000)
    ev("203.0.113.9", "10.9.2.4", 8081, "deny", 9010)
    ev("203.0.113.9", "10.9.2.4", 443, "allow", 9000 + 7200)
    for k in range(3):
        ev("203.0.113.10", "10.9.2.5", 443, "deny", 9000 + k)
    ev("203.0.113.10", "10.9.2.5", 443, "allow", 9100)
    # PAN-DB categories: malware (flagged), grayware (not).
    ev("10.0.0.1", "192.0.2.10", 443, "allow", 11000, category="malware")
    ev("10.0.0.1", "192.0.2.11", 443, "allow", 11001, category="grayware")
    # Check Point rows shaped like a scan: never a Palo Alto finding, but a
    # Check Point one - by port (Log Exporter) and by service name with no port
    # (SmartConsole, gotcha #8). Detect is neither a refusal nor an accept.
    for p in range(10):
        ev("203.0.113.50", "10.9.3.1", 2000 + p, "deny", 12000 + p, product="checkpoint")
    for k, name in enumerate(("http", "ftp", "telnet")):
        ev("203.0.113.51", "10.9.3.2", None, "drop", 12100 + k, product="checkpoint", app=name)
    for h in range(6):
        ev("203.0.113.52", f"10.9.4.{h}", 443, "detect", 12200 + h, product="checkpoint")
    # Ordinary first, a sweep weeks later (the QakBot host of the Check Point
    # quarter): 5 allowed new hosts, a refused repeat, then 10 refused new hosts.
    # TRW decides benign, restarts, then decides scanner - only the sweep is flagged.
    for h in range(5):
        ev("10.0.77.7", f"10.8.0.{h}", 443, "allow", 14000 + h)
    ev("10.0.77.7", "10.8.0.0", 8443, "deny", 14100)
    for h in range(10):
        ev("10.0.77.7", f"10.8.1.{h}", 445, "deny", 14000 + 86400 * 20 + h)
    # Check Point Threat Prevention verdicts (CP-MAL-2), as Log Exporter records -
    # the CSV doubles the quotes (gotcha #59). URL Filtering's Detect is a
    # certificate note, not a threat blade.
    ev("10.0.88.8", "198.51.100.66", 443, "prevent", 15000, product="checkpoint",
       raw='[action:""Prevent""; product:""Anti-Bot""; protection_name:""Qakbot.TC.a""; severity:""Critical""]')
    ev("198.51.100.67", "203.0.113.10", 443, "detect", 15001, product="checkpoint",
       raw='[action:""Detect""; product:""IPS""; protection_name:""Apache Log4j RCE (CVE-2021-44228)""]')
    ev("10.0.88.9", "192.0.2.80", 443, "detect", 15002, product="checkpoint",
       raw='[action:""Detect""; product:""URL Filtering""; certificate_validation:""Unreached OCSP""]')
    # Q142 (with a fleet only - the no-line case keeps its 17 members): every one of 25 internal
    # hosts reaches 198.51.100.220, one of them on a 5-minute timer - more than half the internal
    # hosts reach it, the organisation's, not a rare destination; a host alone on the same timer
    # to another destination is a beacon.
    if benign >= 25:
        for i in range(25):
            ev(f"10.0.{i}.1", "198.51.100.220", 443, "allow", 18000 + i)
        for k in range(40):
            ev("10.0.0.1", "198.51.100.220", 443, "allow", 19000 + k * 300)
        for k in range(40):
            ev("10.0.1.1", "198.51.100.221", 443, "allow", 19000 + k * 300)
    # A Log Exporter connection's update logs (gotcha #59): 40 `log_update` rows, no verdict, every
    # 120 s after the accepted record - one connection, never a beacon (D17, gotcha #90).
    rows.append((len(rows), t0 + timedelta(seconds=17000), "10.0.66.6", "198.51.100.210", "443", "accept",
                 "any", "checkpoint", None, '[loguid:""{0x1,0x2}""]'))
    for k in range(1, 41):
        rows.append((len(rows), t0 + timedelta(seconds=17000 + k * 120), "10.0.66.6", "198.51.100.210", "443",
                     None, "any", "checkpoint", None, '[loguid:""{0x1,0x2}""]'))
        updates.append(len(rows) - 1)
    # A user refused at six blocked web sites in a row: going out, not scanning the site.
    for h in range(6):
        ev("10.0.99.9", f"198.51.100.{100 + h}", 443, "deny", 16000 + h)
    # A client refused on three remote-access ports of one internet host within minutes - the
    # policy blocking AnyDesk / TeamViewer, not a scan of the site (Q139).
    for k, port in enumerate((6568, 5938, 7070)):
        ev("10.0.99.8", "198.51.100.150", port, "deny", 16100 + k * 60)
    # Cisco has no rule set yet: its scan is still the generic R2002's (story 4).
    for p in range(10):
        ev("203.0.113.60", "10.9.5.1", 3000 + p, "deny", 13000 + p, product="cisco")

    # FortiGate (story 7, gotcha #90): rows as its traffic log writes them, `sessionid` and
    # `duration` in raw. A vertical scan of refused sessions (no shared id).
    def fgt(src, dst, port, verdict, sec, sid, dur=0, logid="0000000013"):
        ev(src, dst, port, verdict, sec, product="fortigate",
           raw=f'logid="{logid}" type="traffic" subtype="forward" srcip={src} dstip={dst} sessionid={sid} '
               f'action="{verdict}" duration={dur} sentbyte=100')
    for p in range(10):
        fgt("203.0.113.61", "10.9.6.1", 4000 + p, "deny", 20000 + p, sid=900000 + p)
    # One long allowed session: a statistics log (message 20) every 120 s for 80 minutes, then its
    # end log - one connection. Over its rows it is R2007's beacon (40 intervals, jitter 0).
    for k in range(1, 41):
        fgt("10.0.55.5", "198.51.100.200", 443, "allow", 30000 + k * 120, sid=777, dur=k * 120, logid="0000000020")
    fgt("10.0.55.5", "198.51.100.200", 443, "allow", 30000 + 41 * 120, sid=777, dur=41 * 120)
    # A beacon: 40 short sessions every 300 s, each its own id.
    for k in range(40):
        fgt("10.0.55.6", "198.51.100.201", 443, "allow", 40000 + k * 300, sid=800000 + k, dur=1)
    # A session id reused a day later for the same tuple: two sessions, both kept.
    fgt("10.0.55.7", "198.51.100.202", 443, "allow", 50000, sid=555, dur=5)
    fgt("10.0.55.7", "198.51.100.202", 443, "allow", 50000 + 86400, sid=555, dur=5)
    # Failed connection attempts (ip-conn, message 11) are neither refusals nor allows.
    for h in range(6):
        fgt("203.0.113.62", f"10.9.7.{h}", 445, "ip-conn", 60000 + h, sid=910000 + h, logid="0000000011")
    con.executemany("INSERT INTO raw_events (row_id, ts, srcip, dstip, dstport, verdict, category, "
                    "product, app, raw) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", rows)
    con.execute("UPDATE raw_events SET action = 'log_update' WHERE list_contains(?, row_id)", [updates])
    if benign >= 25:
        # D1 (P6, Q70): the 25 benign hosts each send 200 KB to 198.51.100.230, which they all reach - the
        # line's members; one of them also uploads 20 MB there (a big upload to a common service: not
        # flagged). 10.0.5.1, alone, sends 3 x 20 MB to 198.51.100.231 within half an hour (flagged).
        n = con.execute("SELECT max(row_id) + 1 FROM raw_events").fetchone()[0]
        data = [(n + i, t0 + timedelta(seconds=21000 + i), f"10.0.{i}.1", "198.51.100.230", 200_000)
                for i in range(25)]
        data.append((n + 25, t0 + timedelta(seconds=21100), "10.0.6.1", "198.51.100.230", 20_000_000))
        data += [(n + 26 + k, t0 + timedelta(seconds=22000 + k * 600), "10.0.5.1", "198.51.100.231", 20_000_000)
                 for k in range(3)]
        con.executemany("INSERT INTO raw_events (row_id, ts, srcip, dstip, dstport, verdict, product, bytes_sent) "
                        "VALUES (?, ?, ?, ?, '443', 'allow', 'paloalto', ?)", data)


def findings(con, rid):
    return {r[0] for r in con.execute(
        "SELECT DISTINCT r.srcip FROM findings f JOIN raw_events r USING (row_id) WHERE f.rid = ?",
        [rid]).fetchall()}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default=str(Path(__file__).resolve().parent.parent))
    sys.path.insert(0, ap.parse_args().repo)
    import duckdb

    from app.services.detection import lines, rules

    print("the line arithmetic")
    check(abs(lines.TRW_UPPER - 4.595) < 0.001 and abs(lines.LLR_FAILURE - 1.386) < 0.001,
          "TRW: ln(0.99/0.01) upper bound, ln(0.8/0.2) per failure - 4 failures decide")

    print("with 25 benign sources (a line is measured)")
    con = duckdb.connect()
    build(con, 25)
    rec: dict = {}
    matched = rules.apply_rules(con, lines=rec)
    check(findings(con, "PAN-SCAN-2") == {"198.51.100.7", "10.0.77.7"},
          f"horizontal scanners ({findings(con, 'PAN-SCAN-2')})")
    check(matched.get("PAN-SCAN-2") == 6 + 10, f"its 6 refused rows, and the later sweep's 10 ({matched.get('PAN-SCAN-2')})")
    swept = {r[0] for r in con.execute(
        "SELECT r.dstip FROM findings f JOIN raw_events r USING (row_id) WHERE f.rid = 'PAN-SCAN-2' "
        "AND r.srcip = '10.0.77.7'").fetchall()}
    check(swept == {f"10.8.1.{h}" for h in range(10)},
          "a host ordinary for weeks is decided again: its later sweep is a scan, its earlier refusal is not")
    trw = rec["PAN-SCAN-2"]
    check(trw["sources"]["scanner"] == 2 and trw["sources"]["benign"] == 25,
          f"TRW decisions recorded ({trw['sources']})")
    check(trw["measured_success_benign"] == 1.0 and trw["assumption_holds"],
          "benign success ratio measured beside the paper's 0.8")
    vertical = {"203.0.113.5", "203.0.113.8", "203.0.113.9"}  # the probes refused on 2+ ports too
    check(findings(con, "PAN-SCAN-1") == vertical,
          f"vertical scans: 2+ distinct refused ports, never one port repeated ({findings(con, 'PAN-SCAN-1')})")
    check(matched.get("PAN-SCAN-1") == 15, f"their 10 + 3 + 2 refused rows ({matched.get('PAN-SCAN-1')})")
    s1 = rec["PAN-SCAN-1"]
    check(s1["method"] == "evidence-line" and s1["members"] == 179 and s1["above"] == 0 and s1["minimum"] == 2,
          f"line over 179 benign pairs (25 x 5, 10.0.0.1's two category rows, 25 to the Q142 destination, "
          f"10.0.1.1's beacon, 25 + 1 of the D1 data), p99 0 -> the 2-port minimum decides ({s1['members']}, {s1['above']})")
    check(findings(con, "PAN-SCAN-3") == {"203.0.113.8"},
          f"allowed after probing within the hour only - not 2 h later, not a retry ({findings(con, 'PAN-SCAN-3')})")
    check("10.0.99.8" not in findings(con, "PAN-SCAN-1"),
          "an internal client refused on three ports of an internet host is the policy, not a scan (Q139)")
    check(findings(con, "PAN-MAL-2") == {"10.0.0.1"} and matched.get("PAN-MAL-2") == 1,
          "malware category flagged, grayware not")
    pan = con.execute("SELECT count(*) FROM findings f JOIN raw_events r USING (row_id) "
                      "WHERE f.rid LIKE 'PAN-%' AND r.product <> 'paloalto'").fetchone()[0]
    check(pan == 0, "no Palo Alto rule touched a Check Point row")
    check(findings(con, "CP-SCAN-1") == {"203.0.113.50", "203.0.113.51"},
          f"Check Point vertical scans, by port and by service name ({findings(con, 'CP-SCAN-1')})")
    mal = dict(con.execute("SELECT r.srcip, f.mitre FROM findings f JOIN raw_events r USING (row_id) "
                           "WHERE f.rid = 'CP-MAL-2'").fetchall())
    check(mal == {"10.0.88.8": ["T1071"], "198.51.100.67": ["T1190"]},
          f"Threat Prevention verdicts: Anti-Bot (T1071), IPS from outside (T1190), not URL Filtering's Detect ({mal})")
    lvl = dict(con.execute("SELECT r.verdict, f.lvl FROM findings f JOIN raw_events r USING (row_id) "
                           "WHERE f.rid = 'CP-MAL-2'").fetchall())
    from app.services.detection.severity import WEIGHT
    check(lvl == {"prevent": WEIGHT["medium"], "detect": WEIGHT["high"]},
          "a Prevent is capped at medium, a Detect (it passed) stays high")
    check(not findings(con, "CP-SCAN-2") and rec["CP-SCAN-2"]["sources"]["scanner"] == 0,
          "six Detect verdicts are no scan: neither refusals nor accepts")
    check("10.0.66.6" not in findings(con, "CP-MAL-1"),
          "a Check Point connection's 40 update logs are one connection, not a beacon")
    check(con.execute("SELECT count(*) FROM product_sessions_checkpoint s JOIN raw_events r USING (row_id) "
                      "WHERE r.action = 'log_update'").fetchone()[0] == 0,
          "Check Point's rules read no update log")
    mal = {r[0] for r in con.execute("SELECT DISTINCT r.dstip FROM findings f JOIN raw_events r USING (row_id) "
                                     "WHERE f.rid = 'PAN-MAL-1'").fetchall()}
    check("198.51.100.221" in mal and "198.51.100.220" not in mal,
          f"a beacon to a destination all 25 internal hosts reach is the organisation's; one alone is a beacon (Q142, {mal})")
    left = {x["destination"] for x in rec["PAN-MAL-1"]["left_out"]}
    check("198.51.100.220" in left and "198.51.100.221" not in left,
          "the destinations left out are named on the line record")
    check(findings(con, "PAN-DATA-1") == {"10.0.5.1"} and matched.get("PAN-DATA-1") == 3,
          f"60 MB within half an hour to a destination one host reaches is flagged; 20 MB to one all 25 reach is not "
          f"({findings(con, 'PAN-DATA-1')}, {matched.get('PAN-DATA-1')})")
    r3001 = con.execute("SELECT count(*) FROM findings f JOIN raw_events r USING (row_id) "
                        "WHERE f.rid = 'R3001' AND r.product = 'paloalto'").fetchone()[0]
    check(r3001 == 0, "R3001 no longer runs on Palo Alto's rows (DATA-1 replaces it)")
    check(rec["PAN-DATA-1"]["method"] == "evidence-line" and rec["PAN-DATA-1"]["minimum"] == 1_000_000,
          f"the line from the pairs to common destinations, at least 1 MB ({rec['PAN-DATA-1'].get('members')} members)")
    check(findings(con, "R2002") == {"203.0.113.60"},
          f"the generic port scan runs only where no product rule replaces it ({findings(con, 'R2002')})")
    from app.services.ingest import products
    cells = {c["area"]: c for c in products.matrix(["paloalto", "fortigate"], rules.RULE_PRODUCT,
                                                   rules.RULE_SUPERSEDED)[0]["areas"]}
    check(cells["scanning-policy"]["rules"] == ["PAN-SCAN-1", "PAN-SCAN-2", "PAN-SCAN-3"]
          and not cells["scanning-policy"]["generic"],
          f"Palo Alto's scanning area lists its own rules only ({cells['scanning-policy']['rules']})")
    cisco = {c["area"]: c for c in products.matrix(["cisco"], rules.RULE_PRODUCT,
                                                   rules.RULE_SUPERSEDED)[0]["areas"]}
    check(cisco["scanning-policy"]["rules"] == ["R2002", "R2003", "R2004"],
          "Cisco, with no rule set, still lists the generic rules")

    print("FortiGate: the shared rules, one row per session (story 7, gotcha #90)")
    forti = {c["area"]: c for c in products.matrix(["fortigate"], rules.RULE_PRODUCT,
                                                   rules.RULE_SUPERSEDED)[0]["areas"]}
    check(forti["scanning-policy"]["rules"] == ["FGT-SCAN-1", "FGT-SCAN-2", "FGT-SCAN-3"]
          and not forti["scanning-policy"]["generic"],
          f"FortiGate's scanning area lists its own rules ({forti['scanning-policy']['rules']})")
    check(forti["authentication"]["status"] == forti["account-attacks"]["status"] == "n/a"
          and "event log" in forti["authentication"]["reason"],
          "sign-ins are not applicable on a traffic log, with the reason")
    check(forti["data-apps"]["rules"] == ["FGT-DATA-1"] and not forti["data-apps"]["generic"],
          "data transfer: FortiGate's own DATA-1, not the generic R3001 (Q70)")
    check(findings(con, "FGT-SCAN-1") == {"203.0.113.61"}, f"vertical scan ({findings(con, 'FGT-SCAN-1')})")
    fgt_generic = con.execute("SELECT count(*) FROM findings f JOIN raw_events r USING (row_id) "
                              "WHERE r.product = 'fortigate' AND f.rid IN ('R2002', 'R2003', 'R2004', 'R2007', "
                              "'R3003', 'R3004', 'R3005')").fetchone()[0]
    check(fgt_generic == 0, "the generic rules FortiGate's replace no longer run on its rows")
    check(findings(con, "FGT-MAL-1") == {"10.0.55.6"},
          f"a beacon of 40 sessions is flagged; one long session's 40 statistics logs are not ({findings(con, 'FGT-MAL-1')})")
    kept_rows = ("SELECT r.* FROM raw_events r JOIN product_sessions_fortigate s USING (row_id)")
    sessions = dict(con.execute(f"SELECT srcip, count(*) FROM ({kept_rows}) "
                                "WHERE srcip IN ('10.0.55.5', '10.0.55.7') GROUP BY 1").fetchall())
    check(sessions == {"10.0.55.5": 1, "10.0.55.7": 2},
          f"41 logs of one session are one row; a session id reused a day later is two sessions ({sessions})")
    check([c[0] for c in con.execute("DESCRIBE product_sessions_fortigate").fetchall()] == ["row_id"],
          "the session table holds row ids only - no copy of the rows")
    kept = con.execute(f"SELECT regexp_extract(raw, 'logid=\"([0-9]+)', 1) FROM ({kept_rows}) "
                       "WHERE srcip = '10.0.55.5'").fetchone()[0]
    check(kept == "0000000013", "the session's row is its end log, with its final byte count")
    check(con.execute("SELECT count(*) FROM raw_events WHERE product = 'fortigate'").fetchone()[0] == 10 + 41 + 40 + 2 + 6,
          "every FortiGate row stays in raw_events (the Timeline) - only what the rules count changes")
    check(not findings(con, "FGT-SCAN-2") and rec["FGT-SCAN-2"]["sources"]["scanner"] == 0,
          f"six hosts tried with ip-conn are no sweep: a failed attempt is not a refusal "
          f"({rec['FGT-SCAN-2']['sources']})")
    check(con.execute(f"SELECT {rules.generic_sql(repr('PAN-MAL-1'))}").fetchone()[0] == "R2007",
          "PAN-MAL-1 counts as R2007's behaviour (escalation, VERIS)")
    tags = {(rid, src): m for rid, src, m in con.execute(
        "SELECT DISTINCT f.rid, r.srcip, f.mitre FROM findings f JOIN raw_events r USING (row_id) "
        "WHERE f.rid = 'PAN-SCAN-2' OR (f.rid = 'PAN-SCAN-1' AND r.srcip = '203.0.113.5')").fetchall()}
    check(tags == {("PAN-SCAN-1", "203.0.113.5"): ["T1595"], ("PAN-SCAN-2", "198.51.100.7"): ["T1595.001"],
                   ("PAN-SCAN-2", "10.0.77.7"): ["T1046"]},
          f"an outside source is reconnaissance, an inside one discovery ({tags})")

    print("with 3 benign sources (no line: every pair showing the behaviour)")
    con = duckdb.connect()
    build(con, 3)
    rec = {}
    rules.apply_rules(con, lines=rec)
    check(rec["PAN-SCAN-1"]["method"] == "no-line" and rec["PAN-SCAN-1"]["members"] == 17,
          f"17 legitimate pairs - no line ({rec['PAN-SCAN-1']['members']})")
    check(findings(con, "PAN-SCAN-1") == {"203.0.113.5", "203.0.113.8", "203.0.113.9"},
          "every pair with 2 or more refused ports still goes to the analyst")
    check(findings(con, "PAN-SCAN-3") == {"203.0.113.8"}, "allowed after refusals, no line")

    print("\nFIREWALL RULES OK" if not FAILED else f"\n{len(FAILED)} FAILED")
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
