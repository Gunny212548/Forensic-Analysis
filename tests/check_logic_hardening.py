"""Logic hardening verification (Step 1: 1A built-in rule fixes, 1B severity escalations, 1C ReDoS guard).

    python tests/check_logic_hardening.py [--repo DIR]
"""
from __future__ import annotations

import argparse
import sys
from datetime import datetime, timedelta
from pathlib import Path

FAILED: list[str] = []


def check(ok: bool, what: str) -> None:
    print(f"  {'ok  ' if ok else 'FAIL'} {what}")
    if not ok:
        FAILED.append(what)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default=str(Path(__file__).resolve().parent.parent))
    sys.path.insert(0, ap.parse_args().repo)

    import duckdb

    from app.services.detection import intel, rules, rules_fortigate, severity
    from app.services.ingest import custom_profiles
    from app.services.store import db

    t0 = datetime(2026, 8, 1, 9, 0, 0)

    # ------------------------------------------------------------------ 1. FortiGate sessionid=0
    print("1. FortiGate sessionid=0 collapse fix")
    con = duckdb.connect()
    con.execute(db.SCHEMA)
    con.execute("ALTER TABLE raw_events ADD COLUMN product VARCHAR")
    rows = []
    # 5 denied packets with sessionid=0 spaced 5s apart -> MUST stay 5 distinct rows!
    for i in range(5):
        rows.append((i, t0 + timedelta(seconds=i * 5), "10.0.0.5", "1.2.3.4", "443", "deny", "fortigate",
                     "action=deny sessionid=0 duration=0 sentbyte=0"))
    # 3 stats/end logs for real sessionid=999 spaced 10s apart -> MUST collapse to 1 row!
    for i in range(3):
        rows.append((10 + i, t0 + timedelta(seconds=i * 10), "10.0.0.5", "1.2.3.4", "443", "allow", "fortigate",
                     f"action=close sessionid=999 duration={i * 10} sentbyte={1000 * (i + 1)}"))
    con.executemany(
        "INSERT INTO raw_events (row_id, ts, srcip, dstip, dstport, verdict, product, raw) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        rows,
    )
    kept = [r[0] for r in con.execute(rules_fortigate.CONNECTIONS).fetchall()]
    check(sorted(kept) == [0, 1, 2, 3, 4, 12],
          f"FortiGate keeps all 5 sessionid=0 deny rows and collapses sessionid=999 to last row ({sorted(kept)})")

    # ------------------------------------------------------------------ 2. Check Point CP-MAL-2 unquoted syslog
    print("2. Check Point CP-MAL-2 unquoted + quoted syslog")
    con = duckdb.connect()
    con.execute(db.SCHEMA)
    intel.create_table(con)
    con.execute("ALTER TABLE raw_events ADD COLUMN product VARCHAR")
    con.executemany(
        "INSERT INTO raw_events (row_id, ts, srcip, dstip, verdict, product, raw) VALUES (?, ?, ?, ?, ?, ?, ?)",
        [
            (0, t0, "10.0.0.2", "198.51.100.1", "detect", "checkpoint",
             'product:""Anti-Bot"";protection_name:""C2.Bot"";severity:""High"";'),
            (1, t0 + timedelta(seconds=5), "10.0.0.3", "198.51.100.2", "prevent", "checkpoint",
             "product:Anti-Bot;protection_name:C2.Unquoted;severity:Critical;"),
        ],
    )
    rules.apply_rules(con, rules=[(r, s) for r, s in rules.RULES if r == "CP-MAL-2"])
    cp_rows = sorted(con.execute("SELECT row_id, lvl FROM findings WHERE rid = 'CP-MAL-2'").fetchall())
    check(cp_rows == [(0, severity.WEIGHT["high"]), (1, severity.WEIGHT["medium"])],
          f"CP-MAL-2 matches both quoted (detect->high) and unquoted (prevent->medium) syslog ({cp_rows})")

    # ------------------------------------------------------------------ 3. Supabase SUPA-DATA-2 & SUPA-AUTH-1
    print("3. Supabase SUPA-DATA-2 (400 public bucket) & SUPA-AUTH-1 same-second tie-breaker")
    con = duckdb.connect()
    con.execute(db.SCHEMA)
    intel.create_table(con)
    con.execute("ALTER TABLE raw_events ADD COLUMN product VARCHAR")
    s_rows = [
        # Public bucket with 400 (Object not found) + 200 fetches -> MUST NOT trigger SUPA-DATA-2!
        (0, t0, "198.51.100.1", "400", "deny", "/object/public/public-imgs/missing.png", "supabase"),
        (1, t0 + timedelta(seconds=1), "198.51.100.1", "200", "allow", "/object/public/public-imgs/logo.png", "supabase"),
        # Private bucket with 403 on /public/ + 200 -> MUST trigger SUPA-DATA-2!
        (2, t0, "198.51.100.2", "403", "deny", "/object/public/secret-docs/a.pdf", "supabase"),
        (3, t0 + timedelta(seconds=1), "198.51.100.2", "200", "allow", "/object/public/secret-docs/a.pdf", "supabase"),
        # SUPA-AUTH-1 same-second causal inversion: 200 at row_id=10 followed by 5x 401 at same ts -> MUST NOT fire!
        (10, t0 + timedelta(minutes=10), "203.0.113.80", "200", "allow", "/rest/v1/items", "supabase"),
    ]
    for k in range(5):
        s_rows.append((11 + k, t0 + timedelta(minutes=10), "203.0.113.80", "401", "deny", "/auth/v1/token", "supabase"))
    con.executemany(
        "INSERT INTO raw_events (row_id, ts, srcip, program, verdict, app, product) VALUES (?, ?, ?, ?, ?, ?, ?)",
        s_rows,
    )
    rules.apply_rules(con, rules=[(r, s) for r, s in rules.RULES if r in ("SUPA-DATA-2", "SUPA-AUTH-1")])
    d2_rows = [r[0] for r in con.execute("SELECT row_id FROM findings WHERE rid = 'SUPA-DATA-2'").fetchall()]
    a1_rows = [r[0] for r in con.execute("SELECT row_id FROM findings WHERE rid = 'SUPA-AUTH-1'").fetchall()]
    check(d2_rows == [3], f"SUPA-DATA-2 ignores 400 on public bucket and flags 403-inferred private bucket ({d2_rows})")
    check(a1_rows == [], f"SUPA-AUTH-1 prevents same-second causal-inversion FP ({a1_rows})")

    # ------------------------------------------------------------------ 4. Shared Auth LNX-AUTH-1 owner cap & 24h window
    print("4. Shared Auth *-AUTH-1 owner cap + 24h upper window")
    con = duckdb.connect()
    con.execute(db.SCHEMA)
    intel.create_table(con)
    con.execute("ALTER TABLE raw_events ADD COLUMN product VARCHAR")
    a_rows = [
        # Owner bob signed in before failures, then 5 fails, then login -> flagged at MEDIUM (4)!
        (0, t0, "10.0.0.7", "bob", "auth_success", "linux", "2026-08-01T09:00:00Z sshd[1]: Accepted password for bob from 10.0.0.7 port 50000 ssh2"),
    ]
    for k in range(5):
        a_rows.append((1 + k, t0 + timedelta(minutes=10 + k), "10.0.0.7", "bob", "auth_failed", "linux",
                       f"2026-08-01T09:{10+k:02d}:00Z sshd[{10+k}]: Failed password for bob from 10.0.0.7 port {50001+k} ssh2"))
    a_rows.append((10, t0 + timedelta(minutes=20), "10.0.0.7", "bob", "auth_success", "linux",
                   "2026-08-01T09:20:00Z sshd[20]: Accepted password for bob from 10.0.0.7 port 50020 ssh2"))
    # Attacker root: 5 fails then login 5m later (HIGH=8) + login 48h later (NOT flagged!)
    for k in range(5):
        a_rows.append((20 + k, t0 + timedelta(minutes=30 + k), "203.0.113.5", "root", "auth_failed", "linux",
                       f"2026-08-01T09:{30+k:02d}:00Z sshd[{30+k}]: Failed password for root from 203.0.113.5 port {51000+k} ssh2"))
    a_rows.append((30, t0 + timedelta(minutes=40), "203.0.113.5", "root", "auth_success", "linux",
                   "2026-08-01T09:40:00Z sshd[40]: Accepted password for root from 203.0.113.5 port 51040 ssh2"))
    a_rows.append((31, t0 + timedelta(hours=48), "203.0.113.5", "root", "auth_success", "linux",
                   "2026-08-03T09:00:00Z sshd[41]: Accepted password for root from 203.0.113.5 port 51041 ssh2"))
    con.executemany(
        "INSERT INTO raw_events (row_id, ts, srcip, username, action, product, raw) VALUES (?, ?, ?, ?, ?, ?, ?)",
        a_rows,
    )
    rules.apply_rules(con, rules=[(r, s) for r, s in rules.RULES if r.startswith("LNX-")])
    auth_res = dict(con.execute("SELECT row_id, lvl FROM findings WHERE rid = 'LNX-AUTH-1'").fetchall())
    check(auth_res == {10: severity.WEIGHT["medium"], 30: severity.WEIGHT["high"]},
          f"LNX-AUTH-1 caps likely-owner bob to medium (4), keeps root high (8), and drops 48h login ({auth_res})")
    # 4b. LNX-BRUTE-4 causal ok filter: dynamic VPN typo (30s before ok) excluded; delayed eventual success (+48h) still caught!
    con.execute("CREATE OR REPLACE TEMP TABLE lnx_b5_attempts (attempt_id INT, event_no INT)")
    con.execute("CREATE OR REPLACE TEMP TABLE lnx_b5_epochs (epoch INT, first_event INT, last_event INT, start_ts TIMESTAMP, end_ts TIMESTAMP)")
    con.execute("CREATE OR REPLACE TEMP TABLE lnx_attempts (attempt_id INT, ts TIMESTAMP, source VARCHAR, source_kind VARCHAR, account VARCHAR, outcome VARCHAR)")
    con.execute("CREATE OR REPLACE TEMP TABLE lnx_attempt_rows (attempt_id INT, row_id INT)")
    con.executemany(
        "INSERT INTO lnx_attempts VALUES (?, ?, ?, 'address', ?, ?)",
        [
            (101, t0 + timedelta(hours=1), "10.20.200.99", "carol", "fail"),
            (102, t0 + timedelta(hours=1, seconds=30), "10.20.200.99", "carol", "success"),
            (103, t0 + timedelta(hours=1), "198.51.100.88", "dave", "fail"),
            (104, t0 + timedelta(hours=49), "198.51.100.88", "dave", "success"),
        ],
    )
    con.executemany("INSERT INTO lnx_attempt_rows VALUES (?, ?)", [(101, 101), (102, 102), (103, 103), (104, 104)])
    con.executemany("INSERT INTO lnx_b5_attempts VALUES (?, ?)", [(101, 1), (103, 1)])
    con.execute("INSERT INTO lnx_b5_epochs VALUES (1, 1, 1, ?, ?)", [t0, t0 + timedelta(days=7)])
    con.execute("DELETE FROM findings WHERE rid = 'LNX-BRUTE-4'")
    b4_sql = dict(rules.RULES)["LNX-BRUTE-4"]
    con.execute(b4_sql, {"note": "test-cusum"})
    b4_rows = [r[0] for r in con.execute("SELECT row_id FROM findings WHERE rid = 'LNX-BRUTE-4'").fetchall()]
    check(b4_rows == [103],
          f"LNX-BRUTE-4 excludes dynamic-VPN typo (30s to ok) and catches delayed eventual-success attack ({b4_rows})")

    # ------------------------------------------------------------------ 5. R2007 business-hours beacon (overnight gap <= 3600)
    print("5. R2007 business-hours C2 beacon across overnight silence")
    con = duckdb.connect()
    con.execute(db.SCHEMA)
    intel.create_table(con)
    con.execute("ALTER TABLE raw_events ADD COLUMN product VARCHAR")
    b_rows = []
    # Day 1: 20 callbacks every 120s; Day 2 (14h later): 20 callbacks every 120s -> 38 valid intervals <= 3600s!
    for i in range(20):
        b_rows.append((i, t0 + timedelta(seconds=i * 120), "10.0.1.9", "198.51.100.55", "allow"))
    for i in range(20):
        b_rows.append((20 + i, t0 + timedelta(hours=14, seconds=i * 120), "10.0.1.9", "198.51.100.55", "allow"))
    con.executemany("INSERT INTO raw_events (row_id, ts, srcip, dstip, verdict) VALUES (?, ?, ?, ?, ?)", b_rows)
    m = rules.apply_rules(con, rules=[(r, s) for r, s in rules.RULES if r == "R2007"])
    check(m.get("R2007") == 40, f"R2007 catches business-hours C2 beacon across 14h overnight silence ({m})")

    # ------------------------------------------------------------------ 6. Windows WIN-HOST-2, WIN-INTEL-2, WIN-LAT-3
    print("6. Windows WIN-HOST-2 (AV exclusion + 5m window), WIN-INTEL-2 (success=high), WIN-LAT-3 (medium)")
    con = duckdb.connect()
    con.execute(db.SCHEMA)
    intel.create_table(con)
    con.execute("ALTER TABLE raw_events ADD COLUMN product VARCHAR")
    con.execute("INSERT INTO ioc VALUES ('185.220.101.9', 'ip', 'feodo', 'C2')")
    w_raw = []
    w_ev = []

    def add_win(rid, ts, prov, eid, host, data, srcip=None, user=None, action=None):
        w_raw.append((rid, ts, srcip, user, host, action, "windows", "x"))
        w_ev.append((rid, ts, prov, "Sysmon" if "Sysmon" in prov else "Security", eid, host, data))

    sysmon = "Microsoft-Windows-Sysmon"
    sec = "Microsoft-Windows-Security-Auditing"
    # 6a. MsMpEng opens LSASS + writes file 2s later -> MUST be excluded!
    add_win(0, t0, sysmon, 10, "pc1.corp.local",
            {"SourceProcessGUID": "{g1}", "SourceImage": r"C:\ProgramData\Microsoft\Windows Defender\Platform\MsMpEng.exe",
             "TargetImage": r"C:\Windows\System32\lsass.exe", "GrantedAccess": "0x1010", "SourceUser": r"NT AUTHORITY\SYSTEM"})
    add_win(1, t0 + timedelta(seconds=2), sysmon, 11, "pc1.corp.local",
            {"ProcessGuid": "{g1}", "TargetFilename": r"C:\ProgramData\Microsoft\Windows Defender\Scans\mpcache.bin"})
    # 6b. Unknown process opens LSASS then writes file 2 HOURS later -> MUST be excluded (>5m window)!
    add_win(2, t0, sysmon, 10, "pc1.corp.local",
            {"SourceProcessGUID": "{g2}", "SourceImage": r"C:\Tools\diag.exe",
             "TargetImage": r"C:\Windows\System32\lsass.exe", "GrantedAccess": "0x1010", "SourceUser": r"CORP\adm"})
    add_win(3, t0 + timedelta(hours=2), sysmon, 11, "pc1.corp.local",
            {"ProcessGuid": "{g2}", "TargetFilename": r"C:\Temp\out.log"})
    # 6c. procdump opens LSASS then writes .dmp 5s later -> MUST fire HIGH!
    add_win(4, t0, sysmon, 10, "pc1.corp.local",
            {"SourceProcessGUID": "{g3}", "SourceImage": r"C:\Tools\procdump.exe",
             "TargetImage": r"C:\Windows\System32\lsass.exe", "GrantedAccess": "0x1fffff", "SourceUser": r"CORP\eve"})
    add_win(5, t0 + timedelta(seconds=5), sysmon, 11, "pc1.corp.local",
            {"ProcessGuid": "{g3}", "TargetFilename": r"C:\Tools\lsass.dmp"})
    # 6d. WIN-INTEL-2: failed (medium=4) vs succeeded (high=8) from listed IP
    add_win(6, t0, sec, 4625, "dc01.corp.local",
            {"TargetUserName": "alice", "Status": "0xc000006d", "SubStatus": "0xc000006a", "LogonType": "3", "IpAddress": "185.220.101.9"},
            srcip="185.220.101.9", user="alice", action="auth_failed")
    add_win(7, t0 + timedelta(seconds=10), sec, 4624, "dc01.corp.local",
            {"TargetUserName": "alice", "TargetLogonId": "0x1234", "LogonType": "3", "IpAddress": "185.220.101.9", "AuthenticationPackageName": "NTLM"},
            srcip="185.220.101.9", user="alice", action="auth_success")
    con.executemany(
        "INSERT INTO raw_events (row_id, ts, srcip, username, hostname, action, product, raw) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        w_raw,
    )
    con.executemany(
        "INSERT INTO win_events (row_id, time_created, provider, channel, event_id, computer, data) VALUES (?, ?, ?, ?, ?, ?, ?)",
        w_ev,
    )
    rules.apply_rules(con, rules=[(r, s) for r, s in rules.RULES if r in ("WIN-BRUTE-1", "WIN-HOST-2", "WIN-INTEL-2")])
    h2_rows = sorted(r[0] for r in con.execute("SELECT row_id FROM findings WHERE rid = 'WIN-HOST-2'").fetchall())
    i2_lvls = dict(con.execute("SELECT row_id, lvl FROM findings WHERE rid = 'WIN-INTEL-2'").fetchall())
    check(h2_rows == [4, 5], f"WIN-HOST-2 skips MsMpEng & 2h-late write, catches procdump 5s dump ({h2_rows})")
    check(i2_lvls == {6: severity.WEIGHT["medium"], 7: severity.WEIGHT["high"]},
          f"WIN-INTEL-2 scores failed=medium (4) and succeeded=high (8) ({i2_lvls})")
    check(rules.RULE_LEVEL["WIN-LAT-3"] == "medium",
          f"WIN-LAT-3 aligned to medium ({rules.RULE_LEVEL['WIN-LAT-3']})")

    # ------------------------------------------------------------------ 7. Severity Escalations (1B)
    print("7. Severity escalations (compromised-host 7d + Windows/v2, credential-compromise spray+24h, attack-breadth Sigma dedupe)")
    con = duckdb.connect()
    con.execute(db.SCHEMA)
    # 7a. compromised-host: Windows host PC1 with WIN-HOST-2 + WIN-HOST-3 (high) within 2 days -> CRITICAL
    # 7b. compromised-host: host 10.0.9.1 with R3007 + R4004 within 1 day -> CRITICAL
    # 7c. compromised-host: host 10.0.9.2 with R2007 day 0 + R3001 day 30 -> NOT escalated (>7d)!
    # 7d. compromised-host: host PC2 with quarantined WIN-MAL-2 (med) + blocked tamper WIN-HOST-3 (med) -> NOT escalated!
    # 7e. credential-compromise: R2009 spray + login 1h later (mixed case Alice/alice) -> escalated; 48h later -> NOT!
    # 7f. attack-breadth: 5 overlapping SIGMA-* rules on same tactic + 2 other tactics -> only 3 effective rules (<4), NOT escalated!
    e_raw = [
        (0, t0, None, None, "pc1.corp.local", None, None),
        (1, t0 + timedelta(days=2), None, None, "pc1.corp.local", None, None),
        (2, t0, "10.0.9.1", None, None, None, "allow"),
        (3, t0 + timedelta(hours=3), "10.0.9.1", None, None, None, "allow"),
        (4, t0, "10.0.9.2", None, None, None, "allow"),
        (5, t0 + timedelta(days=30), "10.0.9.2", None, None, None, "allow"),
        (6, t0, None, None, "pc2.corp.local", None, None),
        (7, t0 + timedelta(hours=1), None, None, "pc2.corp.local", None, None),
        (8, t0, "203.0.113.90", "Alice", None, "auth_failed", None),
        (9, t0 + timedelta(hours=1), "203.0.113.90", "alice", None, "auth_success", None),
        (10, t0, "203.0.113.91", "lateuser", None, "auth_failed", None),
        (11, t0 + timedelta(hours=48), "203.0.113.91", "lateuser", None, "auth_success", None),
        (12, t0, "10.0.9.9", None, None, None, None),
        (13, t0 + timedelta(minutes=1), "10.0.9.9", None, None, None, None),
        (14, t0 + timedelta(minutes=2), "10.0.9.9", None, None, None, None),
    ]
    con.executemany(
        "INSERT INTO raw_events (row_id, ts, srcip, username, hostname, action, verdict) VALUES (?, ?, ?, ?, ?, ?, ?)",
        e_raw,
    )
    e_finds = [
        (0, "WIN-HOST-2", severity.WEIGHT["high"], "d", ["T1003.001"], "", ""),
        (1, "WIN-HOST-3", severity.WEIGHT["high"], "d", ["T1685"], "PC1", ""),
        (2, "R3007", severity.WEIGHT["high"], "d", ["T1071"], None, None),
        (3, "R4004", severity.WEIGHT["high"], "d", ["T1071.004"], None, None),
        (4, "R2007", severity.WEIGHT["high"], "d", ["T1071"], None, None),
        (5, "R3001", severity.WEIGHT["medium"], "d", ["T1041"], None, None),
        (6, "WIN-MAL-2", severity.WEIGHT["medium"], "d", [], "PC2", ""),
        (7, "WIN-HOST-3", severity.WEIGHT["medium"], "d", ["T1685"], "PC2", ""),
        (8, "R2009", severity.WEIGHT["medium"], "d", ["T1110.003"], None, None),
        (10, "R2009", severity.WEIGHT["medium"], "d", ["T1110.003"], None, None),
        # 5 SIGMA rules on defense_evasion (T1070) + 1 recon (T1595) + 1 c2 (T1071) -> 3 tactics, 3 deduplicated rules (<4)!
        (12, "SIGMA-00000000-0000-0000-0000-000000000001", severity.WEIGHT["medium"], "d", ["T1070"], None, None),
        (12, "SIGMA-00000000-0000-0000-0000-000000000002", severity.WEIGHT["medium"], "d", ["T1070"], None, None),
        (12, "SIGMA-00000000-0000-0000-0000-000000000003", severity.WEIGHT["medium"], "d", ["T1070"], None, None),
        (12, "SIGMA-00000000-0000-0000-0000-000000000004", severity.WEIGHT["medium"], "d", ["T1070"], None, None),
        (13, "R-X1", severity.WEIGHT["medium"], "d", ["T1595"], None, None),
        (14, "R-X2", severity.WEIGHT["medium"], "d", ["T1071"], None, None),
    ]
    con.executemany("INSERT INTO findings VALUES (?, ?, ?, ?, ?, ?, ?)", e_finds)
    severity.escalate(con)
    ch_rows = {r[0] for r in con.execute("SELECT row_id FROM escalations WHERE pattern = 'compromised-host'").fetchall()}
    cc_rows = {r[0] for r in con.execute("SELECT row_id FROM escalations WHERE pattern = 'credential-compromise'").fetchall()}
    ab_rows = {r[0] for r in con.execute("SELECT row_id FROM escalations WHERE pattern = 'attack-breadth'").fetchall()}
    check(ch_rows == {0, 1, 2, 3},
          f"compromised-host escalates Windows PC1 + v2 10.0.9.1 within 7d, skips 30d gap & medium Defender ({sorted(ch_rows)})")
    check(cc_rows == {8},
          f"credential-compromise catches R2009 spray + mixed-case login within 24h, skips 48h login ({sorted(cc_rows)})")
    check(not ab_rows,
          f"attack-breadth deduplicates overlapping same-tactic SIGMA-* rules ({sorted(ab_rows)})")

    # ------------------------------------------------------------------ 8. ReDoS Guard (1C)
    print("8. ReDoS guard (adjacent overlapping unbounded quantifiers)")
    blocked_bad = []
    for bad in (r"(?P<app>[a-z]+[a-z]+[a-z]+Z)", r"(?P<app>\w+\w+)", r"(?P<app>\d+\d+)"):
        try:
            custom_profiles.check_regex_safe(bad)
        except ValueError:
            blocked_bad.append(bad)
    check(len(blocked_bad) == 3, f"ReDoS guard rejects all 3 overlapping adjacent unbounded quantifiers ({len(blocked_bad)}/3)")
    ok_good = custom_profiles.check_regex_safe(r"(?P<srcip>\S+)\s+(?P<username>\S+)\s+(?P<action>\w+)")
    check(ok_good is not None, "ReDoS guard still allows disjoint log regexes (\\S+\\s+\\S+)")

    print("\nLOGIC HARDENING OK" if not FAILED else f"\n{len(FAILED)} FAILED")
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
