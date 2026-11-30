"""Sign-in rules shared across products (rules_auth.py; docs/specs/per_product_rules.md D19) on OpenSSH
lines: Linux (rules_linux.py) and VMware ESXi (rules_esxi.py).

    python tests/check_signin_rules.py [--repo DIR]

In-memory DuckDB with hand-built rows as the decoder writes sshd lines (action, account, address, the
line in raw): an "Invalid user" joined to its "Failed password" (one attempt), rsyslog's "message
repeated N times" (N attempts), a notice with no failure after it, pam_unix's duplicate report (not an
attempt), guessing then a success, a spray of unknown names, one mistype before a success (not
guessing), the same attack on ESXi rows (its own rules, never Linux's), Entra's rows under its own rules, and rows
with no product that the generic rules still read. Needs duckdb only.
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


def build(con):
    from app.services.detection import intel
    from app.services.store import db

    con.execute(db.SCHEMA)
    intel.create_table(con)
    con.execute("ALTER TABLE raw_events ADD COLUMN product VARCHAR")
    t0 = datetime(2026, 3, 1, 22, 0, 0)
    rows = []

    def ev(product, sec, action, user, ip, msg, pid):
        rows.append((len(rows), t0 + timedelta(seconds=sec), ip, user, action, product,
                     f"2026-03-01T22:00:00Z sshd[{pid}]: {msg}"))

    for product, base in (("linux", 0), ("esxi", 100000)):
        # Guessing: root failed 10 times in 10 minutes from 203.0.113.5, then a success.
        for k in range(10):
            ev(product, base + k * 60, "auth_failed", "root", "203.0.113.5",
               f"Failed password for root from 203.0.113.5 port {50000 + k} ssh2", 1000 + k)
        ev(product, base + 700, "auth_success", "root", "203.0.113.5",
           "Accepted password for root from 203.0.113.5 port 50100 ssh2", 1100)
        # Spray: 203.0.113.6 tries five names that do not exist - each an "Invalid user" notice
        # followed by its "Failed password for invalid user" in the same sshd process.
        for k, name in enumerate(("admin", "oracle", "test", "guest", "ubuntu")):
            ev(product, base + 2000 + k * 30, "invalid_user", name, "203.0.113.6",
               f"Invalid user {name} from 203.0.113.6 port {51000 + k}", 2000 + k)
            ev(product, base + 2000 + k * 30 + 2, "auth_failed", name, "203.0.113.6",
               f"Failed password for invalid user {name} from 203.0.113.6 port {51000 + k} ssh2", 2000 + k)
        # rsyslog's reduction: one line, five attempts.
        ev(product, base + 4000, "auth_failed", "deploy", "198.51.100.9",
           "message repeated 5 times: [ Failed password for deploy from 198.51.100.9 port 52000 ssh2]", 3000)
        # A notice with no failure after it: a name tried, one attempt of its own.
        ev(product, base + 5000, "invalid_user", "scan", "198.51.100.10", "Invalid user scan from 198.51.100.10", 4000)
        # pam_unix's report of a failed check: the same attempt sshd reports - not one (gotcha #57).
        ev(product, base + 6000, "pam_auth_failure", "alice", "10.0.0.5",
           "pam_unix(sshd:auth): authentication failure; rhost=10.0.0.5 user=alice", 5000)
        # The owner: bob signs in from 10.0.0.7, later mistypes 9 times in 9 minutes, then signs in -
        # guessing by the count, but this pair signed in before the failures began (Q140).
        ev(product, base + 7000, "auth_success", "bob", "10.0.0.7",
           "Accepted password for bob from 10.0.0.7 port 54000 ssh2", 6000)
        for k in range(9):
            ev(product, base + 8000 + k * 60, "auth_failed", "bob", "10.0.0.7",
               f"Failed password for bob from 10.0.0.7 port {54100 + k} ssh2", 6100 + k)
        ev(product, base + 8600, "auth_success", "bob", "10.0.0.7",
           "Accepted password for bob from 10.0.0.7 port 54200 ssh2", 6200)
        # Ordinary work: alice mistypes once, then signs in.
        ev(product, base + 6002, "auth_failed", "alice", "10.0.0.5",
           "Failed password for alice from 10.0.0.5 port 53000 ssh2", 5000)
        ev(product, base + 6010, "auth_success", "alice", "10.0.0.5",
           "Accepted password for alice from 10.0.0.5 port 53001 ssh2", 5001)
    # Entra: one row per attempt (rules_auth.row_attempts) - four failures in four seconds, "Bob@" and
    # "bob@" one account.
    for k in range(4):
        rows.append((len(rows), t0 + timedelta(seconds=200000 + k), "192.0.2.50",
                     "Bob@corp.test" if k % 2 else "bob@corp.test", "auth_failed", "entra", "entra sign-in"))
    # A row with no product (a store from before the product column): the generic rules still read it.
    for k in range(4):
        rows.append((len(rows), t0 + timedelta(seconds=300000 + k), "192.0.2.60", "carol", "auth_failed",
                     None, "old store"))
    con.executemany("INSERT INTO raw_events (row_id, ts, srcip, username, action, product, raw) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)", rows)


def flagged(con, rid, col="srcip"):
    return {r[0] for r in con.execute(
        f"SELECT DISTINCT r.{col} FROM findings f JOIN raw_events r USING (row_id) WHERE f.rid = ?", [rid]).fetchall()}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default=str(Path(__file__).resolve().parent.parent))
    sys.path.insert(0, ap.parse_args().repo)
    import duckdb

    from app.services.detection import rules, rules_linux
    from app.services.ingest import products

    con = duckdb.connect()
    build(con)
    rec: dict = {}
    matched = rules.apply_rules(con, lines=rec)
    from app.services.detection import severity
    severity.escalate(con)

    print("attempts from sshd's lines")
    con.execute("CREATE OR REPLACE TEMP VIEW product_events AS SELECT * FROM raw_events WHERE product = 'linux'")
    rules_linux._SIGN_IN["ATTEMPTS"](con)
    per = dict(con.execute("SELECT source, count(*) FROM lnx_attempts GROUP BY 1").fetchall())
    check(per.get("203.0.113.6") == 5, f"an \"Invalid user\" and its \"Failed password\" are one attempt (5, {per.get('203.0.113.6')})")
    joined = con.execute("SELECT max(len(rows)) FROM lnx_attempts WHERE source = '203.0.113.6'").fetchone()[0]
    check(joined == 2, "the attempt names both its lines")
    check(per.get("198.51.100.9") == 5, f"\"message repeated 5 times\" is five attempts ({per.get('198.51.100.9')})")
    check(per.get("198.51.100.10") == 1, "a notice with no failure after it is one failed attempt")
    alice = con.execute("SELECT outcome, count(*) FROM lnx_attempts WHERE account = 'alice' GROUP BY 1 ORDER BY 1").fetchall()
    check(alice == [("fail", 1), ("success", 1)], f"pam_unix's duplicate report is no attempt ({alice})")

    print("the rules")
    check(flagged(con, "LNX-BRUTE-1") == {"203.0.113.5", "198.51.100.9", "10.0.0.7"},
          f"guessing: root 10 times, deploy's 5 repeated, bob's 9 mistypes by the count ({flagged(con, 'LNX-BRUTE-1')})")
    check("10.0.0.5" not in flagged(con, "LNX-BRUTE-1"), "one mistype before a success is not guessing")
    check(flagged(con, "LNX-BRUTE-2") == {"203.0.113.6"}, f"five unknown names from one source: a spray ({flagged(con, 'LNX-BRUTE-2')})")
    check(matched.get("LNX-BRUTE-2") == 10, f"its five attempts, both lines of each ({matched.get('LNX-BRUTE-2')})")
    check(flagged(con, "LNX-AUTH-1", "username") == {"root", "bob"},
          "the successes after the flagged failures (bob's said to be likely the owner)")
    check(rec["LNX-BRUTE-1"]["method"] == "no-line" and rec["LNX-BRUTE-1"]["minimum"] == 2,
          "too few episodes for a line: the 2-failure minimum decides, and the case says so")
    check(flagged(con, "ESX-BRUTE-1") == {"203.0.113.5", "198.51.100.9", "10.0.0.7"}
          and flagged(con, "ESX-AUTH-1", "username") == {"root", "bob"},
          "ESXi's rows: the same behaviours under ESXi's own rules")
    mixed = con.execute("SELECT count(*) FROM findings f JOIN raw_events r USING (row_id) "
                        "WHERE (f.rid LIKE 'LNX-%' AND r.product <> 'linux') OR (f.rid LIKE 'ESX-%' AND r.product <> 'esxi')"
                        ).fetchone()[0]
    check(mixed == 0, "no product's sign-in rule touched another product's rows")
    generic = dict(con.execute("SELECT r.product, count(*) FROM findings f JOIN raw_events r USING (row_id) "
                               "WHERE f.rid IN ('R2000', 'R2005', 'R2006', 'R2008', 'R2009') GROUP BY 1").fetchall())
    check(generic == {None: 4}, f"the generic sign-in rules run on no product's rows now, only on rows without one ({generic})")
    check(flagged(con, "ENT-BRUTE-1") == {"192.0.2.50"}, "Entra: four failures of one account (either spelling) are guessing")
    esc = {r[0] for r in con.execute("SELECT DISTINCT r.username FROM escalations e JOIN raw_events r USING (row_id) "
                                     "WHERE e.pattern = 'credential-compromise' AND r.product = 'linux'").fetchall()}
    check("bob" in flagged(con, "LNX-BRUTE-1", "username") and esc == {"root"},
          f"credential compromise: root, guessed then signed in; not bob, who signed in before his failures (Q140, {esc})")
    cells = {c["area"]: c for c in products.matrix(["linux"], rules.RULE_PRODUCT, rules.RULE_SUPERSEDED)[0]["areas"]}
    check(cells["account-attacks"]["rules"] == ["LNX-BRUTE-1", "LNX-BRUTE-2", "LNX-BRUTE-3", "LNX-BRUTE-4"]
          and not cells["account-attacks"]["generic"], f"Linux's brute-force area lists its own rules ({cells['account-attacks']['rules']})")
    dups = con.execute(
        "SELECT count(*) FROM (SELECT row_id, rid, entity_src, entity_user FROM findings "
        "WHERE rid LIKE '%-BRUTE-%' GROUP BY ALL HAVING count(*) > 1)"
    ).fetchone()[0]
    check(dups == 0, f"no duplicate findings per row_id from rsyslog repeated lines ({dups})")

    print("\nSIGN-IN RULES OK" if not FAILED else f"\n{len(FAILED)} FAILED")
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
