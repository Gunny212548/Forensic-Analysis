"""The attack-breadth escalation (severity.py, P8) - Splunk ES's "ATT&CK Tactic Threshold Exceeded for
Object Over Previous 7 days": three or more tactics from four or more rules within 7 days.

    python tests/check_breadth.py [--repo DIR]

In-memory DuckDB, findings written by hand (no rule runs): a source reached by four rules over four
tactics within two days (raised to high, every one); the same four spread over 20 days (not); four
rules of two tactics (not); three rules of three tactics (not); four rules where the firewall refused
one, leaving three (not); an account keyed by the rule's entity rather than the row's. Needs duckdb only.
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


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default=str(Path(__file__).resolve().parent.parent))
    sys.path.insert(0, ap.parse_args().repo)
    import duckdb

    from app.services.detection import rules, severity  # noqa: F401 - rules first (severity imports it)
    from app.services.store import db

    con = duckdb.connect()
    con.execute(db.SCHEMA)
    t0 = datetime(2026, 9, 1, 10, 0, 0)
    rows, finds = [], []
    # Four tactics: reconnaissance (T1595), credential access (T1110), lateral movement (T1021),
    # command and control (T1071); discovery (T1046) for the narrow one.
    TECH = {"recon": "T1595", "cred": "T1110", "lat": "T1021", "c2": "T1071", "disc": "T1046"}

    def find(src, day, rid, tech, verdict=None, user=None, entity_user=None):
        rid_row = len(rows)
        rows.append((rid_row, t0 + timedelta(days=day), src, user, verdict))
        finds.append((rid_row, rid, severity.WEIGHT["medium"], "x", [TECH[tech]],
                      None if entity_user is None else "", entity_user))

    for i, (rid, tech) in enumerate([("R-A", "recon"), ("R-B", "cred"), ("R-C", "lat"), ("R-D", "c2")]):
        find("10.0.0.1", i * 0.5, rid, tech)                       # four rules, four tactics, two days
        find("10.0.0.2", i * 6.5, rid, tech)                       # the same over 20 days
        find("10.0.0.5", i * 0.5, rid, tech, verdict="deny" if i == 3 else None)   # one refused
        find(None, i * 0.5, rid, tech, user="row-user", entity_user="eve")         # keyed on the entity
    for i, (rid, tech) in enumerate([("R-A", "recon"), ("R-B", "disc"), ("R-C", "recon"), ("R-D", "disc")]):
        find("10.0.0.3", i * 0.5, rid, tech)                       # four rules, two tactics
    for i, (rid, tech) in enumerate([("R-A", "recon"), ("R-B", "cred"), ("R-C", "lat")]):
        find("10.0.0.4", i * 0.5, rid, tech)                       # three rules, three tactics
    con.executemany("INSERT INTO raw_events (row_id, ts, srcip, username, verdict) VALUES (?, ?, ?, ?, ?)", rows)
    con.executemany("INSERT INTO findings VALUES (?, ?, ?, ?, ?, ?, ?)", finds)
    out = severity.escalate(con)

    def raised(src=None, user=None):
        cond = "r.srcip = ?" if src else "f.entity_user = ?"
        return con.execute(f"SELECT count(*) FROM escalations e JOIN raw_events r USING (row_id) "
                           f"JOIN findings f USING (row_id, rid) WHERE e.pattern = 'attack-breadth' AND {cond}",
                           [src or user]).fetchone()[0]

    print("attack-breadth")
    check(raised("10.0.0.1") == 4, f"four rules over four tactics within 2 days: all four raised ({raised('10.0.0.1')})")
    high = con.execute("SELECT min(f.lvl) FROM findings f JOIN raw_events r USING (row_id) "
                       "WHERE r.srcip = '10.0.0.1'").fetchone()[0]
    check(high == severity.WEIGHT["high"], f"... to high ({high})")
    check(raised("10.0.0.2") == 0, "the same four spread over 20 days: not raised")
    check(raised("10.0.0.3") == 0, "four rules of two tactics: not raised")
    check(raised("10.0.0.4") == 0, "three rules of three tactics: not raised")
    check(raised("10.0.0.5") == 0, "a refused row neither counts nor rises (three left)")
    check(raised(user="eve") == 4, "an account the rule named is the entity, not the row's own")
    check(out.get("attack-breadth") == 8, f"the manifest's count ({out})")
    print("\nBREADTH OK" if not FAILED else f"\n{len(FAILED)} FAILED")
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
