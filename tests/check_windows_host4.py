"""WIN-HOST-4 - the Security log cleared by the session that set something up (rules_windows.py, P2;
ATT&CK T1070 DET0184 AN0520).

    python tests/check_windows_host4.py [--repo DIR]

In-memory DuckDB with hand-built Windows events (win_events as winevent.py writes them): a session that
installs a service, then clears the log (flagged, both events); a clear on its own (SigmaHQ's rule, not
this one); a set-up and a clear in two sessions; the same in SYSTEM's shared session; a set-up after the
clear; the same logon id on another host. Needs duckdb only.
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

    from app.services.detection import intel, rules
    from app.services.store import db

    con = duckdb.connect()
    con.execute(db.SCHEMA)
    intel.create_table(con)
    con.execute("ALTER TABLE raw_events ADD COLUMN product VARCHAR")
    t0 = datetime(2026, 9, 1, 10, 0, 0)
    rows, events = [], []
    SEC, LOG = "Microsoft-Windows-Security-Auditing", "Microsoft-Windows-Eventlog"

    def ev(host, sec, eid, lid, **data):
        rid = len(rows)
        rows.append((rid, t0 + timedelta(seconds=sec), "windows", f"{eid} event"))
        events.append((rid, "Security", LOG if eid == 1102 else SEC, eid, str(rid), f"{host}.corp.test",
                       {"SubjectLogonId": lid, "SubjectUserName": "eve", **{k: str(v) for k, v in data.items()}}))

    ev("WS01", 0, 4697, "0xA1B2", ServiceName="updsvc")          # set up, then cleared: flagged
    ev("WS01", 60, 1102, "0xA1B2")
    ev("WS02", 0, 1102, "0xC3D4")                                # a clear alone: SigmaHQ's
    ev("WS03", 0, 4698, "0x1111", TaskName="\\sync")             # two sessions
    ev("WS03", 60, 1102, "0x2222")
    ev("WS04", 0, 4697, "0x3e7", ServiceName="agent")            # SYSTEM's shared session
    ev("WS04", 60, 1102, "0x3e7")
    ev("WS05", 0, 1102, "0x5555")                                # the set-up came after the clear
    ev("WS05", 60, 4720, "0x5555", TargetUserName="backdoor")
    ev("WS06", 0, 4720, "0x6666", TargetUserName="svc2")         # same logon id, another host
    ev("WS07", 60, 1102, "0x6666")
    con.executemany("INSERT INTO raw_events (row_id, ts, product, raw) VALUES (?, ?, ?, ?)", rows)
    con.executemany("INSERT INTO win_events (row_id, channel, provider, event_id, record_id, computer, data) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)", events)
    rules.apply_rules(con)

    hit = {(r[0], r[1]) for r in con.execute(
        "SELECT upper(split_part(w.computer, '.', 1)), w.event_id FROM findings f JOIN win_events w USING (row_id) "
        "WHERE f.rid = 'WIN-HOST-4'").fetchall()}
    print("WIN-HOST-4")
    check(hit == {("WS01", 4697), ("WS01", 1102)},
          f"the session that installed a service then cleared the log - both events, nothing else ({sorted(hit)})")
    descr = con.execute("SELECT descr FROM findings WHERE rid = 'WIN-HOST-4' LIMIT 1").fetchone()
    check(descr and "updsvc" in descr[0] and "eve" in descr[0], "the finding names the service and the account")
    check(not {h for h, _ in hit} & {"WS02", "WS03", "WS04", "WS05", "WS06", "WS07"},
          "not a clear alone, two sessions, SYSTEM's session, a set-up after the clear, nor another host's session")
    print("\nWINDOWS HOST-4 OK" if not FAILED else f"\n{len(FAILED)} FAILED")
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
