"""Following the attacker from a confirmed event (docs/specs/attack_tracking.md).

    python tests/check_tracking.py [repo dir] [--scratch DIR]

A throwaway DATA_DIR and AUTH_DIR. One task of four evidence items, each processed by the real
pipeline: a FortiGate traffic log, web01's and app01's auth.log, and a domain controller's
Windows events. Three days; on the third night 198.51.100.9 signs in to web01 as deploy, then
web01 signs in to app01 as deploy - the path a CI job takes every day at 11:00. On the DC, adm.it
signs in over the network and PsExec's service runs ntdsutil.

Checks: the address <-> computer ties across files (sshd's client port matched to the firewall
session's), each link and fact, the process tree through a service, the event decisions in the
hash-chained log, and the routes - leads, events/review, and confirmed events on the Attack
timeline and path.
"""
import argparse
import os
import shutil
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

ap = argparse.ArgumentParser()
ap.add_argument("repo", nargs="?", default=str(Path(__file__).resolve().parents[1]))
ap.add_argument("--scratch", default=None)
args = ap.parse_args()
scratch = Path(args.scratch or tempfile.mkdtemp(prefix="tracking-"))
shutil.rmtree(scratch, ignore_errors=True)
(scratch / "data").mkdir(parents=True)
(scratch / "auth").mkdir(parents=True)
os.environ["DATA_DIR"] = str(scratch / "data")
os.environ["AUTH_DIR"] = str(scratch / "auth")
os.environ["TRIAGE_ENABLED"] = "0"
sys.path.insert(0, args.repo)

from fastapi.testclient import TestClient  # noqa: E402

from app.services.access import auth  # noqa: E402
from app.services.case import graph_queries, tracking  # noqa: E402
from app.services.findings import review  # noqa: E402
from app.services.ingest import pipeline  # noqa: E402
from app.services.store import hashchain, storage  # noqa: E402

failures = 0


def check(name: str, ok: bool) -> None:
    global failures
    print(("  ok   " if ok else "  FAIL ") + name)
    if not ok:
        failures += 1


TZ = timezone(timedelta(hours=7))
WEB, APP, VIP, ATT, DC = "10.0.5.10", "10.0.6.20", "203.0.113.12", "198.51.100.9", "10.0.1.10"


def fgt(ts, src, sport, dst, dport, extra=""):
    return (f'date={ts:%Y-%m-%d} time={ts:%H:%M:%S} devname="FGT01" devid="FG100F" tz="+0700" '
            f'logid="0000000013" type="traffic" subtype="forward" level="notice" vd="root" srcip={src} '
            f'srcport={sport} srcintf="port1" dstip={dst} dstport={dport} dstintf="port2" sessionid={sport} '
            f'proto=6 action="close" policyid=5 service="SSH"{extra} duration=30 sentbyte=4000 rcvdbyte=9000')


def sshd(ts, host, pid, text):
    return f"{ts:%b} {ts.day:>2} {ts:%H:%M:%S} {host} sshd[{pid}]: {text}"


def win(eid, ts, host, items, sysmon=False):
    data = "".join(f"<Data Name='{k}'>{v}</Data>" for k, v in items.items())
    t = ts.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f") + "0Z"
    prov = ("<Provider Name='Microsoft-Windows-Sysmon' Guid='{5770385F-C22A-43E0-BF4C-06F5698FFBD9}'/>" if sysmon
            else "<Provider Name='Microsoft-Windows-Security-Auditing' Guid='{54849625-5478-4994-A5BA-3E3B0328C30D}'/>")
    chan = "Microsoft-Windows-Sysmon/Operational" if sysmon else "Security"
    return ("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>" + prov +
            f"<EventID>{eid}</EventID><Version>0</Version><Level>0</Level><Task>0</Task><Opcode>0</Opcode>"
            f"<Keywords>0x8020000000000000</Keywords><TimeCreated SystemTime='{t}'/><EventRecordID>{eid}</EventRecordID>"
            f"<Correlation/><Execution ProcessID='4' ThreadID='8'/><Channel>{chan}</Channel>"
            f"<Computer>{host}</Computer><Security/></System><EventData>{data}</EventData></Event>")


# --------------------------------------------------------------------------- the evidence
fw, web, app = [], [], []
port = 50000
for d in range(3):
    t = datetime(2026, 10, 5 + d, 11, 0, 0, tzinfo=TZ)
    port += 1
    fw.append(fgt(t, WEB, port, APP, 22))
    app.append(sshd(t + timedelta(seconds=1), "app01", 100 + d, f"Accepted publickey for deploy from {WEB} port {port} ssh2"))
night = datetime(2026, 10, 7, 2, 0, 0, tzinfo=TZ)
for i in range(4):
    web.append(sshd(night - timedelta(minutes=5, seconds=-i * 7), "web01", 200 + i,
                    f"Failed password for deploy from {ATT} port {40000 + i} ssh2"))
    fw.append(fgt(night - timedelta(minutes=5, seconds=-i * 7), ATT, 40000 + i, VIP, 22,
                  f' trandisp="dnat" tranip={WEB} tranport=22'))
fw.append(fgt(night, ATT, 40009, VIP, 22, f' trandisp="dnat" tranip={WEB} tranport=22'))
web.append(sshd(night + timedelta(seconds=1), "web01", 210, f"Accepted password for deploy from {ATT} port 40009 ssh2"))
ATT2 = "198.51.100.47"
reentry = night + timedelta(hours=26)
web.append(sshd(reentry, "web01", 215, f"Accepted publickey for deploy from {ATT2} port 41001 ssh2"))
hop = night + timedelta(minutes=10)
fw.append(fgt(hop, WEB, 50100, APP, 22))
app.append(sshd(hop + timedelta(seconds=1), "app01", 300, f"Accepted publickey for deploy from {WEB} port 50100 ssh2"))
fw.sort(key=lambda line: line[:30])
web.sort()
app.sort()

t = datetime(2026, 10, 7, 3, 0, 0, tzinfo=TZ)
dc = "dc01.corp.local"
windows = [
    win(4624, t, dc, {"TargetUserName": "adm.it", "TargetDomainName": "CORP", "TargetLogonId": "0x51a2",
                      "LogonType": "3", "IpAddress": "10.0.1.5", "AuthenticationPackageName": "NTLM"}),
    win(4697, t + timedelta(seconds=3), dc, {"SubjectUserName": "adm.it", "SubjectLogonId": "0x51a2",
                                             "ServiceName": "PSEXESVC", "ServiceFileName": "%SystemRoot%\\PSEXESVC.exe"}),
    win(1, t + timedelta(seconds=4), dc, {"ProcessGuid": "{aa}", "Image": "C:\\Windows\\PSEXESVC.exe",
                                          "CommandLine": "C:\\Windows\\PSEXESVC.exe", "User": "NT AUTHORITY\\SYSTEM",
                                          "LogonId": "0x3e7", "ParentProcessGuid": "{svc}",
                                          "ParentImage": "C:\\Windows\\System32\\services.exe"}, sysmon=True),
    win(1, t + timedelta(seconds=9), dc, {"ProcessGuid": "{bb}", "Image": "C:\\Windows\\System32\\ntdsutil.exe",
                                          "CommandLine": "ntdsutil ifm", "User": "NT AUTHORITY\\SYSTEM",
                                          "LogonId": "0x3e7", "ParentProcessGuid": "{aa}",
                                          "ParentImage": "C:\\Windows\\PSEXESVC.exe"}, sysmon=True),
    win(1, t + timedelta(seconds=20), dc, {"ProcessGuid": "{cc}", "Image": "C:\\Windows\\System32\\taskhostw.exe",
                                           "CommandLine": "taskhostw.exe", "User": "NT AUTHORITY\\SYSTEM",
                                           "LogonId": "0x3e7", "ParentProcessGuid": "{svc}",
                                           "ParentImage": "C:\\Windows\\System32\\svchost.exe"}, sysmon=True),
]

auth.create_account("setup", "t@example.com", "Tester", "manager", "correct horse battery")
co = storage.create_company("Tracking")["company_id"]
pj = storage.create_project(co, "chain", "t@example.com")
cases = {}
for name, lines in (("fgt.log", fw), ("web01-auth.log", web), ("app01-auth.log", app), ("dc01.xml", windows)):
    path = scratch / name
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    cid = storage.create_case(name, "log", path.stat().st_size, company_id=co, company_name="Tracking",
                              project=pj)["case_id"]
    dest = storage.raw_path(cid, "log")
    shutil.copy(path, dest)
    pipeline.process_case(cid, dest, "log")
    cases[name] = cid
    check(f"{name} processed ({storage.load_manifest(cid).get('status')})",
          storage.load_manifest(cid).get("status") == "ready")
order = list(cases.values())

# --------------------------------------------------------------------------- ties and links
con, index = tracking.open_task(order)
ties = dict(con.execute("SELECT addr, host FROM ties").fetchall())
check(f"web01 is {WEB} and {VIP}, by sshd's client port matched to the firewall session ({ties})",
      ties.get(WEB) == "web01" and ties.get(VIP) == "web01")
check("app01 is " + APP, ties.get(APP) == "app01")


def rows_where(cid, cond, params=()):
    return [g for (g,) in con.execute(f"SELECT row_id FROM raw_events WHERE case_id = ? AND {cond}",
                                      [cid, *params]).fetchall()]


start = rows_where(cases["web01-auth.log"], "action = 'auth_success' AND srcip = ?", (ATT,))
res = tracking.leads(con, index, start, "forward")
by = {(x["kind"], x["to"], x["port"], x["account"]): x for x in res["leads"]}
signin = by.get(("L2", "app01", None, "deploy"))
check("forward: web01 signs in on app01 as deploy (L2)", signin is not None)
reentry_lead = next((x for x in res["leads"] if x["kind"] == "L2" and x["from"] == ATT2 and x["to"] == "web01"), None)
check("forward: backdoor re-entry from new IP to web01 as deploy surfaces as L2 lead",
      reentry_lead is not None and reentry_lead["account"] == "deploy"
      and {"F2", "F3"} <= {f["id"] for f in reentry_lead["facts"]})
ids = [f["id"] for f in (signin or {}).get("facts", [])]
check(f"  only F5 holds - the CI job takes the same pair every day ({ids})", ids == ["F5"])
check("  F5 says the pair's usual hours (" + str([f["text"] for f in signin["facts"]]) + ")",
      "11:00-11:00 on 2 days" in signin["facts"][0]["text"])
check("forward: the connection web01 -> app01:22 (L1)", ("L1", "app01", "22", None) in by)
check("the starting point's entities: web01, its addresses, the attacker, deploy",
      res["start"]["hosts"] == ["web01"] and ATT in res["start"]["addresses"] and res["start"]["accounts"] == ["deploy"])

peer = tracking.global_rows(index, [(e["case_id"], e["row_id"]) for e in signin["events"]])
res2 = tracking.leads(con, index, peer, "forward", "peer")
check(f"following the lead starts from app01 ({res2['start']['hosts']})", res2["start"]["hosts"] == ["app01"])
check("  forward side='peer' does not echo incoming web01 -> app01 sign-ins",
      not any(x["kind"] == "L2" and x["from"] == "web01" and x["to"] == "app01" for x in res2["leads"]))
res_back_peer = tracking.leads(con, index, peer, "backward", "peer")
check(f"walking backward with side='peer' from web01->app01 starts at web01 ({res_back_peer['start']['hosts']})",
      res_back_peer["start"]["hosts"] == ["web01"]
      and any(x["kind"] == "L2" and x["from"] == ATT and x["to"] == "web01" for x in res_back_peer["leads"]))

night_row = rows_where(cases["app01-auth.log"], "action = 'auth_success' AND hour(ts) = 2")
back = tracking.leads(con, index, night_row, "backward")
check("backward from app01's night sign-in: the attacker's sign-in on web01 (L2)",
      any(x["kind"] == "L2" and x["from"] == ATT and x["to"] == "web01" for x in back["leads"]))

logon = rows_where(cases["dc01.xml"], "action = 'auth_success'")
tree = tracking.leads(con, index, logon, "forward")
images = {x["to"] for x in tree["leads"] if x["kind"] == "L4"}
check(f"the session's service and its child: PSEXESVC.exe, then ntdsutil.exe ({sorted(images)})",
      "C:\\Windows\\PSEXESVC.exe" in images and "C:\\Windows\\System32\\ntdsutil.exe" in images)
check("  not an unrelated process of the same computer", "C:\\Windows\\System32\\taskhostw.exe" not in images)
con.close()

# --------------------------------------------------------------------------- event decisions
app_case = cases["app01-auth.log"]
night_case_row = signin["events"][0]
try:
    review.record_events(app_case, [1], "maybe", "t@example.com")
    check("an unknown action is refused", False)
except ValueError:
    check("an unknown action is refused", True)
review.record_events(app_case, [night_case_row["row_id"]], "attack", "t@example.com",
                     {"link": "sign-in", "from": "web01"})
check("an Attack event is recorded and replayed", review.attack_events(app_case) == [night_case_row["row_id"]])
check("the suggestions' state does not read it", not any(k.startswith("event") for k in review.current(app_case)))
check("the review log's hash chain still holds", hashchain.verify(review.review_path(app_case))["intact"])
graph = graph_queries.build_graph(app_case, keys=[], events=review.attack_events(app_case))
check(f"the attack graph draws it as {graph_queries.ANALYST_RID}",
      any(graph_queries.ANALYST_RID in e["rules"] and e["to"] == "app01" for e in graph["edges"]))
review.record_events(app_case, [night_case_row["row_id"]], "unreview", "t@example.com")
check("unreview takes it back", review.attack_events(app_case) == [])

# --------------------------------------------------------------------------- routes
with TestClient(__import__("app.main", fromlist=["app"]).app) as c:
    check("sign in", c.post("/api/auth/login", json={"email": "t@example.com",
                                                     "password": "correct horse battery"}).status_code == 200)
    base = f"/api/companies/{co}/projects/{pj['project_id']}"
    web_row = start[0] & ((1 << tracking._SHIFT) - 1)
    r = c.post(base + "/leads", json={"start": {"events": [{"case_id": cases["web01-auth.log"], "row_id": web_row}]}})
    check(f"POST leads -> 200 ({r.status_code})", r.status_code == 200)
    lead = next((x for x in r.json().get("leads", []) if x["kind"] == "L2" and x["to"] == "app01"), None)
    check("  each lead describes its events and their decisions",
          lead is not None and lead["sample"] and lead["sample"][0]["host"] == "app01"
          and lead["decided"] == {"attack": 0, "unrelated": 0})
    check("POST leads with no start -> 400", c.post(base + "/leads", json={}).status_code == 400)
    check("POST leads on another task -> 404",
          c.post(f"/api/companies/{co}/projects/pj-000000000000/leads",
                 json={"start": {"events": [{"case_id": app_case, "row_id": 1}]}}).status_code == 404)
    url = f"/api/cases/{app_case}/events/review"
    check("events/review with a row the case does not hold -> 404",
          c.post(url, json={"row_ids": [10 ** 9], "action": "attack"}).status_code == 404)
    check("events/review with a bad action -> 400",
          c.post(url, json={"row_ids": [night_case_row["row_id"]], "action": "maybe"}).status_code == 400)
    r = c.post(url, json={"row_ids": [night_case_row["row_id"]], "action": "attack",
                          "origin": {"link": "sign-in", "from": "web01"}})
    check(f"events/review -> 200, actor from the session ({r.status_code})",
          r.status_code == 200 and r.json()["entry"]["actor"] == "t@example.com")
    tl = c.get(base + "/timeline").json()
    if tl.get("undecided"):
        for cid in order:
            from app.services.findings import finding_queries
            for f in finding_queries.collapsed_findings(cid):
                review.record_review(cid, f["key"], "accept", "t@example.com")
        tl = c.get(base + "/timeline").json()
    check(f"the Attack timeline lists the confirmed event ({len(tl.get('events', []))})",
          [e["row_id"] for e in tl.get("events", [])] == [night_case_row["row_id"]]
          and tl["events"][0]["origin"] == {"link": "sign-in", "from": "web01"})
    g = c.get(base + "/graph").json()
    check("the task's Attack path draws it", any(graph_queries.ANALYST_RID in e["rules"] for e in g["graph"]["edges"]))
    drawn = next(e for e in g["graph"]["edges"] if graph_queries.ANALYST_RID in e["rules"])
    check("  cross-case ties resolve web01 as source of the app01 hop",
          drawn["from"] == "web01" and drawn["to"] == "app01")
    check("  every edge carries a chronological step number",
          all(isinstance(e.get("step"), int) and e["step"] >= 1 for e in g["graph"]["edges"])
          and sorted(e["step"] for e in g["graph"]["edges"]) == list(range(1, len(g["graph"]["edges"]) + 1)))
    check("  an edge's finding refs never name an event (the Explore panel opens findings)",
          not any(r["key"].startswith("event|") for r in drawn.get("refs", [])))
    check("  the timeline says the sign-in is drawn", tl["events"][0]["drawn"] is True)
    # P2: a confirmed host-local event (ntdsutil.exe on dc01, srcip IS NULL) appears in node.actions
    dc_case = cases["dc01.xml"]
    ntds_row = [e["row_id"] for x in tree["leads"] if x["kind"] == "L4" and "ntdsutil" in (x["to"] or "").lower()
                for e in x["events"]][0]
    check("confirm host-local ntdsutil event on dc01",
          c.post(f"/api/cases/{dc_case}/events/review",
                 json={"row_ids": [ntds_row], "action": "attack"}).status_code == 200)
    g2 = c.get(base + "/graph").json()
    dc_node = next((n for n in g2["graph"]["nodes"] if n["id"] == dc), None)
    check("host-local confirmed action appears on dc01 node in Attack path",
          dc_node is not None and any(a["rid"] == graph_queries.ANALYST_RID for a in dc_node.get("actions") or []))
    c.post(f"/api/cases/{dc_case}/events/review", json={"row_ids": [ntds_row], "action": "unreview"})

    r = c.post(base + "/leads/events", json={"events": [night_case_row]})
    check("POST leads/events describes a page with its decision",
          r.status_code == 200 and r.json()["events"][0]["status"] == review.ATTACK_EVENT
          and r.json()["events"][0]["host"] == "app01")
    for bad in (True, -1, 1 << tracking._SHIFT):
        check(f"a row id {bad!r} is refused (400), never another case's row",
              c.post(base + "/leads", json={"start": {"events": [{"case_id": app_case, "row_id": bad}]}})
              .status_code == 400)

    flow = {s["id"]: s for s in c.get(base + "/flow").json()["steps"]}
    check(f"the step states count the lead event ({flow['attack-timeline']['reason']})",
          "event confirmed from a lead" in flow["attack-timeline"]["reason"]
          and "event confirmed from a lead" in flow["attack-path"]["reason"])

    from app.services.case import overview
    acts = [a["text"] for a in overview.build(company_id=co).get("recent", [])]
    check(f"the Dashboard's activity says a lead decision in its own words ({[a for a in acts if 'lead' in a][:1]})",
          any("marked attack event: 1 event from a lead" in a for a in acts)
          and not any("marked  " in a for a in acts))

    from app.services.report import report
    check("the report gate counts the lead event", report.gate(co, pj["project_id"])["confirmed_events"] == 1)

# S7: invalid case_id is refused before SQL, and open_task works alongside an open db.connect handle
try:
    tracking.open_task(["case-1' OR '1'='1"])
    check("open_task refuses malformed case_id", False)
except ValueError:
    check("open_task refuses malformed case_id", True)

from app.services.store import db as _db
_held = _db.connect(app_case, read_only=True)
try:
    _tcon, _ = tracking.open_task([app_case])
    _tcon.close()
    check("open_task attaches alongside an open db.connect(read_only=True) handle (same DB_CONFIG)", True)
finally:
    _held.close()

shutil.rmtree(scratch, ignore_errors=True)
print(f"\n{'all passed' if not failures else f'{failures} FAILED'}")
sys.exit(1 if failures else 0)
