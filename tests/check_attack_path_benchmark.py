"""End-to-end Attack Path Recall, Evidence Gap & Rule Precision Scorecard Benchmark.

    python tests/check_attack_path_benchmark.py [repo dir] [--scratch DIR]

A deterministic multi-product ground-truth intrusion scenario processed through the real
pipeline (`pipeline.process_case`):
  1. FortiGate traffic log (DNAT VIP -> web01, lateral web01 -> app01, app01 -> unlogged 10.0.9.50)
  2. web01 Linux sshd auth.log (brute-force + compromise as deploy, plus benign IT noise)
  3. app01 Linux sshd auth.log (daily CI noise at 11:00 + night lateral movement from web01)
  4. dc01.corp.local Windows Security + Sysmon XML (network logon from app01, PsExec -> ntdsutil.exe,
     plus unrelated taskhostw.exe noise)

Measures and asserts:
  - Hop recall (100%): ATT -> web01 -> app01 -> 10.0.9.50 and app01 -> dc01.corp.local
  - Chronological step ordering (100%): step(hop1) < step(hop2) < step(hop3) < step(hop4)
  - Host-local action recall (100%): ntdsutil.exe appears in dc01 node.actions
  - Noise leakage (0): benign CI traffic and unrelated processes do not leak onto Attack Path
  - Evidence gap detection (100%): unlogged internal host 10.0.9.50 flagged as no_host_log,
    hosts with full logs have no no_host_log gap, external attacker IP is not flagged
  - Rule precision scorecard (100%): overview.build() separates Accepted, Benign TP and False Positive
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
scratch = Path(args.scratch or tempfile.mkdtemp(prefix="ap-bench-"))
shutil.rmtree(scratch, ignore_errors=True)
(scratch / "data").mkdir(parents=True)
(scratch / "auth").mkdir(parents=True)
os.environ["DATA_DIR"] = str(scratch / "data")
os.environ["AUTH_DIR"] = str(scratch / "auth")
os.environ["TRIAGE_ENABLED"] = "0"
sys.path.insert(0, args.repo)

from app.services.access import auth  # noqa: E402
from app.services.case import graph_queries, overview, projects, tracking  # noqa: E402
from app.services.findings import finding_queries, review  # noqa: E402
from app.services.ingest import pipeline  # noqa: E402
from app.services.store import storage  # noqa: E402

failures = 0


def check(name: str, ok: bool) -> None:
    global failures
    print(("  ok   " if ok else "  FAIL ") + name)
    if not ok:
        failures += 1


TZ = timezone(timedelta(hours=7))
WEB, APP, UNLOGGED, VIP, ATT, DC_IP = "10.0.5.10", "10.0.6.20", "10.0.9.50", "203.0.113.12", "198.51.100.9", "10.0.1.10"
DC = "dc01.corp.local"


def fgt(ts, src, sport, dst, dport, extra="", service="SSH"):
    return (f'date={ts:%Y-%m-%d} time={ts:%H:%M:%S} devname="FGT01" devid="FG100F" tz="+0700" '
            f'logid="0000000013" type="traffic" subtype="forward" level="notice" vd="root" srcip={src} '
            f'srcport={sport} srcintf="port1" dstip={dst} dstport={dport} dstintf="port2" sessionid={sport} '
            f'proto=6 action="close" policyid=5 service="{service}"{extra} duration=30 sentbyte=4000 rcvdbyte=9000')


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


# --------------------------------------------------------------------------- build multi-hop corpus
fw, web, app_log = [], [], []
port = 50000
for d in range(3):
    t = datetime(2026, 10, 5 + d, 11, 0, 0, tzinfo=TZ)
    port += 1
    fw.append(fgt(t, WEB, port, APP, 22))
    app_log.append(sshd(t + timedelta(seconds=1), "app01", 100 + d,
                        f"Accepted publickey for deploy from {WEB} port {port} ssh2"))

# Hop 1 (02:00): ATT -> VIP (DNAT -> web01) SSH brute-force + compromise
night = datetime(2026, 10, 7, 2, 0, 0, tzinfo=TZ)
for i in range(6):
    t_fail = night - timedelta(minutes=5) + timedelta(seconds=i * 7)
    web.append(sshd(t_fail, "web01", 200 + i,
                    f"Failed password for deploy from {ATT} port {40000 + i} ssh2"))
    fw.append(fgt(t_fail, ATT, 40000 + i, VIP, 22, f' trandisp="dnat" tranip={WEB} tranport=22'))
fw.append(fgt(night, ATT, 40009, VIP, 22, f' trandisp="dnat" tranip={WEB} tranport=22'))
web.append(sshd(night + timedelta(seconds=1), "web01", 210,
                f"Accepted password for deploy from {ATT} port 40009 ssh2"))

# Benign IT mistypes + false-positive synthetic group on web01 (to exercise Benign TP vs FP scorecard)
for i in range(6):
    t_benign = datetime(2026, 10, 6, 10, 0, i * 5, tzinfo=TZ)
    web.append(sshd(t_benign, "web01", 250 + i,
                    f"Failed password for ops.admin from 10.0.50.99 port {41000 + i} ssh2"))
for i in range(6):
    t_fp = datetime(2026, 10, 6, 14, 0, i * 5, tzinfo=TZ)
    web.append(sshd(t_fp, "web01", 260 + i,
                    f"Failed password for svc.health from 10.0.50.88 port {42000 + i} ssh2"))

# Hop 2 (02:10): web01 -> app01 lateral SSH outside normal CI hours
hop2 = night + timedelta(minutes=10)
fw.append(fgt(hop2, WEB, 50100, APP, 22))
app_log.append(sshd(hop2 + timedelta(seconds=1), "app01", 300,
                    f"Accepted publickey for deploy from {WEB} port 50100 ssh2"))

# Hop 3 (02:25): app01 -> UNLOGGED (10.0.9.50) SMB pivot (no host log uploaded for 10.0.9.50)
hop3 = night + timedelta(minutes=25)
fw.append(fgt(hop3, APP, 50200, UNLOGGED, 445, service="SMB"))

# Hop 4 (02:40): app01 -> dc01.corp.local Windows logon + PsExec -> ntdsutil.exe (host-local action)
hop4 = night + timedelta(minutes=40)
fw.append(fgt(hop4, APP, 50300, DC_IP, 445, service="SMB"))
windows = [
    # Tie DC_IP -> dc01.corp.local via machine logon
    win(4624, datetime(2026, 10, 5, 8, 0, 0, tzinfo=TZ), DC,
        {"TargetUserName": "DC01$", "TargetDomainName": "CORP", "TargetLogonId": "0x1001",
         "LogonType": "3", "IpAddress": DC_IP, "AuthenticationPackageName": "Kerberos"}),
    # Actual attacker lateral logon from app01 (APP) to dc01.corp.local
    win(4624, hop4, DC,
        {"TargetUserName": "adm.it", "TargetDomainName": "CORP", "TargetLogonId": "0x51a2",
         "LogonType": "3", "IpAddress": APP, "AuthenticationPackageName": "NTLM"}),
    win(4697, hop4 + timedelta(seconds=3), DC,
        {"SubjectUserName": "adm.it", "SubjectLogonId": "0x51a2",
         "ServiceName": "PSEXESVC", "ServiceFileName": "%SystemRoot%\\PSEXESVC.exe"}),
    win(1, hop4 + timedelta(seconds=4), DC,
        {"ProcessGuid": "{aa}", "Image": "C:\\Windows\\PSEXESVC.exe",
         "CommandLine": "C:\\Windows\\PSEXESVC.exe", "User": "NT AUTHORITY\\SYSTEM",
         "LogonId": "0x3e7", "ParentProcessGuid": "{svc}",
         "ParentImage": "C:\\Windows\\System32\\services.exe"}, sysmon=True),
    win(1, hop4 + timedelta(seconds=9), DC,
        {"ProcessGuid": "{bb}", "Image": "C:\\Windows\\System32\\ntdsutil.exe",
         "CommandLine": "ntdsutil ifm", "User": "NT AUTHORITY\\SYSTEM",
         "LogonId": "0x3e7", "ParentProcessGuid": "{aa}",
         "ParentImage": "C:\\Windows\\PSEXESVC.exe"}, sysmon=True),
    # Unrelated benign host process
    win(1, hop4 + timedelta(seconds=20), DC,
        {"ProcessGuid": "{cc}", "Image": "C:\\Windows\\System32\\taskhostw.exe",
         "CommandLine": "taskhostw.exe", "User": "NT AUTHORITY\\SYSTEM",
         "LogonId": "0x3e7", "ParentProcessGuid": "{svc}",
         "ParentImage": "C:\\Windows\\System32\\svchost.exe"}, sysmon=True),
]

fw.sort(key=lambda line: line[:30])
web.sort()
app_log.sort()

auth.create_account("setup", "analyst@bench.test", "Analyst", "manager", "correct horse battery")
co = storage.create_company("Benchmark Corp")["company_id"]
pj = storage.create_project(co, "Multi-hop Intrusion", "analyst@bench.test")
PJ = pj["project_id"]

cases = {}
for name, lines in (("fgt.log", fw), ("web01-auth.log", web), ("app01-auth.log", app_log), ("dc01.xml", windows)):
    p = scratch / name
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    cid = storage.create_case(name, "log", p.stat().st_size, company_id=co, company_name="Benchmark Corp",
                              project=pj)["case_id"]
    dest = storage.raw_path(cid, "log")
    shutil.copy(p, dest)
    pipeline.process_case(cid, dest, "log")
    cases[name] = cid
    check(f"ingest {name} ready", storage.load_manifest(cid).get("status") == "ready")

# --------------------------------------------------------------------------- analyst review decisions
# Decide every suggestion honestly: ATT -> accept, 10.0.50.99 -> benign_true_positive, 10.0.50.88 -> misinterpretation
accepted_n = benign_n = fp_n = 0
for cid in cases.values():
    for f in finding_queries.collapsed_findings(cid):
        if f.get("srcip") == "10.0.50.99":
            review.record_review(cid, f["key"], "reject", "analyst@bench.test",
                                 reason_code="benign_true_positive", note="authorised ops script")
            benign_n += 1
        elif f.get("srcip") == "10.0.50.88":
            review.record_review(cid, f["key"], "reject", "analyst@bench.test",
                                 reason_code="misinterpretation", note="health check probe")
            fp_n += 1
        else:
            review.record_review(cid, f["key"], "accept", "analyst@bench.test")
            accepted_n += 1

check(f"benchmark generated true attack + benign TP + FP suggestions ({accepted_n} TP, {benign_n} BTP, {fp_n} FP)",
      accepted_n >= 2 and benign_n >= 1 and fp_n >= 1)

# Follow leads forward from web01 compromise -> confirm hop 2, hop 3, hop 4, and host-local ntdsutil.exe
con, index = tracking.open_task(list(cases.values()))
try:
    def rows_where(cid, cond):
        return [g for (g,) in con.execute(f"SELECT row_id FROM raw_events WHERE case_id = ? AND {cond}", [cid]).fetchall()]

    # Hop 2: web01 -> app01
    l_web = tracking.leads(con, index, rows_where(cases["web01-auth.log"], "action = 'auth_success'"), "forward")
    hop2_lead = next((x for x in l_web["leads"] if x["kind"] == "L2" and x["to"] == "app01"), None)
    check("lead discovery finds Hop 2 (web01 -> app01)", hop2_lead is not None)
    if hop2_lead:
        review.record_events(hop2_lead["events"][0]["case_id"], [hop2_lead["events"][0]["row_id"]],
                             "attack", "analyst@bench.test", {"hop": 2})

    # Hop 3 & Hop 4 from app01
    hop2_rows = tracking.global_rows(index, [(e["case_id"], e["row_id"]) for e in hop2_lead["events"]])
    l_app = tracking.leads(con, index, hop2_rows, "forward", "peer")
    hop3_lead = next((x for x in l_app["leads"] if x["kind"] == "L1" and x["to"] == UNLOGGED), None)
    hop4_lead = next((x for x in l_app["leads"] if x["kind"] == "L2" and x["to"] == "dc01"), None)
    check("lead discovery finds Hop 3 (app01 -> unlogged 10.0.9.50)", hop3_lead is not None)
    check("lead discovery finds Hop 4 (app01 -> dc01)", hop4_lead is not None)
    if hop3_lead:
        review.record_events(hop3_lead["events"][0]["case_id"], [hop3_lead["events"][0]["row_id"]],
                             "attack", "analyst@bench.test", {"hop": 3})
    if hop4_lead:
        review.record_events(hop4_lead["events"][0]["case_id"], [hop4_lead["events"][0]["row_id"]],
                             "attack", "analyst@bench.test", {"hop": 4})

    # Host-local action on dc01: PsExec -> ntdsutil.exe
    dc_rows = tracking.global_rows(index, [(e["case_id"], e["row_id"]) for e in hop4_lead["events"]])
    l_dc = tracking.leads(con, index, dc_rows, "forward", "peer")
    ntds_lead = next((x for x in l_dc["leads"] if x["kind"] == "L4" and "ntdsutil" in (x["to"] or "").lower()), None)
    check("lead discovery finds host-local ntdsutil.exe on dc01", ntds_lead is not None)
    if ntds_lead:
        review.record_events(ntds_lead["events"][0]["case_id"], [ntds_lead["events"][0]["row_id"]],
                             "attack", "analyst@bench.test", {"hop": "dc-action"})
finally:
    con.close()

# --------------------------------------------------------------------------- score Attack Path + Gaps + Precision
res = projects.graph(co, PJ)
g = res["graph"]
edges_by_pair = {(e["from"], e["to"]): e for e in g["edges"]}
nodes_by_id = {n["id"]: n for n in g["nodes"]}

EXPECTED_HOPS = [(ATT, "web01"), ("web01", "app01"), ("app01", UNLOGGED), ("app01", DC)]
found_hops = [h for h in EXPECTED_HOPS if h in edges_by_pair]
hop_recall = len(found_hops) / len(EXPECTED_HOPS)
check(f"Attack Path hop recall = {len(found_hops)}/{len(EXPECTED_HOPS)} ({hop_recall:.0%})",
      hop_recall == 1.0)

steps = [edges_by_pair[h]["step"] for h in EXPECTED_HOPS if h in edges_by_pair]
check(f"chronological step order strictly matches intrusion timeline ({steps})",
      len(steps) == 4 and steps == sorted(steps) and len(set(steps)) == 4)

dc_actions = (nodes_by_id.get(DC) or {}).get("actions") or []
check("host-local action recall = 1/1 (ntdsutil.exe on dc01 node)",
      any(a["rid"] == graph_queries.ANALYST_RID for a in dc_actions))

noise_nodes = {"10.0.50.99", "10.0.50.88"} & set(nodes_by_id)
check(f"noise leakage = 0 (rejected benign/FP sources excluded: {sorted(noise_nodes)})", not noise_nodes)

# Evidence gap checks
unlogged_gaps = (nodes_by_id.get(UNLOGGED) or {}).get("evidence_gaps") or []
check("evidence gap flags internal unlogged host 10.0.9.50 (no_host_log)",
      any(x["kind"] == "no_host_log" for x in unlogged_gaps))
check("logged hosts (web01, app01, dc01) have no no_host_log gap",
      all(not any(x["kind"] == "no_host_log" for x in (nodes_by_id.get(h) or {}).get("evidence_gaps") or [])
          for h in ("web01", "app01", DC)))
check("external attacker IP is not flagged as an internal evidence gap",
      not ((nodes_by_id.get(ATT) or {}).get("evidence_gaps")))

# Rule precision scorecard checks
ov = overview.build(company_id=co, project_id=PJ)
sc = ov["rule_scorecard"]
check(f"rule scorecard totals match decisions ({sc})",
      sc["accepted"] == accepted_n and sc["benign_tp"] == benign_n and sc["false_positive"] == fp_n
      and sc["decided"] == accepted_n + benign_n + fp_n)
expected_prec = round(accepted_n / (accepted_n + benign_n + fp_n), 4)
expected_beh = round((accepted_n + benign_n) / (accepted_n + benign_n + fp_n), 4)
check(f"attack precision ({sc['precision']}) and behaviour accuracy ({sc['behaviour_accuracy']}) match ground truth",
      sc["precision"] == expected_prec and sc["behaviour_accuracy"] == expected_beh)
check("top_rules rows expose benign_tp, false_positive, precision, behaviour_accuracy",
      bool(ov["top_rules"]) and all(
          {"benign_tp", "false_positive", "precision", "behaviour_accuracy"} <= set(r)
          for r in ov["top_rules"]))

# --------------------------------------------------------------------------- early-stopping host log gap (B11)
pj2 = storage.create_project(co, "Silent Host Gap", "analyst@bench.test")
PJ2 = pj2["project_id"]
t_enc = datetime(2026, 10, 7, 2, 0, 0, tzinfo=TZ)
t_later = datetime(2026, 10, 10, 12, 0, 0, tzinfo=TZ)
silent_xml = [
    # ws01 & dc01 keep logging until Oct 10 12:00; fs01 goes silent right after Oct 7 02:00 compromise
    win(4624, t_enc, "ws01.corp.local",
        {"TargetUserName": "WS01$", "TargetDomainName": "CORP", "TargetLogonId": "0x2001",
         "LogonType": "3", "IpAddress": "10.0.2.11", "AuthenticationPackageName": "Kerberos"}),
    win(4624, t_later, "ws01.corp.local",
        {"TargetUserName": "WS01$", "TargetDomainName": "CORP", "TargetLogonId": "0x2002",
         "LogonType": "3", "IpAddress": "10.0.2.11", "AuthenticationPackageName": "Kerberos"}),
    win(4624, t_later, DC,
        {"TargetUserName": "DC01$", "TargetDomainName": "CORP", "TargetLogonId": "0x2003",
         "LogonType": "3", "IpAddress": DC_IP, "AuthenticationPackageName": "Kerberos"}),
    win(4624, t_enc, "fs01.corp.local",
        {"TargetUserName": "adm.it", "TargetDomainName": "CORP", "TargetLogonId": "0x2004",
         "LogonType": "3", "IpAddress": "10.0.2.11", "AuthenticationPackageName": "NTLM"}),
]
p_sil = scratch / "silent.xml"
p_sil.write_text("\n".join(silent_xml) + "\n", encoding="utf-8")
cid_sil = storage.create_case("silent.xml", "log", p_sil.stat().st_size,
                              company_id=co, company_name="Benchmark Corp", project=pj2)["case_id"]
shutil.copy(p_sil, storage.raw_path(cid_sil, "log"))
pipeline.process_case(cid_sil, storage.raw_path(cid_sil, "log"), "log")
for f in finding_queries.collapsed_findings(cid_sil):
    review.record_review(cid_sil, f["key"], "accept", "analyst@bench.test")
# Mark the ws01 -> fs01 logon event as attack so both nodes enter the Attack Path
tcon2, idx2 = tracking.open_task([cid_sil])
try:
    fs_row = tcon2.execute(
        "SELECT case_row FROM raw_events WHERE lower(hostname) LIKE 'fs01%' AND action = 'auth_success'"
    ).fetchone()[0]
finally:
    tcon2.close()
review.record_events(cid_sil, [int(fs_row)], "attack", "analyst@bench.test", {"hop": "encrypt"})
g_sil = projects.graph(co, PJ2)["graph"]
sil_nodes = {n["id"]: n for n in g_sil["nodes"]}
fs_gaps = (sil_nodes.get("fs01.corp.local") or {}).get("evidence_gaps") or []
ws_gaps = (sil_nodes.get("ws01.corp.local") or {}).get("evidence_gaps") or []
check("early-stopping host fs01.corp.local flagged with coverage_ends_early against peer hosts",
      any(x["kind"] == "coverage_ends_early" and "other host logs" in x["reason"] for x in fs_gaps))
check("peer host ws01.corp.local logging to task end has no coverage_ends_early gap",
      not any(x["kind"] == "coverage_ends_early" for x in ws_gaps))

if not args.scratch:
    shutil.rmtree(scratch, ignore_errors=True)
print(f"\nATTACK PATH BENCHMARK: {'OK' if not failures else f'{failures} FAILED'}")
sys.exit(1 if failures else 0)
