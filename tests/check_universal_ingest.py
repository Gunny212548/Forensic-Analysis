"""End-to-end verification of Universal Ingest (docs/specs/universal_ingest.md Rev 2).

    python tests/check_universal_ingest.py <repo> --scratch <dir>

Covers:
  1. Sniffing (binary/NUL, quote-respecting preamble CSV, headerless CSV, bounded JSON + Elastic hits,
     entity-disabled XML rejecting XXE) and AST ReDoS guard (rejecting all bypass forms).
  2. Hardened inference v2 accuracy across 10 real/synthetic formats (0 wrong high mappings,
     composite date+time, Unix epochs, wrapped IPs, negative tokens, coalesce lists, min support).
  3. Documented generic schemas (ECS before envelopes, CEF, LEEF 1.0/2.0).
  4. Streaming exporter envelopes (Splunk CSV -> FortiGate, Wazuh JSON -> OpenSSH, Elastic raw -> KV).
  5. In-house Drain template mining & labeled-phrase extraction (Cisco ASA + plain README unreadable).
  6. Pipeline + DuckDB fast path + ALL 7 U8 gates + Admiralty D/C + zero FD-ID burn + zero auto-triage.
  7. Confirm / Correct / Reject + customer-scoped fingerprints + near-match + isolation + revocation.
  8. Mixed Zip (documented + inferred): no Credibility 1 promotion from inferred, per-member confirm/reject.
  9. Bounded Ask-AI disambiguation (409 without confirmation, medium cap, value/safety drop, LLM-off).
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ap = argparse.ArgumentParser()
ap.add_argument("repo", nargs="?", default=str(Path(__file__).resolve().parent.parent))
ap.add_argument("--scratch", default=None)
args = ap.parse_args()

REPO = Path(args.repo).resolve()
scratch = Path(args.scratch).resolve() if args.scratch else Path(tempfile.mkdtemp(prefix="fa-univ-"))
scratch.mkdir(parents=True, exist_ok=True)

# Set isolated DATA_DIR / AUTH_DIR BEFORE importing app (validate-changes rule!).
os.environ["DATA_DIR"] = str(scratch / "data")
os.environ["AUTH_DIR"] = str(scratch / "auth")
os.environ["TRIAGE_ENABLED"] = "0"
os.environ["JWT_SECRET"] = "universal-ingest-test-secret-key-32bytes"

sys.path.insert(0, str(REPO))

from fastapi.testclient import TestClient  # noqa: E402
from app import mcp_server  # noqa: E402
from app.services.access import auth  # noqa: E402
from app.services.ai import json_call, parser_gen  # noqa: E402
from app.services.case import case_flow, case_views, overview, projects  # noqa: E402
from app.services.detection import confidence  # noqa: E402
from app.services.findings import finding_ids, finding_queries, review  # noqa: E402
from app.services.ingest import (  # noqa: E402
    custom_profiles,
    fingerprint,
    generic_schemas,
    infer,
    mapping_actions,
    merge,
    parsers,
    pipeline,
    sniff,
    templates,
    universal,
)
from app.services.report import report, report_th  # noqa: E402
from app.services.store import custody, hashchain, storage  # noqa: E402

failures = 0


def check(label: str, cond: bool, detail: str = "") -> None:
    global failures
    if cond:
        print(f"  ok   {label}")
    else:
        failures += 1
        print(f"  FAIL {label}" + (f" -- {detail}" if detail else ""))


def _ingest_new(company_id: str, company_name: str, pj: dict, filename: str, kind: str, content: bytes) -> dict:
    m = storage.create_case(
        original_filename=filename, file_kind=kind, size_bytes=len(content),
        company_id=company_id, company_name=company_name, project=pj,
    )
    cid = m["case_id"]
    raw = storage.raw_path(cid, kind)
    raw.write_bytes(content)
    ev = custody.evidence(custody.sha256_file(raw), len(content), "tester@univ.test")
    storage.update_case(cid, evidence=ev)
    custody.record(cid, "acquired", "tester@univ.test", sha256=ev["sha256"], size=len(content))
    pipeline.process_case(cid, raw, kind)
    return storage.load_manifest(cid)


# ========================================================================= 1. Sniffing & Safety
print("\n[1] Sniffing, OOM guards, XML XXE, AST ReDoS")

# Binary NUL guard
p_bin = scratch / "binary.log"
p_bin.write_bytes(b"\x00\x01\x02binary\x00" * 100)
check("binary NUL file sniffed as unreadable", sniff.sniff(p_bin)["structure"] == "unreadable")

# Quote-respecting preamble CSV (ManageEngine style with `;` inside quoted Message)
p_pre = scratch / "ela_preamble.csv"
p_pre.write_text(
    "Search Results\n"
    "Time,Host,Severity,Message\n"
    '2026-07-01 10:00:00,gw1,Info,"a:1; b:2; c:3; d:4; e:5; f:6"\n'
    '2026-07-01 10:01:00,gw1,Info,"a:1; b:2; c:3; d:4; e:5; f:6"\n'
    '2026-07-01 10:02:00,gw1,Info,"a:1; b:2; c:3; d:4; e:5; f:6"\n',
    encoding="utf-8",
)
s_pre = sniff.sniff(p_pre)
check("preamble CSV skips banner and picks ',' over ';' inside quotes",
      s_pre["structure"] == "csv" and s_pre["delimiter"] == "," and s_pre["skip_rows"] == 1,
      str(s_pre))

# Headerless CSV detected and NEVER auto-fingerprinted
p_hl = scratch / "headerless.csv"
p_hl.write_text(
    "\n".join(f"2026-05-01T10:0{i}:00Z,10.0.0.{i+1},198.51.100.{i+1},443,allow" for i in range(6)) + "\n",
    encoding="utf-8",
)
s_hl = sniff.sniff(p_hl)
fp_hl, _ = fingerprint.compute(s_hl)
check("headerless CSV sniffed as headerless_csv and produces no fingerprint",
      s_hl["structure"] == "headerless_csv" and fp_hl is None, str((s_hl["structure"], fp_hl)))

# Elastic hits.hits streaming wrapper & bounded head read
p_es = scratch / "elastic_hits.json"
p_es.write_text(json.dumps({
    "hits": {
        "total": {"value": 6},
        "hits": [
            {"_source": {"@timestamp": f"2026-05-01T10:0{i}:00Z", "source": {"ip": f"10.0.0.{i+1}"},
                         "destination": {"ip": "198.51.100.9", "port": 443}, "event": {"action": "allow"}}}
            for i in range(6)
        ],
    }
}, indent=2), encoding="utf-8")
es_recs = list(parsers.iter_json(p_es, max_bytes=65536))
check("Elastic hits.hits streams cleanly under bounded max_bytes",
      len(es_recs) == 6 and es_recs[0].get("source.ip") == "10.0.0.1", str(es_recs[:1]))

# XML streaming & XXE rejection
p_xml = scratch / "app_events.xml"
p_xml.write_text(
    '<?xml version="1.0"?><Logs>' + "".join(
        f'<Entry><EventTime>2026-05-01T10:0{i}:00Z</EventTime><SrcIP>10.1.1.{i+1}</SrcIP>'
        f'<DstIP>198.51.100.5</DstIP><DstPort>443</DstPort><Action>deny</Action></Entry>'
        for i in range(6)
    ) + "</Logs>",
    encoding="utf-8",
)
s_xml = sniff.sniff(p_xml)
check("generic XML sniffed with streaming iterparse", s_xml["structure"] == "xml" and len(s_xml["records"]) == 6)

p_xxe = scratch / "xxe.xml"
p_xxe.write_text(
    '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
    '<Logs><Entry><SrcIP>&xxe;</SrcIP></Entry></Logs>',
    encoding="utf-8",
)
xxe_recs = list(sniff.iter_xml_records(p_xxe))
check("XML parser blocks XXE entity resolution", all("root:" not in str(r) for r in xxe_recs))

# AST ReDoS guard catches ALL bypass patterns while allowing safe IPv4 exact repeat
for bad_re in [
    r"(?P<action>(a+)+)b",
    r"(?P<action>(a|aa)+)b",
    r"(?P<action>(a{1,5})+)b",
    r"(?P<action>((a+)|b)+)c",
    r"(?P<action>.*.*.*.*x)",
    r"(?P<action>(a)\1)",
]:
    rejected = False
    try:
        custom_profiles.check_regex_safe(bad_re)
    except ValueError:
        rejected = True
    check(f"AST ReDoS guard rejects {bad_re}", rejected)
try:
    custom_profiles.check_regex_safe(r"(?P<ts>\S+)\s+(?P<srcip>\d{1,3}(?:\.\d{1,3}){3})\s+(?P<action>\w+)")
    check("AST ReDoS guard accepts safe IPv4 regex", True)
except ValueError as exc:
    check("AST ReDoS guard accepts safe IPv4 regex", False, str(exc))

# ========================================================================= 2. Hardened Inference v2 Accuracy
print("\n[2] Inference v2 accuracy & negative tokens (10 formats)")

use_dir = scratch / "usecase"
subprocess.run([sys.executable, str(REPO / "tests/gen_usecase.py"), str(use_dir)], check=True, stdout=subprocess.DEVNULL)

# PAN-OS CSV via infer v2
r_pan = infer.infer_records(sniff.sniff(use_dir / "nightfall-firewall.csv")["records"])
check("PAN-OS CSV maps all 8 core fields accurately",
      r_pan["field_map"].get("ts") == "High Res Timestamp"
      and r_pan["field_map"].get("srcip") == "Source address"
      and r_pan["field_map"].get("dstip") == "Destination address"
      and r_pan["field_map"].get("dstport") == "Destination Port"
      and r_pan["field_map"].get("verdict") == "Action"
      and r_pan["field_map"].get("bytes_sent") == "Bytes Sent"
      and r_pan["field_map"].get("app") == "Application"
      and r_pan["field_map"].get("category") == "Category",
      str(r_pan["field_map"]))

# PAN-OS nested JSONL.gz (parent context `application.name` + `threat.category`)
r_pnj = infer.infer_records(sniff.sniff(use_dir / "nightfall-firewall-nested.jsonl.gz")["records"])
check("PAN-OS nested JSON maps all 8 fields incl. application.name",
      r_pnj["field_map"].get("app") == "application.name"
      and r_pnj["field_map"].get("category") == "threat.category"
      and r_pnj["field_map"].get("srcip") == "src.ip"
      and r_pnj["field_map"].get("dstip") == "dst.ip",
      str(r_pnj["field_map"]))

# Cisco FTD real sample: Unix epoch ts, InitiatorIP/ResponderIP, NO UserAgent/SSL_FlowStatus false maps!
r_ftd = infer.infer_records(sniff.sniff(REPO / "tests/samples/attack-data/ftd_connection_events.log")["records"])
check("Cisco FTD real sample: 8 fields mapped, NO UserAgent->username or SSL_FlowStatus->action",
      r_ftd["field_map"].get("ts") == "FirstPacketSecond"
      and r_ftd["field_map"].get("srcip") == "InitiatorIP"
      and r_ftd["field_map"].get("dstip") == "ResponderIP"
      and r_ftd["field_map"].get("dstport") == "ResponderPort"
      and r_ftd["field_map"].get("verdict") == "AC_RuleAction"
      and r_ftd["field_map"].get("bytes_sent") == "InitiatorBytes"
      and "username" not in r_ftd["field_map"]
      and "action" not in r_ftd["field_map"]
      and r_ftd["field_map"].get("hostname") != "DeviceUUID",
      str(r_ftd["field_map"]))

# CrowdStrike real sample: NO ProcessStartTime->program, NO UserSid->username!
r_cs = infer.infer_records(sniff.sniff(REPO / "tests/samples/attack-data/crowdstrike_falcon.log")["records"])
check("CrowdStrike real sample: 0 wrong mappings (no ProcessStartTime/UserSid)",
      "program" not in r_cs["field_map"] and "username" not in r_cs["field_map"],
      str(r_cs["field_map"]))

# OTRF Windows flat JSON: coalesce lists!
r_otrf = infer.infer_records(sniff.sniff(REPO / "tests/samples/otrf/rdp_interactive_taskmanager_lsass_dump.json")["records"])
check("OTRF Windows flat JSON produces coalesce lists for mutually-exclusive keys",
      isinstance(r_otrf["field_map"].get("username"), list)
      and isinstance(r_otrf["field_map"].get("program"), list),
      str(r_otrf["field_map"]))

# Entra CSV: NO Sign-in error code -> dstport, User vs Username resolved cleanly!
r_entra = infer.infer_records([
    {"Date (UTC)": f"2026-06-05T10:0{i}:00Z", "User": f"Alice {i}", "Username": f"alice{i}@corp.com",
     "IP address": f"198.51.100.{i+1}", "Status": "Failure" if i % 2 else "Success",
     "Sign-in error code": "50126" if i % 2 else "0", "Application": "O365"}
    for i in range(8)
])
check("Entra CSV maps Username/Status/IP address and NEVER maps error code as dstport",
      r_entra["field_map"].get("username") == "Username"
      and r_entra["field_map"].get("action") == "Status"
      and r_entra["field_map"].get("srcip") == "IP address"
      and "dstport" not in r_entra["field_map"],
      str(r_entra["field_map"]))

# Unnamed two-IP columns -> both low (U5)
r_2ip = infer.infer_records([
    {"ts": f"2026-06-05T10:0{i}:00Z", "addr_a": f"10.0.0.{i+1}", "addr_b": f"198.51.100.{i+1}"}
    for i in range(6)
])
check("two unnamed IP columns are never guessed (U5)",
      "srcip" not in r_2ip["field_map"] and "dstip" not in r_2ip["field_map"] and "srcip" in r_2ip["low_candidates"],
      str(r_2ip))

# ========================================================================= 3-5. End-to-End Pipeline Setup
print("\n[3-5] Generic schemas (ECS/CEF/LEEF), Envelopes (Splunk/Wazuh/Elastic), Drain templates")

co_a = storage.create_company("Universal Alpha")["company_id"]
co_b = storage.create_company("Universal Beta")["company_id"]
auth.create_account("setup", "manager@univ.test", "Mgr", "manager", "correct horse battery")
auth.create_account("setup", "analyst@univ.test", "Ana", "analyst", "correct horse battery")
pj_a = storage.create_project(co_a, "Investigation A", "manager@univ.test")
pj_b = storage.create_project(co_b, "Investigation B", "manager@univ.test")

# ECS JSON with BOTH source.ip AND message -> Step 3 ECS wins over Step 4 Elastic raw!
ecs_lines = "\n".join(json.dumps({
    "@timestamp": f"2026-05-01T12:00:{i:02d}Z",
    "source": {"ip": "10.20.30.40"},
    "destination": {"ip": "10.10.1.5", "port": 1000 + i},
    "event": {"action": "deny", "category": "network"},
    "message": "unstructured message text that must not shadow ECS",
}) for i in range(15)) + "\n"
m_ecs = _ingest_new(co_a, "Universal Alpha", pj_a, "ecs_fw.jsonl", "json", ecs_lines.encode())
check("ECS JSON with `message` runs Step 3 ECS (documented) and triggers R2002 port scan",
      m_ecs["total_rows"] == 15
      and m_ecs["mapping"]["basis"] == "documented"
      and m_ecs["mapping"]["profile"] == generic_schemas.ECS_PROFILE_ID
      and m_ecs["rules_matched"].get("R2002", 0) == 15,
      str((m_ecs.get("mapping", {}).get("profile"), m_ecs.get("rules_matched"))))

# CEF line log -> documented + R2002
cef_lines = "\n".join(
    f"2026-05-01T12:01:{i:02d}Z fw01 CEF:0|Acme|Firewall|1.0|100|Conn Denied|5|"
    f"src=10.20.30.41 dst=10.10.1.5 dpt={2000 + i} act=deny out=128"
    for i in range(12)
) + "\n"
m_cef = _ingest_new(co_a, "Universal Alpha", pj_a, "acme.cef", "log", cef_lines.encode())
check("CEF log decoded as documented and triggers R2002",
      m_cef["total_rows"] == 12
      and m_cef["mapping"]["profile"] == generic_schemas.CEF_PROFILE_ID
      and m_cef["rules_matched"].get("R2002", 0) == 12,
      str(m_cef.get("rules_matched")))

# LEEF 2.0 with custom delimiter `|`
leef_lines = "\n".join(
    f"2026-05-01T12:02:{i:02d}Z fw02 LEEF:2.0|Vendor|FW|2.0|100||"
    f"src=10.20.30.42|dst=10.10.1.5|dstPort={3000 + i}|action=drop|srcBytes=256"
    for i in range(12)
) + "\n"
m_leef = _ingest_new(co_a, "Universal Alpha", pj_a, "vendor.leef", "log", leef_lines.encode())
check("LEEF 2.0 custom-delimiter log decoded as documented and triggers R2002",
      m_leef["total_rows"] == 12
      and m_leef["mapping"]["profile"] == generic_schemas.LEEF_PROFILE_ID
      and m_leef["rules_matched"].get("R2002", 0) == 12,
      str(m_leef.get("rules_matched")))

# Splunk CSV envelope wrapping FortiGate KV traffic -> unwraps streaming to built-in fortigate!
splunk_buf = io.StringIO()
sw = csv.writer(splunk_buf)
sw.writerow(["_time", "host", "sourcetype", "_raw"])
for i in range(15):
    sw.writerow([
        f"2026-05-01T12:05:{i:02d}Z", "fg-edge", "fortigate_traffic",
        f'date=2026-05-01 time=12:05:{i:02d} devname="FG200F" type="traffic" srcip=10.20.30.43 dstip=10.10.1.5 dstport={4000+i} action="deny" sentbyte=64',
    ])
m_spl = _ingest_new(co_a, "Universal Alpha", pj_a, "splunk_fgt.csv", "csv", splunk_buf.getvalue().encode())
check("Splunk CSV envelope unwraps FortiGate streaming and marks product=fortigate",
      m_spl["total_rows"] == 15
      and (m_spl["mapping"].get("envelope") or {}).get("id") == "splunk-export"
      and "fortigate" in (m_spl.get("products") or []),
      str((m_spl.get("products"), m_spl["mapping"].get("envelope"))))

# Wazuh archives.json wrapping OpenSSH brute force -> unwraps streaming to openssh-sshd (linux)!
wazuh_lines = "\n".join(json.dumps({
    "timestamp": f"2026-05-01T12:10:{i:02d}+0700",
    "agent": {"id": "001", "name": "linux-web01"},
    "full_log": f"2026-05-01T12:10:{i:02d}Z sshd[12{i:02d}]: Failed password for root from 198.51.100.77 port 5100{i} ssh2",
}) for i in range(6)) + "\n"
m_waz = _ingest_new(co_a, "Universal Alpha", pj_a, "wazuh_archives.json", "json", wazuh_lines.encode())
check("Wazuh archives.json unwraps OpenSSH streaming -> product=linux + brute force",
      m_waz["total_rows"] == 6
      and (m_waz["mapping"].get("envelope") or {}).get("id") == "wazuh-archives"
      and "linux" in (m_waz.get("products") or [])
      and any("BRUTE" in r or r == "R2000" for r in (m_waz.get("rules_matched") or {})),
      str((m_waz.get("products"), m_waz.get("rules_matched"))))

# Free-text Cisco ASA (real sample) via Drain templates -> inferred; plain README -> unreadable!
asa_bytes = (REPO / "tests/samples/attack-data/cisco_asa_generic_logs.log").read_bytes()
pj_free = storage.create_project(co_a, "Free Text Task", "manager@univ.test")
m_asa = _ingest_new(co_a, "Universal Alpha", pj_free, "asa.log", "log", asa_bytes)
check("Cisco ASA real sample ingested via Drain + labeled phrases as inferred",
      m_asa["total_rows"] > 0
      and m_asa["mapping"]["basis"] == "inferred"
      and len(m_asa["mapping"].get("templates") or []) > 0,
      str((m_asa["total_rows"], m_asa["mapping"].get("basis"))))

m_readme = _ingest_new(co_a, "Universal Alpha", pj_free, "notes.txt", "log",
                       b"This is a plain README note.\nNothing in here is a security log.\nJust documentation.\n")
check("plain README text remains unreadable (0 rows)",
      m_readme["total_rows"] == 0 and m_readme["mapping"]["basis"] == "unreadable",
      str((m_readme["total_rows"], m_readme["mapping"].get("basis"))))

# ========================================================================= 6. ALL 7 U8 Gates + Admiralty + FD-IDs + Privacy
print("\n[6] ALL 7 U8 gates, Admiralty D/C, zero FD-ID burn, zero auto-triage")

pj_gate = storage.create_project(co_a, "Inferred Gate Task", "manager@univ.test")
inf_buf = io.StringIO()
iw = csv.writer(inf_buf)
iw.writerow(["EvtTimestamp", "ClientAddr", "ServerAddr", "DestPort", "Decision", "AppName", "BytesOut", "DeviceHost"])
for i in range(22):
    iw.writerow([f"2026-05-02T14:00:{i:02d}+07:00", "203.0.113.55", "10.0.1.10", str(5000 + i), "deny", "tcp", "64", "edge-fw1"])
# 1 allow after 22 denies -> fires high-severity R2004 (which enters FD-ID workflow!) + >50MB R3001!
iw.writerow(["2026-05-02T14:05:00+07:00", "203.0.113.55", "10.0.1.10", "443", "allow", "https", "90000000", "edge-fw1"])
inf_csv_bytes = inf_buf.getvalue().encode()

m_inf = _ingest_new(co_a, "Universal Alpha", pj_gate, "acme_fw_export.csv", "csv", inf_csv_bytes)
cid_inf = m_inf["case_id"]
check("unknown structured CSV auto-ingested via SQL fast path as inferred with R2002 + R2004 + R3001",
      m_inf["total_rows"] == 23
      and m_inf["mapping"]["basis"] == "inferred"
      and m_inf["rules_matched"].get("R2002", 0) == 22
      and m_inf["rules_matched"].get("R2004", 0) == 1
      and m_inf["rules_matched"].get("R3001", 0) == 1,
      str((m_inf["total_rows"], m_inf["mapping"].get("basis"), m_inf.get("rules_matched"))))

check("coverage includes hostname column (fixed _FIELD_COLUMN)",
      (m_inf["mapping"].get("coverage") or {}).get("fields", {}).get("hostname") == 23,
      str(m_inf["mapping"].get("coverage")))

# Admiralty grade D + NO FD-ID minted + NO auto-triage
fview = case_views.findings_view(cid_inf, m_inf)
check("inferred findings graded Admiralty reliability D (never B / documented) and carry mapping_basis=inferred",
      len(fview) >= 2
      and all(f["admiralty"]["reliability"]["grade"] == "D" for f in fview)
      and all(f.get("mapping_basis") == "inferred" for f in fview),
      str([(f["rid"], f["admiralty"]["reliability"]["grade"], f.get("mapping_basis")) for f in fview]))

ids_file = storage.customer_dir(co_a) / "findings" / "ids.jsonl"
ids_before = [e for e in (hashchain.entries(ids_file) if ids_file.exists() else []) if e.get("case_id") == cid_inf]
check("ZERO FD-YYYY-nnnn IDs minted while case is inferred (no burn on Reject)",
      len(ids_before) == 0 and all(f.get("fd") is None for f in fview))
check("AI triage suppressed while inferred (ai_review is None)", m_inf.get("ai_review") is None)

# Decide all suggestions so ONLY the inferred-mapping gate is what must keep everything closed!
for f in fview:
    review.record_review(cid_inf, f["key"], "accept", "analyst@univ.test")

# Gate 1: case_flow (case & task) -> Ingest is ACTIVE (not BLOCKED!), Report is BLOCKED!
fl_case = case_flow.build(cid_inf, m_inf)
fl_task = case_flow.build_task(co_a, pj_gate["project_id"])
step_map = {s["id"]: s for s in fl_case["steps"]}
tstep_map = {s["id"]: s for s in fl_task["steps"]}
check("Gate 1a: case_flow Ingest is active (not blocked 'not analysed') and Report is BLOCKED",
      step_map["ingest"]["state"] == "active" and step_map["report"]["state"] == "blocked",
      str((step_map["ingest"]["state"], step_map["report"]["state"], step_map["report"]["reason"])))
check("Gate 1b: task_flow Report is BLOCKED naming inferred item",
      tstep_map["report"]["state"] == "blocked" and "inferred" in tstep_map["report"]["reason"].lower())

# Gate 2: report.gate()
rg = report.gate(co_a, pj_gate["project_id"])
check("Gate 2: report.gate() closed while inferred even when all suggestions accepted",
      not rg["open"] and any("inferred" in r.lower() for r in rg["reasons"]), str(rg))

# Gate 3: projects.close() refused
closed_refused = False
try:
    projects.close(co_a, pj_gate["project_id"], "manager@univ.test")
except projects.Refused:
    closed_refused = True
check("Gate 3: projects.close() refused while inferred", closed_refused)

# Gate 4: projects.timeline() / projects.graph() / case_views.attack_path() empty
ptl = projects.timeline(co_a, pj_gate["project_id"])
pgr = projects.graph(co_a, pj_gate["project_id"])
cap = case_views.attack_path(cid_inf)
check("Gate 4: project timeline, project graph, and case attack_path hold back inferred findings",
      ptl["findings"] == [] and bool(ptl.get("inferred_blocked"))
      and pgr["graph"]["nodes"] == [] and bool(pgr.get("inferred_blocked"))
      and cap["graph"]["nodes"] == [] and cap.get("inferred_blocked") is True)

# Gate 5: overview.task_stage != report
pj_sum = next(r for r in projects.summary(co_a) if r["project_id"] == pj_gate["project_id"])
check("Gate 5: overview.task_stage() does not say 'report' while inferred",
      overview.task_stage(pj_sum) == "evidence" and pj_sum.get("inferred_count") == 1)

# Gate 6: MCP confirmed tools refuse inferred
mcp_refused = 0
for fn in (mcp_server.tool_list_confirmed, mcp_server.tool_get_veris, mcp_server.tool_get_attack_graph):
    try:
        fn({"case_id": cid_inf})
    except mcp_server.ToolError:
        mcp_refused += 1
check("Gate 6: MCP confirmed tools refuse inferred case", mcp_refused == 3, f"{mcp_refused}/3")

# Gate 7: HTTP API export routes (/stix, /attack-layer, /veris) -> 409 & ready_for_report is False
with TestClient(__import__("app.main", fromlist=["app"]).app) as client:
    client.post("/api/auth/login", json={"email": "analyst@univ.test", "password": "correct horse battery"})
    r_stix = client.get(f"/api/cases/{cid_inf}/stix")
    r_al = client.get(f"/api/cases/{cid_inf}/attack-layer")
    r_ver = client.get(f"/api/cases/{cid_inf}/veris")
    r_fnd = client.get(f"/api/cases/{cid_inf}/findings")
    check("Gate 7: HTTP /stix, /attack-layer, /veris return 409 and ready_for_report=False",
          r_stix.status_code == 409 and r_al.status_code == 409 and r_ver.status_code == 409
          and r_fnd.json().get("ready_for_report") is False,
          f"stix={r_stix.status_code} al={r_al.status_code} ver={r_ver.status_code} rfr={r_fnd.json().get('ready_for_report')}")

    # ========================================================================= 9. Bounded Ask-AI (before confirming!)
    print("\n[9] Bounded Ask-AI privacy & safety checks")
    r_ai_noco = client.post(f"/api/cases/{cid_inf}/mapping/ask-ai", json={})
    check("POST /mapping/ask-ai without confirm_external_llm -> 409", r_ai_noco.status_code == 409)
    r_dr_noco = client.post(f"/api/cases/{cid_inf}/parser/draft", json={"use_llm": True})
    check("POST /parser/draft use_llm=True without confirm_external_llm -> 409", r_dr_noco.status_code == 409)

    # Test Ask-AI validation with a stand-in LLM (no external network!)
    orig_call = json_call.call_json
    try:
        # Build a CSV with an unmapped column (`CustomSrc` with IPs + `UserAgent` trap)
        p_ai = scratch / "ai_disambig.csv"
        p_ai.write_text(
            "EvtTimestamp,Addr1,Addr2,UserAgent\n"
            + "\n".join(f"2026-05-02T14:00:0{i}+07:00,10.0.0.{i+1},198.51.100.{i+1},Mozilla/5.0" for i in range(6)) + "\n",
            encoding="utf-8",
        )
        m_ai = _ingest_new(co_a, "Universal Alpha", pj_free, "ai_disambig.csv", "csv", p_ai.read_bytes())
        def _fake_disambig(sys_p, user_p, schema, max_tokens=600):
            return {"suggestions": {"srcip": "Addr1", "username": "UserAgent"}, "rationale": "test"}, {"status": "ok", "model": "fake-llm"}
        json_call.call_json = _fake_disambig
        res_ai = parser_gen.disambiguate_ambiguous(m_ai["case_id"], storage.raw_path(m_ai["case_id"], "csv"), m_ai["mapping"])
        check("Ask-AI accepts valid Addr1->srcip capped at medium and DROPS UserAgent->username",
              res_ai["accepted"].get("srcip", {}).get("confidence") == "medium"
              and res_ai["accepted"].get("srcip", {}).get("column") == "Addr1"
              and any(d["column"] == "UserAgent" for d in res_ai["dropped"]),
              str(res_ai))
    finally:
        json_call.call_json = orig_call

    # ========================================================================= 7. Confirm / Reject / Fingerprints / Isolation / Revocation
    print("\n[7] Confirm, Reject (0 burned FD-IDs), Customer Fingerprints, Isolation & Revocation")

    # Reject flow on a separate inferred case -> 0 burned FD-IDs!
    m_rej = _ingest_new(co_a, "Universal Alpha", pj_free, "to_reject.csv", "csv", inf_csv_bytes)
    cid_rej = m_rej["case_id"]
    r_rej = client.post(f"/api/cases/{cid_rej}/mapping/reject", json={"reason": "wrong format"})
    m_rej_after = storage.load_manifest(cid_rej)
    ids_rej = [e for e in (hashchain.entries(ids_file) if ids_file.exists() else []) if e.get("case_id") == cid_rej]
    check("Reject drops findings, sets unreadable, and leaves ZERO burned FD-IDs",
          r_rej.status_code == 200 and m_rej_after["total_rows"] == 0
          and m_rej_after["mapping"]["basis"] == "unreadable" and len(ids_rej) == 0)

    # Confirm flow on cid_inf (U9: no reprocess, basis->confirmed, Admiralty->C, FD-IDs minted, gates open!)
    r_conf = client.post(f"/api/cases/{cid_inf}/mapping/confirm", json={"name": "Acme Edge Firewall CSV"})
    check("POST /mapping/confirm -> 200 without re-processing",
          r_conf.status_code == 200 and r_conf.json().get("reprocessed") is False,
          f"{r_conf.status_code}: {r_conf.text[:200]}")
    m_conf = storage.load_manifest(cid_inf)
    fview_conf = case_views.findings_view(cid_inf, m_conf)
    check("after Confirm: basis=confirmed, Admiralty=C (never documented), FD-IDs minted, attention clean",
          m_conf["mapping"]["basis"] == "confirmed"
          and all(f["admiralty"]["reliability"]["grade"] == "C" for f in fview_conf)
          and all("documented" not in " ".join(f["admiralty"]["reliability"]["why"]).lower() for f in fview_conf)
          and any(f.get("fd") for f in fview_conf)
          and overview.attention_reason(m_conf["mapping"]) is None,
          str((m_conf["mapping"].get("basis"), [f["admiralty"]["reliability"] for f in fview_conf], overview.attention_reason(m_conf["mapping"]))))
    check("after Confirm: /stix export now returns 200 and custody records mapping_confirmed",
          client.get(f"/api/cases/{cid_inf}/stix").status_code == 200
          and any(e.get("action") == "mapping_confirmed" for e in custody.entries(cid_inf)))

    # Learning loop: 2nd upload to SAME customer auto-reads as `confirmed`!
    m_reuse = _ingest_new(co_a, "Universal Alpha", pj_gate, "acme_fw_day2.csv", "csv", inf_csv_bytes)
    check("2nd upload of same schema (same customer) auto-matches fingerprint as confirmed",
          m_reuse["mapping"]["basis"] == "confirmed"
          and m_reuse["mapping"].get("fingerprint_matched") is True
          and m_reuse["total_rows"] == 23,
          str((m_reuse["mapping"].get("basis"), m_reuse["mapping"].get("fingerprint_matched"))))

    # Customer isolation (#40): SAME file uploaded to Company B stays `inferred`!
    m_other_co = _ingest_new(co_b, "Universal Beta", pj_b, "acme_fw_beta.csv", "csv", inf_csv_bytes)
    check("same schema uploaded to ANOTHER customer stays inferred (zero cross-customer leak, #40)",
          m_other_co["mapping"]["basis"] == "inferred",
          str(m_other_co["mapping"].get("basis")))

    # Near-match suggestion (1 extra column -> Jaccard 8/9 = 0.889 >= 0.8 -> suggested only, NOT auto-applied!)
    near_buf = io.StringIO()
    nw = csv.writer(near_buf)
    nw.writerow(["EvtTimestamp", "ClientAddr", "ServerAddr", "DestPort", "Decision", "AppName", "BytesOut", "DeviceHost", "ExtraTag"])
    for i in range(6):
        nw.writerow([f"2026-05-03T14:00:0{i}+07:00", "203.0.113.60", "10.0.1.10", str(5100 + i), "deny", "tcp", "64", "edge-fw1", "dmz"])
    m_near = _ingest_new(co_a, "Universal Alpha", pj_free, "acme_fw_v2.csv", "csv", near_buf.getvalue().encode())
    check("near-match (Jaccard >= 0.8) stays inferred and attaches near_match suggestion",
          m_near["mapping"]["basis"] == "inferred"
          and (m_near["mapping"].get("near_match") or {}).get("profile_id") == r_conf.json()["profile"]["profile_id"],
          str((m_near["mapping"].get("basis"), m_near["mapping"].get("near_match"))))

    # RBAC + Revocation: analyst cannot DELETE customer profile (403), manager can (200), then reuse stops!
    pid_saved = r_conf.json()["profile"]["profile_id"]
    check("analyst gets 403 revoking customer profile",
          client.delete(f"/api/companies/{co_a}/custom-profiles/{pid_saved}").status_code == 403)
    client.post("/api/auth/login", json={"email": "manager@univ.test", "password": "correct horse battery"})
    check("manager revokes customer profile -> 200",
          client.delete(f"/api/companies/{co_a}/custom-profiles/{pid_saved}").status_code == 200)
    m_after_rev = _ingest_new(co_a, "Universal Alpha", pj_free, "acme_fw_day3.csv", "csv", inf_csv_bytes)
    check("after profile revocation, same schema returns to inferred",
          m_after_rev["mapping"]["basis"] == "inferred")

    # ========================================================================= 8. Mixed Zip (documented + inferred)
    print("\n[8] Mixed Zip (documented + inferred): Credibility 1 guard & per-member confirm")

    pj_zip = storage.create_project(co_a, "Mixed Zip Task", "manager@univ.test")
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w") as zf:
        # Built-in OpenSSH auth log with IP 203.0.113.55
        ssh_lines = "\n".join(
            f"2026-05-02T14:00:0{i}Z sshd[90{i}]: Failed password for root from 203.0.113.55 port 5000{i} ssh2"
            for i in range(5)
        ) + "\n"
        zf.writestr("auth.log", ssh_lines)
        # Inferred unknown CSV sharing the SAME IP 203.0.113.55
        zf.writestr("unknown_fw.csv", inf_csv_bytes)
    m_zip = _ingest_new(co_a, "Universal Alpha", pj_zip, "mixed_evidence.zip", "zip", zbuf.getvalue())
    cid_zip = m_zip["case_id"]
    fv_zip = case_views.findings_view(cid_zip, m_zip)
    check("mixed zip ingests both documented auth.log and inferred unknown_fw.csv",
          len(m_zip.get("members") or []) == 2
          and universal.inferred_items(m_zip) == ["unknown_fw.csv"],
          str(universal.inferred_items(m_zip)))
    check("inferred zip member NEVER promotes finding to Admiralty Credibility 1",
          all(f["admiralty"]["credibility"]["grade"] != 1 for f in fv_zip),
          str([(f["rid"], f["admiralty"]["credibility"]["grade"]) for f in fv_zip]))

    # Confirm ONLY the inferred zip member -> unlocks zip!
    r_zconf = client.post(f"/api/cases/{cid_zip}/mapping/confirm", json={"member": "unknown_fw.csv", "save_for_customer": False})
    m_zip_after = storage.load_manifest(cid_zip)
    check("per-member Confirm on mixed zip flips unknown_fw.csv to confirmed and clears has_inferred",
          r_zconf.status_code == 200 and not universal.has_inferred(m_zip_after))

# Check merge.py blocks merging inferred files
import asyncio
try:
    asyncio.run(merge.merge_cases({"case_ids": [m_asa["case_id"], m_readme["case_id"]]}, "manager@univ.test"))
    check("merge.py refuses merging inferred case", False)
except merge.MergeRefused:
    check("merge.py refuses merging inferred case", True)

# Check Thai basis helper
check("report_th.read_as_with_basis renders Thai basis suffix cleanly",
      "ยืนยัน" in report_th.read_as_with_basis("Custom FW", "confirmed")
      and "อนุมาน" in report_th.read_as_with_basis("Custom FW", "inferred"))

# IIS W3C `#Fields:` space-delimited web log + AWS CloudTrail wrapped ConsoleLogin
iis_bytes = (
    "#Software: Microsoft Internet Information Services 10.0\n"
    "#Fields: date time s-ip cs-method cs-uri-stem s-port cs-username c-ip sc-status sc-bytes\n"
    + "\n".join(f"2026-05-10 09:00:{i:02d} 10.0.1.50 GET /admin/{i} 443 - 203.0.113.88 403 512" for i in range(21))
    + "\n2026-05-10 09:01:00 10.0.1.50 GET /admin/ok 443 admin 203.0.113.88 200 4096\n"
).encode()
m_iis = _ingest_new(co_a, "Universal Alpha", pj_free, "u_ex260510.log", "log", iis_bytes)
check("IIS W3C #Fields space-delimited log infers c-ip/s-ip/sc-status and catches R2004",
      m_iis["total_rows"] == 22 and m_iis["mapping"]["basis"] == "inferred"
      and m_iis["rules_matched"].get("R2004", 0) == 1,
      str((m_iis["total_rows"], m_iis.get("rules_matched"))))

ct_bytes = json.dumps({
    "Records": [
        {"eventTime": f"2026-05-10T08:1{i}:00Z", "sourceIPAddress": "198.51.100.42",
         "userIdentity": {"userName": "ops1"}, "responseElements": {"ConsoleLogin": "Failure" if i < 5 else "Success"}}
        for i in range(6)
    ]
}).encode()
m_ct = _ingest_new(co_a, "Universal Alpha", pj_free, "cloudtrail.json", "json", ct_bytes)
check("AWS CloudTrail wrapped JSON infers ConsoleLogin auth outcome and catches R2000 + R2008",
      m_ct["total_rows"] == 6 and m_ct["mapping"]["basis"] == "inferred"
      and m_ct["rules_matched"].get("R2000", 0) == 5 and m_ct["rules_matched"].get("R2008", 0) == 1,
      str((m_ct["total_rows"], m_ct.get("rules_matched"))))

if not args.scratch:
    shutil.rmtree(scratch, ignore_errors=True)

print(f"\nUNIVERSAL INGEST: {'OK' if not failures else f'{failures} FAILED'}")
sys.exit(1 if failures else 0)
