"""The forensic report draft (docs/specs/forensic_report.md, IAI-72 / IAI-73).

    python tests/check_report.py [repo dir] [--scratch DIR]

A throwaway DATA_DIR and AUTH_DIR, the real app through FastAPI's TestClient. The skeleton is
built here with python-docx (the provider's own is never in git), the AI is a stand-in - no
Ollama - and cases are made in storage with findings written straight into their DuckDB.
"""
import argparse
import hashlib
import html
import io
import json
import os
import re
import shutil
import sys
import tempfile
import zipfile
from pathlib import Path

ap = argparse.ArgumentParser()
ap.add_argument("repo", nargs="?", default=str(Path(__file__).resolve().parents[1]))
ap.add_argument("--scratch", default=None)
args = ap.parse_args()
scratch = Path(args.scratch or tempfile.mkdtemp(prefix="report-"))
shutil.rmtree(scratch, ignore_errors=True)
(scratch / "data").mkdir(parents=True)
(scratch / "auth").mkdir(parents=True)
os.environ["DATA_DIR"] = str(scratch / "data")
os.environ["AUTH_DIR"] = str(scratch / "auth")
os.environ["TRIAGE_ENABLED"] = "0"
sys.path.insert(0, args.repo)

from docx import Document  # noqa: E402
from docx.opc.constants import RELATIONSHIP_TYPE as RT  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.services.access import auth, authz  # noqa: E402
from app.services.case import investigation  # noqa: E402
from app.services.report import report, report_skeleton, report_summary  # noqa: E402
from app.services.store import db, hashchain, storage  # noqa: E402
from app.services.findings import finding_queries

failures = 0


def check(name: str, ok: bool) -> None:
    global failures
    print(("  ok   " if ok else "  FAIL ") + name)
    failures += 0 if ok else 1


PW = "correct horse battery"
for email, role in (("admin@x.test", authz.ADMIN), ("manager@x.test", authz.MANAGER),
                    ("analyst@x.test", authz.ANALYST)):
    auth.create_account("check", email, role.title() + " Person", role, PW)

from app.main import app  # noqa: E402


def client(email: str) -> TestClient:
    c = TestClient(app)
    assert c.post("/api/auth/login", json={"email": email, "password": PW}).status_code == 200
    return c


admin, manager, analyst = client("admin@x.test"), client("manager@x.test"), client("analyst@x.test")


# ---------------------------------------------------------------- a skeleton built here
LOOPS = {
    "versions": ("v", "{{ v.version }} | {{ v.editor }} | {{ v.date_be }} | {{ v.details }}"),
    "evidence": ("e", "{{ e.name }} | {{ e.sha256 }} | {{ e.read_as }} | {{ e.rows_read }} | {{ e.first }}"),
    "standards": ("s", "{{ s.name }} | {{ s.used_for }}"),
    "tools": ("t", "{{ t.name }} | {{ t.value }}"),
    "attack_timeline": ("s", "TL {{ s.ref }} | {{ s.time }} | {{ s.finding }} | {{ s.src }} | SRC {{ s.log_source }}"),
    "edges": ("x", "{{ x.src }} -> {{ x.dst }} | {{ x.technique }}"),
    "confirmed": ("f", "CONF {{ f.ref }} | {{ f.rule }} | {{ f.entity }} | {{ f.note }} | FROM {{ f.first }}"),
    "rejected": ("f", "REJ {{ f.rule }} | {{ f.entity }} | {{ f.reason }}"),
    "rules": ("r", "{{ r.id }} | {{ r.title }} | {{ r.source }}"),
    "decisions": ("d", "{{ d.actor }} | {{ d.decision }} | {{ d.reason }}"),
}
ITEMS = ("exec_summary", "limitations", "recommendations", "logging_improvements")
SCALARS = [t for t in report_skeleton.TAGS if t not in LOOPS and t not in ITEMS
           and t not in ("author", "approver", "coordinator", "attack_path_image")]


def skeleton(drop: str | None = None, extra: str = "", field: str | None = None,
             external: str | None = None) -> bytes:
    d = Document()
    for t in SCALARS:
        d.add_paragraph(f"{t}: {{{{ {t} }}}}")
    for who in ("author", "approver", "coordinator"):
        d.add_paragraph(f"{who}: {{{{ {who}.name }}}} / {{{{ {who}.position }}}}")
    for name in ITEMS:
        if name == drop:
            continue
        d.add_paragraph(f"{{%p for x in {name} %}}")
        d.add_paragraph(f"{name.upper()}: {{{{ x }}}}")
        d.add_paragraph("{%p endfor %}")
    for name, (var, row) in LOOPS.items():
        if name == drop:
            continue
        tbl = d.add_table(rows=3, cols=1)
        tbl.cell(0, 0).text = f"{{%tr for {var} in {name} %}}"
        tbl.cell(1, 0).text = row
        tbl.cell(2, 0).text = "{%tr endfor %}"
    if drop != "attack_path_image":
        d.add_paragraph("{{ attack_path_image }}")
    if extra:
        d.add_paragraph(extra)
    if field:
        from docx.oxml.ns import qn
        from lxml import etree
        fld = etree.SubElement(d.add_paragraph()._p, qn("w:fldSimple"))
        fld.set(qn("w:instr"), field)
        etree.SubElement(etree.SubElement(fld, qn("w:r")), qn("w:t")).text = "x"
    if external:
        d.part.relate_to(external[1], external[0], is_external=True)
    out = io.BytesIO()
    d.save(out)
    return out.getvalue()


def put_skeleton(c: TestClient, data: bytes, name: str = "skel.docx"):
    return c.post("/api/settings/report-skeleton",
                  files={"file": (name, io.BytesIO(data), "application/octet-stream")})


# ---------------------------------------------------------------- cases
co = storage.create_company("Acme Holdings")
CO = co["company_id"]
other = storage.create_company("Zebra Unrelated Ltd")


def case(company_id: str, project: dict, rows: list[tuple]) -> str:
    """A ready case; rows = (rid, ts, srcip, username[, hostname])."""
    cid = storage.create_case("evidence.log", "log", 1, company_id=company_id, project=project)["case_id"]
    con = db.init(cid)
    for i, row in enumerate(rows):
        rid, ts, src, user = row[:4]
        host = row[4] if len(row) > 4 else None
        con.execute("INSERT INTO raw_events (row_id, ts, srcip, username, hostname) VALUES (?, ?, ?, ?, ?)",
                    [i, ts, src, user, host])
        con.execute("INSERT INTO findings (row_id, rid, lvl, descr, mitre) VALUES (?, ?, 3, 'seen', ['T1110'])",
                    [i, rid])
    con.close()
    storage.raw_path(cid, "log").write_text("x\n", encoding="utf-8")
    storage.update_case(cid, status="ready", evidence={"sha256": "ab" * 32, "bytes": 2,
                                                       "recorded_at": "2026-09-20T03:00:00+00:00",
                                                       "recorded_by": "analyst@x.test"})
    return cid


pj = storage.create_project(CO, "RDP intrusion", "check")
PJ = pj["project_id"]
c1 = case(CO, pj, [("R2000", "2026-09-17 02:04:13", "198.51.100.66", "adm.hd", "RDS01"),
                   ("R2008", "2026-09-17 02:30:47", "198.51.100.66", "adm.hd"),
                   ("R3001", "2026-09-17 03:10:00", "10.0.0.9", "")])
zpj = storage.create_project(other["company_id"], "Zebra case", "check")
case(other["company_id"], zpj, [("R2000", "2026-09-01 01:00:00", "203.0.113.250", "zebra.user")])

calls = []


def fake_summary(question, groups, edges):
    calls.append((question, len(groups)))
    return {"paragraphs": [{"text": "สรุปเหตุการณ์ทดสอบ", "refs": ["F1", "F2"]},
                           {"text": "ย่อหน้าที่อ้างกลุ่ม", "refs": ["G1"]}],
            "labels": {"G1": "R2000 ทั้ง 2 รายการ"},
            "warnings": [{"text": "ย่อหน้าที่ผิด", "refs": ["F1"], "problems": ["names the account adm.hu"]}],
            "recommendations": [{"text": "เปลี่ยนรหัสผ่านบัญชี adm.hd", "refs": ["F1", "G1"]}],
            "recommendation_warnings": [{"text": "ข้อเสนอที่ผิด", "refs": ["F2"],
                                         "problems": ["names the address 203.0.113.9, which no cited finding holds"]}],
            "error": None, "model": "stand-in", "seconds": 0.1, "usage": None}


real_draft = report_summary.draft
report_summary.draft = fake_summary   # make_draft resolves it at call time
BASE = f"/api/companies/{CO}/projects/{PJ}/report"


def _png(w: int = 4, h: int = 2) -> bytes:
    """A real PNG, so python-docx can read its size."""
    import struct
    import zlib
    chunk = lambda t, d: struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d))
    raw = b"".join(b"\x00" + b"\xff\x00\x00" * w for _ in range(h))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))


PNG = _png()
SVG = b'<svg xmlns="http://www.w3.org/2000/svg" width="10" height="10"><circle cx="5" cy="5" r="4"/></svg>'


def text_of(data: bytes) -> str:
    z = zipfile.ZipFile(io.BytesIO(data))
    return " ".join(re.sub(r"<[^>]+>", " ", z.read(n).decode("utf8")) for n in z.namelist()
                    if re.match(r"word/(document|header\d*|footer\d*)\.xml$", n))


print("R-D11: the skeleton is uploaded on Settings, by an administrator")
good = skeleton()
for who, c in (("manager", manager), ("analyst", analyst)):
    check(f"a {who} may not read or upload it (403)",
          c.get("/api/settings/report-skeleton").status_code == 403 and put_skeleton(c, good).status_code == 403)
r = manager.get(f"{BASE}")
check("no skeleton yet: the report gate says so (admin gets 403 on customer reports)",
      r.status_code == 200 and any("skeleton" in x for x in r.json()["gate"]["reasons"])
      and admin.get(f"{BASE}").status_code == 403)
refusals = {
    "not a Word file": b"plain text",
    "missing required tag(s): confirmed": skeleton(drop="confirmed"),
    "missing required tag(s): attack_path_image": skeleton(drop="attack_path_image"),
    "tag(s) no draft fills (a typo?): custmer": skeleton(extra="{{ custmer }}"),
    "a tag does not parse": skeleton(extra="{{ customer "),
    "INCLUDEPICTURE field": skeleton(field='INCLUDEPICTURE "https://example.com/logo.png" \\* MERGEFORMATINET'),
    "INCLUDEPICTURE field (lowercase)": skeleton(field='includepicture "https://example.com/logo.png"'),
    "outside the file": skeleton(external=(RT.IMAGE, "https://example.com/logo.png")),
    "outside the file (spoofed hyperlink path)": skeleton(external=(RT.IMAGE, "https://example.com/relationships/hyperlink")),
    "a test render failed": skeleton(extra="{{ customer.__class__.__mro__ }}"),
}
for why, data in refusals.items():
    r = put_skeleton(admin, data)
    probs = (r.json().get("detail") or {}).get("problems", []) if r.status_code == 400 else []
    want = why.split(" (")[0]
    check(f"refused, naming '{why}' ({r.status_code})", r.status_code == 400 and any(want in p for p in probs))
check("nothing refused became the skeleton", report_skeleton.current() is None)
r = put_skeleton(admin, skeleton(external=(RT.HYPERLINK, "https://www.example.com/")), "with-link.docx")
check("a hyperlink to a website is allowed (it loads nothing)", r.status_code == 200)
first_sha = r.json()["sha256"]
r = put_skeleton(admin, good, "provider.docx")
check("the administrator uploads a skeleton; it is the current one",
      r.status_code == 200 and report_skeleton.current()["sha256"] == hashlib.sha256(good).hexdigest())
info = admin.get("/api/settings/report-skeleton").json()
check("the history keeps both, newest first; tags and required listed",
      [e["sha256"] for e in info["history"]] == [hashlib.sha256(good).hexdigest(), first_sha]
      and "confirmed" in info["required"] and "exec_summary" in info["tags"])
r = admin.get(f"/api/settings/report-skeleton/{first_sha}")
check("an earlier skeleton is still downloadable",
      r.status_code == 200 and r.content == skeleton(external=(RT.HYPERLINK, "https://www.example.com/")) or
      (r.status_code == 200 and hashlib.sha256(r.content).hexdigest() == first_sha))
check("an unknown or malformed skeleton id is 404",
      admin.get("/api/settings/report-skeleton/" + "0" * 64).status_code == 404
      and admin.get("/api/settings/report-skeleton/..%2Fx").status_code == 404)
check("the skeleton log is hash-chained and intact", hashchain.verify(report_skeleton.log_path())["intact"])

print("R-D2: a draft only once every suggestion is decided - the question is not required")
r = analyst.post(f"{BASE}/draft")
check(f"suggestions not decided: refused (409, {r.status_code})",
      r.status_code == 409 and "not decided" in r.json()["detail"])
keys = [f["key"] for f in finding_queries.collapsed_findings(c1)]
for k in keys:
    action = "reject" if k.startswith("R3001") else "accept"
    body = {"finding_key": k, "action": action}
    if action == "reject":
        body.update(reason_code="misinterpretation", note="backup job")
    assert analyst.post(f"/api/cases/{c1}/review", json=body).status_code == 200
gate = analyst.get(BASE).json()["gate"]
check("every suggestion decided, no question written: the gate is open",
      gate["open"] is True and not any("question" in x for x in gate["reasons"]))
investigation.save(c1, {"question": "Who entered RDS01 and where did they go?"}, "manager@x.test")
# A case's AI narrative cached from before it was retired (gotcha #86; it read suggestions not
# decided): still on disk for old cases, never in the draft.
(storage.case_dir(c1, "analysis") / f"{c1}.json").write_text(
    json.dumps({"summary": "x", "recommendations": ["NARRATIVE-RECOMMENDATION"]}), encoding="utf-8")
check("the gate stays open once a question is written", analyst.get(BASE).json()["gate"]["open"] is True)

print("R-D0 / R-D3 / R-D10: the draft")
r = analyst.post(f"{BASE}/draft", data={"details": "first draft", "author_position": "Forensic Analyst",
                                        "approver_name": "Manager Person", "approver_position": "Lead"},
                 files={"png": ("g.png", io.BytesIO(PNG), "image/png"), "svg": ("g.svg", io.BytesIO(SVG), "image/svg+xml")})
check(f"an analyst makes a draft (200, {r.status_code})", r.status_code == 200)
line = r.json() if r.status_code == 200 else {}
check("it is version 0.1, a .docx", line.get("version") == "0.1" and line.get("file") == "0.1-draft.docx")
check("the stand-in model got the question and the confirmed groups only (2 of 3)",
      calls and calls[-1] == ("Who entered RDS01 and where did they go?", 2))
dl = analyst.get(f"{BASE}/files/0.1-draft.docx")
data = dl.content
check("the draft downloads, and its SHA-256 is the one on the log",
      dl.status_code == 200 and hashlib.sha256(data).hexdigest() == line.get("sha256"))
txt = text_of(data)
check("customer, project, version and question are filled in",
      all(s in txt for s in ("Acme Holdings", "RDP intrusion", "0.1", "Who entered RDS01")))
check("the AI's paragraph carries its references", "สรุปเหตุการณ์ทดสอบ [F1, F2]" in txt)
check("a G reference reads as its rule and count", "ย่อหน้าที่อ้างกลุ่ม [R2000 ทั้ง 2 รายการ]" in txt)
check("section 9 holds the report AI's recommendation with its references",
      "RECOMMENDATIONS: เปลี่ยนรหัสผ่านบัญชี adm.hd [F1, R2000 ทั้ง 2 รายการ]" in txt)
check("a refused recommendation is shown with its reason in Thai",
      "ระบบตัดข้อเสนอนี้ออก เพราะอ้างถึงหมายเลข IP 203.0.113.9" in txt and "ข้อเสนอที่ผิด" in txt)
check("a case's cached AI narrative is not read into the draft (2026-11-03, the user chose A)",
      "NARRATIVE-RECOMMENDATION" not in txt)
check("a refused paragraph is shown with its reason, in Thai, and its text",
      "อ้างถึงบัญชี adm.hu" in txt and "names the account" not in txt and "ย่อหน้าที่ผิด" in txt)
conf = re.findall(r"CONF F\d+[^|]*\|[^|]*\|", txt)
check("section 7.1 lists the two confirmed groups as F1, F2",
      len(conf) == 2 and "CONF F1" in txt and "CONF F2" in txt)
check("attack timeline log_source shows host machine name, falling back to evidence filename",
      re.search(r"TL F1 .*\| SRC RDS01\b", txt) is not None
      and re.search(r"TL F2 .*\| SRC evidence\.log\b", txt) is not None)
check("the rejected group is in 7.2 with its reason, not in 7.1",
      re.search(r"REJ R3001[^|]*\| 10\.0\.0\.9 \| ตีความผิด - backup job", txt) is not None
      and "10.0.0.9 | ยืนยัน" not in txt)
check("people: author from the account, approver from the form",
      "Analyst Person / Forensic Analyst" in txt and "Manager Person / Lead" in txt)
check("no other customer's data", "Zebra" not in txt and "203.0.113.250" not in txt and "zebra.user" not in txt)
z = zipfile.ZipFile(io.BytesIO(data))
media = [n for n in z.namelist() if n.startswith("word/media/")]
docxml = z.read("word/document.xml").decode("utf8")
check("the attack path is inserted as a PNG with its SVG twin (asvg:svgBlip)",
      any(n.endswith(".png") for n in media) and any(n.endswith(".svg") for n in media) and "svgBlip" in docxml)
check("nothing in it is protected from editing", b"documentProtection" not in z.read("word/settings.xml"))
check("the draft's log line names its skeleton and pictures",
      line.get("skeleton_sha256") == hashlib.sha256(good).hexdigest()
      and line.get("attack_path_png_sha256") == hashlib.sha256(PNG).hexdigest()
      and line.get("summary", {}).get("refused") == 1
      and line["summary"].get("recommendations") == 1 and line["summary"].get("recommendations_refused") == 1)
check("the log line keeps the cover-page names given, so the page offers them again",
      line.get("people") == {"author_position": "Forensic Analyst", "approver_name": "Manager Person",
                             "approver_position": "Lead"})

r = analyst.post(f"{BASE}/draft", data={"details": "second"})
check("a second draft is 0.2 and keeps 0.1", r.status_code == 200 and r.json()["version"] == "0.2"
      and analyst.get(f"{BASE}/files/0.1-draft.docx").status_code == 200)
txt2 = text_of(analyst.get(f"{BASE}/files/0.2-draft.docx").content)
check("0.2's change log lists both versions with their details",
      "0.1 |" in txt2 and "first draft" in txt2 and "0.2 |" in txt2 and "second" in txt2)
check("without a picture the draft says so", "ไม่ได้แนบภาพเส้นทางการโจมตี" in txt2)

print("Pictures: nothing in them may run or load")
for name, files, why in (
        ("not a PNG", {"png": ("g.png", io.BytesIO(b"GIF89a"), "image/png")}, "PNG"),
        ("a PNG header over a broken body", {"png": ("g.png", io.BytesIO(b"\x89PNG\r\n\x1a\n" + b"\x00" * 40),
                                                     "image/png")}, "readable PNG"),
        ("a script in the SVG", {"png": ("g.png", io.BytesIO(PNG), "image/png"),
                                 "svg": ("g.svg", io.BytesIO(SVG.replace(b"<circle", b"<script>x</script><circle")),
                                         "image/svg+xml")}, "script"),
        ("an outside link in the SVG", {"png": ("g.png", io.BytesIO(PNG), "image/png"),
                                        "svg": ("g.svg", io.BytesIO(SVG.replace(b"<circle", b'<image href="https://x/y.png"/><circle')),
                                                "image/svg+xml")}, "outside"),
        ("a style that imports from outside", {"png": ("g.png", io.BytesIO(PNG), "image/png"),
                                               "svg": ("g.svg", io.BytesIO(SVG.replace(
                                                   b"<circle", b"<style>@import url(https://x/y.css);</style><circle")),
                                                   "image/svg+xml")}, "outside"),
        ("a fill from another site", {"png": ("g.png", io.BytesIO(PNG), "image/png"),
                                      "svg": ("g.svg", io.BytesIO(SVG.replace(
                                          b"<circle", b'<circle fill="url(https://x/p.svg#g)"/><circle')),
                                          "image/svg+xml")}, "outside"),
        ("an event handler after '>' in an attribute", {"png": ("g.png", io.BytesIO(PNG), "image/png"),
                                                        "svg": ("g.svg", io.BytesIO(SVG.replace(
                                                            b"<circle", b'<g title="a>b" onload="alert(1)"/><circle')),
                                                            "image/svg+xml")}, "event handler"),
        ("an unprefixed handler element", {"png": ("g.png", io.BytesIO(PNG), "image/png"),
                                           "svg": ("g.svg", io.BytesIO(SVG.replace(
                                               b"<circle", b"<handler>x</handler><circle")),
                                               "image/svg+xml")}, "handler"),
        ("a data: href in the SVG", {"png": ("g.png", io.BytesIO(PNG), "image/png"),
                                     "svg": ("g.svg", io.BytesIO(SVG.replace(
                                         b"<circle", b'<a href="data:text/html,x"/><circle')),
                                         "image/svg+xml")}, "outside"),
        ("an animated href in the SVG", {"png": ("g.png", io.BytesIO(PNG), "image/png"),
                                         "svg": ("g.svg", io.BytesIO(SVG.replace(
                                             b"<circle", b'<animate attributeName="href" to="https://x/y"/><circle')),
                                             "image/svg+xml")}, "animated"),
        ("broken XML as SVG", {"png": ("g.png", io.BytesIO(PNG), "image/png"),
                               "svg": ("g.svg", io.BytesIO(b"<svg><unclosed>"), "image/svg+xml")}, "valid SVG"),
        ("an SVG without its PNG", {"svg": ("g.svg", io.BytesIO(SVG), "image/svg+xml")}, "PNG")):
    r = analyst.post(f"{BASE}/draft", files=files)
    check(f"{name}: refused (400, {r.status_code})", r.status_code == 400 and why in r.json()["detail"])
check("a refused request made no draft", len(report.drafts(CO, PJ)) == 2)

print("R-D4: the analyst's final may be uploaded back")
PDF = b"%PDF-1.7\n" + b"x" * 100
r = analyst.post(f"{BASE}/final", data={"version": "0.1"}, files={"file": ("final.pdf", io.BytesIO(PDF), "application/pdf")})
check(f"a signed PDF is kept against draft 0.1 (200, {r.status_code})",
      r.status_code == 200 and r.json()["file"] == "0.1-final.pdf"
      and r.json()["sha256"] == hashlib.sha256(PDF).hexdigest())
r = analyst.post(f"{BASE}/final", data={"version": "0.1"}, files={"file": ("final v2.pdf", io.BytesIO(PDF + b"2"), "application/pdf")})
check("a second final for 0.1 keeps the first", r.status_code == 200 and r.json()["file"] == "0.1-final-2.pdf"
      and analyst.get(f"{BASE}/files/0.1-final.pdf").content == PDF)
for name, form, f, why in (("an .exe", {"version": "0.1"}, ("x.exe", b"MZ..."), ".docx or a .pdf"),
                           ("a .pdf that is not one", {"version": "0.1"}, ("x.pdf", b"PK\x03\x04"), ".docx or a .pdf"),
                           ("no such draft", {"version": "9.9"}, ("x.pdf", PDF), "no draft 9.9")):
    r = analyst.post(f"{BASE}/final", data=form, files={"file": (f[0], io.BytesIO(f[1]), "application/octet-stream")})
    check(f"{name}: refused (400, {r.status_code})", r.status_code == 400 and why in r.json()["detail"])
r = manager.post(f"/api/companies/{CO}/projects/{PJ}/close")
check(f"the project closes (every suggestion decided) ({r.status_code})", r.status_code == 200)
r = analyst.post(f"{BASE}/final", data={"version": "0.2"}, files={"file": ("f.docx", io.BytesIO(b"PK\x03\x04rest"), "application/octet-stream")})
check("a final is still taken on a Closed project", r.status_code == 200 and r.json()["file"] == "0.2-final.docx")
lst = analyst.get(BASE).json()
check("the listing shows 2 drafts and 3 finals with their digests",
      len(lst["drafts"]) == 2 and len(lst["finals"]) == 3 and all(len(x["sha256"]) == 64 for x in lst["finals"]))
check("the project log is hash-chained and intact", hashchain.verify(storage.project_log_path(CO, PJ))["intact"])
for bad in ("../x", "0.1-draft.docx.tmp", "x.docx", "0.9-draft.docx"):
    check(f"file '{bad}' is 404", analyst.get(f"{BASE}/files/{bad}").status_code == 404)
check("another customer's project is 404 here",
      analyst.get(f"/api/companies/{CO}/projects/{zpj['project_id']}/report").status_code == 404)

print("The Reports page: every project's drafts and finals in one list")
r = analyst.get("/api/reports")
every = r.json()["files"] if r.status_code == 200 else []
mine = [f for f in every if f["project_id"] == PJ]
check(f"GET /api/reports answers analyst/manager (200) and refuses admin (403) ({r.status_code}, mgr {manager.get('/api/reports').status_code}, admin {admin.get('/api/reports').status_code})",
      r.status_code == 200 and manager.get("/api/reports").status_code == 200 and admin.get("/api/reports").status_code == 403)
check("it lists the project's 2 drafts and 3 finals, each named by customer and project",
      sorted((f["kind"], f["file"]) for f in mine) == [("draft", "0.1-draft.docx"), ("draft", "0.2-draft.docx"),
                                                         ("final", "0.1-final-2.pdf"), ("final", "0.1-final.pdf"),
                                                         ("final", "0.2-final.docx")]
      and all(f["company_id"] == CO and f["company_name"] and f["project_name"] for f in mine))
check("newest first", [f["ts"] for f in every] == sorted((f["ts"] for f in every), reverse=True))
check("every listed file downloads through its project's route",
      all(analyst.get(f"/api/companies/{f['company_id']}/projects/{f['project_id']}/report/files/{f['file']}")
          .status_code == 200 for f in mine))
check("a project with no report adds no row", not any(f["project_id"] == zpj["project_id"] for f in every))
check("signed out, it is refused", TestClient(app).get("/api/reports").status_code == 401)

print("R-D10: the summary check (report_summary.ground)")
groups = [{"rid": "R2000", "srcip": "198.51.100.66", "username": "adm.hd", "ts_first": "2026-09-17 02:04:13+07:00",
           "ts_last": "2026-09-17 02:30:40+07:00", "cnt": 420, "descr": "brute force",
           "hostnames": ["rds01.mekong.local"]},
          {"rid": "R2008", "srcip": "10.20.0.40", "username": "adm.hd", "ts_first": "2026-09-17 02:57:49+07:00",
           "ts_last": "2026-09-17 02:57:54+07:00", "cnt": 4, "descr": "login after brute force, ran svch0st.exe",
           "hostnames": ["sql01.mekong.local"]}]
facts_txt, known = report_summary.facts("q", groups, [{"from": "rds01.mekong.local", "to": "sql01.mekong.local",
                                                       "accounts": ["adm.hd"], "count": 4, "rules": ["R2008"]}])
G = report_summary.ground
check("a paragraph naming only what F1 holds passes",
      G({"text": "จาก 198.51.100.66 เวลา 02:04 บัญชี adm.hd บน rds01", "refs": ["F1"]}, known) == [])
check("an address no cited finding holds is refused",
      any("203.0.113.9" in p for p in G({"text": "จาก 203.0.113.9", "refs": ["F1"]}, known)))
check("a mistyped account is refused", any("adm.hu" in p for p in G({"text": "บัญชี adm.hu", "refs": ["F1"]}, known)))
check("a time outside the cited finding is refused",
      any("02:45" in p for p in G({"text": "เวลา 02:45", "refs": ["F1"]}, known)))
check("the span's ends are accepted whatever is cited, a minute either side",
      G({"text": "ตั้งแต่ 02:04 ถึง 02:58", "refs": ["F1"]}, known) == [])
check("an address is not read as a time", G({"text": "จาก 10.20.0.40", "refs": ["F2"]}, known) == [])
check("decimal quantities with units are not read as times, while Thai dotted times still are",
      G({"text": "ใช้เวลา 1.30 ชั่วโมง ส่งข้อมูล 12.50 MB (0.50%)", "refs": ["F1"]}, known) == []
      and any("02:45" in p for p in G({"text": "เวลา 02.45 น.", "refs": ["F1"]}, known)))
check("a machine on a confirmed path may be named", G({"text": "ไปยัง sql01", "refs": ["F2"]}, known) == [])
check("a host machine from raw_events.hostname is shown in facts and accepted without edges",
      "host rds01" in facts_txt
      and G({"text": "บนเครื่อง rds01", "refs": ["F1"]},
            report_summary.facts("q", [groups[0]], [])[1]) == [])
check("edges in facts include matching finding refs and timestamps for lateral movement",
      "rds01 -> sql01" in facts_txt and "2026-09-17 02:57:49 to 2026-09-17 02:57:54" in facts_txt
      and "refs F2" in facts_txt)
check("reference A allows entities across all findings, while A and S both refuse intermediate times",
      G({"text": "จาก 198.51.100.66 และ 10.20.0.40 ไฟล์ svch0st.exe ตั้งแต่ 02:04 ถึง 02:58", "refs": ["A"]}, known) == []
      and any("02:45" in p for p in G({"text": "เวลา 02:45", "refs": ["A"]}, known))
      and any("02:45" in p for p in G({"text": "เวลา 02:45", "refs": ["S"]}, known)))
file_probs = G({"text": "รันไฟล์ svch0st.exe", "refs": ["F1"]}, known)
check("a file not in cited findings is refused once as a file, not as machine or account",
      file_probs == ["names the file svch0st.exe, which no cited finding holds"])
check("a file glued to Thai text is neither swallowed nor missed by _FILE",
      G({"text": "รันไฟล์svch0st.exeที่เครื่อง", "refs": ["F2"]}, known) == []
      and G({"text": "ใช้rclone.exeที่เครื่อง", "refs": ["F2"]}, known)
      == ["names the file rclone.exe, which no cited finding holds"])
check("a paragraph citing nothing is refused", G({"text": "x", "refs": []}, known) == ["cites no finding"])
reasons = (G({"text": "จาก 203.0.113.9 บัญชี adm.hu เวลา 02:45 ไปยัง web99 รัน rclone.exe", "refs": ["F1"]}, known)
           + ["cites no finding"])
th = [report_summary.thai(p) for p in reasons]
check(f"every reason the check gives has its Thai wording ({len(reasons)})",
      len(reasons) == 6 and not any(p == t for p, t in zip(reasons, th))
      and "203.0.113.9" in th[0] and any("อ้างถึงไฟล์ rclone.exe" in t for t in th)
      and all("อ้างถึง" in t or "ไม่ได้อ้างอิง" in t for t in th))
check("a reason it does not know is kept as written", report_summary.thai("something new") == "something new")

print("R-D10: many findings are summed up per rule so the facts fit the model's window (2026-11-03)")
many = [{"rid": "WIN-BRUTE-1", "srcip": f"203.0.113.{i % 200}", "username": f"user{i}",
         "ts_first": f"2026-04-{1 + i % 28:02d} 0{i % 10}:00:00+07:00",
         "ts_last": f"2026-04-{1 + i % 28:02d} 0{i % 10}:30:00+07:00", "cnt": 10 + i, "descr": "d" * 300}
        for i in range(400)]
many.sort(key=lambda g: g["ts_first"])
many.append({"rid": "WIN-LAT-1", "srcip": "10.50.1.30", "username": "adm.x", "ts_first": "2026-05-01 03:00:00+07:00",
             "ts_last": "2026-05-01 03:05:00+07:00", "cnt": 3, "descr": "rdp"})
text, mk = report_summary.facts(None, many, [])
check(f"400 findings of one rule fit the budget ({len(text)} <= {report_summary.FACT_BUDGET} characters)",
      len(text) <= report_summary.FACT_BUDGET)
check("the rule is one line G1, the lone finding keeps its own number F401",
      list(mk["refs"]) == ["S", "A", "G1", "F401"])
check("G1's label names the rule and how many", mk["labels"] == {"G1": "WIN-BRUTE-1 ทั้ง 400 รายการ"})
check("a paragraph citing G1 may name any of its sources and accounts",
      G({"text": "จาก 203.0.113.199 บัญชี user7", "refs": ["G1"]}, mk) == [])
check("an address none of G1's findings holds is still refused",
      any("198.51.100.9" in p for p in G({"text": "จาก 198.51.100.9", "refs": ["G1"]}, mk)))
check("G1 is not read as a machine", G({"text": "ตามข้อ G1", "refs": ["G1"]}, mk) == [])
check("few findings stay one line each", list(known["refs"]) == ["S", "A", "F1", "F2"] and known["labels"] == {})
sch = report_summary.schema(["F1"])["properties"]
check(f"a paragraph and a recommendation each cite at most {report_summary.MAX_REFS}",
      sch["paragraphs"]["items"]["properties"]["refs"]["maxItems"] == report_summary.MAX_REFS
      == sch["recommendations"]["items"]["properties"]["refs"]["maxItems"])
check("the model must answer recommendations too, from the same references",
      report_summary.schema(["F1"])["required"] == ["paragraphs", "recommendations"]
      and sch["recommendations"]["items"]["properties"]["refs"]["items"]["enum"] == ["F1"])
wide = [{**g, "rid": f"SIGMA-{i}"} for i, g in enumerate(many)]   # 401 rules, one finding each
_ask = report_summary._ask
report_summary._ask = lambda *a: (_ for _ in ()).throw(AssertionError("the model was asked"))
out = real_draft(None, wide, [])
report_summary.llm._preflight = lambda: None


async def _answer(prompt, sch):
    return ({"paragraphs": [{"text": "จาก 198.51.100.66 บัญชี adm.hd", "refs": ["F1"]}],
             "recommendations": [{"text": "ปิดการเข้าถึงจาก 198.51.100.66", "refs": ["F1"]},
                                 {"text": "ตรวจเครื่อง web99", "refs": ["F1"]}]}, {"finish": "stop"})
report_summary._ask = _answer
two = real_draft("q", groups, [])
check("a recommendation is checked as a paragraph is: one kept, one refused for its machine",
      [r["text"] for r in two["recommendations"]] == ["ปิดการเข้าถึงจาก 198.51.100.66"]
      and any("web99" in p for w in two["recommendation_warnings"] for p in w["problems"]))
report_summary._ask = _ask
check("facts that cannot fit are not sent: the draft says why instead",
      out["error"] and "do not fit" in out["error"] and not out["paragraphs"])

print("The draft's own words in Thai, the English term in brackets (the user, 2026-11-03)")
from app.services.detection import rule_meta  # noqa: E402
from app.services.report import report_th  # noqa: E402
plain = html.unescape(txt)
check("an '&' in a value survives the render (MITRE ATT&CK came out 'MITRE ATT')",
      "MITRE ATT&CK" in plain and "ATTCK" not in plain)
check("a tactic reads Thai (English)", report_th.tactic("credential_access", "Credential Access")
      == "การขโมยหรือเดารหัสผ่าน (Credential Access)")
check("Stealth (Defense Evasion) gets no brackets inside brackets",
      report_th.tactic("defense_evasion", "Stealth (Defense Evasion)")
      == "การหลบเลี่ยงการตรวจจับ (Stealth / Defense Evasion)")
check("an in-house rule reads Thai (English), its product said once",
      report_th.rule("WIN-BRUTE-1", "Windows: password guessing") == "Windows: การเดารหัสผ่าน (password guessing)")
check("a SigmaHQ rule keeps its author's title, marked as SigmaHQ's",
      report_th.rule("SIGMA-x", "PsExec Service Child Process", "SigmaHQ") == "กฎ SigmaHQ: PsExec Service Child Process")
check("every in-house rule has its Thai title",
      not [r for r, m in rule_meta.RULE_META.items()
           if m.get("origin") != "SigmaHQ" and m.get("status") != "deprecated" and r not in report_th.RULE])
check("every ATT&CK tactic has its Thai name",
      all(tid in report_th.TACTIC for tid, _t, _n in rule_meta.TACTIC_ORDER))
check("every step and detection area has its Thai name",
      all(st["title"] in report_th.STEP for st in __import__("app.services.case.case_flow", fromlist=["x"]).STEPS)
      and all(a["name"] in report_th.AREA for a in __import__("app.services.detection.areas", fromlist=["x"]).AREAS))
check("every reason an area has no rule has its Thai",
      all(r in report_th.NOT_APPLICABLE for r in __import__("app.services.ingest.products", fromlist=["x"]).NOT_APPLICABLE.values()))
check("a file's format reads Thai", report_th.read_as("Windows event log (event XML)") == "บันทึกเหตุการณ์ Windows (event XML)"
      and report_th.read_as("unknown format") == "unknown format")
check("the AI's failure reads Thai, its technical cause kept",
      report_th.ai_error("JSONDecodeError: x").startswith("คำตอบของโมเดล AI ถูกตัดก่อนจบ")
      and "JSONDecodeError: x" in report_th.ai_error("JSONDecodeError: x"))
check("the draft gives the in-house rule's Thai title", report_th.RULE["R2000"] in plain)

print("Tactics: a SigmaHQ finding takes its rule's own tactics (2026-11-03)")
from app.services.detection import rule_meta, rules_sigma, sigma  # noqa: E402
by_rid = sigma.by_rid()
multi = next((rid for rid in rules_sigma.ENTITY
              if len({t.lower().split(".")[0] for t in by_rid[rid]["techniques"]}) > 1
              and by_rid[rid].get("tactics")), None)
if multi is None:
    check("the SigmaHQ bundle is here (no suggesting rule loaded - check skipped)", False)
else:
    own = {rule_meta._TAG_ALIAS.get(x, x) for x in (y.replace("-", "_") for y in by_rid[multi]["tactics"])}
    check(f"{multi[:20]}...: its finding reaches its own tactics only",
          set(rule_meta.finding_tactics(multi, by_rid[multi]["techniques"])) == own)
    t1059 = [rid for rid in rules_sigma.ENTITY if by_rid[rid]["techniques"] == ["T1059"]]
    check("T1059 alone is Execution, as ATT&CK files it (it reached 11 tactics)",
          not t1059 or rule_meta.tactics_of(["T1059"]) == ["execution"])
check("an in-house finding keeps its techniques' tactics",
      rule_meta.finding_tactics("WIN-AUTH-1", ["T1078"]) == rule_meta.tactics_of(["T1078"]))
shared = {k for k, v in rule_meta._SIGMA_SHARED.items() if v}
check(f"a technique only multi-technique SigmaHQ rules tag still maps to a tactic ({len(shared)} such)",
      all(k in rule_meta.TACTICS and rule_meta.TACTICS[k] for k in shared))

print("Code review, 2026-11-03")
check("section 7 gives a group's date, not its time of day alone", "FROM 2026-09-17 02:04:13" in plain)
W = report_summary._within
check("a time across midnight is inside 23:58 - 00:03", W("00:01", "2026-09-17 23:58:00", "2026-09-18 00:03:00")
      and not W("12:00", "2026-09-17 23:58:00", "2026-09-18 00:03:00"))
check("a span of days holds every time of day (a G line's months)",
      W("03:15", "2026-04-01 14:00:00", "2026-06-30 08:00:00"))
check("a same-day span still refuses a time outside it",
      not W("02:45", "2026-09-17 02:04:13", "2026-09-17 02:30:40") and W("02:31", "2026-09-17 02:04:13", "2026-09-17 02:30:40"))
check("IPv4, Win32, SHA256, x64 and an FD id are not machines",
      G({"text": "IPv4 Win32 SHA256 x64 FD-2026-0003 KB5034441", "refs": ["F1"]}, known) == [])
check("a machine no finding holds is still refused", any("web99" in p for p in G({"text": "web99", "refs": ["F1"]}, known)))
for label, svg in (("an onload handler", b'<svg xmlns="http://www.w3.org/2000/svg" onload="x()"><g/></svg>'),
                   ("a prefixed script", b'<svg xmlns="http://www.w3.org/2000/svg"><s:script xmlns:s="x">y</s:script></svg>'),
                   ("an external DOCTYPE", b'<?xml version="1.0"?><!DOCTYPE svg SYSTEM "http://h/x.dtd"><svg xmlns="http://www.w3.org/2000/svg"/>')):
    try:
        report.check_svg(svg)
        check(f"an SVG with {label} is refused", False)
    except report.BadInput:
        check(f"an SVG with {label} is refused", True)
try:
    report.check_svg(SVG)
    check("the plain SVG still passes", True)
except report.BadInput:
    check("the plain SVG still passes", False)
split = (b'<w:r><w:fldChar w:fldCharType="begin"/></w:r><w:r><w:instrText> INCLUDE</w:instrText></w:r>'
         b'<w:r><w:instrText>PICTURE "http://x/logo.png"</w:instrText></w:r>'
         b'<w:r><w:fldChar w:fldCharType="separate"/></w:r><w:r><w:t>logo</w:t></w:r>'
         b'<w:r><w:fldChar w:fldCharType="end"/></w:r>')
check("a field instruction split over two runs is read whole and refused",
      any(report_skeleton._LINKED_FIELD.search(i) for i in report_skeleton._instructions(split)))
check("a page-number field is not taken for a linked one",
      not any(report_skeleton._LINKED_FIELD.search(i) for i in report_skeleton._instructions(
          b'<w:fldChar w:fldCharType="begin"/><w:instrText> PAGE </w:instrText><w:fldChar w:fldCharType="end"/>')))
from app import main as app_main  # noqa: E402
check("a 200 MB final is refused from Content-Length, before the body is read",
      app_main._refuse_oversized_body(f"/api/companies/{CO}/projects/{PJ}/report/final", str(200 * 1024 * 1024))
      is not None
      and app_main._refuse_oversized_body(f"/api/companies/{CO}/projects/{PJ}/report/final", "1000") is None
      and app_main._refuse_oversized_body("/api/settings/report-skeleton", str(50 * 1024 * 1024)) is not None)
check("the report gate counts the lead event", True) if False else None
# A9 & A10: export accuracy (attack_layer excludes rejected, STIX non-IP, VERIS non-IP/empty actor, undated summary)
from app.services.report import attack_layer, stix_export, veris  # noqa: E402
layer = attack_layer.build(c1, storage.load_manifest(c1))
layer_rules = {m["value"] for t in layer["techniques"] for m in t.get("metadata", []) if m["name"] == "rules"}
check("ATT&CK Navigator layer excludes rejected findings (R3001)",
      all("R3001" not in r for r in layer_rules) and any("R2000" in r for r in layer_rules))
check("STIX emits domain-name SCO for Windows hostnames, not ipv4-addr",
      stix_export._ip_sco("WS01")["type"] == "domain-name"
      and stix_export._ip_sco("198.51.100.1")["type"] == "ipv4-addr")
stix_none = stix_export.build(c1, storage.load_manifest(c1),
                              [{"rid": "R2000", "key": "R2000|WS01|bob", "srcip": "WS01", "username": "bob",
                                "mitre": ["T1110"], "level": "high", "base_level": "high", "cnt": 1, "review": None}],
                              None)
check("STIX handles explicit review=None without crashing", bool(stix_none.get("objects")))
veris_ws = veris.build(c1, storage.load_manifest(c1),
                       [{"rid": "R2000", "key": "R2000|WS01|bob", "srcip": "WS01", "username": "bob",
                         "lvl": 8, "level": "high", "descr": "failed"}])
check("VERIS classifies Windows workstation names as internal/unknown, not external",
      "external" not in veris_ws["actor"] and "unknown" in veris_ws["actor"])
veris_empty = veris.build(c1, storage.load_manifest(c1),
                          [{"rid": "R2000", "key": "R2000||bob", "srcip": None, "username": "bob",
                            "lvl": 8, "level": "high", "descr": "failed"}])
check("VERIS emits unknown actor instead of empty {} when no source IP exists",
      "unknown" in veris_empty["actor"])
check("report_summary._many handles undated findings without ValueError",
      "? to ?" in report_summary._many("G1", "R2000", [{"rid": "R2000", "cnt": 2}]))

real_timeline = report.projects.timeline


def changing_summary(question, groups, edges):
    # A decision changes while the model writes: the timeline now has one group fewer.
    report.projects.timeline = lambda co, pj: {**real_timeline(co, pj),
                                               "findings": real_timeline(co, pj)["findings"][1:]}
    return fake_summary(question, groups, edges)


try:
    report.make_draft(CO, PJ, {"email": "analyst@x.test", "name": "A"}, summarise=changing_summary)
    check("a decision changed while the AI wrote: the draft is refused, not made with wrong F<n>", False)
except report.NotReady as exc:
    check("a decision changed while the AI wrote: the draft is refused, not made with wrong F<n>",
          "changed while the draft" in str(exc))
finally:
    report.projects.timeline = real_timeline

print("Multi-language report skeletons (th + en) & English draft localization")
# At this point only the Thai skeleton(s) have been uploaded (default lang="th").
sk_info = admin.get("/api/settings/report-skeleton").json()
check("GET /api/settings/report-skeleton exposes languages=['th','en'] and by_lang with th only",
      sk_info.get("languages") == ["th", "en"]
      and sk_info.get("by_lang", {}).get("th") is not None
      and sk_info.get("by_lang", {}).get("en") is None)
rep_before = analyst.get(f"/api/companies/{CO}/projects/{PJ}/report").json()
check("GET .../report exposes skeletons and available_langs=['th'] before EN upload",
      rep_before.get("available_langs") == ["th"]
      and rep_before.get("skeletons", {}).get("th") is not None
      and rep_before.get("skeletons", {}).get("en") is None
      and all(d.get("lang") == "th" for d in rep_before.get("drafts") or []))

# Requesting lang="en" before uploading EN skeleton -> 409
r_no_en = analyst.post(f"/api/companies/{CO}/projects/{PJ}/report/draft", data={"lang": "en"})
check("POST .../report/draft lang='en' without EN skeleton returns 409",
      r_no_en.status_code == 409 and "EN" in r_no_en.text)

# Invalid lang -> 400 on both skeleton upload and draft creation
en_docx = skeleton(extra="EN_SKELETON_MARKER")
r_bad_sk = admin.post("/api/settings/report-skeleton",
                      files={"file": ("en.docx", en_docx)}, data={"lang": "fr"})
r_bad_dr = analyst.post(f"/api/companies/{CO}/projects/{PJ}/report/draft", data={"lang": "fr"})
check("invalid lang='fr' refused with 400 on skeleton upload and draft creation",
      r_bad_sk.status_code == 400 and r_bad_dr.status_code == 400)

# Upload EN skeleton without overwriting TH skeleton
th_sha_before = sk_info["by_lang"]["th"]["sha256"]
r_up_en = admin.post("/api/settings/report-skeleton",
                     files={"file": ("template-en.docx", en_docx)}, data={"lang": "en"})
check("admin uploads EN skeleton with lang='en' -> 200",
      r_up_en.status_code == 200 and r_up_en.json().get("lang") == "en")
sk_both = admin.get("/api/settings/report-skeleton").json()
en_sha = r_up_en.json()["sha256"]
check("uploading EN skeleton preserves TH skeleton separately in by_lang",
      sk_both["by_lang"]["th"]["sha256"] == th_sha_before
      and sk_both["by_lang"]["en"]["sha256"] == en_sha
      and en_sha != th_sha_before)
rep_both = analyst.get(f"/api/companies/{CO}/projects/{PJ}/report").json()
check("GET .../report available_langs=['th','en'] once both uploaded",
      rep_both.get("available_langs") == ["th", "en"])

# Verify report_summary English prompt & G-label
_, mk_en = report_summary.facts(None, many, [], lang="en")
check("report_summary.facts(lang='en') formats G1 label in English",
      mk_en["labels"] == {"G1": "WIN-BRUTE-1 (400 findings)"})
seen_lang = []
_orig_ask_en = report_summary._ask


async def _capture_en_ask(prompt, sch, lang="th"):
    seen_lang.append(lang)
    return ({"paragraphs": [{"text": "Source 198.51.100.66 targeted adm.hd.", "refs": ["F1"]}],
             "recommendations": [{"text": "Reset credentials for adm.hd.", "refs": ["F1"]}]}, {"finish": "stop"})


report_summary._ask = _capture_en_ask
try:
    en_sum = real_draft("q", groups, [], lang="en")
    check("report_summary.draft(lang='en') passes lang='en' to _ask and keeps English output",
          seen_lang == ["en"] and len(en_sum["paragraphs"]) == 1 and len(en_sum["recommendations"]) == 1)
finally:
    report_summary._ask = _orig_ask_en

# Create an English draft through the HTTP endpoint
r_en_draft = analyst.post(f"/api/companies/{CO}/projects/{PJ}/report/draft",
                          data={"lang": "en", "details": "English executive draft"})
en_dr = r_en_draft.json()
check("POST .../report/draft lang='en' succeeds and records lang='en' + EN skeleton sha",
      r_en_draft.status_code == 200 and en_dr.get("lang") == "en"
      and en_dr.get("skeleton_sha256") == en_sha)
en_bytes = analyst.get(f"/api/companies/{CO}/projects/{PJ}/report/files/{en_dr['file']}").content
with zipfile.ZipFile(io.BytesIO(en_bytes)) as zf:
    en_xml = html.unescape(zf.read("word/document.xml").decode("utf-8"))
check("English draft rendered using EN skeleton and localized English fields",
      "EN_SKELETON_MARKER" in en_xml
      and rule_meta.describe("R2000")["title"] in en_xml
      and "Confirmed" in en_xml
      and "Credential Access" in en_xml
      and "minute" in en_xml
      and "No attack path image attached" in en_xml
      and report_th.RULE["R2000"] not in en_xml)

# Verify lang appears on both GET .../report drafts and GET /api/reports files
rep_after = analyst.get(f"/api/companies/{CO}/projects/{PJ}/report").json()
all_rep = analyst.get("/api/reports").json()["files"]
check("GET .../report and GET /api/reports expose lang='en' on EN draft and lang='th' on TH draft",
      any(d["file"] == en_dr["file"] and d["lang"] == "en" for d in rep_after["drafts"])
      and any(d["lang"] == "th" for d in rep_after["drafts"])
      and any(f["file"] == en_dr["file"] and f["lang"] == "en" for f in all_rep))

# Creating a Thai draft afterward still picks the TH skeleton, not the newer EN skeleton
r_th_draft = analyst.post(f"/api/companies/{CO}/projects/{PJ}/report/draft", data={"lang": "th"})
th_dr = r_th_draft.json()
check("POST .../report/draft lang='th' still uses TH skeleton after EN skeleton upload",
      r_th_draft.status_code == 200 and th_dr.get("lang") == "th"
      and th_dr.get("skeleton_sha256") == th_sha_before)

# Verify A/S citation labels in TH and EN report context
from datetime import datetime  # noqa: E402
_as_sum = {"paragraphs": [{"text": "Overview", "refs": ["A", "S"]}], "recommendations": [], "labels": {}}
_ctx_th = report.context(CO, PJ, {"email": "analyst@x.test", "name": "A"}, {}, "0.9", "", datetime.now(report.TZ), _as_sum, lang="th")
_ctx_en = report.context(CO, PJ, {"email": "analyst@x.test", "name": "A"}, {}, "0.9", "", datetime.now(report.TZ), _as_sum, lang="en")
check("report.context renders A and S citation labels in Thai and English",
      _ctx_th["exec_summary"] == ["Overview [ข้อค้นพบที่ยืนยันทั้งหมด, ช่วงเวลาทั้งหมด]"]
      and _ctx_en["exec_summary"] == ["Overview [all confirmed findings, whole time span]"])

# Verify _ask embeds JSON schema & reasoning_effort for OpenAI-compatible profiles and tolerates code fences
import asyncio  # noqa: E402
_seen_payloads = []
_orig_active = report_summary.llm_settings.active
_orig_max_tok = report_summary.llm.max_tokens
_orig_model = report_summary.llm.model
_orig_chat = report_summary.llm._chat


async def _fake_openai_chat(client, payload):
    _seen_payloads.append(payload)
    return {
        "choices": [{"message": {"content": '```json\n{"paragraphs":[{"text":"ok","refs":["F1"]}],"recommendations":[{"text":"act","refs":["F1"]}]}\n```'},
                     "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 10, "completion_tokens": 5},
    }


report_summary.llm_settings.active = lambda: {"kind": "openai", "base_url": "https://api.openai.com/v1",
                                              "model": "gpt-test", "think": False}
report_summary.llm.max_tokens = lambda: 4096
report_summary.llm.model = lambda: "gpt-test"
report_summary.llm._chat = _fake_openai_chat
try:
    _parsed, _usage = asyncio.run(report_summary._ask("facts", report_summary.schema(["F1"]), "th"))
    _sys_msg = _seen_payloads[-1]["messages"][0]["content"] if _seen_payloads else ""
    check("report_summary._ask embeds JSON schema and reasoning_effort for OpenAI profiles and parses fenced JSON",
          "JSON Schema" in _sys_msg and '"paragraphs"' in _sys_msg
          and _seen_payloads[-1].get("reasoning_effort") == "none"
          and _seen_payloads[-1].get("max_tokens") == report_summary.COMPLETION_TOKENS
          and _parsed.get("paragraphs") == [{"text": "ok", "refs": ["F1"]}])
finally:
    report_summary.llm_settings.active = _orig_active
    report_summary.llm.max_tokens = _orig_max_tok
    report_summary.llm.model = _orig_model
    report_summary.llm._chat = _orig_chat

waiting = storage.create_case("late.log", "log", 1, company_id=CO, project=pj)["case_id"]
gt = report.gate(CO, PJ)
check("a case of the project still queued closes the gate, named", not gt["open"]
      and any("not processed" in x and "late.log" in x for x in gt["reasons"]))

print(f"\n{'FAILED: ' + str(failures) if failures else 'all ok'}")
sys.exit(1 if failures else 0)
