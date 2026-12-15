"""The forensic report draft of a project (docs/specs/forensic_report.md, IAI-72 / IAI-73).

The system writes a **draft** - an editable Word file the analyst finishes in Word (R-D0,
R-D3). One per project (R-D1), made only when every suggestion of every case is decided
(R-D2; the question is not required since 2026-11-03), from the skeleton the administrator uploaded (R-D11). Every
section is filled from records the system already keeps, from the confirmed groups only
(gotcha #10); the Executive Summary and the recommendations are the local model's draft
(R-D10, report_summary.py).

Each draft is a new version, kept in the customer's store and never overwritten; its
SHA-256, its skeleton's SHA-256, who and when go on the project's hash-chained log (R-D4).
The analyst's final may be uploaded back beside it - not required, never read.
"""
from __future__ import annotations

import hashlib
import inspect
import io
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import report_skeleton, report_summary, report_th
from ..case import case_flow, case_views, projects
from ..detection import confidence, intel, rule_meta
from ..findings import review
from ..ingest import products, universal
from ..store import custody, hashchain, storage

TZ = timezone(timedelta(hours=7))
THAI_MONTHS = ["", "มกราคม", "กุมภาพันธ์", "มีนาคม", "เมษายน", "พฤษภาคม", "มิถุนายน", "กรกฎาคม",
               "สิงหาคม", "กันยายน", "ตุลาคม", "พฤศจิกายน", "ธันวาคม"]
IMAGE_MAX = 8 * 1024 * 1024
FINAL_MAX = 100 * 1024 * 1024
FINAL_TYPES = {".docx": b"PK\x03\x04", ".pdf": b"%PDF-"}
LEVEL_TH = {"critical": "วิกฤต", "high": "สูง", "medium": "กลาง", "low": "ต่ำ", "informational": "ข้อมูล"}
LEVEL_EN = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "informational": "Informational"}
DECISION_TH = {review.ACCEPTED: "ยืนยัน", review.MODIFIED: "ยืนยัน (แก้ไข)", review.REJECTED: "ปฏิเสธ"}
DECISION_EN = {review.ACCEPTED: "Confirmed", review.MODIFIED: "Confirmed (modified)", review.REJECTED: "Rejected"}
REASON_TH = {"benign_true_positive": "กิจกรรมที่ได้รับอนุญาตหรือไม่เป็นอันตราย (benign true positive)",
             "insufficient_evidence": "หลักฐานไม่พอ", "misinterpretation": "ตีความผิด",
             "better_technique": "มีเทคนิคที่ตรงกว่า", "other": "อื่น ๆ"}
REASON_EN = {"benign_true_positive": "Authorized or benign activity (benign true positive)",
             "insufficient_evidence": "Insufficient evidence", "misinterpretation": "Misinterpretation",
             "better_technique": "More specific technique applies", "other": "Other"}
BASIS_EN = {
    "documented": "",
    "observed": " (observed from file)",
    "confirmed": " (column mapping confirmed by analyst)",
    "inferred": " (column mapping inferred - unconfirmed)",
    "unreadable": " (unreadable structure)",
}


class NotReady(Exception):
    """The project's gate is closed; the message says why."""


class BadInput(Exception):
    """A picture or a final the request carries is refused; the message says why."""


# ---------------------------------------------------------------- where things are
def directory(company_id: str, project_id: str) -> Path:
    if not storage.valid_project_id(project_id):
        raise ValueError("bad project id")
    return storage.customer_dir(company_id) / "reports" / project_id


def _entries(company_id: str, project_id: str) -> list[dict]:
    p = storage.project_log_path(company_id, project_id)
    return hashchain.entries(p) if p.exists() else []


def drafts(company_id: str, project_id: str) -> list[dict]:
    return [e for e in _entries(company_id, project_id) if e.get("action") == "report_draft"]


def finals(company_id: str, project_id: str) -> list[dict]:
    return [e for e in _entries(company_id, project_id) if e.get("action") == "report_final"]


def file_path(company_id: str, project_id: str, name: str) -> Path:
    if not re.fullmatch(r"\d+\.\d+-(draft\.docx|final(-\d+)?\.(docx|pdf))", name or ""):
        raise ValueError("bad report file name")
    return directory(company_id, project_id) / name


# ---------------------------------------------------------------- formatting
def _local(ts: str | None) -> str:
    """Any recorded time as GMT+7 'YYYY-MM-DD HH:MM:SS' (event times already are)."""
    if not ts:
        return "-"
    try:
        d = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return ts[:19]
    if d.tzinfo is None:
        return d.strftime("%Y-%m-%d %H:%M:%S")
    return d.astimezone(TZ).strftime("%Y-%m-%d %H:%M:%S")


def _date_be(d: datetime, full: bool = False) -> str:
    y = d.year + 543
    return f"{d.day:02d}/{d.month:02d}/{y}" if full else f"{d.day:02d}/{d.month:02d}/{y % 100:02d}"


def _date_str(d: datetime, lang: str = "th", full: bool = False) -> str:
    if lang == "en":
        return f"{d.day:02d}/{d.month:02d}/{d.year}"
    return _date_be(d, full=full)


def _size(n: int | None) -> str:
    if not n:
        return "-"
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:,.0f} {unit}" if unit == "B" else f"{n:,.1f} {unit}"
        n /= 1024
    return str(n)


def _dwell(first: str | None, last: str | None, lang: str = "th") -> str:
    try:
        a = datetime.fromisoformat(first)
        b = datetime.fromisoformat(last)
    except (TypeError, ValueError):
        return "-"
    s = int((b - a).total_seconds())
    d, s = divmod(s, 86400)
    h, s = divmod(s, 3600)
    m = s // 60
    if lang == "en":
        parts = (
            ([f"{d} {'day' if d == 1 else 'days'}"] if d else [])
            + ([f"{h} {'hour' if h == 1 else 'hours'}"] if h else [])
            + [f"{m} {'minute' if m == 1 else 'minutes'}"]
        )
        return " ".join(parts)
    parts = ([f"{d} วัน"] if d else []) + ([f"{h} ชั่วโมง"] if h else []) + [f"{m} นาที"]
    return " ".join(parts)


def question_text(project: dict | None) -> str:
    """The investigation's question as text - a project keeps it as a record of
    question, window and leads (investigation.py)."""
    q = (project or {}).get("question")
    return ((q.get("question") if isinstance(q, dict) else q) or "").strip()


def _entity(f: dict) -> str:
    return " / ".join(x for x in (f.get("srcip"), f.get("username")) if x) or "-"


def _title(rid: str, lang: str = "th") -> str:
    """The rule's title as the draft gives it: English rule title when lang=='en',
    Thai with English in brackets (report_th) when lang=='th'."""
    try:
        english = rule_meta.describe(rid)["title"]
    except KeyError:
        return rid
    if lang == "en":
        return english
    return report_th.rule(rid, english, rule_meta.RULE_META.get(rid, {}).get("origin"))


def _read_as_en(name: str | None, basis: str | None) -> str:
    base = name or "Not parsed (preserved as evidence)"
    suffix = BASIS_EN.get(basis or "", "")
    return f"{base}{suffix}" if base != "-" else base


def _ai_error_en(error: str | None) -> str:
    e = error or ""
    if "do not fit" in e:
        why = "confirmed findings exceed the AI model's context window"
    elif "JSONDecodeError" in e or "CutOff" in e or "not whole JSON" in e:
        why = "the AI model response was truncated before completion"
    elif "every paragraph" in e:
        why = "every paragraph the AI wrote cited details absent from the findings and was omitted"
    elif "no confirmed finding" in e:
        why = "there are no confirmed findings to summarise"
    elif re.search(r"Connect|Timeout|refused|unreachable|preflight|Ollama", e, re.I):
        why = "could not reach the AI model"
    else:
        why = "an error occurred while the AI drafted the summary"
    return f"{why} (technical detail: {e})" if e else why


def _product(pid: str | None) -> str:
    return (products.PRODUCTS.get(pid or "") or {}).get("name") or pid or "-"


# ---------------------------------------------------------------- the gate
def gate(company_id: str, project_id: str, lang: str | None = None) -> dict:
    """{open, reasons, undecided, confirmed} - R-D2.
    When `lang` is None (project listing), open if at least one skeleton (th or en) exists;
    when `lang` is specified (make_draft), requires that language's skeleton."""
    project = storage.load_project(company_id, project_id)
    if project is None:
        raise LookupError(project_id)
    t = projects.timeline(company_id, project_id)
    reasons = []
    if not t["cases"]:
        reasons.append("the task holds no processed case")
    # A case still queued, processing, failed or refused for integrity would be left out of the
    # draft without a word - the same rule as closing the project (gotcha #75).
    all_cases = projects.cases_of(company_id, project_id)
    not_ready = [m for m in all_cases if m.get("status") != "ready"]
    if not_ready:
        m = not_ready[0]
        reasons.append(f"{len(not_ready)} case(s) not processed ({m.get('original_filename')}, "
                       f"{m.get('status')}) - wait, re-process or delete")
    inferred = universal.inferred_in_task(all_cases)
    if inferred:
        reasons.append(f"{len(inferred)} evidence item(s) have an unconfirmed inferred mapping "
                       f"({inferred[0]}) - confirm or reject before reporting")
    if t["undecided"]:
        reasons.append(f"{t['undecided']} suggestion(s) not decided")
    # The question is not part of the gate (the user, 2026-11-03): a draft without one says "-".
    if lang is None:
        if not any(report_skeleton.current_by_lang().values()):
            reasons.append("no report skeleton uploaded (Settings)")
    else:
        norm_lang = report_skeleton.normalize_lang(lang)
        if report_skeleton.current(norm_lang) is None:
            reasons.append(f"no {norm_lang.upper()} report skeleton uploaded yet - upload one in Settings")
    return {"open": not reasons, "reasons": reasons, "undecided": t["undecided"],
            "confirmed": len(t["findings"]), "confirmed_events": len(t.get("events") or [])}


# ---------------------------------------------------------------- the context
def context(company_id: str, project_id: str, actor: dict, people: dict, version: str,
            details: str, now: datetime, summary: dict, *, t: dict | None = None,
            g: dict | None = None, lang: str = report_skeleton.DEFAULT_LANG) -> dict:
    """The skeleton's tags. `t` / `g` are the timeline and graph the summary was written from,
    so its F<n> are section 7's (make_draft passes them; computed here otherwise)."""
    lang = report_skeleton.normalize_lang(lang)
    is_en = lang == "en"
    level_map = LEVEL_EN if is_en else LEVEL_TH
    decision_map = DECISION_EN if is_en else DECISION_TH
    reason_map = REASON_EN if is_en else REASON_TH

    project = storage.load_project(company_id, project_id)
    company = storage.load_company(company_id) or {}
    t = t or projects.timeline(company_id, project_id)
    g = g or projects.graph(company_id, project_id)
    groups = t["findings"]
    # The cases the timeline read (projects._analysed), each one's suggestions read once.
    cases = projects._analysed(company_id, project_id)
    views = {m["case_id"]: case_views.findings_view(m["case_id"], m, assign_ids=False) for m in cases}

    # Executive Summary + its figures
    # A G reference sums up one rule's many findings (report_summary.FACT_BUDGET): the reader is
    # told which rule and how many, and finds them in section 7 by the rule id.
    # A and S are the summary's own references (all confirmed findings; their whole time span)
    labels = {"A": "all confirmed findings" if is_en else "ข้อค้นพบที่ยืนยันทั้งหมด",
              "S": "whole time span" if is_en else "ช่วงเวลาทั้งหมด", **(summary.get("labels") or {})}
    exec_summary = [f"{p['text']} [{', '.join(labels.get(r, r) for r in p['refs'])}]"
                    for p in summary.get("paragraphs") or []]
    for w in summary.get("warnings") or []:
        if is_en:
            why = "; ".join(w["problems"])
            exec_summary.append(f"[Paragraph omitted by grounding check ({why}) - original text: {w.get('text')}]")
        else:
            why = " และ".join(report_summary.thai(p) for p in w["problems"])
            exec_summary.append(f"[ระบบตัดย่อหน้านี้ออก เพราะ{why} - ข้อความเดิม: {w.get('text')}]")
    if summary.get("error"):
        if is_en:
            exec_summary.append(f"[AI could not draft summary ({_ai_error_en(summary['error'])}) - analyst to write manually]")
        else:
            exec_summary.append(f"[AI ร่างไม่ได้ เพราะ{report_th.ai_error(summary['error'])} - ผู้วิเคราะห์ต้องเขียนเอง]")
    lead_events = t.get("events") or []
    firsts = [f["ts_first"] for f in groups if f.get("ts_first")] + [e["ts"] for e in lead_events if e.get("ts")]
    lasts = ([f.get("ts_last") or f.get("ts_first") for f in groups if f.get("ts_first")]
             + [e["ts"] for e in lead_events if e.get("ts")])
    first, last = (min(firsts), max(lasts)) if firsts else (None, None)
    reached = {ta for f in groups for ta in rule_meta.finding_tactics(f.get("rid"), f.get("mitre"))}
    tactic_names = {
        tid: (name if is_en else report_th.tactic(tid, name))
        for tid, _ta, name in rule_meta.TACTIC_ORDER
    }
    tactics = ", ".join(tactic_names[tid] for tid, _ta, _n in rule_meta.TACTIC_ORDER if tid in reached) or "-"
    suggestions = sum(len(v) for v in views.values())

    # Evidence
    evidence, all_first, all_last = [], [], []
    for m in cases:
        ev = m.get("evidence") or {}
        periods = {p.get("item"): p for p in m.get("periods") or []}
        verified = next((e.get("ts") for e in reversed(custody.entries(m["case_id"]))
                         if e.get("action") in ("verified", "processed")), None)
        members = m.get("members") or [{"name": m.get("original_filename"), "bytes": m.get("uncompressed_bytes")
                                        or m.get("size_bytes"), "rows": m.get("total_rows"),
                                        "mapping": m.get("mapping") or {}}]
        for mem in members:
            p = periods.get(mem.get("name")) or (next(iter(periods.values())) if len(periods) == 1 else {})
            if p.get("first"):
                all_first.append(p["first"])
            if p.get("last"):
                all_last.append(p["last"])
            gaps = p.get("gap_days") or 0
            in_lbl = "in" if is_en else "ใน"
            silent_lbl = (f"{gaps} {'day' if gaps == 1 else 'days'}" if is_en else f"{gaps} วัน") if gaps else "-"
            mapping = mem.get("mapping") or {}
            read_as_val = (
                _read_as_en(mapping.get("name"), universal.item_basis(mapping))
                if is_en
                else report_th.read_as_with_basis(mapping.get("name"), universal.item_basis(mapping))
            )
            evidence.append({
                "name": mem.get("name") if len(members) == 1 and mem.get("name") == m.get("original_filename")
                else f"{mem.get('name')} ({in_lbl} {m.get('original_filename')})",
                "product": _product(p.get("product")) if p.get("product")
                else ", ".join(_product(x) for x in m.get("products") or []) or "-",
                "first": (p.get("first") or "-")[:19], "last": (p.get("last") or "-")[:19],
                "silent_days": silent_lbl,
                "size": _size(mem.get("bytes")), "sha256": ev.get("sha256") or "-",
                "sha256_short": (ev.get("sha256") or "-")[:16],
                "read_as": read_as_val,
                "rows_read": f"{mem.get('rows') or 0:,}",
                "rows_not_read": f"{(mapping.get('coverage') or {}).get('not_loaded') or 0:,}",
                "verified": _local(verified), "received": _local(ev.get("recorded_at")),
                "received_by": ev.get("recorded_by") or "-",
            })

    # Standards (the case flow's, each once) and the reproducibility record
    used: dict[str, list[str]] = {}
    for step in case_flow.STEPS:
        step_title = step["title"] if is_en else report_th.step(step["title"])
        for s in step["standards"]:
            used.setdefault(f"{s['source']}", []).append(f"{step_title}: {s['ref']}")
    standards = [{"name": n, "used_for": "; ".join(v)} for n, v in used.items()]
    sigma_commits = sorted({((m.get("sigma") or {}).get("provenance") or {}).get("commit") for m in cases} - {None})
    feeds = []
    if intel.intel_dir().exists():
        for p in sorted(intel.intel_dir().iterdir()):
            if p.is_file() and p.suffix in intel.FEED_SUFFIXES:
                feeds.append(f"{p.name} ({hashlib.sha256(p.read_bytes()).hexdigest()[:16]})")
    if is_en:
        tools = [
            {"name": "Analysis Software (Forensic Analyzer)", "value": "Software version not recorded (see Section 8)"},
            {"name": "SigmaHQ Detection Rules", "value": ", ".join(f"commit {c}" for c in sigma_commits) or "Not used"},
            {"name": "Threat Intelligence Feeds", "value": "; ".join(feeds) or "None"},
            {"name": "AI (drafts Executive Summary and recommendations, explains suggestions - never decides)",
             "value": summary.get("model") or "-"},
        ]
    else:
        tools = [
            {"name": "โปรแกรมวิเคราะห์ (Forensic Analyzer)", "value": "รุ่นของโปรแกรมยังไม่ถูกบันทึก (ดูหัวข้อ 8)"},
            {"name": "กฎตรวจจับของ SigmaHQ", "value": ", ".join(f"รุ่น (commit) {c}" for c in sigma_commits) or "ไม่ได้ใช้"},
            {"name": "ฐานข้อมูลข่าวกรองภัยคุกคาม (threat intelligence feeds)", "value": "; ".join(feeds) or "ไม่มี"},
            {"name": "AI (ร่างบทสรุปผู้บริหารและข้อเสนอแนะ, อธิบายข้อเสนอ - ไม่ตัดสิน)", "value": summary.get("model") or "-"},
        ]

    # Attack timeline, path, findings
    case_map = {m["case_id"]: m for m in cases}

    def _log_source(hosts: list[str] | None, case_id: str | None, *,
                    sample_row_id: int | None = None,
                    fallback: str | None = None) -> str:
        clean = list(dict.fromkeys(h.strip() for h in (hosts or []) if h and h.strip()))
        if clean:
            if len(clean) <= 3:
                return ", ".join(clean)
            return f"{', '.join(clean[:3])} (+{len(clean) - 3})"
        m = case_map.get(case_id or "") or {}
        if sample_row_id is not None and m.get("members"):
            mem = confidence._member_of(sample_row_id, m.get("members") or [])
            if mem and mem.get("name"):
                return mem["name"]
        return fallback or m.get("original_filename") or "-"

    timeline = []
    confirmed = []
    for n, f in enumerate(groups, 1):
        ref = f"F{n}"
        ta = rule_meta.finding_tactics(f.get("rid"), f.get("mitre"))
        ls = _log_source(f.get("hostnames"), f.get("case_id"),
                         sample_row_id=f.get("sample_row_id"), fallback=f.get("case_file"))
        timeline.append({"ref": ref, "time": (f.get("ts_first") or "-")[:19],
                         "tactic": ", ".join(tactic_names.get(x, x) for x in ta) or "-",
                         "finding": f"{f.get('fd') + ' ' if f.get('fd') else ''}{_title(f['rid'], lang)}",
                         "src": f.get("srcip") or "-", "log_source": ls, "dst": "-",
                         "account": f.get("username") or "-",
                         "events": f"{f.get('cnt') or 0:,}"})
        rv = f.get("review") or {}
        confirmed.append({"ref": ref, "fd": f.get("fd") or "-", "rule": f"{f['rid']} {_title(f['rid'], lang)}",
                          "level": level_map.get(f.get("level"), f.get("level") or "-"), "entity": _entity(f),
                          # The date too: a group may run over several days (it read 02:04 - 05:10).
                          "first": (f.get("ts_first") or "-")[:19], "last": (f.get("ts_last") or "-")[:19],
                          "events": f"{f.get('cnt') or 0:,}",
                          "admiralty": (f.get("admiralty") or {}).get("code") or "-",
                          "note": decision_map.get(rv.get("status"), rv.get("status") or "-")
                          + (f" - {rv.get('note')}" if rv.get("note") else "")})
    # Events the analyst confirmed while following a lead (attack_tracking.md AT-D7): no rule named
    # them, so they carry E<n> and the event itself, in time order among the groups.
    for n, e in enumerate(lead_events, 1):
        lead_finding = (
            f"{e.get('event') or 'Event'} (confirmed by analyst via lead tracking)"
            if is_en
            else f"{e.get('event') or 'เหตุการณ์'} (ผู้วิเคราะห์ยืนยันจากการไล่ตามรอย)"
        )
        ls = _log_source([e["host"]] if e.get("host") else None, e.get("case_id"),
                         sample_row_id=e.get("row_id"), fallback=e.get("case_file"))
        timeline.append({"ref": f"E{n}", "time": (e.get("ts") or "-")[:19], "tactic": "-",
                         "finding": lead_finding,
                         "src": e.get("src") or e.get("host") or "-",
                         "log_source": ls,
                         "dst": f"{e.get('dst')}{':' + str(e['port']) if e.get('port') else ''}" if e.get("dst") else "-",
                         "account": e.get("account") or "-", "events": "1"})
    timeline.sort(key=lambda r: r["time"])
    edges = [{"src": e.get("from") or "-", "dst": e.get("to") or "-",
              "technique": ", ".join(e.get("mitre") or []) or "-",
              "accounts": ", ".join(e.get("accounts") or []) or "-", "events": f"{e.get('count') or 0:,}"}
             for e in g["graph"]["edges"]]

    rejected, decisions, rules = [], [], {}
    for m in cases:
        for f in views[m["case_id"]]:
            rv = f.get("review") or {}
            if rv.get("status") == review.REJECTED:
                rejected.append({"fd": f.get("fd") or "-", "rule": f"{f['rid']} {_title(f['rid'], lang)}",
                                 "entity": _entity(f),
                                 "reason": reason_map.get(rv.get("reason_code"), rv.get("reason_code") or "-")
                                 + (f" - {rv.get('note')}" if rv.get("note") else "")})
        fd_of = {f["key"]: f.get("fd") for f in views[m["case_id"]]}
        for e in review.log(m["case_id"]):
            if e.get("kind") != "review":
                continue
            decisions.append({"time": _local(e.get("ts")), "actor": e.get("actor") or "-",
                              "fd": fd_of.get(e.get("finding_key")) or e.get("finding_key", "")[:60],
                              "decision": decision_map.get(e.get("status"), e.get("status") or "-"),
                              "reason": reason_map.get(e.get("reason_code"), e.get("reason_code") or "")
                              + (f" - {e.get('note')}" if e.get("note") else "")})
    for f in groups:
        if f["rid"] not in rules:
            try:
                d = rule_meta.describe(f["rid"])
            except KeyError:
                d = {"title": f["rid"], "level": f.get("level"), "techniques": f.get("mitre") or []}
            origin = rule_meta.RULE_META.get(f["rid"], {}).get("origin")
            rule_title = (d.get("title") or f["rid"]) if is_en else report_th.rule(f["rid"], d.get("title") or f["rid"], origin)
            if is_en:
                src_lbl = f"SigmaHQ (author: {d.get('author') or 'unspecified'})" if origin == "SigmaHQ" else "In-house"
            else:
                src_lbl = f"SigmaHQ (ผู้เขียน: {d.get('author') or 'ไม่ระบุ'})" if origin == "SigmaHQ" else "พัฒนาเอง (in-house)"
            rules[f["rid"]] = {"id": f["rid"], "title": rule_title,
                               "level": level_map.get(d.get("level"), d.get("level") or "-"),
                               "source": src_lbl,
                               "techniques": ", ".join(d.get("techniques") or f.get("mitre") or []) or "-"}

    # Limitations (ACPO 6.3, 6.5.3) and what better logging would have shown
    limitations, logging_recs = [], []
    for m in cases:
        for s in m.get("skipped_members") or []:
            name = s.get("name") if isinstance(s, dict) else s
            why = s.get("reason") if isinstance(s, dict) else None
            if is_en:
                limitations.append(f"{name} (in {m.get('original_filename')}) was not analysed"
                                   + (f": {why}" if why else ""))
            else:
                limitations.append(f"{name} (ใน {m.get('original_filename')}) ไม่ได้วิเคราะห์"
                                   + (f" เพราะ{report_th.skipped(why)}" if why else ""))
        for p in m.get("periods") or []:
            if p.get("gap_days"):
                if is_en:
                    limitations.append(f"{p.get('item')}: {p['gap_days']} silent day(s) with no events during evidence period")
                else:
                    limitations.append(f"{p.get('item')}: ไม่มีเหตุการณ์ {p['gap_days']} วันในช่วงที่หลักฐานครอบคลุม")
            if p.get("rows_without_time"):
                if is_en:
                    limitations.append(f"{p.get('item')}: {p['rows_without_time']:,} event(s) had no parseable timestamp")
                else:
                    limitations.append(f"{p.get('item')}: {p['rows_without_time']:,} เหตุการณ์ไม่มีเวลาที่อ่านได้")
        for ta in m.get("time_applied") or []:
            if not ta.get("zone") and ta.get("rows_without_offset"):
                if is_en:
                    limitations.append(f"{ta.get('item')}: log timestamps had no timezone offset; assumed GMT+7 "
                                       f"({ta['rows_without_offset']:,} events)")
                else:
                    limitations.append(f"{ta.get('item')}: เวลาในล็อกไม่ระบุเขตเวลา ถือเป็น GMT+7 "
                                       f"({ta['rows_without_offset']:,} เหตุการณ์)")
        for prod in m.get("detection") or []:
            for a in prod.get("areas") or []:
                if a.get("status") == "n/a":
                    if is_en:
                        area_name, why_en = a.get("name") or "", a.get("reason") or "-"
                        limitations.append(f"{prod.get('name')} - {area_name}: no detection rules ({why_en})")
                        logging_recs.append(f"{prod.get('name')} - {area_name}: {why_en}")
                    else:
                        area, why = report_th.area(a.get("name") or ""), report_th.not_applicable(a.get("reason"))
                        limitations.append(f"{prod.get('name')} - {area}: ไม่มีกฎตรวจจับ เพราะ{why}")
                        logging_recs.append(f"{prod.get('name')} - {area}: {why}")
    if is_en:
        limitations.append("The analyzer software version is not yet recorded in the chain of custody; only SigmaHQ rule "
                           "commits and the AI model identifier are recorded.")
        limitations.append("Alternative hypotheses and evidence gaps between attack stages are not yet tracked in the tool "
                           "- the analyst should document them in Section 5.")
    else:
        limitations.append("รุ่นของโปรแกรมวิเคราะห์ยังไม่ถูกบันทึกในห่วงโซ่การครอบครอง จึงระบุได้เฉพาะรุ่นของกฎ SigmaHQ "
                           "และโมเดล AI")
        limitations.append("ยังไม่มีการบันทึกสมมติฐานทางเลือกและช่วงที่ไม่มีหลักฐานระหว่างขั้นการโจมตีในระบบ "
                           "- ผู้วิเคราะห์ต้องเขียนในหัวข้อ 5")
    limitations = list(dict.fromkeys(limitations))
    # Section 9: the report's AI drafts them from the confirmed groups, in the summary's call
    # (2026-11-03, the user chose "A" - each case's AI narrative read suggestions not decided).
    recommendations = [f"{r['text']} [{', '.join(labels.get(x, x) for x in r['refs'])}]"
                       for r in summary.get("recommendations") or []]
    for w in summary.get("recommendation_warnings") or []:
        if is_en:
            why = "; ".join(w["problems"])
            recommendations.append(f"[Recommendation omitted by grounding check ({why}) - original text: {w.get('text')}]")
        else:
            why = " และ".join(report_summary.thai(p) for p in w["problems"])
            recommendations.append(f"[ระบบตัดข้อเสนอนี้ออก เพราะ{why} - ข้อความเดิม: {w.get('text')}]")

    default_details = "System-generated draft" if is_en else "ฉบับร่างจากระบบ"
    versions = [{"date_be": _date_str(datetime.fromisoformat(e["ts"]).astimezone(TZ), lang, full=True),
                 "editor": e.get("actor_name") or e.get("actor"), "version": e.get("version"),
                 "details": e.get("details") or ""} for e in drafts(company_id, project_id)]
    versions.append({"date_be": _date_str(now, lang, full=True), "editor": actor.get("name") or actor["email"],
                     "version": version, "details": details or default_details})
    blank = {"name": "", "position": ""}
    return {
        "customer": company.get("name") or company_id, "project": project.get("name") or project_id,
        "version": version, "date_be": _date_str(now, lang), "versions": versions,
        "author": {"name": actor.get("name") or actor["email"], "position": people.get("author_position") or ""},
        "approver": {"name": people.get("approver_name") or "", "position": people.get("approver_position") or ""}
        if people.get("approver_name") else blank,
        "coordinator": {"name": people.get("coordinator_name") or "",
                        "position": people.get("coordinator_position") or ""}
        if people.get("coordinator_name") else blank,
        "ai_model": summary.get("model") or "-", "exec_summary": exec_summary,
        "question": question_text(project) or "-",
        "first_confirmed": (first or "-")[:19], "last_confirmed": (last or "-")[:19], "dwell": _dwell(first, last, lang),
        "confirmed_count": str(len(groups) + len(lead_events)), "suggestion_count": str(suggestions),
        "tactics": tactics,
        "period_from": (min(all_first) if all_first else "-")[:19], "period_to": (max(all_last) if all_last else "-")[:19],
        "evidence_count": str(len(evidence)), "case_count": str(len(cases)), "evidence": evidence,
        "standards": standards, "tools": tools, "attack_timeline": timeline, "edges": edges,
        "confirmed": confirmed, "rejected": rejected, "limitations": limitations,
        "recommendations": recommendations, "logging_improvements": list(dict.fromkeys(logging_recs)),
        "rules": list(rules.values()), "decisions": decisions,
    }


# ---------------------------------------------------------------- pictures
_PNG = b"\x89PNG\r\n\x1a\n"


def check_png(data: bytes | None) -> None:
    if not data:
        return
    if len(data) > IMAGE_MAX or not data.startswith(_PNG):
        raise BadInput("the attack path picture is not a PNG (or is over 8 MB)")
    # A PNG header over a broken body passed the check above and crashed the render
    # (500) - measured in tests/check_report.py. Parse it as Word's writer will.
    from docx.image.image import Image
    try:
        Image.from_blob(data)
    except Exception:
        raise BadInput("the attack path picture is not a readable PNG") from None


_SVG_BAD_TAGS = frozenset({"script", "foreignobject", "iframe", "handler", "object", "embed", "applet"})
_SVG_ANIM_TAGS = frozenset({"animate", "set", "animatemotion", "animatetransform"})
_SVG_URL_ATTRS = frozenset({"href", "src", "action", "formaction"})
_CSS_COMMENT = re.compile(r"/\*.*?\*/", re.S)
_CSS_HEX_ESCAPE = re.compile(r"\\([0-9a-fA-F]{1,6})\s?")
_CSS_URL = re.compile(r"url\(\s*([^)]*)\)", re.I)


def _unescape_css(text: str) -> str:
    def _hex(m):
        code = int(m.group(1), 16)
        return chr(code) if 0 < code <= 0x10FFFF else ""
    text = _CSS_COMMENT.sub("", text)
    text = _CSS_HEX_ESCAPE.sub(_hex, text)
    return re.sub(r"\\(.)", r"\1", text)


def _check_svg_css(text: str) -> None:
    clean = _unescape_css(text)
    low = clean.lower()
    if "javascript:" in low or "vbscript:" in low or "expression(" in low:
        raise BadInput("the attack path SVG holds script in style - refused")
    if "@import" in low:
        raise BadInput("the attack path SVG refers to something outside itself - refused")
    for m in _CSS_URL.finditer(clean):
        target = m.group(1).strip().strip("\"'").strip()
        if not target.startswith("#"):
            raise BadInput("the attack path SVG refers to something outside itself - refused")


def check_svg(data: bytes | None) -> bytes | None:
    """Validate and re-serialize an SVG before embedding in Word: nothing in it may run,
    animate, or load external resources. Returns clean serialized SVG bytes (or None)."""
    if not data:
        return None
    if len(data) > IMAGE_MAX:
        raise BadInput("the attack path SVG is over 8 MB")
    low = data.lower()
    for bad in (b"<!entity", b"<!doctype", b"<?xml-stylesheet"):
        if bad in low:
            raise BadInput(f"the attack path SVG holds {bad.decode()} - refused")
    from lxml import etree
    parser = etree.XMLParser(
        resolve_entities=False,
        no_network=True,
        load_dtd=False,
        huge_tree=False,
        remove_comments=True,
    )
    try:
        root = etree.fromstring(data, parser=parser)
    except etree.XMLSyntaxError:
        raise BadInput("the attack path drawing is not a valid SVG") from None
    root_local = (root.tag.rsplit("}", 1)[-1] if isinstance(root.tag, str) else "").lower()
    if root_local != "svg":
        raise BadInput("the attack path drawing is not an SVG")
    for el in root.iter():
        if isinstance(el, etree._ProcessingInstruction):
            raise BadInput("the attack path SVG holds a processing instruction - refused")
        if not isinstance(el.tag, str):
            continue
        loc = el.tag.rsplit("}", 1)[-1].lower()
        if loc in _SVG_BAD_TAGS:
            raise BadInput(f"the attack path SVG holds <{loc}> - refused")
        if loc in _SVG_ANIM_TAGS:
            raise BadInput(f"the attack path SVG holds animated element <{loc}> - refused")
        if loc == "style":
            css_text = "".join(el.itertext())
            if css_text:
                _check_svg_css(css_text)
        for k, v in el.attrib.items():
            attr = k.rsplit("}", 1)[-1].lower()
            if attr.startswith("on"):
                raise BadInput("the attack path SVG holds an event handler (on...=) - refused")
            if attr == "base":
                raise BadInput("the attack path SVG refers to something outside itself - refused")
            val = (v or "").strip()
            compact = re.sub(r"[\s\x00-\x1f]+", "", val).lower()
            if "javascript:" in compact or "vbscript:" in compact:
                raise BadInput("the attack path SVG holds script - refused")
            if attr in _SVG_URL_ATTRS:
                if not val.startswith("#"):
                    raise BadInput("the attack path SVG refers to something outside itself - refused")
            else:
                _check_svg_css(val)
    return etree.tostring(root, encoding="utf-8", xml_declaration=True)


def _attach_svg(doc_bytes: bytes, png_sha: str, svg: bytes) -> bytes:
    """Give the inserted PNG an SVG twin, the way Word stores one (asvg:svgBlip): Word 2016+
    shows the SVG, older Word and LibreOffice the PNG (R-D9)."""
    from docx import Document
    from docx.opc.constants import RELATIONSHIP_TYPE as RT
    from docx.opc.packuri import PackURI
    from docx.opc.part import Part

    doc = Document(io.BytesIO(doc_bytes))
    part = doc.part
    target = None
    for rid, rel in part.rels.items():
        if rel.reltype == RT.IMAGE and not rel.is_external \
                and hashlib.sha256(rel.target_part.blob).hexdigest() == png_sha:
            target = rid
    if target is None:
        return doc_bytes
    n = 1 + sum(1 for p in part.package.iter_parts() if str(p.partname).startswith("/word/media/"))
    svg_part = Part(PackURI(f"/word/media/attack_path_{n}.svg"), "image/svg+xml", svg, part.package)
    svg_rid = part.relate_to(svg_part, RT.IMAGE)
    A = "http://schemas.openxmlformats.org/drawingml/2006/main"
    R = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
    ASVG = "http://schemas.microsoft.com/office/drawing/2016/SVG/main"
    from lxml import etree
    for blip in part.element.iter(f"{{{A}}}blip"):
        if blip.get(f"{{{R}}}embed") != target:
            continue
        ext_lst = blip.find(f"{{{A}}}extLst")
        if ext_lst is None:
            ext_lst = etree.SubElement(blip, f"{{{A}}}extLst")
        ext = etree.SubElement(ext_lst, f"{{{A}}}ext")
        ext.set("uri", "{96DAC541-7B7A-43D3-8B79-37D633B846F1}")
        sb = etree.SubElement(ext, f"{{{ASVG}}}svgBlip", nsmap={"asvg": ASVG})
        sb.set(f"{{{R}}}embed", svg_rid)
    out = io.BytesIO()
    doc.save(out)
    return out.getvalue()


# ---------------------------------------------------------------- make a draft
def next_version(company_id: str, project_id: str) -> str:
    n = len(drafts(company_id, project_id))
    return f"0.{n + 1}"


def make_draft(company_id: str, project_id: str, actor: dict, *, details: str = "", people: dict | None = None,
               png: bytes | None = None, svg: bytes | None = None, summarise=None,
               lang: str = report_skeleton.DEFAULT_LANG) -> dict:
    """Build, keep and log one draft in `lang` ('th' or 'en'); returns its log line.
    Raises NotReady / BadInput."""
    from docx.shared import Mm
    from docxtpl import DocxTemplate, InlineImage

    try:
        lang = report_skeleton.normalize_lang(lang)
    except ValueError as exc:
        raise BadInput(str(exc)) from None
    g = gate(company_id, project_id, lang=lang)
    if not g["open"]:
        raise NotReady("; ".join(g["reasons"]))
    check_png(png)
    svg = check_svg(svg)
    if svg and not png:
        raise BadInput("an SVG needs its PNG beside it (older Word and LibreOffice show the PNG)")
    skeleton = report_skeleton.current(lang)
    if skeleton is None:
        raise NotReady(f"no {lang.upper()} report skeleton uploaded yet - upload one in Settings")
    project = storage.load_project(company_id, project_id)
    t = projects.timeline(company_id, project_id)
    gr = projects.graph(company_id, project_id)
    summary_fn = summarise or report_summary.draft
    if "lang" in inspect.signature(summary_fn).parameters:
        summary = summary_fn(question_text(project), t["findings"], gr["graph"]["edges"], lang=lang)
    else:
        summary = summary_fn(question_text(project), t["findings"], gr["graph"]["edges"])
    # The model takes 10-60 s. A decision changed meanwhile would leave the summary citing F<n>
    # that section 7 numbers differently, or a group no longer confirmed: refuse, make it again.
    again = gate(company_id, project_id, lang=lang)
    def confirmed_of(tl):
        return ([(f["case_id"], f["key"]) for f in tl["findings"]]
                + [(e["case_id"], e["row_id"]) for e in tl.get("events") or []])
    before = confirmed_of(t)
    now_confirmed = confirmed_of(projects.timeline(company_id, project_id))
    if not again["open"] or now_confirmed != before:
        raise NotReady("a decision or a case changed while the draft was being made - make it again")
    now = datetime.now(TZ)
    version = next_version(company_id, project_id)
    ctx = context(company_id, project_id, actor, people or {}, version, details, now, summary, t=t, g=gr, lang=lang)
    tpl = DocxTemplate(str(report_skeleton.path(skeleton["sha256"])))
    no_img = (
        "[No attack path image attached - analyst may insert one from the Attack path page]"
        if lang == "en"
        else "[ไม่ได้แนบภาพเส้นทางการโจมตี - ผู้วิเคราะห์ใส่เองได้จากหน้า Attack path]"
    )
    ctx["attack_path_image"] = InlineImage(tpl, io.BytesIO(png), width=Mm(160)) if png else no_img
    # Escaped and sandboxed: without autoescape an "&" in any value was dropped ("MITRE ATT&CK"
    # came out "MITRE ATT", measured 2026-11-03); sandbox_env blocks Jinja SSTI (dunder access).
    tpl.render(ctx, jinja_env=report_skeleton.sandbox_env(), autoescape=True)
    buf = io.BytesIO()
    tpl.save(buf)
    data = buf.getvalue()
    if svg and png:
        data = _attach_svg(data, hashlib.sha256(png).hexdigest(), svg)
    sha = hashlib.sha256(data).hexdigest()
    name = f"{version}-draft.docx"
    with storage.PROJECT_LOCK:
        if next_version(company_id, project_id) != version:   # another draft won the race
            raise NotReady("another draft was made at the same time - make it again")
        d = directory(company_id, project_id)
        d.mkdir(parents=True, exist_ok=True)
        tmp = d / (name + ".tmp")
        tmp.write_bytes(data)
        tmp.replace(d / name)
        return hashchain.append(storage.project_log_path(company_id, project_id), {
            "action": "report_draft", "actor": actor["email"], "actor_name": actor.get("name"),
            "version": version, "file": name, "sha256": sha, "bytes": len(data), "lang": lang,
            "skeleton_sha256": skeleton["sha256"], "details": (details or "")[:500],
            # The cover-page names, so the page offers them again for the next draft.
            "people": {k: v for k, v in (people or {}).items() if v},
            "confirmed": len(t["findings"]), "confirmed_events": len(t.get("events") or []),
            "attack_path_png_sha256": hashlib.sha256(png).hexdigest() if png else None,
            "attack_path_svg_sha256": hashlib.sha256(svg).hexdigest() if svg else None,
            "summary": {"model": summary.get("model"), "kept": len(summary.get("paragraphs") or []),
                        "refused": len(summary.get("warnings") or []), "error": summary.get("error"),
                        "recommendations": len(summary.get("recommendations") or []),
                        "recommendations_refused": len(summary.get("recommendation_warnings") or []),
                        "seconds": summary.get("seconds")},
        })


def add_final(company_id: str, project_id: str, actor: dict, filename: str, data: bytes, version: str) -> dict:
    """Keep the analyst's final beside the drafts (R-D4): never read, never required."""
    if storage.load_project(company_id, project_id) is None:
        raise LookupError(project_id)
    ext = Path(filename or "").suffix.lower()
    if ext not in FINAL_TYPES or not data.startswith(FINAL_TYPES[ext]):
        raise BadInput("a final is a .docx or a .pdf")
    if len(data) > FINAL_MAX:
        raise BadInput("a final is at most 100 MB")
    if version not in {e.get("version") for e in drafts(company_id, project_id)}:
        raise BadInput(f"no draft {version} in this task")
    sha = hashlib.sha256(data).hexdigest()
    with storage.PROJECT_LOCK:
        d = directory(company_id, project_id)
        d.mkdir(parents=True, exist_ok=True)
        n = sum(1 for e in finals(company_id, project_id) if e.get("version") == version)
        name = f"{version}-final{'' if n == 0 else f'-{n + 1}'}{ext}"
        tmp = d / (name + ".tmp")
        tmp.write_bytes(data)
        tmp.replace(d / name)
        return hashchain.append(storage.project_log_path(company_id, project_id), {
            "action": "report_final", "actor": actor["email"], "version": version, "file": name,
            "original_name": (filename or "")[:200], "sha256": sha, "bytes": len(data),
        })


def listing(company_id: str, project_id: str) -> dict:
    """The Report section of a project: the gate, every draft and final with its digest."""
    d = drafts(company_id, project_id)
    f = finals(company_id, project_id)
    by_lang = report_skeleton.current_by_lang()
    return {"gate": gate(company_id, project_id),
            "next_version": next_version(company_id, project_id),
            "skeleton": report_skeleton.current(),
            "skeletons": by_lang,
            "available_langs": [k for k, v in by_lang.items() if v],
            "drafts": [{**{k: e.get(k) for k in ("ts", "actor", "actor_name", "version", "file", "sha256", "bytes",
                                                 "skeleton_sha256", "details", "summary")},
                        "lang": e.get("lang") or report_skeleton.DEFAULT_LANG} for e in d],
            "finals": [{k: e.get(k) for k in ("ts", "actor", "version", "file", "original_name", "sha256", "bytes")}
                       for e in f]}


def all_files() -> list[dict]:
    """The Reports page: every draft and final of every project of every customer, newest
    first - each row a file to download (its URL is the project's own report/files route)."""
    rows = []
    for company in storage.list_companies():
        co = company.get("company_id")
        if not storage.valid_company_id(co or ""):
            continue
        for project in storage.list_projects(co):
            pj = project.get("project_id")
            if not storage.valid_project_id(pj or ""):
                continue
            where = {"company_id": co, "company_name": company.get("name"), "project_id": pj,
                     "project_name": project.get("name"), "project_status": storage.project_status(project)}
            for e in _entries(co, pj):
                kind = {"report_draft": "draft", "report_final": "final"}.get(e.get("action"))
                if kind:
                    row = {**where, "kind": kind,
                           **{k: e.get(k) for k in ("ts", "actor", "actor_name", "version", "file",
                                                    "original_name", "sha256", "bytes")}}
                    if kind == "draft":
                        row["lang"] = e.get("lang") or report_skeleton.DEFAULT_LANG
                    rows.append(row)
    # Newest first; the file name breaks a tie (a draft and its final in the same second).
    rows.sort(key=lambda r: (r.get("ts") or "", r.get("file") or ""), reverse=True)
    return rows
