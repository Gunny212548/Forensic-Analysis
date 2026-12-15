"""The report skeleton: the provider's Word layout the drafts are filled into (docs/specs/forensic_report.md R-D11).

Uploaded by an administrator on the Settings page, never committed (it carries the provider's
letterhead and the repository is pushed). Kept in the shared part of DATA_DIR - provider
configuration, no customer's data - every version as `<sha256>.docx`, each upload a
hash-chained line of `report/log.jsonl`. The newest is the one used; a draft's log line names
the skeleton it was built from, so a draft can be rebuilt (ACPO principle 3).

A skeleton is refused, with every reason named, when it is not a .docx, too big, misses a
required tag or uses one the drafts do not fill, holds a tag that does not parse, links
anything outside the file (an INCLUDEPICTURE field fetched another organisation's logos
into the first skeleton - docs/specs/forensic_report.md "The .docx"), or fails a test render.
"""
from __future__ import annotations

import hashlib
import io
import re
import threading
import zipfile
from pathlib import Path

from ... import config
from ..store import hashchain

MAX_BYTES = 20 * 1024 * 1024
MAX_UNCOMPRESSED = 100 * 1024 * 1024
LOCK = threading.Lock()
LANGUAGES = ("th", "en")
DEFAULT_LANG = "th"


def normalize_lang(lang: str | None) -> str:
    """Validate and normalize a report language code ('th' or 'en').
    Empty/None defaults to 'th' for backward compatibility."""
    if lang is None:
        return DEFAULT_LANG
    if not isinstance(lang, str):
        raise ValueError(f"lang must be one of {', '.join(LANGUAGES)}")
    val = lang.strip().lower()
    if not val:
        return DEFAULT_LANG
    if val not in LANGUAGES:
        raise ValueError(f"unsupported report language {lang!r}; expected one of {', '.join(LANGUAGES)}")
    return val

# Every top-level tag a draft fills, with what it holds - the Settings page lists them.
TAGS: dict[str, str] = {
    "customer": "the customer's name",
    "project": "the investigation (project) name",
    "version": "the draft's version, 0.1 first",
    "date_be": "the draft's date, dd/mm/yy in the Buddhist era",
    "versions": "rows: every draft made (v.date_be, v.editor, v.version, v.details)",
    "author": "author.name, author.position - the account making the draft",
    "approver": "approver.name, approver.position - chosen on the draft form, may be blank",
    "coordinator": "coordinator.name, coordinator.position - chosen on the draft form, may be blank",
    "ai_model": "the model that drafted the Executive Summary",
    "exec_summary": "paragraphs: the AI's draft of the Executive Summary, each ending with its [F..] citations",
    "question": "the investigation's question",
    "first_confirmed": "the first confirmed event, GMT+7",
    "last_confirmed": "the last confirmed event, GMT+7",
    "dwell": "time from the first to the last confirmed event",
    "confirmed_count": "confirmed groups",
    "suggestion_count": "suggestions the system made",
    "tactics": "ATT&CK tactics the confirmed groups reach, in ATT&CK's order",
    "period_from": "the first event of all evidence",
    "period_to": "the last event of all evidence",
    "evidence_count": "evidence files",
    "case_count": "evidence items (uploads) in the task",
    "evidence": "rows: e.name, e.product, e.first, e.last, e.silent_days, e.size, e.sha256, "
                "e.sha256_short, e.read_as, e.rows_read, e.rows_not_read, e.verified, e.received, e.received_by",
    "standards": "rows: s.name, s.used_for",
    "tools": "rows: t.name, t.value - the reproducibility record",
    "attack_timeline": "rows: s.ref, s.time, s.tactic, s.finding, s.src, s.log_source, s.account, s.events",
    "attack_path_image": "the attack path picture",
    "edges": "rows: x.src, x.dst, x.technique, x.accounts, x.events",
    "confirmed": "rows: f.ref, f.fd, f.rule, f.level, f.entity, f.first, f.last, f.events, f.admiralty, f.note",
    "rejected": "rows: f.fd, f.rule, f.entity, f.reason",
    "limitations": "items: what the evidence and the analysis cannot show",
    "recommendations": "items: the AI narrative's recommendations, a starting draft",
    "logging_improvements": "items: logging that would have shown more",
    "rules": "rows: r.id, r.title, r.level, r.source, r.techniques",
    "decisions": "rows: d.time, d.actor, d.fd, d.decision, d.reason",
}
# A skeleton without these cannot be a draft of this report.
REQUIRED = ("customer", "project", "version", "date_be", "versions", "exec_summary",
            "attack_path_image", "confirmed")

_LINKED_FIELD = re.compile(r"\b(INCLUDEPICTURE|INCLUDETEXT|LINK|DDEAUTO|DDE|IMPORT)\b", re.IGNORECASE)
_HYPERLINK_TYPE = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink"


def sandbox_env():
    """Restricted Jinja2 environment for .docx templates: blocks dunder/unsafe attribute access
    and object mutation (SSTI -> RCE). XML escaping stays on DocxTemplate.render(autoescape=True)."""
    from jinja2.sandbox import ImmutableSandboxedEnvironment

    env = ImmutableSandboxedEnvironment(autoescape=False)
    for helper in ("cycler", "joiner", "lipsum", "namespace"):
        env.globals.pop(helper, None)
    return env


def directory() -> Path:
    return Path(config.DATA_DIR) / "report"


def log_path() -> Path:
    return directory() / "log.jsonl"


def path(sha256: str) -> Path:
    if not re.fullmatch(r"[0-9a-f]{64}", sha256 or ""):
        raise ValueError("not a SHA-256")
    return directory() / f"{sha256}.docx"


def history() -> list[dict]:
    p = log_path()
    if not p.exists():
        return []
    return [{**e, "lang": e.get("lang") or DEFAULT_LANG}
            for e in hashchain.entries(p) if e.get("action") == "skeleton_uploaded"]


def current(lang: str | None = None) -> dict | None:
    """The skeleton drafts are made from: the newest upload (optionally for `lang`)
    whose file is there. Legacy entries without `lang` count as 'th'."""
    target = normalize_lang(lang) if lang is not None else None
    for e in reversed(history()):
        if target is not None and e["lang"] != target:
            continue
        if path(e["sha256"]).exists():
            return e
    return None


def current_by_lang() -> dict[str, dict | None]:
    """The active skeleton for each supported language: {'th': ..., 'en': ...}."""
    return {code: current(code) for code in LANGUAGES}


def sample_context(template) -> dict:
    """Invented values for the test render - no customer's data."""
    row = {k: "x" for k in ("date_be", "editor", "version", "details", "name", "position", "product",
                            "first", "last", "silent_days", "size", "sha256", "sha256_short", "read_as",
                            "rows_read", "rows_not_read", "verified", "received", "received_by",
                            "used_for", "value", "ref", "time", "tactic", "finding", "src", "log_source", "dst",
                            "account", "events", "technique", "accounts", "fd", "rule", "level",
                            "entity", "admiralty", "note", "reason", "id", "title", "source",
                            "techniques", "actor", "decision")}
    ctx = {k: "x" for k in TAGS}
    for k in ("versions", "evidence", "standards", "tools", "attack_timeline", "edges", "confirmed",
              "rejected", "rules", "decisions"):
        ctx[k] = [row]
    for k in ("exec_summary", "limitations", "recommendations", "logging_improvements"):
        ctx[k] = ["x"]
    for k in ("author", "approver", "coordinator"):
        ctx[k] = {"name": "x", "position": "x"}
    ctx["attack_path_image"] = ""
    return ctx


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _attr(el, name: str) -> str | None:
    for k, v in el.attrib.items():
        if _local(k) == name:
            return v
    return None


def _instructions(body: bytes) -> list[str]:
    """Parse Word XML (or a Word XML fragment) and return each field instruction."""
    from lxml import etree

    parser = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False, huge_tree=False)
    try:
        root = etree.fromstring(body, parser=parser)
    except etree.XMLSyntaxError:
        wrapped = (b'<root xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
                   + body + b"</root>")
        root = etree.fromstring(wrapped, parser=parser)
    return _instructions_xml(root)


def _instructions_xml(root) -> list[str]:
    """Each complex and simple field's whole instruction from parsed Word XML. Word splits one
    instruction across several <w:instrText> runs, so text is gathered from begin to separate/end."""
    done: list[str] = []
    stack: list[list[str]] = []
    for el in root.iter():
        if not isinstance(el.tag, str):
            continue
        loc = _local(el.tag)
        if loc == "fldChar":
            kind = (_attr(el, "fldCharType") or "").strip().lower()
            if kind == "begin":
                stack.append([])
            elif kind in ("separate", "end"):
                if stack:
                    parts = stack.pop()
                    if parts:
                        done.append("".join(parts))
                    if kind == "separate":
                        stack.append([])
        elif loc == "instrText":
            text = el.text or ""
            if stack:
                stack[-1].append(text)
            else:
                done.append(text)
        elif loc == "fldSimple":
            instr = _attr(el, "instr")
            if instr:
                done.append(instr)
    done += ["".join(p) for p in stack if p]
    return done


def _read_limited(z: zipfile.ZipFile, info: zipfile.ZipInfo, budget: int) -> bytes:
    """Read one zip member while enforcing the shared uncompressed byte budget (ZIP bomb defense)."""
    chunks: list[bytes] = []
    total = 0
    with z.open(info, "r") as fh:
        while chunk := fh.read(65536):
            total += len(chunk)
            if total > budget:
                raise ValueError(f"uncompressed size exceeds {MAX_UNCOMPRESSED // (1024 * 1024)} MB")
            chunks.append(chunk)
    return b"".join(chunks)


def check(data: bytes) -> tuple[list[str], set[str]]:
    """(problems, tags used). No problem = the skeleton may be used."""
    from lxml import etree

    problems: list[str] = []
    if len(data) > MAX_BYTES:
        return [f"larger than {MAX_BYTES // (1024 * 1024)} MB"], set()
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        return ["not a Word file (.docx)"], set()
    with z:
        infos = z.infolist()
        if len(infos) > 500:
            return ["archive has too many entries (over 500)"], set()
        names = {i.filename for i in infos}
        if "word/document.xml" not in names:
            return ["not a Word file (.docx): no word/document.xml"], set()
        if sum(max(0, i.file_size) for i in infos) > MAX_UNCOMPRESSED:
            return [f"uncompressed size exceeds {MAX_UNCOMPRESSED // (1024 * 1024)} MB"], set()
        parser = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False, huge_tree=False)
        xml_forbidden = re.compile(rb"<!(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
        xml_unsafe = False
        remaining = MAX_UNCOMPRESSED
        # Stream-count EVERY non-directory archive member against the shared uncompressed budget
        # and inspect every XML/RELS part for DOCTYPE/ENTITY before DocxTemplate sees the bytes.
        for info in sorted(infos, key=lambda i: i.filename):
            if info.is_dir():
                continue
            n = info.filename
            is_xml = n.lower().endswith((".xml", ".rels"))
            try:
                body = _read_limited(z, info, remaining)
            except ValueError as exc:
                return [str(exc)], set()
            remaining -= len(body)
            if not is_xml:
                continue
            if xml_forbidden.search(body):
                problems.append(f"{n} contains a DOCTYPE or ENTITY declaration, which is not allowed")
                xml_unsafe = True
                continue
            try:
                root = etree.fromstring(body, parser=parser)
            except etree.XMLSyntaxError:
                problems.append(f"{n} is not valid XML")
                xml_unsafe = True
                continue
            if root.getroottree().docinfo.doctype:
                problems.append(f"{n} contains a DOCTYPE declaration, which is not allowed")
                xml_unsafe = True
                continue
            if n.startswith("word/") and n.endswith(".xml"):
                for instr in _instructions_xml(root):
                    m = _LINKED_FIELD.search(instr)
                    if m:
                        problems.append(f"{n} has a {m.group(1).upper()} field - it loads something from "
                                        "outside the file when Word updates fields; unlink it (Ctrl+Shift+F9)")
            if n.endswith(".rels"):
                for el in root.iter():
                    if not isinstance(el.tag, str) or _local(el.tag) != "Relationship":
                        continue
                    mode = (el.get("TargetMode") or "").strip().lower()
                    rtype = (el.get("Type") or "").strip()
                    if mode == "external" and rtype != _HYPERLINK_TYPE:
                        target = el.get("Target") or "?"
                        problems.append(f"{n} links to {target} outside the file")
    if xml_unsafe:
        return list(dict.fromkeys(problems)), set()
    env = sandbox_env()
    try:
        from docxtpl import DocxTemplate
        tpl = DocxTemplate(io.BytesIO(data))
        used = set(tpl.get_undeclared_template_variables(jinja_env=env))
    except Exception as exc:
        return problems + [f"a tag does not parse: {str(exc)[:300]}"], set()
    missing = [t for t in REQUIRED if t not in used]
    if missing:
        problems.append("missing required tag(s): " + ", ".join(missing))
    unknown = sorted(used - set(TAGS))
    if unknown:
        problems.append("tag(s) no draft fills (a typo?): " + ", ".join(unknown))
    if not problems:
        try:
            tpl = DocxTemplate(io.BytesIO(data))
            tpl.render(sample_context(tpl), jinja_env=env, autoescape=True)
            tpl.save(io.BytesIO())
        except Exception as exc:
            problems.append(f"a test render failed: {str(exc)[:300]}")
    return list(dict.fromkeys(problems)), used


class Refused(Exception):
    def __init__(self, problems: list[str]):
        super().__init__("; ".join(problems))
        self.problems = problems


def upload(actor: str, filename: str, data: bytes, lang: str = DEFAULT_LANG) -> dict:
    """Check, keep and log a skeleton for `lang` ('th' or 'en'); it becomes the active one
    for that language without overwriting the other. Raises Refused / ValueError."""
    norm_lang = normalize_lang(lang)
    problems, used = check(data)
    if problems:
        raise Refused(problems)
    sha = hashlib.sha256(data).hexdigest()
    with LOCK:
        directory().mkdir(parents=True, exist_ok=True)
        target = path(sha)
        if not target.exists():
            tmp = target.with_suffix(".tmp")
            tmp.write_bytes(data)
            tmp.replace(target)
        return hashchain.append(log_path(), {
            "action": "skeleton_uploaded", "actor": actor, "sha256": sha,
            "file": (filename or "")[:200], "bytes": len(data), "tags": sorted(used),
            "lang": norm_lang,
        })
