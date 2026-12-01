"""Analyst-approved declarative custom parser profiles (Wave 3 #1, docs/specs/ai_forensic_suite.md).

Never runs automatically on unrecognized files (gotcha #53: nothing is guessed). A custom profile
is used ONLY when an analyst reviews the 1,000-line dry-run preview and explicitly approves it
for that evidence file.

Security & forensic invariants:
  - Declarative only (`csv`, `json`, or `regex`) - NEVER `eval()`, `exec()`, or arbitrary code.
  - Strict ReDoS guard on regex patterns (length <= 400, no nested quantifiers, no backreferences).
  - Customer-scoped storage: `customers/<company_id>/custom_profiles/<profile_id>.json` plus
    hash-chained audit log `customers/<company_id>/custom_profiles/log.jsonl`.
  - Uses canonical `decode.parse_ts` / `decode.clean_ip` / `decode.clean_port` and DuckDB staging
    CSV bulk load (gotcha #1).
"""
from __future__ import annotations

import csv
import io
import json
import os
import re
import secrets
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from ... import config
from ..store import hashchain, storage
from . import decode, parsers

KINDS = ("csv", "json", "regex")
CANONICAL_FIELDS = (
    "ts", "srcip", "dstip", "dstport", "username", "program", "hostname",
    "action", "verdict", "app", "category", "bytes_sent",
)
MAX_REGEX_LEN = 400
MAX_DRY_RUN_LINES = 1000
_NESTED_QUANT_RE = re.compile(r"\([^)]*[+*][^)]*\)\s*[+*{]")
_BACKREF_RE = re.compile(r"\\[1-9]")
_IPV4_SIMPLE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_SAFE_ID_RE = re.compile(r"^cp-[a-f0-9]{12}$")


def _dir(company_id: str) -> Path:
    return storage.customer_dir(company_id) / "custom_profiles"


def _log_path(company_id: str) -> Path:
    return _dir(company_id) / "log.jsonl"


def validate_profile(profile: dict) -> dict:
    """Validate and normalize a declarative parser profile; raises ValueError if invalid or unsafe."""
    if not isinstance(profile, dict):
        raise ValueError("profile must be an object")
    kind = str(profile.get("kind") or "").strip().lower()
    if kind not in KINDS:
        raise ValueError(f"kind must be one of {', '.join(KINDS)}")
    name = str(profile.get("name") or "Custom log format").strip()[:120]
    if not name:
        name = "Custom log format"

    delimiter = str(profile.get("delimiter") or ",")[:2]
    if kind == "csv" and delimiter not in (",", "\t", ";", "|"):
        raise ValueError("csv delimiter must be one of ',', '\\t', ';', '|'")

    field_map_in = profile.get("field_map") or {}
    if not isinstance(field_map_in, dict):
        raise ValueError("field_map must be an object")
    field_map: dict[str, str] = {}
    for k, v in field_map_in.items():
        if k in CANONICAL_FIELDS and isinstance(v, str) and v.strip():
            field_map[k] = v.strip()[:160]

    regex_str = None
    if kind == "regex":
        regex_str = str(profile.get("regex") or "").strip()
        if not regex_str:
            raise ValueError("regex pattern is required for kind='regex'")
        if len(regex_str) > MAX_REGEX_LEN:
            raise ValueError(f"regex pattern exceeds {MAX_REGEX_LEN} characters")
        if _NESTED_QUANT_RE.search(regex_str) or _BACKREF_RE.search(regex_str):
            raise ValueError("regex rejected by ReDoS safety guard (nested quantifiers or backreferences)")
        try:
            compiled = re.compile(regex_str)
        except re.error as exc:
            raise ValueError(f"invalid regex: {exc}") from exc
        named = set(compiled.groupindex.keys())
        valid_groups = named & set(CANONICAL_FIELDS)
        if not valid_groups:
            raise ValueError(f"regex must define at least one named group from: {', '.join(CANONICAL_FIELDS)}")
        field_map = {g: g for g in sorted(valid_groups)}
    else:
        if not field_map:
            raise ValueError(f"field_map must map at least one canonical field ({', '.join(CANONICAL_FIELDS)})")

    return {
        "name": name,
        "kind": kind,
        "delimiter": delimiter if kind == "csv" else None,
        "field_map": field_map,
        "regex": regex_str,
        "rationale": str(profile.get("rationale") or "").strip()[:400],
    }


def _flatten(obj: dict, prefix: str = "") -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in obj.items():
        key = f"{prefix}.{k}" if prefix else str(k)
        if isinstance(v, dict):
            out.update(_flatten(v, key))
        elif isinstance(v, list):
            out[key] = ", ".join(str(x) for x in v[:10])
        elif v is not None:
            out[key] = str(v)
    return out


def _clean_ip(val: str | None) -> str | None:
    s = (val or "").strip()
    if not s or s in ("-", "N/A", "null", "None"):
        return None
    if s.lower().startswith("::ffff:"):
        s = s[7:]
    return s[:64]


def _clean_port(val: str | None) -> str | None:
    s = (val or "").strip()
    if s.isdigit() and 0 <= int(s) <= 65535:
        return s
    return None


def _clean_int(val: str | None) -> int | None:
    s = (val or "").strip()
    if s.isdigit():
        return int(s)
    return None


def _norm_verdict(val: str | None) -> str | None:
    s = (val or "").strip().lower()
    if not s:
        return None
    if s in ("allow", "accept", "accepted", "pass", "ok", "success", "permit", "close", "end"):
        return "allow"
    if s in ("deny", "drop", "block", "blocked", "reject", "rejected", "fail", "failed", "refused"):
        return "deny"
    return s[:32]


def _to_canonical(extracted: dict[str, str], raw_line: str) -> dict:
    ts_raw = (extracted.get("ts") or "").strip() or None
    ts = decode.parse_ts(ts_raw) if ts_raw else None
    return {
        "ts": ts,
        "ts_raw": ts_raw,
        "srcip": _clean_ip(extracted.get("srcip")),
        "dstip": _clean_ip(extracted.get("dstip")),
        "dstport": _clean_port(extracted.get("dstport")),
        "username": (extracted.get("username") or "").strip()[:120] or None,
        "program": (extracted.get("program") or "").strip()[:120] or None,
        "hostname": (extracted.get("hostname") or "").strip()[:160] or None,
        "action": (extracted.get("action") or "").strip()[:120] or None,
        "verdict": _norm_verdict(extracted.get("verdict")),
        "app": (extracted.get("app") or "").strip()[:120] or None,
        "risk": None,
        "bytes_sent": _clean_int(extracted.get("bytes_sent")),
        "category": (extracted.get("category") or "").strip()[:120] or None,
        "raw": raw_line[:4000],
    }


def _iter_parsed(path: Path, profile: dict, max_lines: int | None = None):
    """Yield `(parsed_dict | None, error_str | None)` for records in `path` under `profile`."""
    kind = profile["kind"]
    fmap = profile["field_map"]
    n = 0

    if kind == "csv":
        delim = profile.get("delimiter") or ","
        with parsers.open_text(path, newline="") as fh:
            reader = csv.DictReader(fh, delimiter=delim)
            for row in reader:
                if max_lines is not None and n >= max_lines:
                    break
                n += 1
                if not row:
                    continue
                extracted = {canon: str(row.get(src) or "") for canon, src in fmap.items()}
                raw_s = delim.join(str(v or "") for v in row.values())
                if any(v.strip() for v in extracted.values()):
                    yield _to_canonical(extracted, raw_s), None
                else:
                    yield None, "mapped columns empty on row"
        return

    if kind == "json":
        with parsers.open_text(path) as fh:
            head = fh.read(2)
            fh.seek(0)
            if head.lstrip().startswith("["):
                # Small/bounded JSON array (dry-run or normal)
                try:
                    arr = json.loads(fh.read())
                except json.JSONDecodeError as exc:
                    yield None, f"JSON array error: {exc}"
                    return
                if not isinstance(arr, list):
                    yield None, "top-level JSON is not a list"
                    return
                for item in arr:
                    if max_lines is not None and n >= max_lines:
                        break
                    n += 1
                    if not isinstance(item, dict):
                        yield None, "array element is not an object"
                        continue
                    flat = _flatten(item)
                    extracted = {canon: flat.get(src, "") for canon, src in fmap.items()}
                    if any(v.strip() for v in extracted.values()):
                        yield _to_canonical(extracted, json.dumps(item, ensure_ascii=False)), None
                    else:
                        yield None, "mapped keys absent on record"
                return
            for line in fh:
                if max_lines is not None and n >= max_lines:
                    break
                s = line.strip()
                if not s:
                    continue
                n += 1
                try:
                    obj = json.loads(s)
                except json.JSONDecodeError as exc:
                    yield None, f"line {n}: invalid JSON ({exc.msg})"
                    continue
                if not isinstance(obj, dict):
                    yield None, f"line {n}: JSON record is not an object"
                    continue
                flat = _flatten(obj)
                extracted = {canon: flat.get(src, "") for canon, src in fmap.items()}
                if any(v.strip() for v in extracted.values()):
                    yield _to_canonical(extracted, s), None
                else:
                    yield None, f"line {n}: mapped keys absent"
        return

    # kind == "regex"
    compiled = re.compile(profile["regex"])
    with parsers.open_text(path) as fh:
        for line in fh:
            if max_lines is not None and n >= max_lines:
                break
            s = line.rstrip("\r\n")
            if not s.strip():
                continue
            n += 1
            m = compiled.search(s[:4000])
            if not m:
                yield None, f"line {n}: pattern did not match"
                continue
            gd = {k: (v or "") for k, v in m.groupdict().items() if k in CANONICAL_FIELDS}
            yield _to_canonical(gd, s), None


def dry_run(path: Path, profile: dict, max_lines: int = MAX_DRY_RUN_LINES) -> dict:
    """Mandatory deterministic verify gate: test a declarative profile on up to 1,000 sample lines."""
    clean = validate_profile(profile)
    sample_lines = 0
    parsed_rows = 0
    ts_ok = 0
    ip_total = 0
    ip_valid = 0
    non_null: dict[str, int] = {k: 0 for k in CANONICAL_FIELDS}
    preview: list[dict] = []
    errors: list[str] = []

    for rec, err in _iter_parsed(path, clean, max_lines=max_lines):
        sample_lines += 1
        if rec is None:
            if err and len(errors) < 5:
                errors.append(err)
            continue
        parsed_rows += 1
        if rec["ts"] is not None:
            ts_ok += 1
            non_null["ts"] += 1
        for k in CANONICAL_FIELDS:
            if k == "ts":
                continue
            if rec.get(k) is not None:
                non_null[k] += 1
        for ip_k in ("srcip", "dstip"):
            if rec.get(ip_k):
                ip_total += 1
                if _IPV4_SIMPLE.match(rec[ip_k]) or ":" in rec[ip_k]:
                    ip_valid += 1
        if len(preview) < 5:
            preview.append({
                "ts": rec["ts"].isoformat(sep=" ") if rec["ts"] else rec["ts_raw"],
                "srcip": rec["srcip"],
                "dstip": rec["dstip"],
                "dstport": rec["dstport"],
                "username": rec["username"],
                "hostname": rec["hostname"],
                "action": rec["action"],
                "verdict": rec["verdict"],
            })

    parsed_pct = round((parsed_rows / sample_lines) * 100, 1) if sample_lines else 0.0
    ts_pct = round((ts_ok / parsed_rows) * 100, 1) if parsed_rows else 0.0
    ip_pct = round((ip_valid / ip_total) * 100, 1) if ip_total else None
    return {
        "profile": clean,
        "sample_lines": sample_lines,
        "parsed_rows": parsed_rows,
        "parsed_pct": parsed_pct,
        "ts_non_null_pct": ts_pct,
        "ip_valid_pct": ip_pct,
        "non_null_counts": {k: v for k, v in non_null.items() if v > 0},
        "preview": preview,
        "errors": errors,
        "usable": parsed_rows > 0 and parsed_pct >= 50.0,
    }


def save_profile(company_id: str, profile: dict, actor: str, case_id: str | None = None) -> dict:
    """Save an analyst-approved custom profile to the customer's store with hash-chained audit."""
    clean = validate_profile(profile)
    pid = f"cp-{secrets.token_hex(6)}"
    rec = {
        **clean,
        "profile_id": pid,
        "company_id": company_id,
        "approved_by": actor,
        "approved_at": datetime.now(timezone.utc).isoformat(),
        "case_id": case_id,
    }
    pdir = _dir(company_id)
    pdir.mkdir(parents=True, exist_ok=True)
    path = pdir / f"{pid}.json"
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(rec, indent=2, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, path)
    hashchain.append(_log_path(company_id), {
        "action": "custom_profile_saved",
        "actor": actor,
        "profile_id": pid,
        "case_id": case_id,
        "name": clean["name"],
        "kind": clean["kind"],
        "fields": sorted(clean["field_map"].keys()),
    })
    return rec


def load_profile(company_id: str, profile_id: str) -> dict | None:
    if not profile_id or not _SAFE_ID_RE.match(profile_id):
        return None
    p = _dir(company_id) / f"{profile_id}.json"
    if not p.exists():
        return None
    return json.loads(p.read_text(encoding="utf-8"))


def for_case(case_id: str) -> dict | None:
    """Return the analyst-approved custom profile linked to `case_id`, or None."""
    man = storage.load_manifest(case_id)
    if not man:
        return None
    pid = man.get("custom_profile_id")
    if not pid or not man.get("company_id"):
        return None
    return load_profile(man["company_id"], pid)


def ingest(con, path: Path, start: int, profile: dict, report) -> tuple[int, bool, dict]:
    """Bulk-ingest `path` into `raw_events` via staging CSV using an approved custom profile."""
    clean = validate_profile(profile)
    stage_dir = Path(config.DATA_DIR) / "tmp"
    stage_dir.mkdir(parents=True, exist_ok=True)
    fd, stage_name = tempfile.mkstemp(suffix=".csv", dir=str(stage_dir))
    os.close(fd)
    stage_path = Path(stage_name)
    total = 0
    truncated = False
    try:
        with stage_path.open("w", encoding="utf-8", newline="") as out_fh:
            writer = csv.writer(out_fh)
            for rec, _err in _iter_parsed(path, clean, max_lines=config.MAX_ROWS or None):
                if rec is None:
                    continue
                row_id = start + total
                ts = rec["ts"]
                writer.writerow([
                    row_id,
                    ts.isoformat(sep=" ") if ts else "",
                    rec["ts_raw"] or "", rec["srcip"] or "", rec["dstip"] or "", rec["dstport"] or "",
                    rec["username"] or "", rec["program"] or "", rec["hostname"] or "",
                    rec["action"] or "", rec["verdict"] or "", rec["app"] or "",
                    "", "" if rec["bytes_sent"] is None else rec["bytes_sent"],
                    rec["category"] or "", rec["raw"] or "",
                ])
                total += 1
        report(0.9)
        if total:
            cols = ("{row_id: 'BIGINT', ts: 'VARCHAR', ts_raw: 'VARCHAR', srcip: 'VARCHAR', dstip: 'VARCHAR', "
                    "dstport: 'VARCHAR', username: 'VARCHAR', program: 'VARCHAR', hostname: 'VARCHAR', "
                    "action: 'VARCHAR', verdict: 'VARCHAR', app: 'VARCHAR', risk: 'INTEGER', "
                    "bytes_sent: 'BIGINT', category: 'VARCHAR', raw: 'VARCHAR'}")
            con.execute(f"""
                INSERT INTO raw_events
                    (row_id, ts, ts_raw, srcip, dstip, dstport, username, program, hostname,
                     action, verdict, app, risk, bytes_sent, category, raw)
                SELECT row_id, try_cast(nullif(ts, '') AS TIMESTAMP), nullif(ts_raw, ''),
                       nullif(srcip, ''), nullif(dstip, ''), nullif(dstport, ''),
                       nullif(username, ''), nullif(program, ''), nullif(hostname, ''),
                       nullif(action, ''), nullif(verdict, ''), nullif(app, ''),
                       risk, bytes_sent, nullif(category, ''), nullif(raw, '')
                FROM read_csv(?, header=false, columns={cols}, nullstr='', max_line_size=1048576)
            """, [stage_path.as_posix()])
        report(1.0)
    finally:
        stage_path.unlink(missing_ok=True)

    mapping = {
        "method": "custom_profile",
        "profile": profile.get("profile_id"),
        "name": clean["name"],
        "fields": clean["field_map"],
        "heuristic_fields": [],
        "docs": [],
        "notes": [f"Parsed with analyst-approved custom profile '{clean['name']}' ({clean['kind']})."],
    }
    return total, truncated, mapping
