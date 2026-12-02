"""Analyst-approved declarative custom parser profiles (Wave 3 #1 + Universal Ingest Rev 2).

Security & forensic invariants:
  - Declarative only (`csv`, `json`, `kv`, `regex`, `cef`, `leef`, `xml`) - NEVER `eval()` / `exec()`.
  - AST-based ReDoS guard on regex patterns (re._parser / sre_parse: rejects nested variable/unbounded
    quantifiers, overlapping alternation inside repetition, backreferences, lookarounds in loops,
    >1 unbounded wildcard `.*`/`.+`, and patterns > 400 chars) + per-batch wall-clock watchdog.
  - Streaming JSON via `parsers.iter_json()` (flat memory on multi-GB arrays/NDJSON/wrapped objects).
  - Canonical `decode.parse_ts` + Unix epoch, `decode.extract_ip`, canonical firewall verdict vocab
    (never folding auth `success`/`fail` into `allow`/`deny`, gotcha #11), and `#11` username guard
    for `action` (`auth_success`/`auth_failed`).
  - Supports coalesce lists (`field_map[canon]` as `str` or `list[str]`), `composite_ts`, `skip_rows`,
    customer-scoped fingerprints with lock & revocation, and per-zip-member lookup (`for_item`).
"""
from __future__ import annotations

import csv
import ipaddress
import json
import os
import re
import secrets
import tempfile
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

try:
    import re._parser as _re_parser  # Python 3.11+
except ImportError:  # pragma: no cover
    import sre_parse as _re_parser  # type: ignore[no-redef]

from ... import config
from ..store import hashchain, storage
from . import decode, parsers

KINDS = ("csv", "json", "kv", "regex", "cef", "leef", "xml")
CANONICAL_FIELDS = (
    "ts", "srcip", "dstip", "dstport", "username", "program", "hostname",
    "action", "verdict", "app", "category", "bytes_sent",
)
MAX_REGEX_LEN = 400
MAX_DRY_RUN_LINES = 1000
REGEX_BATCH_BUDGET_S = 2.0  # per 1,000 lines watchdog against pathological inputs

_IPV4_SIMPLE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_SAFE_ID_RE = re.compile(r"^cp-[a-f0-9]{12}$")
_EPOCH_RE = re.compile(r"^\d{10}(?:\.\d{1,6})?$|^\d{13}$")
_DATE_ONLY_RE = re.compile(r"^\d{4}[-/]\d{2}[-/]\d{2}$|^\d{8}$")
_EVENT_TZ = timezone(timedelta(hours=config.EVENT_TZ_OFFSET_HOURS))

# Closed canonical firewall verdict vocabulary (never includes auth success/fail, gotcha #11).
CLOSED_VERDICT_MAP: dict[str, str] = {
    **decode.VERDICT_ALIASES,
    "allow": "allow",
    "pass": "allow",
    "close": "allow",
    "timeout": "allow",
    "client-rst": "allow",
    "server-rst": "allow",
    "ip-conn": "allow",
    "dns": "allow",
    "start": "allow",
    "deny": "deny",
    "drop": "drop",
    "drop icmp": "drop",
    "reject": "reject",
    "block": "deny",
    "blocked": "deny",
    "reset-both": "reset-both",
    "reset both": "reset-both",
    "reset-client": "reset-client",
    "reset client": "reset-client",
    "reset-server": "reset-server",
    "reset server": "reset-server",
    "prevent": "prevent",
    "detect": "detect",
    "key install": "",
    "log out": "",
}

_PROFILE_LOCK = threading.Lock()
_flatten = parsers.flatten  # backward-compat alias for parser_gen.py


def _dir(company_id: str) -> Path:
    return storage.customer_dir(company_id) / "custom_profiles"


def _log_path(company_id: str) -> Path:
    return _dir(company_id) / "log.jsonl"


# ----------------------------------------------------------------- AST ReDoS guard
def _has_wildcard(sub) -> bool:
    for op, av in sub:
        if op == _re_parser.ANY:
            return True
        if op == _re_parser.SUBPATTERN and _has_wildcard(av[3]):
            return True
    return False


def _branch_fixed_prefixes(branches) -> list[str | None]:
    """Return fixed literal prefix (length >= 1) of each alternation branch, or None."""
    out: list[str | None] = []
    for br in branches:
        chars = []
        for op, av in br:
            if op == _re_parser.LITERAL:
                chars.append(chr(av))
            else:
                break
        out.append("".join(chars) if chars else None)
    return out


def _prefixes_disjoint(prefixes: list[str | None]) -> bool:
    """True only when every branch begins with a non-empty literal and no branch is
    a prefix of another (e.g. 'a' vs 'aa' overlaps -> False; 'foo' vs 'bar' -> True)."""
    if any(not p for p in prefixes):
        return False
    ps = [p for p in prefixes if p is not None]
    for i, a in enumerate(ps):
        for j, b in enumerate(ps):
            if i != j and (a.startswith(b) or b.startswith(a)):
                return False
    return True


def check_regex_safe(pattern: str) -> re.Pattern:
    """Parse `pattern` via stdlib regex AST and reject ReDoS constructs; returns compiled regex."""
    if not pattern or not pattern.strip():
        raise ValueError("regex pattern is required")
    if len(pattern) > MAX_REGEX_LEN:
        raise ValueError(f"regex pattern exceeds {MAX_REGEX_LEN} characters")
    try:
        parsed = _re_parser.parse(pattern)
    except re.error as exc:
        raise ValueError(f"invalid regex: {exc}") from exc

    state = {"unbounded_wildcards": 0}

    def walk(nodes, in_var_repeat: bool, in_any_repeat: bool) -> None:
        for op, av in nodes:
            if op in (_re_parser.GROUPREF, _re_parser.GROUPREF_EXISTS):
                raise ValueError("regex rejected by ReDoS guard (backreferences are forbidden)")
            if op in (_re_parser.ASSERT, _re_parser.ASSERT_NOT):
                if in_any_repeat:
                    raise ValueError("regex rejected by ReDoS guard (lookaround inside repetition)")
                walk(av[1], in_var_repeat, in_any_repeat)
            elif op == _re_parser.SUBPATTERN:
                walk(av[3], in_var_repeat, in_any_repeat)
            elif op == _re_parser.BRANCH:
                branches = av[1]
                if in_var_repeat and len(branches) > 1 and not _prefixes_disjoint(_branch_fixed_prefixes(branches)):
                    raise ValueError("regex rejected by ReDoS guard (overlapping alternation inside repetition)")
                for br in branches:
                    walk(br, in_var_repeat, in_any_repeat)
            elif op in (_re_parser.MAX_REPEAT, _re_parser.MIN_REPEAT):
                min_r, max_r, sub = av
                is_unbounded = (max_r == _re_parser.MAXREPEAT)
                is_exact_small = (min_r == max_r and max_r <= 8)
                is_var = not is_exact_small
                # Allow small exact fixed counts (e.g. `(?:\.\d{1,3}){3}`) only when outer is exact <= 8
                # and inner is bounded <= 8. Any other nested repetition is rejected.
                if in_var_repeat and (is_var or max_r > 1):
                    raise ValueError("regex rejected by ReDoS guard (nested quantifier)")
                if in_any_repeat and (is_unbounded or max_r > 8):
                    raise ValueError("regex rejected by ReDoS guard (unbounded quantifier inside repetition)")
                if is_unbounded and _has_wildcard(sub):
                    state["unbounded_wildcards"] += 1
                    if state["unbounded_wildcards"] > 1:
                        raise ValueError("regex rejected by ReDoS guard (multiple unbounded wildcards '.*'/'.+')")
                walk(sub, in_var_repeat or is_var, True)

    walk(parsed, False, False)
    try:
        return re.compile(pattern)
    except re.error as exc:
        raise ValueError(f"invalid regex: {exc}") from exc


# ----------------------------------------------------------------- Parsing helpers
def parse_ts_any(text: str | None, *, allow_date_only: bool = False) -> datetime | None:
    """Parse ISO/common timestamps (via `decode.parse_ts`) PLUS Unix epoch sec/ms/float.
    By default rejects bare date-only strings (`2026-03-01` or `20260301`) so split
    date/time columns (e.g. FortiGate `date=`) are never mistaken for full timestamps."""
    if not text:
        return None
    s = str(text).strip()
    if not s:
        return None
    if not allow_date_only and _DATE_ONLY_RE.match(s):
        return None
    if _EPOCH_RE.match(s):
        try:
            sec = float(s) / (1000.0 if (len(s) == 13 and "." not in s) else 1.0)
            if 946684800 <= sec <= 2208988800:  # 2000-01-01 .. 2040-01-01
                return datetime.fromtimestamp(sec, tz=timezone.utc).astimezone(_EVENT_TZ).replace(tzinfo=None)
        except (ValueError, OSError, OverflowError):
            pass
        return None
    return decode.parse_ts(s)


def _normalize_field_map(field_map_in: dict) -> dict[str, str | list[str]]:
    out: dict[str, str | list[str]] = {}
    for k, v in field_map_in.items():
        if k not in CANONICAL_FIELDS:
            continue
        if isinstance(v, str) and v.strip():
            out[k] = v.strip()[:160]
        elif isinstance(v, (list, tuple)):
            cols = [str(c).strip()[:160] for c in v if isinstance(c, str) and c.strip()]
            cols = list(dict.fromkeys(cols))
            if len(cols) == 1:
                out[k] = cols[0]
            elif len(cols) > 1:
                out[k] = cols[:12]
    return out


def field_columns(spec: str | list[str] | tuple[str, ...] | None) -> list[str]:
    if not spec:
        return []
    if isinstance(spec, str):
        return [spec]
    return [c for c in spec if isinstance(c, str) and c]


def validate_profile(profile: dict) -> dict:
    """Validate and normalize a declarative parser profile; raises ValueError if invalid or unsafe."""
    if not isinstance(profile, dict):
        raise ValueError("profile must be an object")
    kind = str(profile.get("kind") or "").strip().lower()
    if kind not in KINDS:
        raise ValueError(f"kind must be one of {', '.join(KINDS)}")
    name = str(profile.get("name") or "Custom log format").strip()[:120] or "Custom log format"

    delimiter = str(profile.get("delimiter") or ",")[:2]
    if kind == "csv" and delimiter not in (",", "\t", ";", "|", " "):
        raise ValueError("csv delimiter must be one of ',', '\\t', ';', '|', ' '")

    skip_rows = int(profile.get("skip_rows") or 0)
    if skip_rows < 0 or skip_rows > 50:
        raise ValueError("skip_rows must be between 0 and 50")

    field_map_in = profile.get("field_map") or {}
    if not isinstance(field_map_in, dict):
        raise ValueError("field_map must be an object")
    field_map = _normalize_field_map(field_map_in)

    composite_ts = None
    cts_in = profile.get("composite_ts")
    if isinstance(cts_in, (list, tuple)) and len(cts_in) == 2:
        d_col, t_col = str(cts_in[0]).strip()[:160], str(cts_in[1]).strip()[:160]
        if d_col and t_col:
            composite_ts = [d_col, t_col]

    regex_str = None
    if kind == "regex":
        regex_str = str(profile.get("regex") or "").strip()
        compiled = check_regex_safe(regex_str)
        named = set(compiled.groupindex.keys())
        valid_groups = named & set(CANONICAL_FIELDS)
        if not valid_groups:
            raise ValueError(f"regex must define at least one named group from: {', '.join(CANONICAL_FIELDS)}")
        field_map = {g: g for g in sorted(valid_groups)}
    elif kind not in ("cef", "leef"):
        if not field_map and not composite_ts:
            raise ValueError(f"field_map must map at least one canonical field ({', '.join(CANONICAL_FIELDS)})")

    out = {
        "name": name,
        "kind": kind,
        "delimiter": delimiter if kind == "csv" else None,
        "skip_rows": skip_rows if kind == "csv" else 0,
        "field_map": field_map,
        "regex": regex_str,
        "rationale": str(profile.get("rationale") or "").strip()[:400],
    }
    if composite_ts:
        out["composite_ts"] = composite_ts
    if profile.get("http_verdict"):
        out["http_verdict"] = True
    if profile.get("log_class"):
        out["log_class"] = str(profile["log_class"]).strip()[:40]
    if profile.get("fingerprint"):
        out["fingerprint"] = str(profile["fingerprint"]).strip()[:80]
    if isinstance(profile.get("fingerprint_keys"), list):
        out["fingerprint_keys"] = [str(x)[:160] for x in profile["fingerprint_keys"][:200]]
    if isinstance(profile.get("header_override"), list):
        hdr_ov = [str(x).strip()[:80] for x in profile["header_override"] if isinstance(x, str) and x.strip()]
        if hdr_ov:
            out["header_override"] = hdr_ov[:200]
    if profile.get("skip_comment_prefix"):
        out["skip_comment_prefix"] = str(profile["skip_comment_prefix"])[:4]
    return out


def _clean_ip(val: str | None) -> str | None:
    if not val:
        return None
    s = str(val).strip()
    if not s or s in ("-", "null", "None", "N/A"):
        return None
    ip = decode.extract_ip(s)
    if ip:
        return ip[:64]
    return s[:64]


def _clean_port(val: str | None) -> str | None:
    if not val:
        return None
    s = str(val).strip()
    return s if (s.isdigit() and 0 <= int(s) <= 65535) else None


def _clean_int(val: str | None) -> int | None:
    if not val:
        return None
    try:
        return int(str(val).strip())
    except ValueError:
        return None


def _norm_verdict(val: str | None, *, http_verdict: bool = False) -> str | None:
    """Canonical firewall verdict normalisation. Never folds auth success/fail into allow/deny (#11)."""
    if not val:
        return None
    s = str(val).strip().lower()
    if not s or s in ("-", "null", "none", "n/a"):
        return None
    if http_verdict and s.isdigit():
        code = int(s)
        if 200 <= code < 400:
            return "allow"
        if 400 <= code < 600:
            return "deny"
        return None
    if s in CLOSED_VERDICT_MAP:
        return CLOSED_VERDICT_MAP[s] or None
    # Never treat auth vocabulary as a firewall verdict (gotcha #11).
    if s in decode.AUTH_STATUS or s == "interrupted":
        return None
    return s[:32]


def _norm_action(val: str | None, username: str | None) -> str | None:
    """Normalize auth outcome when `val` is in AUTH_STATUS (requires username, gotcha #11).
    Non-auth semantic actions (e.g. 'token_login') pass through untouched."""
    if not val:
        return None
    s = str(val).strip()
    if not s or s in ("-", "null", "None", "N/A"):
        return None
    lo = s.lower()
    if lo in decode.AUTH_STATUS:
        return decode.AUTH_STATUS[lo] if username else None
    if lo == "interrupted":
        return None
    return s[:120]


def _to_canonical(extracted: dict[str, str], raw_line: str, *, http_verdict: bool = False) -> dict:
    ts_raw = (extracted.get("ts") or "").strip() or None
    ts = parse_ts_any(ts_raw) if ts_raw else None
    username = (extracted.get("username") or "").strip()[:120] or None
    return {
        "ts": ts,
        "ts_raw": ts_raw,
        "srcip": _clean_ip(extracted.get("srcip")),
        "dstip": _clean_ip(extracted.get("dstip")),
        "dstport": _clean_port(extracted.get("dstport")),
        "username": username,
        "program": (extracted.get("program") or "").strip()[:120] or None,
        "hostname": (extracted.get("hostname") or "").strip()[:160] or None,
        "action": _norm_action(extracted.get("action"), username),
        "verdict": _norm_verdict(extracted.get("verdict"), http_verdict=http_verdict),
        "app": (extracted.get("app") or "").strip()[:120] or None,
        "risk": None,
        "bytes_sent": _clean_int(extracted.get("bytes_sent")),
        "category": (extracted.get("category") or "").strip()[:120] or None,
        "raw": raw_line[:4000],
    }


def _extract_from_row(row: dict, fmap: dict, composite_ts: list[str] | None = None) -> dict[str, str]:
    extracted: dict[str, str] = {}
    for canon, spec in fmap.items():
        val = ""
        for col in field_columns(spec):
            v = row.get(col)
            if v is not None and str(v).strip():
                val = str(v).strip()
                break
        extracted[canon] = val
    if composite_ts and not extracted.get("ts"):
        d = str(row.get(composite_ts[0]) or "").strip()
        t = str(row.get(composite_ts[1]) or "").strip()
        if d and t:
            extracted["ts"] = f"{d} {t}"
    return extracted


def _clean_nul_lines(fh):
    """Strip stray NUL bytes so Python's csv.reader never raises `csv.Error: line contains NUL`."""
    for line in fh:
        yield line.replace("\x00", "") if "\x00" in line else line


def _iter_parsed(path: Path, profile: dict, max_lines: int | None = None):
    """Yield `(parsed_dict | None, error_str | None)` for records in `path` under `profile`."""
    kind = profile["kind"]
    fmap = profile["field_map"]
    cts = profile.get("composite_ts")
    http_v = bool(profile.get("http_verdict"))
    n = 0

    if kind == "csv":
        delim = profile.get("delimiter") or ","
        skip = int(profile.get("skip_rows") or 0)
        hdr_override = profile.get("header_override")
        comment_pfx = profile.get("skip_comment_prefix")
        with parsers.open_text(path, newline="") as fh:
            for _ in range(skip):
                fh.readline()
            lines_iter = _clean_nul_lines(fh)
            if comment_pfx:
                lines_iter = (ln for ln in lines_iter if not ln.startswith(comment_pfx))
            if hdr_override:
                reader = csv.DictReader(lines_iter, fieldnames=hdr_override, delimiter=delim)
            else:
                reader = csv.DictReader(lines_iter, delimiter=delim)
            for row in reader:
                if max_lines is not None and n >= max_lines:
                    break
                n += 1
                if not row:
                    continue
                extracted = _extract_from_row(row, fmap, cts)
                raw_s = delim.join(str(v or "") for k, v in row.items() if k is not None)
                if any(v.strip() for v in extracted.values()):
                    yield _to_canonical(extracted, raw_s, http_verdict=http_v), None
                else:
                    yield None, "mapped columns empty on row"
        return

    if kind == "json":
        # Always stream via parsers.iter_json (never json.loads(fh.read()) OOM!).
        for row in parsers.iter_json(path, flat=True):
            if max_lines is not None and n >= max_lines:
                break
            n += 1
            if "_raw" in row:
                yield None, f"record {n}: invalid JSON"
                continue
            extracted = _extract_from_row(row, fmap, cts)
            if any(v.strip() for v in extracted.values()):
                raw_s = ", ".join(f"{k}={v}" for k, v in list(row.items())[:14])
                yield _to_canonical(extracted, raw_s, http_verdict=http_v), None
            else:
                yield None, f"record {n}: mapped keys absent"
        return

    if kind == "kv":
        with parsers.open_text(path) as fh:
            for line in fh:
                if max_lines is not None and n >= max_lines:
                    break
                s = line.rstrip("\r\n")
                if not s.strip():
                    continue
                n += 1
                kv = decode._parse_kv(s)
                if not kv:
                    yield None, f"line {n}: no key=value pairs"
                    continue
                extracted = _extract_from_row(kv, fmap, cts)
                if any(v.strip() for v in extracted.values()):
                    yield _to_canonical(extracted, s, http_verdict=http_v), None
                else:
                    yield None, f"line {n}: mapped keys absent"
        return

    if kind in ("cef", "leef"):
        from . import generic_schemas
        fn = generic_schemas.decode_cef_line if kind == "cef" else generic_schemas.decode_leef_line
        with parsers.open_text(path) as fh:
            for line in fh:
                if max_lines is not None and n >= max_lines:
                    break
                s = line.rstrip("\r\n")
                if not s.strip():
                    continue
                n += 1
                ev = fn(s)
                if ev is None:
                    yield None, f"line {n}: not a valid {kind.upper()} line"
                else:
                    yield ev, None
        return

    if kind == "xml":
        from . import sniff
        for rec in sniff.iter_xml_records(path, max_records=max_lines):
            n += 1
            extracted = _extract_from_row(rec, fmap, cts)
            if any(v.strip() for v in extracted.values()):
                raw_s = ", ".join(f"{k}={v}" for k, v in list(rec.items())[:14])
                yield _to_canonical(extracted, raw_s, http_verdict=http_v), None
            else:
                yield None, f"record {n}: mapped XML elements absent"
        return

    # kind == "regex"
    compiled = check_regex_safe(profile["regex"])
    t_batch = time.monotonic()
    with parsers.open_text(path) as fh:
        for line in fh:
            if max_lines is not None and n >= max_lines:
                break
            s = line.rstrip("\r\n")
            if not s.strip():
                continue
            n += 1
            if n % 1000 == 0:
                if time.monotonic() - t_batch > REGEX_BATCH_BUDGET_S:
                    yield None, f"line {n}: regex exceeded time budget ({REGEX_BATCH_BUDGET_S}s/1k lines)"
                    return
                t_batch = time.monotonic()
            m = compiled.search(s[:4000])
            if not m:
                yield None, f"line {n}: pattern did not match"
                continue
            gd = {k: (v or "") for k, v in m.groupdict().items() if k in CANONICAL_FIELDS}
            yield _to_canonical(gd, s, http_verdict=http_v), None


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
                try:
                    ipaddress.ip_address(rec[ip_k])
                    ip_valid += 1
                except ValueError:
                    pass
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


def list_profiles(company_id: str, *, include_revoked: bool = False) -> list[dict]:
    """List saved customer profiles for `company_id` (customer-isolated, gotcha #40)."""
    pdir = _dir(company_id)
    if not pdir.is_dir():
        return []
    out = []
    for p in sorted(pdir.glob("cp-*.json")):
        try:
            rec = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if rec.get("company_id") != company_id:
            continue
        if not include_revoked and rec.get("revoked"):
            continue
        out.append(rec)
    out.sort(key=lambda r: r.get("approved_at") or "", reverse=True)
    return out


def save_profile(company_id: str, profile: dict, actor: str, case_id: str | None = None,
                 fingerprint: str | None = None, fingerprint_keys: list[str] | None = None) -> dict:
    """Save an analyst-approved custom profile to the customer's store with lock, fingerprint
    deduplication, and hash-chained audit."""
    clean = validate_profile(profile)
    fp = fingerprint or clean.get("fingerprint")
    fp_keys = fingerprint_keys if fingerprint_keys is not None else clean.get("fingerprint_keys")
    if fp:
        clean["fingerprint"] = fp
    if fp_keys:
        clean["fingerprint_keys"] = list(fp_keys)[:200]

    with _PROFILE_LOCK:
        pdir = _dir(company_id)
        pdir.mkdir(parents=True, exist_ok=True)
        # Deduplicate active profile with the same fingerprint for this customer.
        pid = None
        if fp:
            for existing in list_profiles(company_id, include_revoked=False):
                if existing.get("fingerprint") == fp:
                    pid = existing["profile_id"]
                    break
        if pid is None:
            pid = f"cp-{secrets.token_hex(6)}"
        rec = {
            **clean,
            "profile_id": pid,
            "company_id": company_id,
            "approved_by": actor,
            "approved_at": datetime.now(timezone.utc).isoformat(),
            "case_id": case_id,
            "revoked": False,
        }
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
            "fingerprint": fp,
            "fields": sorted(clean["field_map"].keys()),
        })
        return rec


def revoke_profile(company_id: str, profile_id: str, actor: str, reason: str = "") -> dict | None:
    """Disable a customer profile so future uploads stop matching its fingerprint."""
    if not profile_id or not _SAFE_ID_RE.match(profile_id):
        return None
    with _PROFILE_LOCK:
        p = _dir(company_id) / f"{profile_id}.json"
        if not p.exists():
            return None
        rec = json.loads(p.read_text(encoding="utf-8"))
        if rec.get("company_id") != company_id:
            return None
        rec["revoked"] = True
        rec["revoked_by"] = actor
        rec["revoked_at"] = datetime.now(timezone.utc).isoformat()
        rec["revoked_reason"] = reason[:200]
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps(rec, indent=2, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, p)
        hashchain.append(_log_path(company_id), {
            "action": "custom_profile_revoked",
            "actor": actor,
            "profile_id": profile_id,
            "fingerprint": rec.get("fingerprint"),
            "reason": reason[:200],
        })
        return rec


def load_profile(company_id: str, profile_id: str) -> dict | None:
    if not profile_id or not _SAFE_ID_RE.match(profile_id):
        return None
    p = _dir(company_id) / f"{profile_id}.json"
    if not p.exists():
        return None
    rec = json.loads(p.read_text(encoding="utf-8"))
    if rec.get("company_id") != company_id:
        return None
    return rec


def for_case(case_id: str) -> dict | None:
    """Return the analyst-approved custom profile linked to `case_id`, or None."""
    return for_item(case_id, None)


def for_item(case_id: str, member: str | None = None) -> dict | None:
    """Return the analyst-approved custom profile linked to a case or specific zip member."""
    man = storage.load_manifest(case_id)
    if not man or not man.get("company_id"):
        return None
    pid = None
    if member:
        by_member = man.get("member_profiles") or {}
        pid = by_member.get(member)
    if not pid:
        pid = man.get("custom_profile_id")
    if not pid:
        return None
    rec = load_profile(man["company_id"], pid)
    if rec and rec.get("revoked"):
        return None
    return rec


def _sql_q(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _ingest_csv_sql_declarative(con, path: Path, start: int, clean: dict) -> int:
    """DuckDB SQL fast path for declarative CSV profiles (~170 MB/s). Returns row count or -1 to fall back."""
    if config.MAX_ROWS or clean.get("skip_rows") or clean.get("header_override") or clean.get("delimiter") == " ":
        # Preamble/W3C-comment/space-delimited CSVs or MAX_ROWS caps use streaming Python staging cleanly.
        return -1
    encoding = parsers.detect_encoding(path)
    enc_opt = ", encoding='utf-16'" if encoding == "utf-16" else ""
    delim = clean.get("delimiter") or ","
    with parsers.open_text(path, newline="") as fh:
        try:
            header = next(csv.reader(_clean_nul_lines(fh), delimiter=delim))
        except (StopIteration, csv.Error):
            return -1
    header_set = set(header)
    fmap = clean["field_map"]
    cts = clean.get("composite_ts")

    def coalesce_col(canon: str) -> str:
        cols = [c for c in field_columns(fmap.get(canon)) if c in header_set]
        if not cols:
            return "NULL"
        if len(cols) == 1:
            return f"nullif(trim({_sql_q(cols[0])}), '')"
        return "coalesce(" + ", ".join(f"nullif(trim({_sql_q(c)}), '')" for c in cols) + ")"

    def ts_parse_sql(expr: str) -> str:
        return (
            f"coalesce("
            f"CASE WHEN regexp_matches({expr}, '^\\d{{10}}(\\.\\d{{1,6}})?$') "
            f"  AND try_cast({expr} AS DOUBLE) BETWEEN 946684800 AND 2208988800 "
            f"  THEN to_timestamp(try_cast({expr} AS DOUBLE)) AT TIME ZONE '{config.EVENT_TZ_NAME}' END, "
            f"CASE WHEN regexp_matches({expr}, '^\\d{{13}}$') "
            f"  AND try_cast({expr} AS DOUBLE)/1000.0 BETWEEN 946684800 AND 2208988800 "
            f"  THEN to_timestamp(try_cast({expr} AS DOUBLE)/1000.0) AT TIME ZONE '{config.EVENT_TZ_NAME}' END, "
            f"CASE WHEN NOT regexp_matches({expr}, '^(\\d{{4}}[-/]\\d{{2}}[-/]\\d{{2}}|\\d{{8}})$') THEN coalesce("
            f"  try_cast({expr} AS TIMESTAMPTZ) AT TIME ZONE '{config.EVENT_TZ_NAME}', "
            f"  try_strptime({expr}, '%Y/%m/%d %H:%M:%S'), "
            f"  try_strptime({expr}, '%d/%m/%Y %H:%M:%S'), "
            f"  try_strptime({expr}, '%d/%m/%Y %H:%M'), "
            f"  try_strptime({expr}, '%b %d, %Y %I:%M:%S %p'), "
            f"  try_strptime({expr}, '%b %d, %Y %H:%M:%S')) END)"
        )

    if cts and cts[0] in header_set and cts[1] in header_set:
        ts_raw_expr = f"nullif(trim({_sql_q(cts[0])}) || ' ' || trim({_sql_q(cts[1])}), ' ')"
    else:
        ts_raw_expr = coalesce_col("ts")
    ts_expr = "NULL" if ts_raw_expr == "NULL" else ts_parse_sql(ts_raw_expr)

    def ip_sql(canon: str) -> str:
        c = coalesce_col(canon)
        if c == "NULL":
            return "NULL"
        return f"coalesce(nullif(regexp_extract({c}, '[0-9]{{1,3}}(\\.[0-9]{{1,3}}){{3}}'), ''), {c})"

    # Verdict SQL (canonical firewall vocab or HTTP status fold)
    v_col = coalesce_col("verdict")
    if v_col == "NULL":
        verdict_expr = "NULL"
    elif clean.get("http_verdict"):
        verdict_expr = (
            f"CASE WHEN try_cast({v_col} AS INTEGER) BETWEEN 200 AND 399 THEN 'allow' "
            f"WHEN try_cast({v_col} AS INTEGER) BETWEEN 400 AND 599 THEN 'deny' ELSE NULL END"
        )
    else:
        v_whens = " ".join(
            f"WHEN '{k.replace(chr(39), chr(39)*2)}' THEN '{v.replace(chr(39), chr(39)*2)}'"
            for k, v in CLOSED_VERDICT_MAP.items()
        )
        auth_words = ", ".join(f"'{k}'" for k in list(decode.AUTH_STATUS) + ["interrupted"])
        verdict_expr = (
            f"NULLIF(CASE WHEN lower({v_col}) IN ({auth_words}) THEN '' "
            f"ELSE CASE lower({v_col}) {v_whens} ELSE substr(lower({v_col}), 1, 32) END END, '')"
        )

    # Action SQL (#11: AUTH_STATUS requires non-NULL username)
    a_col = coalesce_col("action")
    u_col = coalesce_col("username")
    if a_col == "NULL":
        action_expr = "NULL"
    else:
        a_whens = " ".join(f"WHEN '{k}' THEN '{v}'" for k, v in decode.AUTH_STATUS.items())
        auth_in = ", ".join(f"'{k}'" for k in decode.AUTH_STATUS)
        if u_col == "NULL":
            action_expr = (
                f"CASE WHEN lower({a_col}) IN ({auth_in}, 'interrupted') THEN NULL "
                f"ELSE substr({a_col}, 1, 120) END"
            )
        else:
            action_expr = (
                f"CASE WHEN lower({a_col}) = 'interrupted' THEN NULL "
                f"WHEN lower({a_col}) IN ({auth_in}) THEN "
                f"  CASE WHEN {u_col} IS NOT NULL THEN CASE lower({a_col}) {a_whens} END ELSE NULL END "
                f"ELSE substr({a_col}, 1, 120) END"
            )

    dp_col = coalesce_col("dstport")
    dp_expr = ("NULL" if dp_col == "NULL" else
               f"CASE WHEN try_cast({dp_col} AS INTEGER) BETWEEN 0 AND 65535 THEN {dp_col} END")

    parts = []
    for name in header[:14]:
        if not name:
            continue
        q = _sql_q(name)
        label = name.replace("'", "''")
        parts.append(f"CASE WHEN {q} IS NOT NULL AND {q} <> '' THEN '{label}=' || {q} END")
    raw_expr = f"concat_ws(', ', {', '.join(parts)})" if parts else "''"

    con.execute(
        f"""
        INSERT INTO raw_events
            (row_id, ts, ts_raw, srcip, dstip, dstport, username, program, hostname,
             action, verdict, app, risk, bytes_sent, category, raw)
        SELECT
            row_number() OVER () - 1 + {start},
            {ts_expr},
            {ts_raw_expr},
            {ip_sql('srcip')},
            {ip_sql('dstip')},
            {dp_expr},
            substr({u_col}, 1, 120),
            substr({coalesce_col('program')}, 1, 120),
            substr({coalesce_col('hostname')}, 1, 160),
            {action_expr},
            {verdict_expr},
            substr({coalesce_col('app')}, 1, 120),
            NULL,
            try_cast({coalesce_col('bytes_sent')} AS BIGINT),
            substr({coalesce_col('category')}, 1, 120),
            substr({raw_expr}, 1, 2000)
        FROM read_csv(?, all_varchar=true, header=true, sample_size=-1,
                      delim='{delim}'{enc_opt}, ignore_errors=true)
        """,
        [str(path)],
    )
    return con.execute("SELECT count(*) FROM raw_events WHERE row_id >= ?", [start]).fetchone()[0]


def ingest(con, path: Path, start: int, profile: dict, report,
           *, basis: str = "confirmed", method: str | None = None,
           extra_mapping: dict | None = None) -> tuple[int, bool, dict]:
    """Bulk-ingest `path` into `raw_events` via DuckDB SQL fast path (CSV) or streaming staging CSV."""
    clean = validate_profile(profile)
    total = 0
    truncated = False

    # Fast path for CSV profiles (~170 MB/s in DuckDB, zero Python row loop).
    used_sql = False
    if clean["kind"] == "csv":
        try:
            added = _ingest_csv_sql_declarative(con, path, start, clean)
            if added >= 0:
                total = added
                used_sql = True
                report(1.0)
        except Exception:  # noqa: BLE001 - fall back to streaming Python staging
            con.execute("DELETE FROM raw_events WHERE row_id >= ?", [start])

    if not used_sql:
        stage_dir = Path(config.DATA_DIR) / "tmp"
        stage_dir.mkdir(parents=True, exist_ok=True)
        fd, stage_name = tempfile.mkstemp(suffix=".csv", dir=str(stage_dir))
        os.close(fd)
        stage_path = Path(stage_name)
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

    # Preserve method='custom_profile' for analyst-approved legacy profiles while recording explicit `basis`.
    resolved_method = method or ("inferred" if basis == "inferred" else "custom_profile")
    note = (
        f"Inferred automatically ({clean['kind']}); review and confirm mapping before reporting."
        if basis == "inferred"
        else f"Parsed with analyst-confirmed custom profile '{clean['name']}' ({clean['kind']})."
    )
    mapping = {
        "method": resolved_method,
        "basis": basis,
        "profile": profile.get("profile_id"),
        "name": clean["name"],
        "kind": clean["kind"],
        "fields": clean["field_map"],
        "heuristic_fields": [],
        "docs": [],
        "notes": [note],
        **(extra_mapping or {}),
    }
    return total, truncated, mapping
