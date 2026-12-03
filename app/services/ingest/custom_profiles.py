"""Analyst-approved declarative custom parser profiles (Wave 3 #1 + Universal Ingest Rev 2).

Orchestration facade over focused submodules:
  - `regex_guard.py`: AST-based ReDoS guard (`check_regex_safe`).
  - `field_cleaners.py`: 24-column canonical cleaners, `_pack_extras`, and `stage_24_row`/`load_stage_24`.
  - `profile_store.py`: customer-isolated profile CRUD & hash-chained audit log.
  - `csv_sql_ingest.py`: DuckDB declarative CSV fast-path compiler.

All public and helper symbols remain re-exported here for 100% backward compatibility.
"""
from __future__ import annotations

import csv
import ipaddress
import json
import logging
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

log = logging.getLogger(__name__)

from ... import config
from . import decode, parsers
from .csv_sql_ingest import _ingest_csv_sql_declarative, _sql_q
from .field_cleaners import (
    CANONICAL_FIELDS,
    CLOSED_VERDICT_MAP,
    MAX_EXTRAS_BYTES,
    _DATE_ONLY_RE,
    _DOMAIN_CLEAN_RE,
    _EMPTY_SENTINELS,
    _EPOCH_RE,
    _EVENT_TZ,
    _HEX_HASH_RE,
    _HTTP_METHODS,
    _IPV4_SIMPLE,
    _PRIORITY_EXTRAS,
    _clean_domain,
    _clean_file_hash,
    _clean_http_method,
    _clean_http_status,
    _clean_int,
    _clean_ip,
    _clean_nul_lines,
    _clean_port,
    _clean_text,
    _clean_url,
    _clean_user_agent,
    _extract_from_row,
    _mapped_source_cols,
    _norm_action,
    _norm_verdict,
    _normalize_field_map,
    _pack_extras,
    _to_canonical,
    field_columns,
    load_stage_24,
    parse_ts_any,
    stage_24_row,
)
from .profile_store import (
    _PROFILE_LOCK,
    _SAFE_ID_RE,
    _dir,
    _log_path,
    for_case,
    for_item,
    list_profiles,
    load_profile,
    revoke_profile,
    save_profile,
)
from .regex_guard import (
    MAX_REGEX_LEN,
    _branch_fixed_prefixes,
    _category_ascii,
    _has_wildcard,
    _prefixes_disjoint,
    _repeat_char_sample,
    _unbounded_tail_charset,
    check_regex_safe,
)

KINDS = ("csv", "json", "kv", "regex", "cef", "leef", "xml")
MAX_DRY_RUN_LINES = 1000
REGEX_BATCH_BUDGET_S = 2.0  # per 1,000 lines watchdog against pathological inputs
_flatten = parsers.flatten  # backward-compat alias for parser_gen.py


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
    curl_in = profile.get("composite_url")
    if isinstance(curl_in, (list, tuple)) and len(curl_in) == 2:
        s_col, q_col = str(curl_in[0]).strip()[:160], str(curl_in[1]).strip()[:160]
        if s_col and q_col:
            out["composite_url"] = [s_col, q_col]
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


def _iter_parsed(path: Path, profile: dict, max_lines: int | None = None):
    """Yield `(parsed_dict | None, error_str | None)` for records in `path` under `profile`."""
    kind = profile["kind"]
    fmap = profile["field_map"]
    cts = profile.get("composite_ts")
    curl = profile.get("composite_url")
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
                if reader.fieldnames:
                    reader.fieldnames = [f.strip() if isinstance(f, str) else f for f in reader.fieldnames]
            for row in reader:
                if max_lines is not None and n >= max_lines:
                    break
                n += 1
                if not row:
                    continue
                consumed: set[str] = set()
                extracted = _extract_from_row(row, fmap, cts, curl, consumed_out=consumed)
                raw_s = delim.join(str(v or "") for k, v in row.items() if k is not None)
                if any(v.strip() for v in extracted.values()):
                    extras = _pack_extras(row, consumed)
                    yield _to_canonical(extracted, raw_s, http_verdict=http_v, extras=extras), None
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
            consumed = set()
            extracted = _extract_from_row(row, fmap, cts, curl, consumed_out=consumed)
            if any(v.strip() for v in extracted.values()):
                raw_s = ", ".join(f"{k}={v}" for k, v in list(row.items())[:14])
                extras = _pack_extras(row, consumed)
                yield _to_canonical(extracted, raw_s, http_verdict=http_v, extras=extras), None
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
                consumed = set()
                extracted = _extract_from_row(kv, fmap, cts, curl, consumed_out=consumed)
                if any(v.strip() for v in extracted.values()):
                    extras = _pack_extras(kv, consumed)
                    yield _to_canonical(extracted, s, http_verdict=http_v, extras=extras), None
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
            consumed = set()
            extracted = _extract_from_row(rec, fmap, cts, curl, consumed_out=consumed)
            if any(v.strip() for v in extracted.values()):
                raw_s = ", ".join(f"{k}={v}" for k, v in list(rec.items())[:14])
                extras = _pack_extras(rec, consumed)
                yield _to_canonical(extracted, raw_s, http_verdict=http_v, extras=extras), None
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
            t_line = time.monotonic()
            m = compiled.search(s[:4000])
            dt_line = time.monotonic() - t_line
            if dt_line > 0.25 or (n % 100 == 0 and time.monotonic() - t_batch > REGEX_BATCH_BUDGET_S):
                yield None, f"line {n}: regex exceeded time budget ({REGEX_BATCH_BUDGET_S}s/batch)"
                return
            if n % 1000 == 0:
                t_batch = time.monotonic()
            if not m:
                yield None, f"line {n}: pattern did not match"
                continue
            gd = {k: (v or "") for k, v in m.groupdict().items() if k in CANONICAL_FIELDS}
            yield _to_canonical(gd, s, http_verdict=http_v), None


REGEX_DRY_RUN_TIMEOUT_S = 5.0


def dry_run(path: Path, profile: dict, max_lines: int = MAX_DRY_RUN_LINES) -> dict:
    """Mandatory deterministic verify gate: test a declarative profile on up to 1,000 sample lines.

    User/AI-supplied `regex` profiles execute inside an isolated subprocess with a hard
    wall-clock `kill()` timeout so no pathological regex can ever hang a FastAPI worker thread.
    """
    clean = validate_profile(profile)
    if clean["kind"] == "regex" and not os.environ.get("FORENSIC_REGEX_DRYRUN_CHILD"):
        repo_root = str(Path(__file__).resolve().parents[3])
        env = {
            k: os.environ[k]
            for k in ("PATH", "PATHEXT", "SYSTEMROOT", "TEMP", "TMP", "TMPDIR", "LANG", "LC_ALL")
            if k in os.environ
        }
        env["DATA_DIR"] = str(config.DATA_DIR)
        env["FORENSIC_REGEX_DRYRUN_CHILD"] = "1"
        payload = json.dumps({"path": str(path), "profile": clean, "max_lines": max_lines})
        try:
            proc = subprocess.run(
                [sys.executable, "-m", "app.services.ingest.regex_dryrun"],
                input=payload,
                capture_output=True,
                text=True,
                cwd=repo_root,
                env=env,
                timeout=REGEX_DRY_RUN_TIMEOUT_S,
            )
        except subprocess.TimeoutExpired as exc:
            raise ValueError(
                f"Custom regex dry-run timed out after {REGEX_DRY_RUN_TIMEOUT_S:.0f}s (possible ReDoS)"
            ) from exc
        if proc.returncode != 0:
            err_tail = (proc.stderr or "").strip().splitlines()
            msg = err_tail[-1] if err_tail else f"exit code {proc.returncode}"
            raise ValueError(f"Custom regex dry-run failed: {msg}")
        return json.loads(proc.stdout)
    return _dry_run_inprocess(path, clean, max_lines=max_lines)


def _dry_run_inprocess(path: Path, profile: dict, max_lines: int = MAX_DRY_RUN_LINES) -> dict:
    """In-process dry-run implementation."""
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
        except Exception as exc:  # noqa: BLE001 - fall back to streaming Python staging
            log.warning("custom_profiles: CSV SQL fast path failed for %s (%s); falling back to streaming", path.name, exc)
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
                    writer.writerow(stage_24_row(start + total, rec))
                    total += 1
            report(0.9)
            if total:
                load_stage_24(con, stage_path)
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
