"""Universal Ingest orchestrator & basis/gate helpers (docs/specs/universal_ingest.md Rev 2).

Runs ONLY when `identify.identify()` returns `no_reader` or `unrecognised` (so built-in
documented/observed profiles remain 100% untouched and `tests/check_identify.py` keeps
its exact contract).

Honesty levels (`basis`):
  - `documented`: built-in vendor-documented profile or documented generic schema (ECS/CEF/LEEF)
  - `observed`:   built-in observed profile (ESXi observed, Supabase CSV, Splunk text)
  - `confirmed`:  analyst-confirmed customer profile (reused via customer fingerprint)
  - `inferred`:   automatically inferred, NOT yet confirmed (generic rules only; all 7 U8 gates
                  blocked; Admiralty grade D; AI triage and FD-ID minting suppressed)
  - `unreadable`: binary, empty, rejected, or no usable canonical fields (0 rows, kept as evidence)
"""
from __future__ import annotations

import logging
from pathlib import Path

from ..store import storage
from . import custom_profiles, fingerprint, infer, parsers, sniff

log = logging.getLogger(__name__)

BASIS_DOCUMENTED = "documented"
BASIS_OBSERVED = "observed"
BASIS_CONFIRMED = "confirmed"
BASIS_INFERRED = "inferred"
BASIS_UNREADABLE = "unreadable"

# Built-in profiles whose basis is "observed" rather than "documented".
_OBSERVED_PROFILES = {"vmware-esxi-observed", "supabase-access-csv", "windows-splunk-text"}


def item_basis(mapping: dict | None) -> str:
    """Resolve the honesty basis of a single file/member mapping (backward-compatible)."""
    if not mapping:
        return BASIS_UNREADABLE
    b = mapping.get("basis")
    if b in (BASIS_DOCUMENTED, BASIS_OBSERVED, BASIS_CONFIRMED, BASIS_INFERRED, BASIS_UNREADABLE):
        return b
    method = mapping.get("method")
    if method == "documented":
        prof = mapping.get("profile") or ""
        return BASIS_OBSERVED if prof in _OBSERVED_PROFILES else BASIS_DOCUMENTED
    if method == "custom_profile":
        return BASIS_CONFIRMED
    if method == "inferred":
        return BASIS_INFERRED
    if method == "heuristic":
        return BASIS_INFERRED
    if mapping.get("line_profiles"):
        profs = [p.get("profile") for p in mapping["line_profiles"]]
        if profs and all(p in _OBSERVED_PROFILES for p in profs):
            return BASIS_OBSERVED
        return BASIS_DOCUMENTED
    return BASIS_UNREADABLE


def manifest_items(manifest: dict | None) -> list[tuple[str, dict]]:
    """Return `[(item_name, mapping_dict), ...]` for a single-file or zip case manifest."""
    if not manifest:
        return []
    members = manifest.get("members")
    if members:
        return [(m.get("name") or "", m.get("mapping") or {}) for m in members]
    return [(manifest.get("original_filename") or manifest.get("case_id") or "", manifest.get("mapping") or {})]


def inferred_items(manifest: dict | None) -> list[str]:
    """Names of evidence items in `manifest` whose basis is currently `inferred`."""
    if not manifest:
        return []
    return [name for name, mp in manifest_items(manifest) if item_basis(mp) == BASIS_INFERRED]


def has_inferred(manifest: dict | None) -> bool:
    """True when ANY evidence item of `manifest` has an unconfirmed `inferred` mapping (U8)."""
    return bool(inferred_items(manifest))


def inferred_in_task(manifests: list[dict]) -> list[str]:
    """Return human-readable `filename` / `zip/member` list of all unconfirmed `inferred` items in a task."""
    out: list[str] = []
    for m in manifests:
        fname = m.get("original_filename") or m.get("case_id") or ""
        if m.get("members"):
            for mem in m["members"]:
                if item_basis(mem.get("mapping")) == BASIS_INFERRED:
                    out.append(f"{fname} ({mem.get('name')})")
        elif item_basis(m.get("mapping")) == BASIS_INFERRED:
            out.append(fname)
    return out


def _unreadable(found: dict, reason: str, sniffed: dict | None = None) -> tuple[int, bool, dict]:
    return 0, False, {
        "method": found.get("status") or "unrecognised",
        "basis": BASIS_UNREADABLE,
        "profile": None,
        "name": found.get("name"),
        "fields": {},
        "heuristic_fields": [],
        "docs": [],
        "notes": [reason] if reason else [],
        "logsource": found,
        **({"structure": sniffed.get("structure")} if sniffed else {}),
    }


def resolve_and_ingest(
    con,
    case_id: str,
    path: Path,
    kind: str,
    start: int,
    found: dict,
    report,
    *,
    member: str | None = None,
) -> tuple[int, bool, dict]:
    """Execute Universal Ingest Steps 2-7 when `identify.identify()` returned `no_reader`/`unrecognised`.
    Returns `(added_rows, truncated, mapping_dict)`."""
    man = storage.load_manifest(case_id) or {}
    company_id = man.get("company_id")

    # 0a. Analyst explicitly rejected this member / case -> keep as unreadable evidence (0 rows).
    rejected_members = set(man.get("rejected_members") or [])
    if (member and member in rejected_members) or (not member and man.get("mapping_rejected")):
        report(1.0)
        return _unreadable(found, "Mapping was rejected by an analyst; file kept as evidence and not analysed.")

    # 0b. Explicit analyst-approved profile linked directly to this item or case.
    explicit = custom_profiles.for_item(case_id, member)
    if explicit is not None:
        added, truncated, mapping = custom_profiles.ingest(
            con, path, start, explicit, report, basis=BASIS_CONFIRMED, method="custom_profile",
        )
        mapping["logsource"] = found
        mapping["read_as"] = f"custom:{explicit['kind']}"
        return added, truncated, mapping

    # Sniff structure (bounded head-only, extension-independent).
    sniffed = sniff.sniff(path)
    struct = sniffed.get("structure")
    if struct == "unreadable":
        report(1.0)
        return _unreadable(found, sniffed.get("reason") or "File is empty or binary.", sniffed)

    # Step 2: Customer-confirmed fingerprint match (same customer only, gotcha #40).
    fp, fp_keys = fingerprint.compute(sniffed)
    exact_prof, near_match = fingerprint.match(company_id, fp, fp_keys)
    if exact_prof is not None:
        added, truncated, mapping = custom_profiles.ingest(
            con, path, start, exact_prof, report, basis=BASIS_CONFIRMED, method="custom_profile",
            extra_mapping={
                "fingerprint": fp,
                "fingerprint_keys": fp_keys,
                "fingerprint_matched": True,
                "structure": struct,
            },
        )
        mapping["logsource"] = found
        mapping["read_as"] = f"confirmed:{exact_prof['kind']}"
        return added, truncated, mapping

    # Step 3: Documented generic schemas (ECS JSON, CEF, LEEF) — runs BEFORE envelopes
    # so structured ECS exports with `@timestamp` + `message` use ECS columns!
    try:
        from . import generic_schemas
    except ImportError:
        generic_schemas = None
    if generic_schemas is not None:
        gs = generic_schemas.match_and_ingest(con, path, sniffed, start, found, report)
        if gs is not None:
            return gs

    # Step 4: Streaming exporter envelopes (Splunk, Elastic raw, Graylog/GELF, Wazuh, ManageEngine).
    try:
        from . import envelopes
    except ImportError:
        envelopes = None
    if envelopes is not None:
        env_res = envelopes.match_and_ingest(con, case_id, path, sniffed, start, found, report)
        if env_res is not None:
            return env_res

    # Step 5a: Structured inference v2 (CSV, headerless CSV, JSON, KV, XML).
    if struct in ("csv", "headerless_csv", "json", "kv", "xml"):
        recs = sniffed.get("records") or []
        inferred = infer.infer_records(recs, allow_headerless_names=(struct == "headerless_csv"))
        if not inferred.get("usable"):
            report(1.0)
            return _unreadable(found, inferred.get("reason") or "No usable fields inferred.", sniffed)

        prof_kind = "csv" if struct in ("csv", "headerless_csv") else struct
        label_prefix = found.get("name") or f"Inferred {struct.upper()} ({inferred['log_class']})"
        profile_dict = {
            "name": label_prefix[:120],
            "kind": prof_kind,
            "delimiter": sniffed.get("delimiter") if prof_kind == "csv" else None,
            "skip_rows": sniffed.get("skip_rows", 0) if prof_kind == "csv" else 0,
            "header_override": sniffed.get("header_override") if prof_kind == "csv" else None,
            "skip_comment_prefix": sniffed.get("skip_comment_prefix") if prof_kind == "csv" else None,
            "field_map": inferred["field_map"],
            "composite_ts": inferred.get("composite_ts"),
            "http_verdict": bool(inferred.get("http_verdict")),
            "log_class": inferred.get("log_class"),
            "fingerprint": fp,
            "fingerprint_keys": fp_keys,
        }
        # Headerless CSVs need synthetic col_0..col_N read path; use Python staging cleanly
        # by injecting headerless flag if needed, or skip DuckDB header=true fast path.
        if struct == "headerless_csv":
            added, truncated, mapping = _ingest_headerless_csv(
                con, path, start, sniffed, profile_dict, inferred, report,
            )
        else:
            extra_map = {
                "structure": struct,
                "log_class": inferred["log_class"],
                "inferred_confidence": inferred["confidence"],
                "inferred_evidence": inferred["evidence"],
                "low_candidates": inferred["low_candidates"],
                "inferred_profile": custom_profiles.validate_profile(profile_dict),
                "fingerprint": fp,
                "fingerprint_keys": fp_keys,
                "near_match": near_match,
                "ai_assisted": False,
                "header": (sniffed.get("header") or [])[:120],
            }
            added, truncated, mapping = custom_profiles.ingest(
                con, path, start, profile_dict, report,
                basis=BASIS_INFERRED, method="inferred", extra_mapping=extra_map,
            )
        mapping["logsource"] = found
        mapping["read_as"] = f"inferred:{struct}"
        if added == 0:
            return _unreadable(found, "Inferred profile matched 0 rows.", sniffed)
        return added, truncated, mapping

    # Step 5b: Free-text lines (in-house Drain templates + tested labeled-phrase extractor).
    if struct == "text":
        try:
            from . import templates
        except ImportError:
            templates = None
        if templates is not None:
            tx = templates.ingest_text(con, path, sniffed, start, found, report)
            if tx is not None:
                return tx

    report(1.0)
    return _unreadable(found, "No documented log source or usable structure found.", sniffed)


def _ingest_headerless_csv(
    con, path: Path, start: int, sniffed: dict, profile_dict: dict, inferred: dict, report
) -> tuple[int, bool, dict]:
    """Ingest a headerless delimited table using synthetic `col_0..col_N` names."""
    import csv
    import os
    import tempfile
    from ... import config

    delim = sniffed.get("delimiter") or ","
    skip = int(sniffed.get("skip_rows") or 0)
    header = sniffed.get("header") or []
    ncols = len(header)
    fmap = inferred["field_map"]
    cts = inferred.get("composite_ts")
    http_v = bool(inferred.get("http_verdict"))

    stage_dir = Path(config.DATA_DIR) / "tmp"
    stage_dir.mkdir(parents=True, exist_ok=True)
    fd, stage_name = tempfile.mkstemp(suffix=".csv", dir=str(stage_dir))
    os.close(fd)
    stage_path = Path(stage_name)
    total = 0
    truncated = False
    try:
        with parsers.open_text(path, newline="") as in_fh, stage_path.open("w", encoding="utf-8", newline="") as out_fh:
            for _ in range(skip):
                in_fh.readline()
            reader = csv.reader(custom_profiles._clean_nul_lines(in_fh), delimiter=delim)
            writer = csv.writer(out_fh)
            for row in reader:
                if config.MAX_ROWS and total >= config.MAX_ROWS:
                    truncated = True
                    break
                if len(row) != ncols:
                    continue
                row_dict = dict(zip(header, row))
                extracted = custom_profiles._extract_from_row(row_dict, fmap, cts)
                if not any(v.strip() for v in extracted.values()):
                    continue
                rec = custom_profiles._to_canonical(extracted, delim.join(row), http_verdict=http_v)
                ts = rec["ts"]
                writer.writerow([
                    start + total,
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
        "method": "inferred",
        "basis": BASIS_INFERRED,
        "profile": None,
        "name": profile_dict["name"],
        "kind": "headerless_csv",
        "structure": "headerless_csv",
        "log_class": inferred["log_class"],
        "fields": fmap,
        "heuristic_fields": [],
        "inferred_confidence": inferred["confidence"],
        "inferred_evidence": inferred["evidence"],
        "low_candidates": inferred["low_candidates"],
        "inferred_profile": custom_profiles.validate_profile(profile_dict),
        "fingerprint": None,
        "fingerprint_keys": [],
        "ai_assisted": False,
        "docs": [],
        "notes": ["Headerless delimited table inferred automatically; review and confirm before reporting."],
    }
    return total, truncated, mapping
