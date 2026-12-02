"""Streaming exporter envelope detection & unwrapping (docs/specs/universal_ingest.md Rev 2, Step 4).

Unwraps SIEM / collector export wrappers WITHOUT writing a multi-GB copy to disk:
  - Splunk search export (CSV / JSON: `_raw` + `_time`)
  - Elastic raw-only JSON (`@timestamp` + `event.original` or `message`, when Step 3 ECS did not match)
  - Graylog / GELF (JSON `version`+`short_message` or CSV `timestamp`+`source`+`message`)
  - Wazuh `archives.json` (`full_log` + `agent*`)
  - ManageEngine EventLog Analyzer search export (non-CheckPoint: `Message` + `Time`/`Event Time`)

NEVER strips RFC 5424/3164 syslog headers (already handled by `decode.decode_line`, which
requires `program` from the header). Dispatches unwrapped payloads cleanly to built-in line
decoders (`decode.decode_line`), CEF/LEEF, or hardened inference v2 for inner JSON/KV payloads.
"""
from __future__ import annotations

import csv
import json
import os
import tempfile
from collections import Counter
from pathlib import Path

from ... import config
from . import custom_profiles, decode, generic_schemas, infer, parsers

# Envelope descriptor: (id, name, structure, payload_keys, ts_keys, host_keys)
def _detect_envelope(sniffed: dict) -> dict | None:
    struct = sniffed.get("structure")
    header = sniffed.get("header") or []
    h_lower = {h.strip().lower(): h for h in header if h}

    if struct in ("csv", "json"):
        # 1. Splunk search export: `_raw` + `_time`
        if "_raw" in h_lower and "_time" in h_lower:
            return {
                "id": "splunk-export",
                "name": f"Splunk search export ({struct.upper()})",
                "structure": struct,
                "payload_cols": [h_lower["_raw"]],
                "ts_cols": [h_lower["_time"]],
                "host_cols": [h_lower[k] for k in ("host", "orig_host") if k in h_lower],
            }

    if struct == "json":
        # 2. Wazuh archives.json: `full_log` + `agent*`
        if "full_log" in h_lower and any(k == "agent" or k.startswith("agent.") for k in h_lower):
            return {
                "id": "wazuh-archives",
                "name": "Wazuh archives JSON",
                "structure": "json",
                "payload_cols": [h_lower["full_log"]],
                "ts_cols": [h_lower[k] for k in ("timestamp", "@timestamp") if k in h_lower],
                "host_cols": [h_lower[k] for k in ("agent.name", "manager.name", "hostname") if k in h_lower],
            }
        # 3. GELF JSON: `version` + `short_message`
        if "version" in h_lower and "short_message" in h_lower:
            pcols = [h_lower[k] for k in ("full_message", "short_message") if k in h_lower]
            return {
                "id": "graylog-gelf",
                "name": "Graylog GELF JSON",
                "structure": "json",
                "payload_cols": pcols,
                "ts_cols": [h_lower[k] for k in ("timestamp",) if k in h_lower],
                "host_cols": [h_lower[k] for k in ("host", "source") if k in h_lower],
            }
        # 4. Elastic raw-only JSON (Step 3 ECS did not match): `@timestamp` + `event.original` / `message`
        if "@timestamp" in h_lower and ("event.original" in h_lower or "message" in h_lower):
            pcols = [h_lower[k] for k in ("event.original", "message") if k in h_lower]
            return {
                "id": "elastic-raw",
                "name": "Elastic raw message export (JSON)",
                "structure": "json",
                "payload_cols": pcols,
                "ts_cols": [h_lower["@timestamp"]],
                "host_cols": [h_lower[k] for k in ("host.name", "host.hostname", "agent.name", "host") if k in h_lower],
            }

    if struct == "csv":
        # 5. Graylog CSV export: `timestamp` + `source` + `message`
        if {"timestamp", "source", "message"} <= set(h_lower):
            return {
                "id": "graylog-csv",
                "name": "Graylog CSV export",
                "structure": "csv",
                "payload_cols": [h_lower["message"]],
                "ts_cols": [h_lower["timestamp"]],
                "host_cols": [h_lower["source"]],
            }
        # 6. ManageEngine EventLog Analyzer CSV (non-Check Point): `Message` + `Time`/`Event Time`
        if "message" in h_lower and ("time" in h_lower or "event time" in h_lower) and (
            "host" in h_lower or "device name" in h_lower or "source" in h_lower or "severity" in h_lower
        ):
            return {
                "id": "manageengine-ela",
                "name": "ManageEngine EventLog Analyzer CSV",
                "structure": "csv",
                "payload_cols": [h_lower["message"]],
                "ts_cols": [h_lower[k] for k in ("event time", "time") if k in h_lower],
                "host_cols": [h_lower[k] for k in ("host", "device name", "source") if k in h_lower],
            }
    return None


def _first_val(row: dict, cols: list[str]) -> str:
    for c in cols:
        v = row.get(c)
        if v is not None and str(v).strip():
            return str(v).strip()
    return ""


def _iter_wrapper_records(path: Path, sniffed: dict):
    if sniffed["structure"] == "json":
        for rec in parsers.iter_json(path, flat=True):
            if "_raw" not in rec:
                yield rec
        return
    delim = sniffed.get("delimiter") or ","
    skip = int(sniffed.get("skip_rows") or 0)
    with parsers.open_text(path, newline="") as fh:
        for _ in range(skip):
            fh.readline()
        reader = csv.DictReader(custom_profiles._clean_nul_lines(fh), delimiter=delim)
        for row in reader:
            if row:
                yield {k.strip(): (v or "") for k, v in row.items() if k and k.strip()}


def _classify_inner(payloads: list[str]) -> tuple[str, dict | None]:
    """Inspect sampled inner payloads to pick the streaming decoder mode:
      - `line`: built-in line decoders (`decode.decode_line`) and/or CEF/LEEF
      - `json`: inner JSON objects (inferred via `infer.infer_records`)
      - `kv`:   inner key=value lines (inferred via `infer.infer_records`)
      - `none`: no usable inner structure"""
    if not payloads:
        return "none", None

    # 1. Check built-in line decoders + CEF/LEEF first (preserves real product rules when matched!)
    line_hits = 0
    prof_counts: Counter = Counter()
    for p in payloads:
        ev = decode.decode_line(p)
        if ev.get("profile"):
            line_hits += 1
            prof_counts[ev["profile"]] += 1
            continue
        if generic_schemas.decode_cef_line(p) is not None:
            line_hits += 1
            prof_counts[generic_schemas.CEF_PROFILE_ID] += 1
            continue
        if generic_schemas.decode_leef_line(p) is not None:
            line_hits += 1
            prof_counts[generic_schemas.LEEF_PROFILE_ID] += 1
    if line_hits >= max(1, int(len(payloads) * 0.4)):
        return "line", {"profiles": dict(prof_counts.most_common()), "hits": line_hits}

    # 2. Inner JSON payloads
    json_recs = []
    for p in payloads:
        s = p.lstrip()
        if s.startswith("{"):
            try:
                obj = json.loads(s)
                if isinstance(obj, dict):
                    json_recs.append(parsers.flatten(obj))
            except json.JSONDecodeError:
                pass
    if json_recs and len(json_recs) >= max(1, int(len(payloads) * 0.5)):
        inf = infer.infer_records(json_recs)
        if inf.get("usable"):
            return "json", inf

    # 3. Inner KV payloads
    kv_recs = []
    for p in payloads:
        kv = decode._parse_kv(p)
        if len(kv) >= 3:
            kv_recs.append(kv)
    if kv_recs and len(kv_recs) >= max(1, int(len(payloads) * 0.5)):
        inf = infer.infer_records(kv_recs)
        if inf.get("usable"):
            return "kv", inf

    return "none", None


def match_and_ingest(
    con, case_id: str, path: Path, sniffed: dict, start: int, found: dict, report
) -> tuple[int, bool, dict] | None:
    """Detect and stream-unwrap a recognised exporter envelope. Returns `(added, trunc, mapping)` or None."""
    env = _detect_envelope(sniffed)
    if env is None:
        return None
    sample_recs = sniffed.get("records") or []
    payloads = [p for r in sample_recs if (p := _first_val(r, env["payload_cols"]))]
    mode, detail = _classify_inner(payloads)
    if mode == "none" or detail is None:
        return None

    stage_dir = Path(config.DATA_DIR) / "tmp"
    stage_dir.mkdir(parents=True, exist_ok=True)
    fd, stage_name = tempfile.mkstemp(suffix=".csv", dir=str(stage_dir))
    os.close(fd)
    stage_path = Path(stage_name)

    total = 0
    truncated = False
    ts_fallback_count = 0
    prof_counts: Counter = Counter()

    try:
        with stage_path.open("w", encoding="utf-8", newline="") as out_fh:
            writer = csv.writer(out_fh)
            for row in _iter_wrapper_records(path, sniffed):
                if config.MAX_ROWS and total >= config.MAX_ROWS:
                    truncated = True
                    break
                payload = _first_val(row, env["payload_cols"])
                if not payload:
                    continue
                env_ts_raw = _first_val(row, env["ts_cols"])
                env_host = _first_val(row, env["host_cols"])

                rec = None
                if mode == "line":
                    ev = decode.decode_line(payload)
                    if ev.get("profile"):
                        prof_counts[ev["profile"]] += 1
                        rec = ev
                    else:
                        cef = generic_schemas.decode_cef_line(payload)
                        if cef is not None:
                            prof_counts[generic_schemas.CEF_PROFILE_ID] += 1
                            rec = cef
                        else:
                            leef = generic_schemas.decode_leef_line(payload)
                            if leef is not None:
                                prof_counts[generic_schemas.LEEF_PROFILE_ID] += 1
                                rec = leef
                            else:
                                rec = ev  # keep line with envelope timestamp/host
                elif mode == "json":
                    try:
                        obj = json.loads(payload)
                        if not isinstance(obj, dict):
                            continue
                        flat = parsers.flatten(obj)
                    except json.JSONDecodeError:
                        continue
                    extracted = custom_profiles._extract_from_row(flat, detail["field_map"], detail.get("composite_ts"))
                    rec = custom_profiles._to_canonical(extracted, payload, http_verdict=bool(detail.get("http_verdict")))
                elif mode == "kv":
                    kv = decode._parse_kv(payload)
                    if not kv:
                        continue
                    extracted = custom_profiles._extract_from_row(kv, detail["field_map"], detail.get("composite_ts"))
                    rec = custom_profiles._to_canonical(extracted, payload, http_verdict=bool(detail.get("http_verdict")))

                if rec is None:
                    continue
                if rec.get("ts") is None and env_ts_raw:
                    parsed_env_ts = custom_profiles.parse_ts_any(env_ts_raw)
                    if parsed_env_ts is not None:
                        rec["ts"] = parsed_env_ts
                        if not rec.get("ts_raw"):
                            rec["ts_raw"] = env_ts_raw
                        ts_fallback_count += 1
                if not rec.get("hostname") and env_host:
                    rec["hostname"] = env_host[:160]

                ts = rec.get("ts")
                writer.writerow([
                    start + total,
                    ts.isoformat(sep=" ") if ts else "",
                    rec.get("ts_raw") or "", rec.get("srcip") or "", rec.get("dstip") or "", rec.get("dstport") or "",
                    rec.get("username") or "", rec.get("program") or "", rec.get("hostname") or "",
                    rec.get("action") or "", rec.get("verdict") or "", rec.get("app") or "",
                    "" if rec.get("risk") is None else rec.get("risk"),
                    "" if rec.get("bytes_sent") is None else rec.get("bytes_sent"),
                    rec.get("category") or "", (rec.get("raw") or payload)[:4000],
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

    if total == 0:
        return None

    # Determine resulting basis & inner logsource profile.
    if mode == "line":
        top_prof = prof_counts.most_common(1)[0][0] if prof_counts else None
        # If inner lines overwhelmingly matched one built-in decoder, preserve its profile id so
        # product rules run cleanly on the unwrapped built-in format!
        dominant = (top_prof and prof_counts[top_prof] >= total * 0.5)
        inner_found = dict(found)
        if dominant and top_prof not in (generic_schemas.CEF_PROFILE_ID, generic_schemas.LEEF_PROFILE_ID):
            inner_found["profile"] = top_prof
        notes = [f"Unwrapped {env['name']} envelope (streaming, depth 1) -> inner line decoders: {dict(prof_counts)}."]
        if ts_fallback_count:
            notes.append(f"Envelope timestamp used as fallback on {ts_fallback_count:,} row(s) whose payload carried none.")
        mapping = {
            "method": "documented",
            "basis": "observed" if env["id"] in ("splunk-export", "manageengine-ela") else "documented",
            "profile": top_prof if dominant else None,
            "name": f"{env['name']} -> {top_prof or 'mixed line logs'}",
            "envelope": {"id": env["id"], "name": env["name"], "ts_fallback_rows": ts_fallback_count,
                         "inner_profiles": dict(prof_counts)},
            "fields": {k: k for k in ("ts", "srcip", "dstip", "dstport", "username", "hostname", "action", "verdict", "app", "bytes_sent")},
            "heuristic_fields": [],
            "docs": [],
            "notes": notes,
            "logsource": inner_found,
            "read_as": f"envelope:{env['id']}",
        }
        return total, truncated, mapping

    # Inner JSON / KV inferred -> basis is `inferred` (requires analyst confirmation!)
    notes = [f"Unwrapped {env['name']} envelope (streaming, depth 1) -> inner {mode.upper()} inferred automatically; confirm before reporting."]
    if ts_fallback_count:
        notes.append(f"Envelope timestamp used as fallback on {ts_fallback_count:,} row(s) whose payload carried none.")
    mapping = {
        "method": "inferred",
        "basis": "inferred",
        "profile": None,
        "name": f"{env['name']} (inferred inner {mode.upper()})",
        "kind": mode,
        "structure": f"envelope:{mode}",
        "envelope": {"id": env["id"], "name": env["name"], "ts_fallback_rows": ts_fallback_count},
        "log_class": detail["log_class"],
        "fields": detail["field_map"],
        "heuristic_fields": [],
        "inferred_confidence": detail["confidence"],
        "inferred_evidence": detail["evidence"],
        "low_candidates": detail["low_candidates"],
        "inferred_profile": custom_profiles.validate_profile({
            "name": f"{env['name']} inner {mode.upper()}",
            "kind": mode,
            "field_map": detail["field_map"],
            "composite_ts": detail.get("composite_ts"),
            "http_verdict": bool(detail.get("http_verdict")),
            "log_class": detail.get("log_class"),
        }),
        "ai_assisted": False,
        "docs": [],
        "notes": notes,
        "logsource": found,
        "read_as": f"envelope:{env['id']}:{mode}",
    }
    return total, truncated, mapping
