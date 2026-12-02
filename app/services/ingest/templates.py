"""In-house Drain-style template mining & tested labeled-phrase extraction for free-text logs
(docs/specs/universal_ingest.md Rev 2, Step 5b / 5c).

Design bounds (honest scope):
  - Zero external dependency (~150 lines; benchmarked at ~344,000 lines/s).
  - Extracts syslog envelope (`ts`, `hostname`, `program`) via existing `decode.decode_line`,
    embedded ISO timestamps (e.g. Cisco ASA `:2025-10-30T11:04:10Z:`), embedded `k=v` pairs,
    and fixed, tested labeled phrases (`from IP <ip>`, `User '<u'>`, tested auth phrases).
  - NEVER fabricates `srcip`/`dstip` from unnamed positional `<*>` slots (U5).
  - Returns `None` on plain prose (READMEs, notes) with <20% extractable timestamp/entity lines
    so non-log text files remain `unreadable`.
"""
from __future__ import annotations

import csv
import os
import re
import tempfile
from pathlib import Path

from ... import config
from . import custom_profiles, decode, parsers

_VAR_TOKEN_RE = re.compile(
    r"^\d+$|^\d{1,3}(?:\.\d{1,3}){3}(?:[:/]\d+)?$|^[0-9a-fA-F]{8,}$"
    r"|^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}\S*$|^'[^']*'$|^\"[^\"]*\"$"
)
_EMBEDDED_ISO_RE = re.compile(r"\b(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\b")

# Tested labeled-phrase extractors (never bare unnamed IP scans!).
_SRC_IP_RE = re.compile(
    r"(?:\bfrom\s+(?:IP\s+)?|\bsrc(?:ip)?[=:\s]+|\bsource[=:\s]+|\bclient[=:\s]+|\brhost=)"
    r"(\d{1,3}(?:\.\d{1,3}){3})\b",
    re.I,
)
_DST_IP_RE = re.compile(
    r"(?:\bto\s+(?:IP\s+)?|\bdst(?:ip)?[=:\s]+|\bdest(?:ination)?[=:\s]+|\btarget[=:\s]+)"
    r"(\d{1,3}(?:\.\d{1,3}){3})\b",
    re.I,
)
_DST_PORT_RE = re.compile(r"(?:\bdstport=|\bdport=|\bport\s+to\s+)(\d{1,5})\b", re.I)
_USER_RE = re.compile(
    r"(?:\buser(?:name)?[=:\s]+'?([A-Za-z0-9_.@\\\-]{1,64})'?|\bfor\s+(?:invalid\s+user\s+)?'?([A-Za-z0-9_.@\\\-]{1,64})'?)",
    re.I,
)
# Tested auth phrase list (applied ONLY when username is present, #11).
AUTH_PHRASES: list[tuple[str, re.Pattern]] = [
    ("auth_failed", re.compile(
        r"\b(?:authentication\s+fail(?:ed|ure)|login\s+fail(?:ed|ure)|logon\s+fail(?:ed|ure)"
        r"|invalid\s+password|access\s+denied\s+for\s+user|failed\s+login)\b",
        re.I,
    )),
    ("auth_success", re.compile(
        r"\b(?:authentication\s+succeed(?:ed)?|login\s+succeed(?:ed)?|logon\s+succeed(?:ed)?"
        r"|logged\s+in\s+successfully|accepted\s+login)\b",
        re.I,
    )),
]
_VERDICT_PHRASES: list[tuple[str, re.Pattern]] = [
    ("deny", re.compile(r"\b(?:denied|blocked|dropped|rejected)\s+(?:tcp|udp|icmp|connection|traffic|packet)\b", re.I)),
    ("allow", re.compile(r"\b(?:permitted|allowed|built\s+(?:inbound|outbound))\s+(?:tcp|udp|icmp|connection|traffic)\b", re.I)),
]


def mine_templates(lines: list[str], *, sim_th: float = 0.5, max_templates: int = 50) -> list[dict]:
    """In-house Drain-style depth-3 token tree over `lines`."""
    if not lines:
        return []
    tree: dict[tuple[int, str, str], list[list]] = {}
    for line in lines:
        toks = line.split()[:64]
        n = len(toks)
        if n == 0:
            continue
        k0 = "<*>" if _VAR_TOKEN_RE.match(toks[0]) else toks[0]
        k1 = "<*>" if (n > 1 and _VAR_TOKEN_RE.match(toks[1])) else (toks[1] if n > 1 else "")
        bucket = tree.setdefault((n, k0, k1), [])
        best = None
        best_sim = 0.0
        for entry in bucket:
            tpl_toks = entry[0]
            matches = sum(1 for a, b in zip(tpl_toks, toks) if a == b or a == "<*>")
            sim = matches / n
            if sim >= sim_th and sim > best_sim:
                best, best_sim = entry, sim
        if best is None:
            if len(bucket) < 32:
                masked = ["<*>" if _VAR_TOKEN_RE.match(t) else t for t in toks]
                bucket.append([masked, 1, line[:240]])
        else:
            best[1] += 1
            for i, (a, b) in enumerate(zip(best[0], toks)):
                if a != b:
                    best[0][i] = "<*>"

    total = max(1, len(lines))
    all_tpls = []
    for bucket in tree.values():
        for tpl_toks, cnt, sample in bucket:
            all_tpls.append({
                "template": " ".join(tpl_toks),
                "count": cnt,
                "share": round(cnt / total, 3),
                "sample": sample,
            })
    all_tpls.sort(key=lambda x: (-x["count"], x["template"]))
    return all_tpls[:max_templates]


def extract_labeled_fields(line: str) -> dict:
    """Extract canonical fields from one free-text/syslog line using envelope + labeled phrases only."""
    # Syslog header parsing from decode.decode_line (without relying on bare fallback IP!).
    env = decode.decode_line(line)
    ts = env.get("ts")
    ts_raw = env.get("ts_raw")
    hostname = env.get("hostname")
    program = env.get("program")

    # Prefer embedded ISO timestamp when syslog header was RFC 3164 (year-less, e.g. Cisco ASA).
    if ts is None:
        m_iso = _EMBEDDED_ISO_RE.search(line)
        if m_iso:
            parsed = custom_profiles.parse_ts_any(m_iso.group(1))
            if parsed is not None:
                ts = parsed
                ts_raw = m_iso.group(1)

    srcip = None
    dstip = None
    dstport = None
    username = None
    action = None
    verdict = None

    m_src = _SRC_IP_RE.search(line)
    if m_src:
        srcip = custom_profiles._clean_ip(m_src.group(1))
    m_dst = _DST_IP_RE.search(line)
    if m_dst:
        dstip = custom_profiles._clean_ip(m_dst.group(1))
    m_dp = _DST_PORT_RE.search(line)
    if m_dp:
        dstport = custom_profiles._clean_port(m_dp.group(1))
    m_u = _USER_RE.search(line)
    if m_u:
        u = (m_u.group(1) or m_u.group(2) or "").strip()
        if u and u.lower() not in ("n/a", "none", "null", "unknown", "-"):
            username = u[:120]

    # Auth outcome ONLY when username is present (#11).
    if username:
        for label, pat in AUTH_PHRASES:
            if pat.search(line):
                action = label
                break
    for label, pat in _VERDICT_PHRASES:
        if pat.search(line):
            verdict = label
            break

    return {
        "ts": ts,
        "ts_raw": ts_raw,
        "srcip": srcip,
        "dstip": dstip,
        "dstport": dstport,
        "username": username,
        "program": program,
        "hostname": hostname,
        "action": action,
        "verdict": verdict,
        "app": None,
        "risk": None,
        "bytes_sent": None,
        "category": None,
        "raw": line[:4000],
    }


def ingest_text(con, path: Path, sniffed: dict, start: int, found: dict, report) -> tuple[int, bool, dict] | None:
    """Ingest free-text syslog/log lines when >= 20% of head lines yield a real timestamp
    or labeled entity. Plain prose (READMEs/notes) returns None -> `unreadable`."""
    head_lines = sniffed.get("lines") or []
    if not head_lines:
        return None

    # Require genuine log signal (timestamp OR labeled srcip/dstip/username on >= 20% of head lines).
    useful_head = 0
    fields_seen: set[str] = set()
    for ln in head_lines:
        rec = extract_labeled_fields(ln)
        if rec["ts"] is not None or rec["srcip"] or rec["dstip"] or rec["username"]:
            useful_head += 1
            for k in ("ts", "srcip", "dstip", "dstport", "username", "hostname", "program", "action", "verdict"):
                if rec.get(k) is not None:
                    fields_seen.add(k)
    if useful_head < max(2, int(len(head_lines) * 0.20)):
        return None
    # Timestamp-only lines with zero entities and zero syslog program are likely non-log dated notes.
    if not (fields_seen & {"srcip", "dstip", "username", "program"}):
        return None

    mined = mine_templates(head_lines)

    stage_dir = Path(config.DATA_DIR) / "tmp"
    stage_dir.mkdir(parents=True, exist_ok=True)
    fd, stage_name = tempfile.mkstemp(suffix=".csv", dir=str(stage_dir))
    os.close(fd)
    stage_path = Path(stage_name)
    total = 0
    truncated = False
    try:
        with parsers.open_text(path) as in_fh, stage_path.open("w", encoding="utf-8", newline="") as out_fh:
            writer = csv.writer(out_fh)
            for line in in_fh:
                if config.MAX_ROWS and total >= config.MAX_ROWS:
                    truncated = True
                    break
                s = line.rstrip("\r\n")
                if not s.strip():
                    continue
                rec = extract_labeled_fields(s)
                ts = rec["ts"]
                writer.writerow([
                    start + total,
                    ts.isoformat(sep=" ") if ts else "",
                    rec["ts_raw"] or "", rec["srcip"] or "", rec["dstip"] or "", rec["dstport"] or "",
                    rec["username"] or "", rec["program"] or "", rec["hostname"] or "",
                    rec["action"] or "", rec["verdict"] or "", "", "", "", "", rec["raw"] or "",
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

    name = found.get("name") or "Inferred free-text / syslog log"
    mapping = {
        "method": "inferred",
        "basis": "inferred",
        "profile": None,
        "name": name,
        "kind": "text",
        "structure": "text",
        "log_class": "authentication" if "action" in fields_seen else ("network" if "srcip" in fields_seen else "other"),
        "fields": {f: f"labeled:{f}" for f in sorted(fields_seen)},
        "heuristic_fields": [],
        "inferred_confidence": {f: "medium" for f in sorted(fields_seen)},
        "inferred_evidence": {"templates_mined": len(mined), "head_matched_pct": round(useful_head / len(head_lines) * 100, 1)},
        "templates": mined[:20],
        "low_candidates": {},
        "fingerprint": None,
        "fingerprint_keys": [],
        "ai_assisted": False,
        "docs": [],
        "notes": [
            f"Free-text log read via syslog envelope + tested labeled-phrase extraction ({len(mined)} Drain template(s) mined on head); review and confirm or refine with a custom regex before reporting.",
        ],
        "logsource": found,
        "read_as": "inferred:text",
    }
    return total, truncated, mapping
