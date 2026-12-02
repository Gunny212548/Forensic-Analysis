"""Head-only structural sniffer for Universal Ingest (docs/specs/universal_ingest.md Rev 2).

Inspects at most `SAMPLE_BYTES` (256 KB) of any file — independent of file size (O(1) on 10 GB)
and independent of file extension — to classify its structure:
  - `unreadable`: empty or binary (NUL-byte ratio > 1% without UTF-16 BOM)
  - `cef` / `leef`: ArcSight CEF / IBM QRadar LEEF lines
  - `json`: NDJSON, JSON array, or wrapped JSON object (bounded head read; no OOM)
  - `xml`: generic XML log records (streamed with entity resolution disabled)
  - `csv`: delimited table with header (quote-respecting, preamble-skipping)
  - `headerless_csv`: delimited table without header row
  - `kv`: space-separated `key=value` lines
  - `text`: free-text / syslog lines
"""
from __future__ import annotations

import codecs
import csv
import gzip
import io
import re
from itertools import islice
from pathlib import Path

from . import decode, parsers

SAMPLE_BYTES = 256 * 1024
SAMPLE_ROWS = 200
_DELIMITERS = (",", "\t", ";", "|")
_CEF_RE = re.compile(r"(?:^|\s)CEF:\d+\|")
_LEEF_RE = re.compile(r"(?:^|\s)LEEF:[12]\.0\|")
_IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
_NOISY_HEADER_RE = re.compile(r'""|https?://|^[0-9]+$|^[\d.:/T\-+Z ]{8,}$')


def is_binary(path: Path) -> bool:
    """True when the file is empty or holds >1% NUL bytes in its first 8 KB (excluding UTF-16 BOM)."""
    try:
        opener = gzip.open if str(path).lower().endswith(".gz") else open
        with opener(path, "rb") as fh:
            head = fh.read(8192)
    except OSError:
        return True
    if not head:
        return True
    if head[:2] in (codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE):
        return False
    # Reject known binary magic headers (ELF, PE, PDF, PNG, JPEG, ZIP, SQLite, GZIP-double).
    if head[:4] in (b"\x7fELF", b"%PDF", b"\x89PNG", b"PK\x03\x04", b"SQLi"):
        return True
    if head[:3] == b"\xff\xd8\xff":
        return True
    nuls = head.count(b"\x00")
    return (nuls / len(head)) > 0.01


def _read_head_lines(path: Path, max_bytes: int = SAMPLE_BYTES, max_lines: int = 400) -> list[str]:
    lines: list[str] = []
    seen = 0
    try:
        with parsers.open_text(path) as fh:
            for line in fh:
                seen += len(line)
                s = line.rstrip("\r\n")
                if s.strip():
                    lines.append(s.replace("\x00", ""))
                if len(lines) >= max_lines or seen >= max_bytes:
                    break
    except (OSError, UnicodeError):
        return []
    return lines


def _looks_like_data_cell(cell: str) -> bool:
    s = cell.strip()
    if not s:
        return False
    if _IPV4_RE.match(s):
        return True
    if s.isdigit():
        return True
    if decode.parse_ts(s) is not None:
        return True
    return False


def _header_quality(row: list[str]) -> tuple[bool, float]:
    """Score whether `row` is a clean table header (not data, not a payload split on `;`)."""
    if len(row) < 3:
        return False, 0.0
    cells = [c.strip() for c in row]
    non_empty = [c for c in cells if c]
    if len(non_empty) < max(3, int(len(cells) * 0.7)):
        return False, 0.0
    # Duplicate ratio: real headers are overwhelmingly unique.
    if len(set(c.lower() for c in non_empty)) / len(non_empty) < 0.75:
        return False, 0.0
    # Check data-like cells FIRST so headerless tables (`2026-05-01T10:00:00Z,10.0.0.1,...`)
    # classify as headerless (-1.0) rather than rejected noisy headers (0.0).
    data_like = sum(1 for c in non_empty if _looks_like_data_cell(c))
    if data_like / len(non_empty) >= 0.5:
        return False, -1.0
    # Reject cells that look like quoted payload fragments (`service_id:""foo""`, huge text, key:value)
    bad = 0
    for c in non_empty:
        if len(c) > 64 or _NOISY_HEADER_RE.search(c) or (":" in c and " " in c and not c.lower().startswith("date")):
            bad += 1
        elif "=" in c and not c.lower().startswith("sep="):
            bad += 1
    if bad / len(non_empty) > 0.15:
        return False, 0.0
    # Header token cleanliness score: concise alphanumeric/space/underscore/dot names.
    clean = sum(1 for c in non_empty if re.fullmatch(r"[A-Za-z@#_][A-Za-z0-9 _.\-/()]{0,60}", c))
    return True, clean / len(non_empty)


def _sniff_table(path: Path, head_lines: list[str], max_rows: int) -> dict | None:
    """Quote-respecting, preamble-aware table sniffer."""
    if len(head_lines) < 2:
        return None
    # Special case: IIS / W3C `#Fields: date time s-ip ...`
    for idx, ln in enumerate(head_lines[:10]):
        if ln.startswith("#Fields:"):
            cols = ln[len("#Fields:"):].strip().split()
            if len(cols) >= 3:
                recs = []
                for dl in head_lines[idx + 1 : idx + 1 + max_rows]:
                    if dl.startswith("#"):
                        continue
                    parts = dl.split()
                    if len(parts) == len(cols):
                        recs.append(dict(zip(cols, parts)))
                if recs:
                    return {
                        "structure": "csv",
                        "delimiter": " ",
                        "skip_rows": idx + 1,
                        "header_override": cols,
                        "skip_comment_prefix": "#",
                        "header": cols,
                        "records": recs,
                    }

    # Try standard CSV delimiters with quote-aware parsing over raw text head (handles multi-line quotes too).
    try:
        with parsers.open_text(path, newline="") as fh:
            raw_head = fh.read(min(SAMPLE_BYTES, 128 * 1024)).replace("\x00", "")
    except (OSError, UnicodeError):
        return None

    best_headered = None  # (score_tuple, delim, skip, header)
    best_headerless = None  # (score_tuple, delim, skip, ncols)

    for delim in _DELIMITERS:
        try:
            rows = list(islice(csv.reader(io.StringIO(raw_head), delimiter=delim), 25))
        except csv.Error:
            continue
        non_empty_rows = [(i, r) for i, r in enumerate(rows) if any(c.strip() for c in r)]
        if len(non_empty_rows) < 2:
            continue
        for pos in range(min(8, len(non_empty_rows) - 1)):
            raw_idx, cand = non_empty_rows[pos]
            ncols = len(cand)
            if ncols < 3:
                continue
            following = [r for _, r in non_empty_rows[pos + 1 : pos + 7]]
            if not following:
                continue
            same = sum(1 for r in following if len(r) == ncols)
            consistency = same / len(following)
            if same < min(2, len(following)) or consistency < 0.7:
                continue
            ok_hdr, qscore = _header_quality(cand)
            if ok_hdr:
                # Prefer clean header quality, consistency, skip==0, and comma/tab over ';' when tied.
                delim_pref = {",": 3, "\t": 3, "|": 2, ";": 1}[delim]
                rank = (round(qscore, 2), round(consistency, 2), 1 if raw_idx == 0 else 0, delim_pref, -raw_idx)
                if best_headered is None or rank > best_headered[0]:
                    best_headered = (rank, delim, raw_idx, [c.strip() for c in cand])
                break
            if qscore == -1.0 and consistency >= 0.9:
                rank = (round(consistency, 2), ncols, -raw_idx)
                if best_headerless is None or rank > best_headerless[0]:
                    best_headerless = (rank, delim, raw_idx, ncols)
                break

    if best_headered is not None:
        _, delim, skip, header = best_headered
        recs: list[dict[str, str]] = []
        try:
            with parsers.open_text(path, newline="") as fh:
                for _ in range(skip):
                    fh.readline()
                reader = csv.DictReader((ln.replace("\x00", "") for ln in fh), delimiter=delim)
                for row in islice(reader, max_rows):
                    if row:
                        recs.append({k.strip(): (v or "") for k, v in row.items() if k and k.strip()})
        except (OSError, UnicodeError, csv.Error):
            return None
        if recs:
            return {
                "structure": "csv",
                "delimiter": delim,
                "skip_rows": skip,
                "header": header,
                "records": recs,
            }

    if best_headerless is not None:
        _, delim, skip, ncols = best_headerless
        header = [f"col_{i}" for i in range(ncols)]
        recs = []
        try:
            with parsers.open_text(path, newline="") as fh:
                for _ in range(skip):
                    fh.readline()
                reader = csv.reader((ln.replace("\x00", "") for ln in fh), delimiter=delim)
                for row in islice(reader, max_rows):
                    if len(row) == ncols:
                        recs.append(dict(zip(header, row)))
        except (OSError, UnicodeError, csv.Error):
            return None
        if recs:
            return {
                "structure": "headerless_csv",
                "delimiter": delim,
                "skip_rows": skip,
                "header": header,
                "records": recs,
            }
    return None


def _local_tag(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def iter_xml_records(path: Path, max_records: int | None = None):
    """Stream generic XML log records using entity-disabled `lxml.etree.iterparse` (XXE/OOM safe).
    Yields flat `{tag: text}` dicts for repeating child elements under the root."""
    try:
        from lxml import etree
    except ImportError:
        return
    opener = gzip.open if str(path).lower().endswith(".gz") else open
    count = 0
    root_tag: str | None = None
    record_tag: str | None = None
    try:
        with opener(path, "rb") as fh:
            # lxml iterparse with explicit XXE / entity-expansion / network guards
            ctx = etree.iterparse(
                fh,
                events=("start", "end"),
                resolve_entities=False,
                no_network=True,
                load_dtd=False,
                huge_tree=False,
                recover=False,
            )
            depth = 0
            for event, elem in ctx:
                if event == "start":
                    depth += 1
                    if depth == 1:
                        root_tag = elem.tag
                    elif depth == 2 and record_tag is None:
                        record_tag = elem.tag
                    continue
                # event == "end"
                if depth == 2 and elem.tag == record_tag:
                    rec: dict[str, str] = {}
                    for k, v in elem.attrib.items():
                        if v and v.strip():
                            rec[_local_tag(k)] = v.strip()
                    for child in elem.iter():
                        if child is elem:
                            continue
                        t = _local_tag(child.tag)
                        if child.text and child.text.strip():
                            rec.setdefault(t, child.text.strip())
                        for ak, av in child.attrib.items():
                            if av and av.strip():
                                rec.setdefault(f"{t}.{_local_tag(ak)}", av.strip())
                    elem.clear()
                    # Free preceding siblings to maintain flat memory on multi-GB XML.
                    parent = elem.getparent()
                    if parent is not None:
                        while elem.getprevious() is not None:
                            del parent[0]
                    if rec:
                        yield rec
                        count += 1
                        if max_records is not None and count >= max_records:
                            break
                depth -= 1
    except Exception:  # noqa: BLE001 - malformed or XXE-rejected XML stops cleanly
        return


def _sniff_xml(path: Path, head_lines: list[str], max_rows: int) -> dict | None:
    first = head_lines[0].lstrip() if head_lines else ""
    if not (first.startswith("<?xml") or (first.startswith("<") and not first.startswith("<0") and not re.match(r"^<\d{1,3}>", first))):
        return None
    recs = list(iter_xml_records(path, max_records=max_rows))
    if not recs:
        return None
    keys = list(dict.fromkeys(k for r in recs for k in r))
    return {"structure": "xml", "header": keys, "records": recs}


def sniff(path: Path, max_bytes: int = SAMPLE_BYTES, max_rows: int = SAMPLE_ROWS) -> dict:
    """Detect structure of `path` using bounded head reads only."""
    if is_binary(path):
        return {"structure": "unreadable", "reason": "file is empty or binary"}
    head_lines = _read_head_lines(path, max_bytes=max_bytes, max_lines=max(400, max_rows))
    if not head_lines:
        return {"structure": "unreadable", "reason": "no readable text lines"}

    # 1. CEF / LEEF line protocols (check before KV/CSV because pipe headers exist).
    cef_hits = sum(1 for ln in head_lines[:50] if _CEF_RE.search(ln))
    if cef_hits >= max(1, int(len(head_lines[:50]) * 0.5)):
        return {"structure": "cef", "lines": head_lines[:max_rows]}
    leef_hits = sum(1 for ln in head_lines[:50] if _LEEF_RE.search(ln))
    if leef_hits >= max(1, int(len(head_lines[:50]) * 0.5)):
        return {"structure": "leef", "lines": head_lines[:max_rows]}

    # 2. JSON (bounded head read via parsers.iter_json max_bytes - never OOMs!).
    first_char = head_lines[0].lstrip()[:1]
    if first_char in ("{", "["):
        stats: dict = {}
        try:
            raw_recs = list(islice(parsers.iter_json(path, stats=stats, flat=True, max_bytes=max_bytes), max_rows))
        except Exception:  # noqa: BLE001
            raw_recs = []
        good = [r for r in raw_recs if "_raw" not in r and isinstance(r, dict) and r]
        if good and len(good) >= max(1, int(len(raw_recs) * 0.5)):
            keys = list(dict.fromkeys(k for r in good for k in r))
            return {
                "structure": "json",
                "layout": stats.get("layout"),
                "wrapper": stats.get("wrapper"),
                "header": keys,
                "records": good,
            }

    # 3. XML records (streaming entity-disabled).
    xml_res = _sniff_xml(path, head_lines, max_rows)
    if xml_res is not None:
        return xml_res

    # 4. Delimited tables (quote-respecting, preamble-skipping).
    tbl = _sniff_table(path, head_lines, max_rows)
    if tbl is not None:
        return tbl

    # 5. Space-separated key=value lines.
    kv_recs: list[dict[str, str]] = []
    for ln in head_lines[:max_rows]:
        kv = decode._parse_kv(ln)
        if len(kv) >= 4:
            kv_recs.append(kv)
    if kv_recs and len(kv_recs) >= max(1, int(min(len(head_lines), max_rows) * 0.6)):
        keys = list(dict.fromkeys(k for r in kv_recs for k in r))
        return {"structure": "kv", "header": keys, "records": kv_recs, "lines": head_lines[:max_rows]}

    # 6. Free-text / syslog lines.
    return {"structure": "text", "lines": head_lines[:max_rows]}
