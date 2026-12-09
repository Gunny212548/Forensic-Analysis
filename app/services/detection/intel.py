"""Offline threat-intelligence indicators (IP, Domain, URL, File Hash).

Files dropped in `DATA_DIR/intel/` are parsed into one canonical indicator
table (`ioc(value, type, source, note)`) that the R30xx and product INTEL rules
join against. Analysis never touches the network: feeds are refreshed
out-of-band by `tools/refresh_intel.py`, so a case can be worked on an
air-gapped machine and two runs over the same feed files always produce the
same findings - which matters when the output is evidence.

Deliberately format-agnostic rather than one parser per feed. Public feeds
come as comment-prefixed CSV (abuse.ch Feodo, ThreatFox, URLhaus,
MalwareBazaar), bare lists (blocklist.de, CINS, Tor exit nodes, domain/hash
lists), or STIX 2.1 bundles (`.json`, OASIS - exported by TAXII, OpenCTI, or
MISP). Supported types: `ip`, `domain`, `url`, `hash` (MD5/SHA1/SHA256).
"""

import csv
import ipaddress
import logging
import os
import re
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from ... import config

log = logging.getLogger(__name__)

# Column names that hold the indicator itself, most specific first: an exact
# name must win over a looser one, the lesson of gotcha #2.
_VALUE_COLUMNS = ["ioc_value", "dst_ip", "ip_address", "indicator", "value",
                  "ip", "address", "domain", "url", "sha256_hash", "sha1_hash",
                  "md5_hash", "file_hash", "sha256", "md5", "sha1"]
_HASH_COLUMNS = ("sha256_hash", "sha1_hash", "md5_hash", "file_hash", "sha256", "sha1", "md5")
_TYPE_COLUMNS = ("ioc_type", "indicator_type", "type")
# Columns worth carrying into the finding text, so an analyst reading
# "known-bad indicator" learns *which* malware family without leaving the UI.
_NOTE_COLUMNS = ["malware_printable", "malware", "fk_malware", "threat_type",
                 "threat", "signature", "c2_status", "url_status", "description", "note", "tags"]

_IP_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
_HEX_HASH_RE = re.compile(r"^(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$")
_DOMAIN_RE = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9\-]{1,58}[a-z0-9])$"
)
_INTERNAL_TLDS = (
    ".local", ".internal", ".lan", ".corp", ".home", ".arpa",
    ".localhost", ".localdomain", ".intranet", ".test", ".example", ".invalid",
)

# Feed files read from DATA_DIR/intel. One list, used both to parse and to
# decide whether the staging file is stale - a second copy once left .json
# feeds parsed but never staged.
FEED_SUFFIXES = (".csv", ".txt", ".list", ".json")


def intel_dir() -> Path:
    return Path(config.DATA_DIR) / "intel"


def staging_path() -> Path:
    return Path(config.DATA_DIR) / "tmp" / "ioc_indicators.csv"


def _clean_ip(value: str) -> str | None:
    """Accept "1.2.3.4", "1.2.3.4:443" and "name (1.2.3.4)"; reject private/invalid."""
    if not value:
        return None
    s = value.strip()
    # Try direct IPv6/IPv4 first (handles bare IPv6), then embedded IPv4.
    host = s.split("://")[-1].split("/")[0]
    if host.count(":") == 1:
        h, _, p = host.partition(":")
        if p.isdigit():
            host = h
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        match = _IP_RE.search(s)
        if not match:
            return None
        try:
            ip = ipaddress.ip_address(match.group(0))
        except ValueError:
            return None
    # A feed listing private space would flag every internal flow in a case.
    if ip.is_private or ip.is_loopback or ip.is_multicast or ip.is_unspecified:
        return None
    return str(ip)


def _clean_domain(value: str) -> str | None:
    """Normalize a public FQDN; reject IPs, single-label names, and internal TLDs."""
    if not value:
        return None
    s = value.strip().lower().rstrip(".")
    if not s or " " in s or "://" in s or "/" in s or "@" in s:
        return None
    if ":" in s:
        host, _, port = s.rpartition(":")
        if port.isdigit():
            s = host
        else:
            return None
    if not s or len(s) > 253 or "." not in s:
        return None
    try:
        ipaddress.ip_address(s)
        return None
    except ValueError:
        pass
    if any(s.endswith(tld) for tld in _INTERNAL_TLDS):
        return None
    return s if _DOMAIN_RE.match(s) else None


def _clean_url(value: str) -> str | None:
    """Normalize a public HTTP(S) URL to scheme-less lowercase `host/path` (max 1000 chars)."""
    if not value:
        return None
    s = value.strip()
    if not s or " " in s:
        return None
    lo = s.lower()
    if lo.startswith("http://"):
        body = s[7:]
    elif lo.startswith("https://"):
        body = s[8:]
    else:
        return None
    if not body or "/" not in body:
        return None
    host_port, _, rest = body.partition("/")
    hp_lo = host_port.split("@")[-1].lower()
    port_suffix = ""
    host = hp_lo
    if ":" in host and not host.startswith("["):
        h, _, p = host.rpartition(":")
        if p.isdigit():
            host = h
            port_suffix = f":{p}"
    host_clean = host.rstrip(".")
    # Reject private/loopback IPs or internal TLDs as URL hosts.
    try:
        ip = ipaddress.ip_address(host_clean.strip("[]"))
        if ip.is_private or ip.is_loopback or ip.is_multicast or ip.is_unspecified:
            return None
    except ValueError:
        if _clean_domain(host_clean) is None:
            return None
    norm = f"{host_clean}{port_suffix}/{rest}".lower().rstrip("/")
    return norm[:1000] if norm else None


def _clean_hash(value: str) -> str | None:
    """Normalize MD5 (32), SHA1 (40), or SHA256 (64) hex digests; reject pure decimal."""
    if not value:
        return None
    s = value.strip()
    for pfx in ("sha256:", "sha-256:", "sha1:", "sha-1:", "md5:"):
        if s.lower().startswith(pfx):
            s = s[len(pfx):].strip()
            break
    if not _HEX_HASH_RE.match(s) or s.isdigit():
        return None
    return s.lower()


def _classify_csv_value(raw_val: str, col_name: str, type_hint: str) -> tuple[str, str] | None:
    """Return `(normalized_value, ioc_type)` or None."""
    hint = (type_hint or "").strip().lower()
    col = (col_name or "").strip().lower()
    if "hash" in hint or "md5" in hint or "sha" in hint or col in _HASH_COLUMNS:
        h = _clean_hash(raw_val)
        return (h, "hash") if h else None
    if "url" in hint or col == "url":
        u = _clean_url(raw_val)
        return (u, "url") if u else None
    if "domain" in hint or col == "domain":
        d = _clean_domain(raw_val)
        return (d, "domain") if d else None
    if "ip" in hint or col in ("dst_ip", "ip_address", "ip", "address"):
        ip = _clean_ip(raw_val)
        return (ip, "ip") if ip else None
    # Auto-detect for generic columns (`ioc_value`, `indicator`, `value`)
    if raw_val.strip().lower().startswith(("http://", "https://")):
        u = _clean_url(raw_val)
        if u:
            return (u, "url")
    h = _clean_hash(raw_val)
    if h:
        return (h, "hash")
    ip = _clean_ip(raw_val)
    if ip:
        return (ip, "ip")
    d = _clean_domain(raw_val)
    if d:
        return (d, "domain")
    return None


def _parse_csv(path: Path, source: str) -> list[tuple[str, str, str, str]]:
    """abuse.ch style: '#' banner lines, the header repeated as a comment,
    then quoted rows. Supports IP, domain, URL, and hash CSV feeds."""
    header: list[str] | None = None
    data_lines: list[str] = []
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            stripped = line.strip()
            if not stripped:
                continue
            if stripped.startswith("#"):
                candidate = stripped.lstrip("#").strip()
                cols = [h.strip().strip('"').lower() for h in next(csv.reader([candidate]), [])]
                if any(c in cols for c in _VALUE_COLUMNS):
                    header = cols
                continue
            data_lines.append(line)

    if not data_lines:
        return []
    if header is None:
        header = [h.strip() for h in next(csv.reader([data_lines.pop(0)]))]

    header = [h.strip().strip('"').lower() for h in header]
    hash_cols = [c for c in _HASH_COLUMNS if c in header]
    value_col = next((c for c in _VALUE_COLUMNS if c in header), None)
    if value_col is None and not hash_cols:
        return []
    type_col = next((c for c in _TYPE_COLUMNS if c in header), None)
    note_cols = [c for c in _NOTE_COLUMNS if c in header]

    out = []
    for row in csv.reader(data_lines):
        if not row:
            continue
        record = {h: (v.strip().strip('"') if isinstance(v, str) else v)
                  for h, v in zip(header, row)}
        notes = [record[c] for c in note_cols
                 if record.get(c) and record[c].lower() not in ("none", "null", "", "n/a")]
        note_str = ", ".join(dict.fromkeys(notes))[:120]
        # MalwareBazaar-style multi-hash rows emit every valid hash column present.
        if len(hash_cols) > 1 and value_col in hash_cols:
            for hc in hash_cols:
                hv = _clean_hash(record.get(hc, ""))
                if hv:
                    out.append((hv, "hash", source, note_str))
            continue
        if value_col is not None:
            thint = record.get(type_col, "") if type_col else ""
            res = _classify_csv_value(record.get(value_col, ""), value_col, thint)
            if res:
                out.append((res[0], res[1], source, note_str))
    return out


def _parse_list(path: Path, source: str) -> list[tuple[str, str, str, str]]:
    """One indicator per line, '#' comments - IPs, hashes, URLs, or domains."""
    out = []
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            tok = line.split()[0]
            if tok.lower().startswith(("http://", "https://")):
                u = _clean_url(tok)
                if u:
                    out.append((u, "url", source, ""))
                continue
            h = _clean_hash(tok)
            if h:
                out.append((h, "hash", source, ""))
                continue
            ip = _clean_ip(tok)
            if ip:
                out.append((ip, "ip", source, ""))
                continue
            d = _clean_domain(tok)
            if d:
                out.append((d, "domain", source, ""))
    return out


# Plain equality comparisons inside a STIX 2.1 indicator pattern.
_STIX_CMP = re.compile(
    r"(?:(ipv4-addr|ipv6-addr):value"
    r"|(domain-name):value"
    r"|(url):value"
    r"|file:hashes\.(?:'?(SHA-256|SHA-1|MD5)'?))\s*=\s*'([^']+)'"
)
# Anything that makes a pattern mean more than plain OR equality: AND / FOLLOWEDBY,
# inequality and set operators, qualifiers.
_STIX_OTHER = re.compile(
    r"\bAND\b|\bFOLLOWEDBY\b|\bWITHIN\b|\bREPEATS\b|\bSTART\b|\bSTOP\b|"
    r"!=|<|>|\bLIKE\b|\bMATCHES\b|\bISSUBSET\b|\bISSUPERSET\b|\bIN\b|\bNOT\b"
)


def _stix_ip(value: str) -> str | None:
    """A STIX ipv4/ipv6 value - possibly with a /32 or /128 - as a public
    host address; a wider CIDR has no single row to match and is skipped."""
    host, _, prefix = value.strip().partition("/")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return None
    if prefix and (not prefix.isdigit() or int(prefix) != ip.max_prefixlen):
        return None
    if ip.is_private or ip.is_loopback or ip.is_multicast or ip.is_unspecified:
        return None
    return str(ip)


def _parse_stix(path: Path, source: str) -> list[tuple[str, str, str, str]]:
    """A STIX 2.1 (or 2.0) bundle - what a TAXII client, OpenCTI or MISP
    exports. Supports plain OR-joined equality comparisons over ipv4-addr,
    ipv6-addr, domain-name, url, and file:hashes (MD5/SHA-1/SHA-256). Complex
    compound patterns (AND/FOLLOWEDBY/ports/windows) are skipped instead of
    widened. Revoked indicators are skipped."""
    import json

    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    objects = data.get("objects", []) if isinstance(data, dict) and data.get("type") == "bundle" \
        else data if isinstance(data, list) else [data]
    names = {o.get("id"): o.get("name") for o in objects
             if isinstance(o, dict) and o.get("type") == "identity"}
    out, skipped = [], 0
    for o in objects:
        if not isinstance(o, dict) or o.get("type") != "indicator" or o.get("revoked"):
            continue
        pattern = o.get("pattern") or ""
        if o.get("pattern_type", "stix") != "stix":
            skipped += 1
            continue
        hits = _STIX_CMP.findall(pattern)
        rest = _STIX_CMP.sub("", pattern)
        if not hits or _STIX_OTHER.search(rest) or re.search(r"[a-z0-9-]+:[a-z_.]+", rest):
            skipped += 1
            continue
        note = ", ".join(p for p in [
            o.get("name"),
            "/".join(o.get("indicator_types") or o.get("labels") or []),
            f"confidence {o['confidence']}" if "confidence" in o else None,
            f"valid until {o['valid_until'][:10]}" if o.get("valid_until") else None,
        ] if p)[:120]
        src = names.get(o.get("created_by_ref")) or source
        for ip_t, dom_t, url_t, hash_t, value in hits:
            if ip_t:
                ip = _stix_ip(value)
                if ip:
                    out.append((ip, "ip", src, note))
            elif dom_t:
                d = _clean_domain(value)
                if d:
                    out.append((d, "domain", src, note))
            elif url_t:
                u = _clean_url(value)
                if u:
                    out.append((u, "url", src, note))
            elif hash_t:
                h = _clean_hash(value)
                if h:
                    out.append((h, "hash", src, note))
    if skipped:
        log.info("intel: %s - %s STIX indicator(s) skipped: unsupported or compound pattern", path.name, skipped)
    return out


def load_indicators() -> list[tuple[str, str, str, str]]:
    """Every indicator across every feed file, de-duplicated by (type, value).

    The first feed to mention an indicator wins its note, so a specific
    attribution ("QakBot") is not overwritten by a bare blocklist entry;
    feeds are read in filename order to keep that deterministic.
    """
    directory = intel_dir()
    if not directory.is_dir():
        return []

    seen: dict[tuple[str, str], tuple[str, str, str, str]] = {}
    for path in sorted(directory.iterdir()):
        suffix = path.suffix.lower()
        if not path.is_file() or suffix not in FEED_SUFFIXES:
            continue
        source = path.stem
        try:
            rows = (_parse_csv(path, source) if suffix == ".csv"
                    else _parse_stix(path, source) if suffix == ".json"
                    else _parse_list(path, source))
        except (OSError, csv.Error, ValueError):
            log.warning("intel: could not parse %s", path, exc_info=True)
            continue
        for row in rows:
            seen.setdefault((row[1], row[0]), row)
        log.info("intel: %s -> %s indicators", path.name, len(rows))
    return list(seen.values())


def build_staging() -> tuple[Path | None, int]:
    """Normalise every feed into one CSV that DuckDB can bulk-load.

    Rebuilt only when a feed file is newer than the staging file: parsing
    25k+ lines per case would be pure waste, and DuckDB's executemany is far
    too slow to insert them row by row (CLAUDE.md gotcha #1).
    """
    directory = intel_dir()
    staging = staging_path()
    if not directory.is_dir():
        return None, 0

    feeds = [p for p in directory.iterdir()
             if p.is_file() and p.suffix.lower() in FEED_SUFFIXES]
    if not feeds:
        return None, 0

    newest = max(p.stat().st_mtime for p in feeds)
    if staging.exists() and staging.stat().st_mtime >= newest:
        with open(staging, encoding="utf-8") as fh:
            return staging, sum(1 for _ in fh)

    indicators = load_indicators()
    if not indicators:
        return None, 0

    staging.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".ioc_", suffix=".tmp", dir=str(staging.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
            csv.writer(fh).writerows(indicators)
        os.replace(tmp_path, staging)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise
    log.info("intel: staged %s indicators", len(indicators))
    return staging, len(indicators)


def create_table(con) -> None:
    """Always create `ioc`, even with no feeds present, so the rules that
    join it are valid SQL on every case."""
    con.execute("""
        CREATE TABLE IF NOT EXISTS ioc (
          value  VARCHAR,
          type   VARCHAR,
          source VARCHAR,
          note   VARCHAR
        )
    """)


def fill(con) -> int:
    """Load the indicators this case can actually match, after ingest.

    Only indicators whose address appears in the case's own traffic are
    inserted. Storing all ~43k in all 93 case files took ingest from 18s to
    52s and inflated every DuckDB file for nothing; the semi-join costs one
    scan and leaves a handful of rows behind. The rules are unchanged either
    way - an indicator nobody talked to cannot produce a finding.
    """
    create_table(con)
    staging, count = build_staging()
    if staging is None or not count:
        return 0

    # The dialect is stated, not sniffed: build_staging() wrote this file with
    # csv.writer, so it is known. Sniffing guessed it right on DuckDB 1.1.3 and
    # wrong on 1.5.x - the first quoted field (a ThreatFox note with commas)
    # sits past the sniffer's sample, so it chose no quote character and every
    # case failed on that row (CLAUDE.md gotcha #39).
    # Measured on the largest case (65,534 rows): 13ms to read the CSV and
    # semi-join it. A Parquet copy was tried and dropped - it saved 5ms per
    # case, which is noise next to the upload itself, and cost a second
    # generated file to keep in sync.
    cols = {r[0] for r in con.execute("DESCRIBE raw_events").fetchall()}
    clauses = [
        "(s.type = 'ip' AND s.value IN ("
        "SELECT srcip FROM raw_events WHERE srcip IS NOT NULL "
        "UNION SELECT dstip FROM raw_events WHERE dstip IS NOT NULL))"
    ]
    if "domain" in cols and con.execute(
        "SELECT EXISTS (SELECT 1 FROM raw_events WHERE domain IS NOT NULL)"
    ).fetchone()[0]:
        # Expand each distinct domain into its parent suffixes (>= 2 labels) for O(D + M) hash semi-join.
        clauses.append(
            "(s.type = 'domain' AND s.value IN ("
            "SELECT DISTINCT array_to_string(parts[i:], '.') "
            "FROM (SELECT parts, unnest(range(greatest(1, len(parts) - 15), len(parts))) AS i "
            "      FROM (SELECT string_split(rtrim(lower(domain), '.'), '.') AS parts "
            "            FROM (SELECT DISTINCT domain FROM raw_events WHERE domain IS NOT NULL)) "
            "      WHERE len(parts) >= 2)))"
        )
    if "file_hash" in cols and con.execute(
        "SELECT EXISTS (SELECT 1 FROM raw_events WHERE file_hash IS NOT NULL)"
    ).fetchone()[0]:
        clauses.append(
            "(s.type = 'hash' AND s.value IN ("
            "SELECT lower(file_hash) FROM raw_events WHERE file_hash IS NOT NULL))"
        )
    if "url" in cols and con.execute(
        "SELECT EXISTS (SELECT 1 FROM raw_events WHERE url IS NOT NULL)"
    ).fetchone()[0]:
        dom_expr = (
            "UNION SELECT rtrim(lower(rtrim(domain, '.') || url), '/') FROM raw_events "
            "WHERE domain IS NOT NULL AND url IS NOT NULL AND starts_with(url, '/')"
            if "domain" in cols else ""
        )
        clauses.append(
            "(s.type = 'url' AND s.value IN ("
            "SELECT rtrim(regexp_replace(lower(url), '^https?://', ''), '/') "
            "FROM raw_events WHERE url IS NOT NULL "
            f"{dom_expr}))"
        )

    con.execute(
        f"""
        INSERT INTO ioc
        SELECT s.* FROM read_csv(?, header=false, nullstr='',
                                 columns={{'value': 'VARCHAR', 'type': 'VARCHAR',
                                          'source': 'VARCHAR', 'note': 'VARCHAR'}},
                                 auto_detect=false, delim=',', quote='"', escape='"') s
        WHERE {" OR ".join(clauses)}
        """,
        [str(staging)],
    )
    return con.execute("SELECT count(*) FROM ioc").fetchone()[0]


_status_lock = threading.Lock()
_status_cache: tuple[tuple, dict] | None = None


def status(*, rebuild: bool = True) -> dict:
    """Offline threat-intelligence feed freshness and indicator counts by type.

    Purely local (no network calls): inspects `DATA_DIR/intel/` file mtimes and
    the normalized staging CSV so the UI and operators can spot missing or stale
    feeds (`config.INTEL_STALE_DAYS`). Pass `rebuild=False` for fast metrics scrapes
    so scrapes never trigger synchronous staging rebuilds.
    """
    global _status_cache
    directory = intel_dir()
    stale_days = config.INTEL_STALE_DAYS
    feeds = (
        sorted(p for p in directory.iterdir()
               if p.is_file() and p.suffix.lower() in FEED_SUFFIXES)
        if directory.is_dir() else []
    )
    now = time.time()
    files = []
    sig = []
    for p in feeds:
        st = p.stat()
        age = max(0.0, (now - st.st_mtime) / 86400.0)
        files.append({
            "name": p.name,
            "bytes": st.st_size,
            "mtime": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat(),
            "age_days": round(age, 1),
        })
        sig.append((p.name, st.st_size, int(st.st_mtime)))

    counts = {"ip": 0, "domain": 0, "url": 0, "hash": 0, "total": 0}
    sig_key = (str(directory), tuple(sig))
    with _status_lock:
        if _status_cache and _status_cache[0] == sig_key:
            counts = dict(_status_cache[1])
        elif feeds and rebuild:
            staging, _ = build_staging()
            if staging and staging.exists():
                with open(staging, encoding="utf-8", newline="") as fh:
                    for row in csv.reader(fh):
                        if len(row) >= 2:
                            t = row[1]
                            if t in counts:
                                counts[t] += 1
                            counts["total"] += 1
            _status_cache = (sig_key, dict(counts))
        elif feeds and not rebuild:
            # Fast path for /api/metrics: read cached or already-built staging CSV without rebuilding.
            if _status_cache and _status_cache[0][0] == str(directory):
                counts = dict(_status_cache[1])
            else:
                staging = Path(config.DATA_DIR) / "tmp" / "ioc_indicators.csv"
                if staging.is_file():
                    try:
                        with open(staging, encoding="utf-8", newline="") as fh:
                            for row in csv.reader(fh):
                                if len(row) >= 2:
                                    t = row[1]
                                    if t in counts:
                                        counts[t] += 1
                                    counts["total"] += 1
                    except OSError:
                        pass

    ages = [f["age_days"] for f in files]
    oldest = max(ages) if ages else None
    newest = min(ages) if ages else None
    return {
        "dir": str(directory),
        "files": files,
        "file_count": len(files),
        "counts": counts,
        "oldest_age_days": oldest,
        "newest_age_days": newest,
        "stale_days": stale_days,
        "stale": (not files) or (oldest is not None and oldest > stale_days),
    }
