"""Download public threat-intel feeds into DATA_DIR/intel/.

This is the ONLY part of the system that touches the network, and it is
deliberately a separate script: analysis itself must stay offline and
reproducible, so feeds are refreshed on purpose rather than on every case.

    docker exec forensic-analyzer-forensic-analyzer-1 python tools/refresh_intel.py

A feed that fails is skipped with a warning - several of these are rate
limited or blocked from some networks, and a stale file is far better than
no file. Customer-supplied IOC lists can simply be copied into the same
directory; anything with an IP per line, or a CSV with an IP column, is
picked up by intel.load_indicators().
"""

import io
import os
import sys
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import config  # noqa: E402
from app.services.detection import intel  # noqa: E402
from tools._runtime import drop_root_to_appuser  # noqa: E402

# Keyless public threat-intel feeds (all 4 IOC types: IP, domain, URL, hash).
FEEDS = {
    # abuse.ch Feodo Tracker - botnet C2 servers, with malware family (still public).
    "feodo_c2.csv": "https://feodotracker.abuse.ch/downloads/ipblocklist.csv",
    # blocklist.de - hosts seen attacking (SSH brute force, mail, web).
    "blocklist_de.txt": "https://lists.blocklist.de/lists/all.txt",
    # CINS Army - poor-reputation addresses.
    "cins_badguys.txt": "https://cinsscore.com/list/ci-badguys.txt",
    # Tor exit nodes - not malicious, but material context for an analyst.
    "tor_exit.txt": "https://check.torproject.org/torbulkexitlist",
    # DigitalSide Threat-Intel (GitHub mirror) - malware IPs, domains, and payload URLs.
    "digitalside_ips.txt": "https://raw.githubusercontent.com/davidonzo/Threat-Intel/master/lists/latestips.txt",
    "digitalside_domains.txt": "https://raw.githubusercontent.com/davidonzo/Threat-Intel/master/lists/latestdomains.txt",
    "digitalside_urls.txt": "https://raw.githubusercontent.com/davidonzo/Threat-Intel/master/lists/latesturls.txt",
    # Phishing Army - high-confidence phishing domains (R3007).
    "phishing_army_domains.txt": "https://phishing.army/download/phishing_army_blocklist.txt",
    # OpenPhish community feed - active phishing URLs (R3009).
    "openphish_urls.txt": "https://openphish.com/feed.txt",
    # Botvrij.eu MISP feed - malware SHA-256 hashes (R3008).
    "botvrij_sha256.txt": "https://www.botvrij.eu/data/ioclist.sha256.raw",
}

# abuse.ch shut down keyless CSV exports (HTTP 410 Gone); supply a free personal
# Auth-Key from https://auth.abuse.ch/ via ABUSECH_AUTH_KEY to enable these.
ABUSECH_FEEDS = {
    "threatfox.csv": "https://threatfox-api.abuse.ch/v2/files/exports/{key}/full.csv.zip",
    "urlhaus_recent.csv": "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv",
    "malwarebazaar_recent.csv": "https://mb-api.abuse.ch/v2/files/exports/{key}/recent.csv",
}

TIMEOUT = 45
MAX_DOWNLOAD_BYTES = 100 * 1024 * 1024  # 100 MB cap on raw HTTP download
MAX_ZIP_EXTRACT_BYTES = 200 * 1024 * 1024  # 200 MB cap against zip bombs


def _read_limited(stream, limit: int) -> bytes:
    chunks = []
    total = 0
    while True:
        piece = stream.read(65536)
        if not piece:
            break
        total += len(piece)
        if total > limit:
            raise ValueError(f"download exceeds {limit // (1024 * 1024)} MB cap")
        chunks.append(piece)
    return b"".join(chunks)


def _write_atomic(path: Path, data: bytes) -> None:
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    try:
        tmp.write_bytes(data)
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def _extract_csv_from_zip(raw: bytes) -> bytes:
    with zipfile.ZipFile(io.BytesIO(raw)) as zf:
        for info in zf.infolist():
            if info.is_dir() or not info.filename.lower().endswith(".csv"):
                continue
            chunks = []
            total = 0
            with zf.open(info) as member:
                while True:
                    piece = member.read(65536)
                    if not piece:
                        break
                    total += len(piece)
                    if total > MAX_ZIP_EXTRACT_BYTES:
                        raise ValueError(f"zip member {info.filename} exceeds 200 MB cap")
                    chunks.append(piece)
            return b"".join(chunks)
    raise ValueError("no .csv member found in zip archive")


def main() -> int:
    drop_root_to_appuser(config.DATA_DIR)
    target = intel.intel_dir()
    target.mkdir(parents=True, exist_ok=True)

    auth_key = os.environ.get("ABUSECH_AUTH_KEY", "").strip()
    active_feeds: dict[str, str] = dict(FEEDS)
    if auth_key:
        for name, tmpl in ABUSECH_FEEDS.items():
            active_feeds[name] = tmpl.format(key=auth_key)
    else:
        print("  NOTE ABUSECH_AUTH_KEY not set: skipping ThreatFox/URLhaus/MalwareBazaar "
              "(get a free key at https://auth.abuse.ch/)")

    ok = failed = 0
    for name, url in active_feeds.items():
        path = target / name
        try:
            request = urllib.request.Request(
                url, headers={"User-Agent": "forensic-analyzer/1.0"}
            )
            with urllib.request.urlopen(request, timeout=TIMEOUT) as resp:
                body = _read_limited(resp, MAX_DOWNLOAD_BYTES)
            if url.lower().endswith(".zip"):
                body = _extract_csv_from_zip(body)
        except (urllib.error.URLError, OSError, TimeoutError, zipfile.BadZipFile, ValueError) as exc:
            msg = str(exc).replace(auth_key, "***") if auth_key else str(exc)
            kept = " (keeping existing file)" if path.exists() else ""
            print(f"  SKIP {name}: {msg}{kept}")
            failed += 1
            continue
        if not body.strip():
            kept = " (keeping existing file)" if path.exists() else ""
            print(f"  SKIP {name}: empty response{kept}")
            failed += 1
            continue
        _write_atomic(path, body)
        print(f"  ok   {name}: {len(body):,} bytes")
        ok += 1

    indicators = intel.load_indicators()
    by_type: dict[str, int] = {}
    for _, itype, _, _ in indicators:
        by_type[itype] = by_type.get(itype, 0) + 1
    print(f"\n{ok} feed(s) refreshed, {failed} skipped -> "
          f"{len(indicators):,} usable indicators ({by_type})")

    by_source: dict[str, int] = {}
    for _, _, source, _ in indicators:
        by_source[source] = by_source.get(source, 0) + 1
    for source, n in sorted(by_source.items(), key=lambda kv: -kv[1]):
        print(f"  {source:<20} {n:>7,}")

    # Force the normalised staging file to be rebuilt on the next case.
    intel.staging_path().unlink(missing_ok=True)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
