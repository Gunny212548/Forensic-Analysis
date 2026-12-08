"""Build a compact offline MITRE ATT&CK Enterprise lookup table from official STIX 2.1 data.

    python tools/build_attack_kb.py [--input /path/to/enterprise-attack.json]

Produces `app/data/attack_techniques.json` (~180 KB) for deterministic O(1) technique-ID
lookup in `app/services/ai/retrieval.py` so the app runs 100% air-gapped at runtime.
Pinned to MITRE ATT&CK Enterprise STIX 2.1 release tag `v20.1` (Apache-2.0).
"""

import argparse
import hashlib
import json
import re
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
DEFAULT_OUT = REPO / "app" / "data" / "attack_techniques.json"
VERSION = "20.1"
SOURCE_URL = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/"
    f"v{VERSION}/enterprise-attack/enterprise-attack.json"
)
LICENSE = "Apache-2.0"

_CITATION = re.compile(r"\(Citation:[^)]*\)")
_MD_LINK = re.compile(r"\[([^\]]+)\]\([^)]+\)")
_CODE_TAG = re.compile(r"</?code>", re.I)
_SENT_SPLIT = re.compile(r"(?<=[.!?])\s+(?=[A-Z])")
_TID = re.compile(r"^T\d{4}(?:\.\d{3})?$")


def clean_summary(desc: str, limit: int = 260) -> str:
    """First 1-2 plain-text sentences of a MITRE ATT&CK technique description."""
    if not desc:
        return ""
    # Take the first paragraph before any blank line.
    para = desc.strip().split("\n\n", 1)[0]
    para = _CITATION.sub("", para)
    para = _MD_LINK.sub(r"\1", para)
    para = _CODE_TAG.sub("", para)
    para = re.sub(r"\s+", " ", para).strip()
    sentences = _SENT_SPLIT.split(para)
    out = sentences[0]
    if len(sentences) > 1 and len(out) + 1 + len(sentences[1]) <= limit:
        out = f"{out} {sentences[1]}"
    if len(out) > limit:
        cut = out[: limit - 3].rsplit(" ", 1)[0].rstrip(",;:")
        out = f"{cut}..."
    return out


def _extract_tid(obj: dict) -> str | None:
    for ref in obj.get("external_references") or []:
        if ref.get("source_name") == "mitre-attack" and _TID.match(ref.get("external_id") or ""):
            return ref["external_id"]
    return None


def build(raw_bytes: bytes) -> dict:
    source_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    bundle = json.loads(raw_bytes.decode("utf-8"))
    objects = bundle.get("objects") or []
    raw_techs: dict[str, dict] = {}
    stix_to_tid: dict[str, str] = {}
    for obj in objects:
        if obj.get("type") != "attack-pattern":
            continue
        tid = _extract_tid(obj)
        if not tid:
            continue
        if obj.get("id"):
            stix_to_tid[obj["id"]] = tid
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        tactics = [
            p["phase_name"]
            for p in obj.get("kill_chain_phases") or []
            if p.get("kill_chain_name") == "mitre-attack" and p.get("phase_name")
        ]
        raw_techs[tid] = {
            "name": (obj.get("name") or "").strip(),
            "tactics": tactics,
            "summary": clean_summary(obj.get("description") or ""),
        }
    # Map revoked ATT&CK IDs (e.g. T1070.001 -> T1685.005 in v20.1) via official STIX revoked-by
    # relationships so older rules and SigmaHQ tags still resolve accurately.
    revoked_edges: dict[str, str] = {}
    for obj in objects:
        if obj.get("type") == "relationship" and obj.get("relationship_type") == "revoked-by":
            src = stix_to_tid.get(obj.get("source_ref") or "")
            dst = stix_to_tid.get(obj.get("target_ref") or "")
            if src and dst and src != dst:
                revoked_edges[src] = dst
    aliases: dict[str, str] = {}
    for old_tid in sorted(revoked_edges):
        if old_tid in raw_techs:
            continue
        cur, seen = revoked_edges[old_tid], {old_tid}
        while cur in revoked_edges and cur not in raw_techs and cur not in seen:
            seen.add(cur)
            cur = revoked_edges[cur]
        if cur in raw_techs:
            aliases[old_tid] = cur
    # Prefix sub-technique names with their parent technique name for clarity.
    techniques: dict[str, dict] = {}
    for tid in sorted(raw_techs):
        entry = dict(raw_techs[tid])
        if "." in tid:
            parent = raw_techs.get(tid.split(".", 1)[0])
            if parent and parent["name"] and not entry["name"].startswith(parent["name"]):
                entry["name"] = f"{parent['name']}: {entry['name']}"
        techniques[tid] = entry
    return {
        "provenance": {
            "source": f"MITRE ATT&CK Enterprise STIX 2.1 (v{VERSION})",
            "version": VERSION,
            "url": SOURCE_URL,
            "license": LICENSE,
            "source_sha256": source_sha256,
            "count": len(techniques),
            "alias_count": len(aliases),
        },
        "aliases": aliases,
        "techniques": techniques,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--input", type=Path, help="local enterprise-attack.json (default: fetch pinned URL)")
    ap.add_argument("--output", type=Path, default=DEFAULT_OUT)
    args = ap.parse_args()
    if args.input:
        raw = args.input.read_bytes()
    else:
        req = urllib.request.Request(SOURCE_URL, headers={"User-Agent": "forensic-analyzer-kb-builder"})
        with urllib.request.urlopen(req, timeout=60) as resp:
            raw = resp.read()
    kb = build(raw)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes((json.dumps(kb, ensure_ascii=False, indent=1) + "\n").encode("utf-8"))
    prov = kb["provenance"]
    print(f"Wrote {args.output} ({args.output.stat().st_size:,} bytes): "
          f"{prov['count']} techniques, source sha256={prov['source_sha256'][:16]}...")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
