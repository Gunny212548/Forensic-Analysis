"""Shared SigmaHQ bundle, SQL quoting, and condition helpers for Windows (`sigma.py`)
and non-Windows (`sigma_generic.py`) rule engines.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

SUGGEST_LEVELS = ("high", "critical")
SUGGEST_FOLDERS = ("rules", "rules-emerging-threats")


def load_bundle(path: Path) -> dict:
    """Load a converted SigmaHQ JSON bundle and attach its SHA-256; empty if absent."""
    if not path.is_file():
        return {"provenance": None, "rules": [], "sha256": None}
    raw = path.read_bytes()
    body = json.loads(raw)
    body["sha256"] = hashlib.sha256(raw).hexdigest()
    return body


def lit(s: str | None) -> str:
    """SQL single-quoted string literal."""
    return "'" + (s or "").replace("'", "''") + "'"


def quoted(field: str) -> str:
    """SQL double-quoted identifier."""
    return '"' + field.replace('"', '""') + '"'


def author(r: dict) -> str:
    return r.get("author") or "unknown author"


def condition(r: dict, local_filters: dict[str, dict]) -> str:
    """The rule's OR-joined conditions, minus any local filter override (S-D14)."""
    cond = " OR ".join(f"({c})" for c in r["conditions"])
    local = local_filters.get(r["id"])
    return f"({cond}) AND NOT COALESCE({local['filter']}, FALSE)" if local else cond


def local_filter(r: dict, local_filters: dict[str, dict]) -> dict | None:
    """Card metadata for a local filter on a SigmaHQ rule, if any (S-D14)."""
    f = local_filters.get(r.get("id"))
    return {"what": f["what"], "why": f["why"]} if f else None
