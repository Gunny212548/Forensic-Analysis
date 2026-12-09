"""Hash-chained operational activity audit log (`DATA_DIR/audit/activity.jsonl`).

Records administrative/data lifecycle and export events that sit outside a
single case's chain of custody (company/project creation, evidence exports,
report downloads). Stored in `DATA_DIR/audit/` (apart from `AUTH_DIR`, keeping
customer identifiers out of the auth volume).
"""
from __future__ import annotations

import logging
from pathlib import Path

from ... import config
from . import hashchain

log = logging.getLogger("forensic.audit")


def log_path() -> Path:
    return Path(config.DATA_DIR) / "audit" / "activity.jsonl"


def record(action: str, actor: str, **details) -> dict | None:
    """Append one hash-chained activity record. Logs and swallows I/O errors so an
    audit-file failure does not break read/download availability."""
    entry = {"action": action, "actor": actor or "unknown", **details}
    try:
        return hashchain.append(log_path(), entry)
    except Exception:  # noqa: BLE001
        log.exception("could not write activity audit log (%s)", action)
        return None


def entries() -> list[dict]:
    p = log_path()
    return hashchain.entries(p) if p.exists() else []


def verify() -> dict:
    return hashchain.verify(log_path())
