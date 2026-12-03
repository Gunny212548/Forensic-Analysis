"""Finding ids: FD-YYYY-nnnn (FR-4.4).

A finding is a collapsed (rule, source, account) of one case, and only the
ones that enter the workflow (lifecycle.tracked) get an id. The id is handed
out once, when the case finishes processing, and never changes: re-processing
the case reuses it because the finding key is the same.

The numbering is **per customer and per year**, because each customer's
evidence lives in its own store and nothing of it is shared with another
(gotcha #40). Two customers can therefore both have an FD-2026-0001; the
Findings page always shows the customer beside the id.

The registry is an append-only, hash-chained log in the customer's store
(`customers/<id>/findings/ids.jsonl`, hashchain.py) - an id, once printed in a
report, must not be reassigned or quietly rewritten.
"""

import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

from ... import config
from . import lifecycle
from . import finding_queries
from ..store import custody, filelock, filestamp, hashchain, storage

_lock = threading.Lock()


def _path(company_id: str) -> Path:
    d = storage.customer_dir(company_id) / "findings"
    d.mkdir(parents=True, exist_ok=True)
    return d / "ids.jsonl"


def registry_path(company_id: str) -> Path:
    """Where the registry is, without creating it - for readers and cache stamps."""
    return storage.customer_dir(company_id) / "findings" / "ids.jsonl"


# The registry's "assigned" lines, by case, parsed once per change of the file: the Dashboard
# asks it for every case, and reading the whole customer registry per case was O(cases x lines).
_index: dict[str, tuple[tuple, dict[str, list[dict]]]] = {}
_index_lock = threading.Lock()


def _assigned(case_id: str) -> list[dict]:
    """The registry's `assigned` entries of one case, oldest first."""
    company_id = storage.case_company(case_id)
    if not company_id:
        return []
    path = registry_path(company_id)
    stamp = filestamp.of(path)
    with _index_lock:
        hit = _index.get(company_id)
    if not hit or hit[0] != stamp:
        by_case: dict[str, list[dict]] = {}
        for e in hashchain.entries(path):
            if e.get("action") == "assigned":
                by_case.setdefault(e.get("case_id"), []).append(e)
        hit = (stamp, by_case)
        with _index_lock:
            _index[company_id] = hit
    return hit[1].get(case_id, [])


def stamp(case_id: str) -> tuple:
    """A fingerprint of this case's ids for a cache: changes only when the case's own ids
    do. The customer's registry file grows with every upload of the customer, so stamping a
    per-case cache on the file made every case of the customer cold again (2026-11-30)."""
    return tuple((e.get("finding_key"), e.get("fd"), e.get("ts")) for e in _assigned(case_id))


def lookup(case_id: str) -> dict[str, str]:
    """{finding_key: id} for the case; reads only, assigns nothing."""
    return {e["finding_key"]: e["fd"] for e in _assigned(case_id)}


def created(case_id: str) -> dict[str, str]:
    """{finding_key: when the finding was given its id (UTC ISO)} - the moment it
    entered the workflow, as recorded in the hash-chained registry."""
    return {e["finding_key"]: e["ts"] for e in _assigned(case_id) if e.get("ts")}


def ensure(case_id: str, manifest: dict | None = None, findings: list[dict] | None = None) -> dict[str, str]:
    """Give every tracked finding of the case an id (those that have one keep
    it) and return {finding_key: id}. Idempotent; new ids are numbered in the
    order the findings were first seen in the data, then by key, so a re-run
    on the same data allocates the same numbers."""
    company_id = storage.case_company(case_id)
    if not company_id:
        return {}
    manifest = manifest or storage.load_manifest(case_id) or {}
    if findings is None:
        findings = finding_queries.collapsed_findings(case_id)
    wanted = sorted((f for f in findings if lifecycle.tracked(f)),
                    key=lambda f: (f.get("ts_min") is None, str(f.get("ts_min") or ""), f["key"]))
    if not wanted:
        return {}
    path = _path(company_id)
    with _lock, filelock.lock(path):
        existing = hashchain.entries(path)
        have = {e["finding_key"]: e["fd"] for e in existing
                if e.get("case_id") == case_id and e.get("action") == "assigned"}
        missing = [f for f in wanted if f["key"] not in have]
        if missing:
            year = _year(case_id, manifest)
            used = [int(e["fd"].rsplit("-", 1)[1]) for e in existing
                    if e.get("action") == "assigned" and e["fd"].startswith(f"FD-{year}-")]
            n = max(used, default=0)
            to_add = []
            for f in missing:
                n += 1
                fd = f"FD-{year}-{n:04d}"
                to_add.append({"action": "assigned", "fd": fd, "case_id": case_id,
                               "finding_key": f["key"]})
                have[f["key"]] = fd
            hashchain.append_many(path, to_add)
        return {f["key"]: have[f["key"]] for f in wanted}


def _year(case_id: str, manifest: dict) -> str:
    """The year the case's findings were created, in the GMT+7 the UI shows
    (config.EVENT_TZ_*): the same moment MTTC counts from (custody.created_at).
    An upload a minute after midnight in Bangkok is the new year there, whatever
    UTC says."""
    ts = custody.created_at(case_id, manifest)
    try:
        when = datetime.fromisoformat(ts)
    except (TypeError, ValueError):
        return "0000"
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    return str(when.astimezone(timezone(timedelta(hours=config.EVENT_TZ_OFFSET_HOURS))).year)
