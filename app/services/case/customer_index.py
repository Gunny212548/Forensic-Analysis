"""Per-customer persistent summary & entity index (`customers/<id>/index.sqlite`).

Avoids cold-opening every case DuckDB file after a container restart when the
Overview page or cross-case entity lookups run. Lives strictly inside each
customer's own store (gotcha #40), so customer isolation and atomic customer
deletion are preserved, and uses SQLite WAL mode with a 5-second busy timeout
so FastAPI threads and isolated worker subprocesses can read/write concurrently.

Every cached entry is validated against the exact `stamp` tuple (`db`, `review`,
`custody`, and `finding_ids` stamps) — any mutation to the case immediately
misses and refreshes the index.
"""

from __future__ import annotations

import json
import logging
import sqlite3
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from ..store import storage

log = logging.getLogger(__name__)

_NONE_KEY = "__none__"
_SCHEMA = """
CREATE TABLE IF NOT EXISTS case_facts (
    case_id    TEXT PRIMARY KEY,
    stamp_json TEXT NOT NULL,
    facts_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS case_entities (
    case_id TEXT NOT NULL,
    entity  TEXT NOT NULL,
    role    TEXT NOT NULL,
    score   REAL NOT NULL,
    max_lvl INTEGER NOT NULL,
    PRIMARY KEY (case_id, entity, role)
);
CREATE INDEX IF NOT EXISTS idx_case_entities_entity ON case_entities(lower(entity));
"""


def index_path(company_id: str) -> Path:
    return storage.customer_dir(company_id) / "index.sqlite"


def _connect(company_id: str, create: bool = True) -> sqlite3.Connection | None:
    if not company_id or not storage.valid_company_id(company_id):
        return None
    path = index_path(company_id)
    if not create and not path.exists():
        return None
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(str(path), timeout=5.0)
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA synchronous=NORMAL")
    con.execute("PRAGMA busy_timeout=5000")
    if create:
        con.executescript(_SCHEMA)
    return con


def _encode_stamp(stamp: tuple) -> str:
    return json.dumps(stamp, separators=(",", ":"), default=str)


def _encode_facts(facts: dict) -> str:
    areas_enc = {}
    for aid, a in (facts.get("areas") or {}).items():
        areas_enc[aid] = {
            **a,
            "days_lv": [[day, chip, cnt] for (day, chip), cnt in (a.get("days_lv") or {}).items()],
        }
    cov_enc = {
        (_NONE_KEY if k is None else str(k)): v
        for k, v in (facts.get("coverage") or {}).items()
    }
    payload = {
        **facts,
        "rules": {k: dict(v) for k, v in (facts.get("rules") or {}).items()},
        "rule_rejects": {k: dict(v) for k, v in (facts.get("rule_rejects") or {}).items()},
        "tactics": dict(facts.get("tactics") or {}),
        "areas": areas_enc,
        "coverage": cov_enc,
        "created": [list(x) for x in (facts.get("created") or [])],
    }
    return json.dumps(payload, separators=(",", ":"))


def _decode_facts(raw: str) -> dict:
    data = json.loads(raw)
    areas_dec = {}
    for aid, a in (data.get("areas") or {}).items():
        areas_dec[aid] = {
            **a,
            "days_lv": {(day, chip): cnt for day, chip, cnt in (a.get("days_lv") or [])},
        }
    cov_dec = {
        (None if k == _NONE_KEY else k): v
        for k, v in (data.get("coverage") or {}).items()
    }
    data["rules"] = {k: Counter(v) for k, v in (data.get("rules") or {}).items()}
    data["rule_rejects"] = {k: Counter(v) for k, v in (data.get("rule_rejects") or {}).items()}
    data["tactics"] = Counter(data.get("tactics") or {})
    data["areas"] = areas_dec
    data["coverage"] = cov_dec
    data["created"] = [tuple(x) for x in (data.get("created") or [])]
    return data


def get(case_id: str, stamp: tuple) -> dict | None:
    """Return persisted `_case_facts` if the stored stamp matches, else None."""
    company_id = storage.case_company(case_id)
    if not company_id:
        return None
    con = None
    try:
        con = _connect(company_id, create=False)
        if con is None:
            return None
        row = con.execute(
            "SELECT stamp_json, facts_json FROM case_facts WHERE case_id = ?",
            (case_id,),
        ).fetchone()
        if not row or row[0] != _encode_stamp(stamp):
            return None
        return _decode_facts(row[1])
    except (sqlite3.Error, ValueError, KeyError, TypeError):
        log.debug("customer_index get miss/error on %s", case_id, exc_info=True)
        return None
    finally:
        if con is not None:
            con.close()


def put(case_id: str, stamp: tuple, facts: dict) -> None:
    """Persist `_case_facts` and top entities into the customer's SQLite index."""
    company_id = storage.case_company(case_id)
    if not company_id:
        return
    con = None
    try:
        con = _connect(company_id, create=True)
        if con is None:
            return
        now = datetime.now(timezone.utc).isoformat()
        entities = [
            (case_id, str(e.get("entity") or ""), str(e.get("role") or ""),
             float(e.get("score") or 0.0), int(e.get("max_lvl") or 0))
            for e in (facts.get("entities") or [])
            if e.get("entity")
        ]
        with con:
            con.execute(
                "INSERT OR REPLACE INTO case_facts (case_id, stamp_json, facts_json, updated_at) "
                "VALUES (?, ?, ?, ?)",
                (case_id, _encode_stamp(stamp), _encode_facts(facts), now),
            )
            con.execute("DELETE FROM case_entities WHERE case_id = ?", (case_id,))
            if entities:
                con.executemany(
                    "INSERT OR REPLACE INTO case_entities (case_id, entity, role, score, max_lvl) "
                    "VALUES (?, ?, ?, ?, ?)",
                    entities,
                )
    except (sqlite3.Error, OSError, TypeError, ValueError):
        log.debug("customer_index put failed on %s", case_id, exc_info=True)
    finally:
        if con is not None:
            con.close()


def remove(company_id: str, case_id: str) -> None:
    """Remove a deleted case from its customer's index."""
    con = None
    try:
        con = _connect(company_id, create=False)
        if con is None:
            return
        with con:
            con.execute("DELETE FROM case_facts WHERE case_id = ?", (case_id,))
            con.execute("DELETE FROM case_entities WHERE case_id = ?", (case_id,))
    except sqlite3.Error:
        log.debug("customer_index remove failed on %s", case_id, exc_info=True)
    finally:
        if con is not None:
            con.close()


def search_entity(company_id: str, entity: str) -> list[dict]:
    """Fast indexed lookup of every case in a customer store referencing `entity`."""
    if not entity or not company_id:
        return []
    con = None
    try:
        con = _connect(company_id, create=False)
        if con is None:
            return []
        rows = con.execute(
            "SELECT case_id, entity, role, score, max_lvl FROM case_entities "
            "WHERE lower(entity) = lower(?) ORDER BY max_lvl DESC, score DESC, case_id",
            (entity.strip(),),
        ).fetchall()
        return [
            {"case_id": r[0], "entity": r[1], "role": r[2], "score": r[3], "max_lvl": r[4]}
            for r in rows
        ]
    except sqlite3.Error:
        log.debug("customer_index search_entity failed on %s", company_id, exc_info=True)
        return []
    finally:
        if con is not None:
            con.close()
