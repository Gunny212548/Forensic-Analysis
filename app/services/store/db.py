"""Per-case DuckDB storage.

One embedded DuckDB file per case holds everything about that case:
  raw_events  - every row/line from the source file, in a canonical schema
  findings    - what the rule engine flagged (join back via row_id)

Why DuckDB rather than flat JSON (what this replaced) or Elasticsearch:
- columnar + compressed, so a 65k-row Palo Alto CSV costs ~MBs instead of
  the ~217MB the old "one JSON blob with every raw column" approach did
- aggregations (GROUP BY srcip HAVING count(*) >= n) run in milliseconds
  over millions of rows, which is exactly what the correlation rules need
- embedded single file: no server to run, unlike an ES cluster, which would
  be heavy operational baggage for a single-analyst forensic tool

Since 2026-11-30 this module only opens a case and states its schema, sizes and spans
(docs/specs/store_split.md). Reading it for a screen is case/'s: the events in
case/event_queries.py, the suggestions in case/finding_queries.py, the attack graph and
risk in case/graph_queries.py. The one import from above the store is the intel table's
schema (`init`).
"""

import re
from pathlib import Path

import duckdb

from ... import config
from ..detection import intel
from . import storage

_MEM_LIMIT_RE = re.compile(r"^\d+(?:\.\d+)?\s*(?:B|KB|MB|GB|TB|KiB|MiB|GiB|TiB)$", re.IGNORECASE)

LEGACY_RAW_COLUMNS = [
    "row_id", "ts", "ts_raw", "srcip", "dstip", "dstport", "username",
    "program", "hostname", "action", "verdict", "app", "risk",
    "bytes_sent", "category", "raw",
]

EXTENDED_RAW_COLUMNS = [
    "bytes_recv", "domain", "url", "http_method", "http_status",
    "user_agent", "file_hash", "extras",
]

RAW_COLUMNS = LEGACY_RAW_COLUMNS + EXTENDED_RAW_COLUMNS

SCHEMA = """
CREATE TABLE IF NOT EXISTS raw_events (
  row_id      BIGINT,
  ts          TIMESTAMP,   -- parsed real event time (NULL if unparseable)
  ts_raw      VARCHAR,     -- original timestamp text, always kept
  srcip       VARCHAR,
  dstip       VARCHAR,
  dstport     VARCHAR,
  username    VARCHAR,
  program     VARCHAR,     -- sshd, passwd... (line logs)
  hostname    VARCHAR,
  action      VARCHAR,     -- semantic: auth_failed, auth_success, ...
  verdict     VARCHAR,     -- firewall: allow, deny, drop, ...
  app         VARCHAR,
  risk        INTEGER,
  bytes_sent  BIGINT,
  category    VARCHAR,
  raw         VARCHAR,     -- original line / compact row text
  -- OCSF/ECS-aligned extended canonical fields (universal_detection_v2 Wave 1)
  bytes_recv  BIGINT,
  domain      VARCHAR,     -- DNS query domain, HTTP Host, TLS SNI
  url         VARCHAR,     -- HTTP URI path + query
  http_method VARCHAR,     -- uppercase HTTP verb (GET, POST, ...)
  http_status INTEGER,     -- HTTP status code (100-599)
  user_agent  VARCHAR,     -- HTTP User-Agent
  file_hash   VARCHAR,     -- lowercase hex MD5 / SHA1 / SHA256
  extras      VARCHAR      -- compact JSON of unmapped structured fields (<=4KB)
);

CREATE TABLE IF NOT EXISTS findings (
  row_id BIGINT,
  rid    VARCHAR,
  lvl    INTEGER,
  descr  VARCHAR,
  mitre  VARCHAR[],
  -- Who the finding is about, when its rule names it (docs/specs/finding_entities.md E-D1):
  -- '' = none on that side; both NULL = the rule names none and the row's own
  -- srcip / username key it, as before. Read through entity_sql().
  entity_src  VARCHAR,
  entity_user VARCHAR
);

-- Findings raised by an attack-path pattern (severity.py). One
-- row per (finding, pattern); the base level is still rules.RULE_LEVEL[rid].
CREATE TABLE IF NOT EXISTS escalations (
  row_id  BIGINT,
  rid     VARCHAR,
  pattern VARCHAR
);

-- A Windows event as Windows wrote it (winevent.py): its System values and
-- every EventData / UserData item under its own name - the names SigmaHQ
-- rules match on (ADR-006 decision 2). Joined to raw_events by row_id.
CREATE TABLE IF NOT EXISTS win_events (
  row_id       BIGINT,
  channel      VARCHAR,
  provider     VARCHAR,
  event_id     INTEGER,
  record_id    VARCHAR,
  computer     VARCHAR,
  user_sid     VARCHAR,
  time_created VARCHAR,
  data         MAP(VARCHAR, VARCHAR)
);
"""


def db_path(case_id: str) -> Path:
    # In the case's customer store (storage.case_dir), never a shared folder.
    return storage.case_dir(case_id, "db") / f"{case_id}.duckdb"


# Case files stay in the storage format DuckDB 1.5 reads: 2.0 writes version 69 by
# default, which no 1.x opens, so a step back to 1.5.6 would strand every case 2.0
# created or re-processed. Passed on every connection - DuckDB refuses a second one
# to the same file with a different configuration.
DB_CONFIG = {"storage_compatibility_version": "v1.5.0"}


def _apply_limits(con: duckdb.DuckDBPyConnection, read_only: bool) -> None:
    """Apply per-connection memory & temp-spill guards so large ingests spill to disk
    rather than exhausting container RAM (config.DUCKDB_MEMORY_LIMIT / DUCKDB_THREADS)."""
    mem = (config.DUCKDB_MEMORY_LIMIT or "").strip()
    if mem and _MEM_LIMIT_RE.match(mem):
        con.execute(f"SET memory_limit = '{mem}'")
    spill = Path(config.DATA_DIR) / "tmp" / "duckdb_spill"
    try:
        if not read_only or spill.parent.exists():
            spill.mkdir(parents=True, exist_ok=True)
        if spill.is_dir():
            escaped = spill.as_posix().replace("'", "''")
            con.execute(f"SET temp_directory = '{escaped}'")
    except OSError:
        pass
    if config.DUCKDB_THREADS > 0:
        con.execute(f"SET threads = {int(config.DUCKDB_THREADS)}")


def connect(case_id: str, read_only: bool = False) -> duckdb.DuckDBPyConnection:
    if not read_only:
        # A writable connection creates the file - only ever in an owner's store.
        storage.require_owner(case_id)
        db_path(case_id).parent.mkdir(parents=True, exist_ok=True)
    con = duckdb.connect(str(db_path(case_id)), read_only=read_only, config=DB_CONFIG)
    # Set on every connection, not just the ingest one, so a zone-less
    # timestamp means the same thing wherever it is cast (config.EVENT_TZ_*).
    con.execute(f"SET TimeZone = '{config.EVENT_TZ_NAME}'")
    _apply_limits(con, read_only=read_only)
    return con


def raw_columns(con: duckdb.DuckDBPyConnection) -> set[str]:
    """Column names present on the active `raw_events` table (supports legacy 16-col DBs and temp shadowing)."""
    return {r[0] for r in con.execute("DESCRIBE raw_events").fetchall()}


def entity_sql(con, f: str = "f", r: str = "r") -> tuple[str, str]:
    """The source and account a finding row is keyed on (finding_key): the entity its rule
    named, else the row's own srcip / username. A case processed before the entity columns
    existed has only the row's."""
    has = con.execute("SELECT count(*) FROM duckdb_columns() WHERE table_name = 'findings' "
                      "AND column_name = 'entity_src'").fetchone()[0]
    if not has:
        return f"{r}.srcip", f"{r}.username"
    named = f"({f}.entity_src IS NOT NULL OR {f}.entity_user IS NOT NULL)"
    return (f"CASE WHEN {named} THEN nullif({f}.entity_src, '') ELSE {r}.srcip END",
            f"CASE WHEN {named} THEN nullif({f}.entity_user, '') ELSE {r}.username END")


def init(case_id: str) -> duckdb.DuckDBPyConnection:
    con = connect(case_id)
    con.execute(SCHEMA)
    # The indicator table exists from the start so the rules that join it are
    # always valid; it is filled after ingest (intel.fill) with only the
    # indicators this case's traffic can actually match.
    intel.create_table(con)
    return con


# NOTE: there is deliberately no insert_raw()/insert_findings() helper here.
# Both existed, both used con.executemany(), and nothing had called either
# since the staging-CSV rewrite - so all they did was sit in the module
# offering the one bulk-insert method this codebase benchmarked at ~300
# rows/sec (gotcha #1). Rows enter raw_events through read_csv, findings
# through INSERT ... SELECT. Keep it that way.


def counts(case_id: str) -> tuple[int, int]:
    """(total rows, distinct flagged rows)"""
    if not db_path(case_id).exists():
        return 0, 0
    con = connect(case_id, read_only=True)
    try:
        total = con.execute("SELECT count(*) FROM raw_events").fetchone()[0]
        flagged = con.execute("SELECT count(DISTINCT row_id) FROM findings").fetchone()[0]
        return total, flagged
    finally:
        con.close()


def time_window(since=None, until=None, col: str = "ts") -> tuple[str, list]:
    """(SQL condition, params) for an event-time window: `since` inclusive, `until`
    exclusive - routers/cases.py has already turned the analyst's inclusive "To"
    into the next second or minute. Both are naive GMT+7 datetimes, the zone every
    event was stored in (gotcha #21). An event with no readable time is in no window.
    `col` is a fixed column name from the callers here, never input."""
    where, params = [], []
    if since is not None:
        where.append(f"{col} >= ?")
        params.append(since)
    if until is not None:
        where.append(f"{col} < ?")
        params.append(until)
    return (" AND ".join(where) or "TRUE"), params


def event_filter(since=None, until=None, q: str | None = None, *,
                 alias: str = "", include_finding: bool = False) -> tuple[str, list]:
    """(SQL condition, params) combining time_window with an optional case-insensitive
    substring filter `q` across core event columns (and rule id/description when
    `include_finding` is True). Every user value is bound as a parameter."""
    p = f"{alias}." if alias else ""
    cond, params = time_window(since, until, f"{p}ts")
    where = [] if cond == "TRUE" else [cond]
    needle = (q or "").strip().lower()
    if needle:
        cols = [f"{p}srcip", f"{p}dstip", f"{p}username", f"{p}hostname",
                f"{p}action", f"{p}app", f"{p}raw"]
        if include_finding:
            cols += ["f.rid", "f.descr"]
        where.append("(" + " OR ".join(f"contains(lower(coalesce({c}, '')), ?)" for c in cols) + ")")
        params.extend([needle] * len(cols))
    return (" AND ".join(where) or "TRUE"), params


def window_counts(case_id: str, since=None, until=None, q: str | None = None) -> tuple[int, int]:
    """(events, distinct flagged events) inside a time window and/or search filter."""
    if not db_path(case_id).exists():
        return 0, 0
    raw_cond, raw_params = event_filter(since, until, q, alias="r", include_finding=False)
    flg_cond, flg_params = event_filter(since, until, q, alias="r", include_finding=True)
    con = connect(case_id, read_only=True)
    try:
        total = con.execute(f"SELECT count(*) FROM raw_events r WHERE {raw_cond}", raw_params).fetchone()[0]
        flagged = con.execute(f"SELECT count(DISTINCT f.row_id) FROM findings f JOIN raw_events r "
                              f"USING (row_id) WHERE {flg_cond}", flg_params).fetchone()[0]
        return total, flagged
    finally:
        con.close()


def ts_range(case_id: str) -> tuple[str, str]:
    """(earliest, latest) event time of a processed case, rendered GMT+7.

    min(ts)/max(ts), never min/max of `ts_raw`: comparing the source text as
    strings only happens to order correctly for ISO input (gotcha #21).
    Returns ("", "") when the case has no DuckDB yet or parsed no timestamp.
    """
    if not db_path(case_id).exists():
        return "", ""
    con = connect(case_id, read_only=True)
    try:
        lo, hi = con.execute("SELECT min(ts), max(ts) FROM raw_events").fetchone()
        return _fmt_ts(lo), _fmt_ts(hi)
    finally:
        con.close()


# A timestamp is only trustworthy if the source said what zone it was in.
# "2026-06-04T10:21:33+07:00" and "2026-06-04 10:21:33Z" do; Palo Alto's
# "04/06/2026 10:21:33" does not, and guessing wrong by an hour reorders the
# timeline (FR-1.6).
# A source time that states its zone. Also run in SQL (pipeline, declared time
# zones - provenance.py), so "states an offset" means the same in both places.
# A bare Unix epoch (10 digits, or 13 in milliseconds) is UTC by definition -
# Check Point Log Exporter's `time` (IAI-85).
TZ_MARKER_PATTERN = r"(?:Z|UTC|GMT|[+-]\d{2}:?\d{2})\s*$|^\d{10}(?:\d{3})?$"


def _fmt_ts(value) -> str:
    """Render a stored (naive, GMT+7) event time with its zone spelled out.

    Everything downstream reads these strings - the findings table in the UI
    and the events handed to the model - and neither should have to infer a
    zone. The offset is a constant because ingest made it one.
    """
    if not value:
        return ""
    return f"{value.isoformat(sep=' ')}{config.EVENT_TZ_SUFFIX}"


def finding_key(rid: str, srcip: str | None, username: str | None) -> str:
    return f"{rid}|{srcip or ''}|{username or ''}"


def drop(case_id: str) -> None:
    p = db_path(case_id)
    p.unlink(missing_ok=True)
    p.with_name(p.name + ".wal").unlink(missing_ok=True)
