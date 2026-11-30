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
"""

import re
from pathlib import Path

import duckdb

from ... import config
from ..detection import intel
from ..detection import confidence
from . import storage
from ..detection.rule_meta import RULE_META
from ..detection.rules import RULE_LABELS, RULE_LEVEL, family_sql
from ..detection.severity import PATTERNS, level_of

RAW_COLUMNS = [
    "row_id", "ts", "ts_raw", "srcip", "dstip", "dstport", "username",
    "program", "hostname", "action", "verdict", "app", "risk",
    "bytes_sent", "category", "raw",
]

SCHEMA = """
CREATE TABLE IF NOT EXISTS raw_events (
  row_id     BIGINT,
  ts         TIMESTAMP,   -- parsed real event time (NULL if unparseable)
  ts_raw     VARCHAR,     -- original timestamp text, always kept
  srcip      VARCHAR,
  dstip      VARCHAR,
  dstport    VARCHAR,
  username   VARCHAR,
  program    VARCHAR,     -- sshd, passwd... (line logs)
  hostname   VARCHAR,
  action     VARCHAR,     -- semantic: auth_failed, auth_success, ...
  verdict    VARCHAR,     -- firewall: allow, deny, drop, ...
  app        VARCHAR,
  risk       INTEGER,
  bytes_sent BIGINT,
  category   VARCHAR,
  raw        VARCHAR      -- original line / compact row text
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


def connect(case_id: str, read_only: bool = False) -> duckdb.DuckDBPyConnection:
    if not read_only:
        # A writable connection creates the file - only ever in an owner's store.
        storage.require_owner(case_id)
        db_path(case_id).parent.mkdir(parents=True, exist_ok=True)
    con = duckdb.connect(str(db_path(case_id)), read_only=read_only, config=DB_CONFIG)
    # Set on every connection, not just the ingest one, so a zone-less
    # timestamp means the same thing wherever it is cast (config.EVENT_TZ_*).
    con.execute(f"SET TimeZone = '{config.EVENT_TZ_NAME}'")
    return con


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


def window_counts(case_id: str, since=None, until=None) -> tuple[int, int]:
    """(events, distinct flagged events) inside a time window - counts() for a window."""
    if not db_path(case_id).exists():
        return 0, 0
    cond, params = time_window(since, until, "r.ts")
    con = connect(case_id, read_only=True)
    try:
        total = con.execute(f"SELECT count(*) FROM raw_events r WHERE {cond}", params).fetchone()[0]
        flagged = con.execute(f"SELECT count(DISTINCT f.row_id) FROM findings f JOIN raw_events r "
                              f"USING (row_id) WHERE {cond}", params).fetchone()[0]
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


def _escalation_map(con: duckdb.DuckDBPyConnection) -> dict[tuple, list[tuple[str, list[str]]]]:
    """{(rid, srcip, username): [(pattern, [rules on that path]), ...]} for
    findings an attack-path pattern raised. Empty for a case processed before the
    escalations table existed, rather than an error."""
    exists = con.execute(
        "SELECT count(*) FROM duckdb_tables() WHERE table_name = 'escalations'"
    ).fetchone()[0]
    if not exists:
        return {}
    src, user = entity_sql(con)
    rows = con.execute(
        f"""
        SELECT e.rid, {src}, {user}, list(DISTINCT e.pattern ORDER BY e.pattern)
        FROM escalations e
        JOIN raw_events r USING (row_id)
        JOIN findings f ON f.row_id = e.row_id AND f.rid = e.rid
        GROUP BY ALL
        """
    ).fetchall()
    # Which rules made up each pattern's path, so the finding can name its
    # actual evidence ("beaconing + large transfer") rather than the
    # pattern's whole list of possibilities. A compromised host is one
    # source; a credential compromise is one source on one account.
    parts = con.execute(
        """
        SELECT e.pattern, r.srcip,
               CASE WHEN e.pattern = 'credential-compromise' THEN r.username END,
               list(DISTINCT e.rid ORDER BY e.rid)
        FROM escalations e
        JOIN raw_events r USING (row_id)
        GROUP BY ALL
        """
    ).fetchall()
    evidence = {(p, src, user): list(rids) for p, src, user, rids in parts}
    return {
        (rid, src, user): [
            (p, evidence.get((p, src, user if p == "credential-compromise" else None), []))
            for p in pats
        ]
        for rid, src, user, pats in rows
    }


def escalation_paths(case_id: str) -> list[dict]:
    """Each attack-path pattern that fired, once per path: the source (and,
    for a credential compromise, the account) and the rules on it. Handed to
    the narrative as a computed fact, so a stage like Initial Access has
    evidence to point at instead of being inferred."""
    if not db_path(case_id).exists():
        return []
    con = connect(case_id, read_only=True)
    try:
        exists = con.execute(
            "SELECT count(*) FROM duckdb_tables() WHERE table_name = 'escalations'"
        ).fetchone()[0]
        if not exists:
            return []
        rows = con.execute(
            """
            SELECT e.pattern, r.srcip,
                   CASE WHEN e.pattern = 'credential-compromise' THEN r.username END,
                   list(DISTINCT e.rid ORDER BY e.rid)
            FROM escalations e
            JOIN raw_events r USING (row_id)
            GROUP BY ALL
            ORDER BY 1, 2, 3
            """
        ).fetchall()
        return [{"pattern": p, "srcip": src, "username": user, "rules": list(rids)}
                for p, src, user, rids in rows]
    finally:
        con.close()


FINDING_SELECT = """
SELECT r.row_id, r.ts, r.ts_raw, r.srcip, r.dstip, r.username, r.hostname, r.raw,
       f.rid, f.lvl, f.descr, f.mitre
FROM findings f
JOIN raw_events r USING (row_id)
"""
# FINDING_SELECT's columns, in its order. `hostname` is the machine that wrote the record.
FINDING_COLS = ["row_id", "ts", "ts_raw", "srcip", "dstip", "username", "hostname", "raw",
                "rid", "lvl", "descr", "mitre"]


def list_findings(case_id: str, limit: int, offset: int, order: str = "severity",
                  since=None, until=None) -> dict:
    """One page of rule matches - one line per event a rule matched, so an event two
    rules matched is two lines (gotcha #6) - and how many lines there are in all.
    {"total": n, "rows": [...]}. The total counts lines, not distinct events: paging
    on the distinct-event count stopped before the last lines whenever an event had
    two matches. `order` "time" is the Timeline step (event time); "severity" the
    most severe first. The rule id breaks the last tie, so a page boundary never
    moves between two requests (gotcha #37's total-order rule). `since` / `until`:
    the event-time window (time_window)."""
    if not db_path(case_id).exists():
        return {"total": 0, "rows": []}
    sort = ("r.ts NULLS LAST, r.row_id, f.rid" if order == "time"
            else "f.lvl DESC, r.ts NULLS LAST, r.row_id, f.rid")
    cond, params = time_window(since, until, "r.ts")
    con = connect(case_id, read_only=True)
    try:
        total = con.execute("SELECT count(*) FROM findings f JOIN raw_events r USING (row_id) "
                            f"WHERE {cond}", params).fetchone()[0]
        rows = con.execute(
            FINDING_SELECT + f" WHERE {cond} ORDER BY {sort} LIMIT ? OFFSET ?",
            [*params, limit, offset],
        ).fetchall()
        out = [dict(zip(FINDING_COLS, r)) for r in rows]
        for row in out:
            row["level"] = level_of(row["lvl"])
            # Rendered with its zone like every other time the UI shows
            # (gotcha #21); it used to go out as a bare ISO string.
            row["ts"] = _fmt_ts(row["ts"]) or None
        return {"total": total, "rows": out}
    finally:
        con.close()


def finding_rows(case_id: str, key: str, limit: int, offset: int = 0) -> dict:
    """The raw rows behind one collapsed finding (`rid|srcip|username`, the
    finding_key), in row order - the evidence a statement about that finding
    has to be checked against. {"total": n, "rows": [...]}."""
    rid, src, user = (key.split("|", 2) + ["", ""])[:3]
    if not db_path(case_id).exists():
        return {"total": 0, "rows": []}
    con = connect(case_id, read_only=True)
    try:
        # finding_key() writes NULL as '', so match on the same spelling.
        k_src, k_user = entity_sql(con)
        where = (f" WHERE f.rid = ? AND coalesce({k_src}, '') = ?"
                 f" AND coalesce({k_user}, '') = ?")
        total = con.execute(
            "SELECT count(*) FROM findings f JOIN raw_events r USING (row_id)" + where,
            [rid, src, user],
        ).fetchone()[0]
        rows = con.execute(
            FINDING_SELECT + where + " ORDER BY r.row_id LIMIT ? OFFSET ?",
            [rid, src, user, limit, offset],
        ).fetchall()
        out = []
        for r in rows:
            row = dict(zip(FINDING_COLS, r))
            row["level"] = level_of(row.pop("lvl"))
            row["ts"] = _fmt_ts(row["ts"]) or None
            row["mitre"] = list(row["mitre"] or [])
            out.append(row)
        return {"total": total, "rows": out}
    finally:
        con.close()


# A Windows event with no type of ours: its raw text starts "<id> <provider>:"
# (winevent.timeline_row), and the table names it so instead of leaving it blank.
def time_keys(case_id: str, limit: int, flagged: bool = False, since=None, until=None) -> list[tuple]:
    """The first `limit` events (or rule-match lines, `flagged`) of the case in time order,
    as sort keys only: (ts, row_id) or (ts, row_id, rid). A task's Timeline merges these
    across its cases and then reads the rows of one page (task_views.events) - the full
    rows of every event before the page would cost the layer C facts of each."""
    if not db_path(case_id).exists():
        return []
    cond, params = time_window(since, until, "r.ts")
    sql = ("SELECT r.ts, r.row_id, f.rid FROM findings f JOIN raw_events r USING (row_id) "
           f"WHERE {cond} ORDER BY r.ts NULLS LAST, r.row_id, f.rid LIMIT ?" if flagged
           else f"SELECT r.ts, r.row_id FROM raw_events r WHERE {cond} ORDER BY r.ts NULLS LAST, r.row_id LIMIT ?")
    con = connect(case_id, read_only=True)
    try:
        return con.execute(sql, [*params, limit]).fetchall()
    finally:
        con.close()


def finding_lines(case_id: str, lines: list[tuple[int, str]]) -> list[dict]:
    """The rule-match lines (row_id, rid) asked for, as list_findings shows a line."""
    if not lines or not db_path(case_id).exists():
        return []
    con = connect(case_id, read_only=True)
    try:
        rows = con.execute(FINDING_SELECT + " WHERE r.row_id IN (SELECT unnest(?))",
                           [sorted({r for r, _ in lines})]).fetchall()
    finally:
        con.close()
    want = set(lines)
    out = [dict(zip(FINDING_COLS, r)) for r in rows]
    out = [row for row in out if (row["row_id"], row["rid"]) in want]
    for row in out:
        row["level"] = level_of(row["lvl"])
        row["ts"] = _fmt_ts(row["ts"]) or None
    return out


# A timestamp is only trustworthy if the source said what zone it was in.
# "2026-06-04T10:21:33+07:00" and "2026-06-04 10:21:33Z" do; Palo Alto's
# "04/06/2026 10:21:33" does not, and guessing wrong by an hour reorders the
# timeline (FR-1.6).
# A source time that states its zone. Also run in SQL (pipeline, declared time
# zones - provenance.py), so "states an offset" means the same in both places.
# A bare Unix epoch (10 digits, or 13 in milliseconds) is UTC by definition -
# Check Point Log Exporter's `time` (IAI-85).
TZ_MARKER_PATTERN = r"(?:Z|UTC|GMT|[+-]\d{2}:?\d{2})\s*$|^\d{10}(?:\d{3})?$"
_TZ_MARKER = re.compile(TZ_MARKER_PATTERN, re.I)
# An RFC 3164 timestamp ("Aug 12 05:03:31"): the source gave no year, so the
# one stored was inferred from the upload time (decode.infer_year, IAI-34).
_NO_YEAR = re.compile(r"^[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}$")


def _fmt_ts(value) -> str:
    """Render a stored (naive, GMT+7) event time with its zone spelled out.

    Everything downstream reads these strings - the findings table in the UI
    and the events handed to the model - and neither should have to infer a
    zone. The offset is a constant because ingest made it one.
    """
    if not value:
        return ""
    return f"{value.isoformat(sep=' ')}{config.EVENT_TZ_SUFFIX}"


def _flags(row: dict) -> list[str]:
    """Short caveats shown beside a finding's confidence. The grade itself
    is the Admiralty credibility (confidence.py); these say what held it
    back. Computed here rather than asked of the model on purpose: every
    value has to be explainable in one sentence (NFR Explainability), and a
    model scoring its own output cannot be audited.

    Counting distinct rule *ids* would over-credit an entity: R2002 (port
    scan) and R2003 (service sweep) are the same observation counted twice,
    and R2000, R2005, R2008 and R2009 all read the same failed sign-ins. Rule
    families (R2 correlation / R3 network; R1 single sign-in events stopped
    being findings on 2026-10-20) are closer to independent
    evidence (gotcha #20)."""
    flags: list[str] = []
    if not row["ts_parsed"]:
        flags.append("no-parsed-timestamp")
    # Tested against the *source* text, never against the rendered ts: ingest
    # gives every row a GMT+7 offset, so checking the rendered value would
    # report every source as zone-confirmed. What this flag records is that
    # the source itself never said, and the GMT+7 ingest rule was assumed.
    if not _TZ_MARKER.search(str(row.get("ts_raw_first") or "")):
        flags.append("timezone-unconfirmed")
    if row["ts_parsed"] and _NO_YEAR.match(str(row.get("ts_raw_first") or "")):
        flags.append("year-inferred")
    if row["ts_parsed"]:
        if row["entity_families"] < 2:
            flags.append("single-source")
        if row["cnt"] < 5:
            flags.append("few-events")
    if RULE_META.get(row["rid"], {}).get("status") == "experimental":
        flags.append("experimental-rule")
    return flags


def entity_members(case_id: str, members: list[dict]) -> dict[str, set[int]]:
    """{entity: indexes of the zip members whose findings implicate it}.

    The Admiralty "confirmed by other independent sources" (confidence.py):
    raw_events has no source column, so a row's file comes from the member
    row_id ranges on the manifest. Entities are the same ones confidence
    counts families for - the source address, else the account.
    Empty for a single-file case: one file cannot confirm itself."""
    ranges = [(i, m.get("row_id_first"), m.get("row_id_last")) for i, m in enumerate(members or [])
              if m.get("row_id_first") is not None and m.get("row_id_last") is not None]
    if len(ranges) < 2 or not db_path(case_id).exists():
        return {}
    which = " ".join(f"WHEN r.row_id BETWEEN {lo} AND {hi} THEN {i}" for i, lo, hi in ranges)
    con = connect(case_id, read_only=True)
    try:
        src, user = entity_sql(con)
        rows = con.execute(
            f"""
            SELECT coalesce({src}, {user}) AS entity,
                   list(DISTINCT CASE {which} END) AS members
            FROM findings f
            JOIN raw_events r USING (row_id)
            WHERE coalesce({src}, {user}) IS NOT NULL
            GROUP BY 1
            HAVING count(DISTINCT CASE {which} END) >= 2
            """
        ).fetchall()
    finally:
        con.close()
    return {e: {m for m in ms if m is not None} for e, ms in rows}


def finding_key(rid: str, srcip: str | None, username: str | None) -> str:
    return f"{rid}|{srcip or ''}|{username or ''}"


def finding_edges(case_id: str) -> list[dict]:
    """One row per collapsed finding with the addresses it reached: the input
    of related.chains(). `dstips` are the distinct targets in its rows."""
    if not db_path(case_id).exists():
        return []
    con = connect(case_id, read_only=True)
    try:
        src, user = entity_sql(con)
        rows = con.execute(
            f"""
            SELECT f.rid, {src} AS srcip, {user} AS username, max(f.lvl) AS lvl,
                   list(DISTINCT r.dstip) FILTER (WHERE r.dstip IS NOT NULL) AS dstips
            FROM findings f
            JOIN raw_events r USING (row_id)
            GROUP BY ALL
            """
        ).fetchall()
    finally:
        con.close()
    return [{"rid": rid, "srcip": src, "username": user, "lvl": lvl,
             "level": level_of(lvl), "dstips": sorted(dsts or [])}
            for rid, src, user, lvl, dsts in rows]


def collapsed_findings(case_id: str) -> list[dict]:
    """Findings collapsed to one entry per (rule, source, account).

    This is the unit an analyst reviews and the unit the AI is given, so both
    sides of the tool talk about the same objects - a finding the analyst
    rejected is a finding the narrative can be told to drop.
    """
    if not db_path(case_id).exists():
        return []
    con = connect(case_id, read_only=True)
    try:
        src, user = entity_sql(con)
        rows = con.execute(
            f"""
            WITH grouped AS (
                SELECT f.rid, {src} AS srcip, {user} AS username,
                       max(f.lvl)            AS lvl,
                       arg_min(f.descr, r.row_id)    AS descr,
                       arg_min(f.mitre, r.row_id)    AS mitre,
                       count(*)              AS cnt,
                       count(r.ts)           AS ts_parsed,
                       -- Chronological, from the parsed GMT+7 ts. Taking
                       -- min/max of ts_raw instead compares the source text
                       -- as *strings*, which only happens to order correctly
                       -- for ISO input: "Jun 23, 2026" and "04/06/2026" sort
                       -- alphabetically, so a Check Point or Palo Alto case
                       -- reported a time range that was not its earliest and
                       -- latest event.
                       min(r.ts)             AS ts_min,
                       max(r.ts)             AS ts_max,
                       min(coalesce(r.ts_raw, '')) AS ts_raw_first,
                       min(r.row_id)         AS sample_row_id,
                       arg_min(r.raw, r.row_id)      AS raw
                FROM findings f
                JOIN raw_events r USING (row_id)
                GROUP BY f.rid, {src}, {user}
            ),
            entity_rules AS (
                SELECT coalesce({src}, {user})   AS entity,
                       count(DISTINCT f.rid)           AS n_rules,
                       count(DISTINCT {family_sql('f.rid')}) AS n_families
                FROM findings f
                JOIN raw_events r USING (row_id)
                WHERE coalesce({src}, {user}) IS NOT NULL
                GROUP BY 1
            )
            SELECT g.*, coalesce(e.n_rules, 1) AS entity_rules,
                        coalesce(e.n_families, 1) AS entity_families
            FROM grouped g
            LEFT JOIN entity_rules e
              ON coalesce(g.srcip, g.username) = e.entity
            ORDER BY g.lvl DESC, g.cnt DESC, g.rid, g.srcip NULLS LAST, g.username NULLS LAST
            """
        ).fetchall()
        escalated = _escalation_map(con)
    finally:
        con.close()

    cols = ["rid", "srcip", "username", "lvl", "descr", "mitre", "cnt",
            "ts_parsed", "ts_min", "ts_max", "ts_raw_first", "sample_row_id",
            "raw", "entity_rules", "entity_families"]
    declared = _declared_spans(case_id)
    out = []
    for r in rows:
        row = dict(zip(cols, r))
        row["mitre"] = list(row["mitre"] or [])
        # Fall back to the source text only when nothing parsed, so a row the
        # decoder could not read still shows the analyst something.
        row["ts_first"] = _fmt_ts(row["ts_min"]) or row["ts_raw_first"]
        row["ts_last"] = _fmt_ts(row["ts_max"]) or row["ts_raw_first"]
        row["key"] = finding_key(row["rid"], row["srcip"], row["username"])
        # level is what the finding is now; base_level what its rule says on
        # its own. They differ when the firewall refused it (capped) or an
        # attack-path pattern raised it - the latter named in `escalation`.
        row["level"] = level_of(row["lvl"])
        row["base_level"] = RULE_LEVEL.get(row["rid"])
        row["escalation"] = [
            {"pattern": p, "level": PATTERNS[p][0], "reason": PATTERNS[p][1],
             "evidence": [{"rid": r, "label": RULE_LABELS.get(r, r)} for r in rids]}
            for p, rids in escalated.get((row["rid"], row["srcip"], row["username"]), [])
        ]
        # Admiralty credibility from this case's own evidence; the route adds
        # source reliability and cross-source confirmation (confidence.py).
        grade, why = confidence.credibility(row, RULE_META.get(row["rid"], {}).get("status"))
        row["credibility"] = grade
        row["credibility_reasons"] = why
        row["confidence"] = confidence.label(grade)
        row["flags"] = _flags(row)
        if "timezone-unconfirmed" in row["flags"] and any(
                first is None or first <= row["sample_row_id"] <= last for first, last in declared):
            # The source never stated a zone, but the analyst declared one and
            # the last run applied it (provenance.py) - no longer an assumption.
            row["flags"] = ["timezone-declared" if f == "timezone-unconfirmed" else f for f in row["flags"]]
        out.append(row)
    return out


def _declared_spans(case_id: str) -> list[tuple[int | None, int | None]]:
    """Row ranges whose declared source zone the last run applied; (None, None)
    for a whole single-file case."""
    manifest = storage.load_manifest(case_id) or {}
    zoned = {a["item"] for a in manifest.get("time_applied") or [] if a.get("zone")}
    members = manifest.get("members") or []
    if not members:
        return [(None, None)] if zoned else []
    return [(m["row_id_first"], m["row_id_last"]) for m in members
            if m.get("name") in zoned and m.get("row_id_first") is not None]


def drop(case_id: str) -> None:
    p = db_path(case_id)
    if p.exists():
        p.unlink()
