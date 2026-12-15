"""Following the attacker from a confirmed event: the leads before and after it (docs/specs/attack_tracking.md).

A rule answers "does this fit a known attack pattern?" (gotcha #56); a step no rule describes is
found here instead, by walking from what the analyst confirmed - backward to how it got there,
forward to what it did next (BackTracker; King et al. 2005, docs/standards/attack-tracking.md).
Nothing here decides: a lead is a group of events linked to the starting point, with the facts
that hold for it, and the analyst chooses (AT-D6). Nothing here writes.

Every case of the task is attached to one in-memory DuckDB, read-only, so a link crosses files
as the attack does: a firewall export and a host's auth.log in two uploads are one walk. A row is
`row_id` there - the case's index shifted past any row id a case can hold, plus its own row id -
and carries `case_id` / `case_row` back to its case.

The links (AT-D3): L1 a connection, L2 a sign-in from the entity's address on another computer,
L3 the entity's account used on another computer, L4 the processes of a Windows logon session
and their children. An address is a computer when the evidence ties it to one: the Windows
events (graph_queries._host_addresses, gotcha #80), or a firewall session and an sshd sign-in
that share the client's address and port (King 2005 §3.2 matches a send to its receive by
"the source and destination IP address, port number").

The facts (AT-D5) are counted, never weighted: F1 a finding or a SigmaHQ mark on the lead's
events, F2 its pair first seen here, F3 its pair on one day of the evidence only, F4 another
account than the starting point's, F5 outside the hours its pair is seen on the other days.
"""

import json
from datetime import datetime

import duckdb

from ..detection.common import DENY_VERDICTS
from ..store import db, storage
from ..store.db import _fmt_ts
from . import graph_queries

# A case's row ids stay below this (2^40, a trillion rows); the case's index sits above it.
_SHIFT = 40
FIREWALLS = ("paloalto", "checkpoint", "fortigate", "cisco")
# Clocks of a firewall and a host may differ a little (gotcha #21 only normalises the zone): an
# sshd sign-in and the firewall session it rode on are matched within this many seconds, and the
# nearest one wins. The tie needs the same client address *and* port as well.
_PORT_TIE_SECONDS = 120
# How many leads and how many events of each come back; the rest are counted.
LEAD_LIMIT = 60
ROW_LIMIT = 1000

FACTS = {
    "F1": "carries a finding or a SigmaHQ mark",
    "F2": "first seen here in the evidence",
    "F3": "on one day of the evidence only",
    "F4": "another account than the starting point's",
    "F5": "outside the hours this pair is seen on its other days",
}
KINDS = {"L1": "connection", "L2": "sign-in", "L3": "account", "L4": "session"}
# Windows events a domain controller writes when it checks a credential for another computer.
_VALIDATION = "4768, 4769, 4771, 4776"

# An account as one spelling: DOMAIN\user and user@REALM are user (graph_queries.account_key).
_ACCT = r"nullif(lower(split_part(regexp_replace(coalesce(r.username, ''), '^.*\\', ''), '@', 1)), '')"
_HOST = "nullif(lower(split_part(coalesce(r.hostname, ''), '.', 1)), '')"


def _columns(con, schema: str, table: str) -> set[str]:
    return {c for (c,) in con.execute(
        "SELECT column_name FROM duckdb_columns() WHERE database_name = ? AND table_name = ?",
        [schema, table]).fetchall()}


def open_task(case_ids: list[str]) -> tuple[duckdb.DuckDBPyConnection, dict[int, str]]:
    """One in-memory connection over every case, with `raw_events`, `win_events` and `marks` as
    views over all of them. Returns it and {index: case_id}."""
    con = duckdb.connect(config=db.DB_CONFIG)
    try:
        con.execute(f"SET TimeZone = '{db.config.EVENT_TZ_NAME}'")
        db._apply_limits(con, read_only=True)
        raw, win, marks, index = [], [], [], {}
        for i, cid in enumerate(case_ids):
            if not storage.valid_case_id(cid):
                raise ValueError(f"not a case id: {cid!r}")
            path = db.db_path(cid)
            if not path.exists():
                continue
            alias = f"c{i}"
            p_sql = path.as_posix().replace("'", "''")
            c_sql = cid.replace("'", "''")
            con.execute(f"ATTACH '{p_sql}' AS {alias} (READ_ONLY)")
            index[i] = cid
            shift = f"(({i}::BIGINT << {_SHIFT}) + r.row_id)"
            cols = _columns(con, alias, "raw_events")
            product = "r.product" if "product" in cols else "NULL::VARCHAR"
            raw.append(f"SELECT {shift} AS row_id, '{c_sql}' AS case_id, r.row_id AS case_row, r.ts, r.srcip, "
                       f"r.dstip, r.dstport, r.username, r.program, r.hostname, r.action, r.verdict, "
                       f"r.bytes_sent, r.raw, {product} AS product FROM {alias}.raw_events r")
            tables = {t for (t,) in con.execute(
                "SELECT table_name FROM duckdb_tables() WHERE database_name = ?", [alias]).fetchall()}
            if "win_events" in tables:
                win.append(f"SELECT {shift} AS row_id, r.event_id, r.data FROM {alias}.win_events r")
            if "findings" in tables:
                marks.append(f"SELECT DISTINCT {shift} AS row_id FROM {alias}.findings r")
            if "sigma_marks" in tables:
                marks.append(f"SELECT DISTINCT {shift} AS row_id FROM {alias}.sigma_marks r")
        if not raw:
            raise LookupError("no case of the task has events")
        con.execute("CREATE TEMP VIEW raw_events AS " + " UNION ALL ".join(raw))
        con.execute("CREATE TEMP VIEW win_events AS " + (" UNION ALL ".join(win) if win else
                    "SELECT NULL::BIGINT AS row_id, NULL::INTEGER AS event_id, "
                    "NULL::MAP(VARCHAR, VARCHAR) AS data WHERE false"))
        con.execute("CREATE TEMP TABLE marks AS SELECT DISTINCT row_id FROM (" +
                    (" UNION ALL ".join(marks) if marks else "SELECT NULL::BIGINT AS row_id WHERE false") + ")")
        _ties(con, bool(win))
        _events(con)
        return con, index
    except Exception:
        con.close()
        raise


def _ties(con, win: bool) -> None:
    """`ties (addr, host)`: an address the evidence ties to one computer (short name, lower case)."""
    graph_queries._host_addresses(con, win=win)
    con.execute(f"""
        CREATE TEMP TABLE port_ties AS
        WITH s AS (
            SELECT r.ts, r.srcip, {_HOST} AS host,
                   try_cast(regexp_extract(r.raw, ' port ([0-9]+)', 1) AS INTEGER) AS sport
            FROM raw_events r
            WHERE r.action = 'auth_success' AND r.program = 'sshd' AND r.srcip IS NOT NULL
              AND r.hostname IS NOT NULL),
        f AS (
            SELECT r.ts, r.srcip, r.dstip,
                   try_cast(coalesce(nullif(regexp_extract(r.raw, '(?:^| )srcport=([0-9]+)', 1), ''),
                                     nullif(regexp_extract(r.raw, 's_port:"*([0-9]+)', 1), '')) AS INTEGER) AS sport,
                   coalesce(nullif(regexp_extract(r.raw, '(?:^| )tranip=([0-9.]+)', 1), ''),
                            nullif(nullif(regexp_extract(r.raw, 'xlatedst:"*([0-9.]+)', 1), ''), '0.0.0.0')) AS natdst
            FROM raw_events r
            WHERE r.product IN {FIREWALLS} AND r.srcip IN (SELECT srcip FROM s)),
        m AS (
            SELECT s.host, f.dstip, f.natdst,
                   row_number() OVER (PARTITION BY s.host, s.ts, s.srcip, s.sport
                                      ORDER BY abs(epoch(f.ts) - epoch(s.ts))) AS nearest
            FROM s JOIN f ON f.srcip = s.srcip AND f.sport = s.sport
            WHERE abs(epoch(f.ts) - epoch(s.ts)) <= {_PORT_TIE_SECONDS})
        SELECT host, natdst AS addr FROM m WHERE nearest = 1 AND natdst IS NOT NULL
        UNION ALL
        SELECT host, dstip FROM m WHERE nearest = 1
    """)
    con.execute("""
        CREATE TEMP TABLE ties AS
        SELECT addr, min(host) AS host FROM (
            SELECT addr, lower(split_part(host, '.', 1)) AS host FROM host_addr
            UNION ALL SELECT addr, host FROM port_ties)
        WHERE addr IS NOT NULL
        GROUP BY addr HAVING count(DISTINCT host) = 1
    """)


def task_graph_context(case_ids: list[str]) -> tuple[dict[str, str], dict[str, dict]]:
    """One attached DuckDB pass returning:
    - ties: cross-case {addr: host} map (Windows host_addr + firewall-to-sshd port_ties)
    - host_cov: {short_host_lower: {host, first, last, days, rows}} for non-firewall hosts
      that actually have their own logs uploaded in this task (for Attack Path evidence gaps)."""
    if not case_ids:
        return {}, {}
    try:
        con, _ = open_task(case_ids)
    except LookupError:
        return {}, {}
    try:
        preferred = {short: full for short, full in con.execute(
            "SELECT lower(split_part(host, '.', 1)), min(host) FROM host_addr GROUP BY 1"
        ).fetchall()}
        ties = {addr: preferred.get(short, short)
                for addr, short in con.execute("SELECT addr, host FROM ties").fetchall()}
        host_cov: dict[str, dict] = {}
        rows = con.execute(f"""
            SELECT {_HOST} AS short_host, min(r.hostname) AS host, min(r.ts), max(r.ts),
                   list(DISTINCT CAST(r.ts AS DATE)) FILTER (WHERE r.ts IS NOT NULL), count(*)
            FROM raw_events r
            WHERE r.hostname IS NOT NULL AND (r.product IS NULL OR r.product NOT IN {FIREWALLS})
            GROUP BY 1
        """).fetchall()
        for short, host, first, last, days, cnt in rows:
            if not short:
                continue
            host_cov[short] = {
                "host": preferred.get(short, host),
                "first": _fmt_ts(first) or None,
                "last": _fmt_ts(last) or None,
                "days": sorted(d.isoformat() for d in (days or []) if d is not None),
                "rows": int(cnt or 0),
            }
        return ties, host_cov
    finally:
        con.close()


def task_ties(case_ids: list[str]) -> dict[str, str]:
    """Cross-case {addr: host} map for a task's attack graph (Windows host_addr + firewall-to-sshd
    port_ties). Uses the Windows hostname spelling when a Windows case names that host so nodes
    from firewall and Windows files merge cleanly."""
    return task_graph_context(case_ids)[0]


def _events(con) -> None:
    """`ev`: every row with what the links read - the account and computer as one spelling, the
    computer each address is, a firewall's translated destination. A firewall row's own
    `hostname` is the firewall, never an entity."""
    con.execute(f"""
        CREATE TEMP TABLE ev AS
        WITH base AS (
            SELECT r.row_id, r.case_id, r.case_row, r.ts, r.srcip, r.dstip, r.dstport, r.action, r.verdict,
                   r.product, r.bytes_sent,
                   CASE WHEN r.product IN {FIREWALLS} THEN NULL ELSE {_HOST} END AS host,
                   {_ACCT} AS acct,
                   CASE WHEN r.product IN {FIREWALLS} THEN
                     coalesce(nullif(regexp_extract(r.raw, '(?:^| )tranip=([0-9.]+)', 1), ''),
                              nullif(nullif(regexp_extract(r.raw, 'xlatedst:"*([0-9.]+)', 1), ''), '0.0.0.0'))
                   END AS natdst
            FROM raw_events r
            WHERE r.action IS DISTINCT FROM 'log_update')
        SELECT b.*, ts_s.host AS src_host, coalesce(tn.host, td.host) AS dst_host
        FROM base b
        LEFT JOIN ties ts_s ON ts_s.addr = b.srcip
        LEFT JOIN ties td ON td.addr = b.dstip
        LEFT JOIN ties tn ON tn.addr = b.natdst
    """)


def finding_rows(con, index: dict[int, str], case_id: str, key: str) -> list[int]:
    """The rows (global ids) of one finding group of a case (finding_key's spelling)."""
    i = next(k for k, v in index.items() if v == case_id)
    alias = f"c{i}"
    cols = _columns(con, alias, "findings")
    if "entity_src" in cols:
        named = "(f.entity_src IS NOT NULL OR f.entity_user IS NOT NULL)"
        src = f"CASE WHEN {named} THEN nullif(f.entity_src, '') ELSE r.srcip END"
        user = f"CASE WHEN {named} THEN nullif(f.entity_user, '') ELSE r.username END"
    else:
        src, user = "r.srcip", "r.username"
    rows = con.execute(
        f"SELECT DISTINCT ((? ::BIGINT << {_SHIFT}) + f.row_id) FROM {alias}.findings f "
        f"JOIN {alias}.raw_events r USING (row_id) "
        f"WHERE f.rid || '|' || coalesce({src}, '') || '|' || coalesce({user}, '') = ?", [i, key]).fetchall()
    return [r for (r,) in rows]


def global_rows(index: dict[int, str], refs: list[tuple[str, int]]) -> list[int]:
    """(case_id, row_id) pairs as the walk's row ids."""
    by_case = {v: k for k, v in index.items()}
    return [(by_case[c] << _SHIFT) + int(r) for c, r in refs if c in by_case]


def _entities(con, start: list[int], side: str, direction: str = "forward") -> dict:
    """The starting point's entities (AT-D2), as temp tables e_addr, e_host, e_acct, e_lid, e_guid,
    e_pguid. `side` 'all' takes both ends of each row; 'peer' (following a confirmed lead) takes the
    peer end: destination/target host when walking forward, or source peer when walking backward."""
    if side not in ("all", "peer"):
        raise ValueError(side)
    con.execute("CREATE OR REPLACE TEMP TABLE start AS SELECT unnest(from_json(?, '[\"BIGINT\"]')) AS row_id",
                [json.dumps(start)])
    src_side = side == "all" or direction == "backward"
    dst_side = side == "all" or direction == "forward"
    # A domain controller that only checked the credential (a 4768 / 4769 / 4771 TGT or service
    # ticket, a 4776 NTLM check) logged the attempt without being where the account went: taking it
    # in would make every connection of the DC a lead.
    host_parts = []
    if dst_side:
        host_parts.append(
            f"SELECT e.host AS h FROM ev e JOIN start USING (row_id) "
            f"WHERE e.row_id NOT IN (SELECT row_id FROM win_events WHERE event_id IN ({_VALIDATION}))"
        )
        host_parts.append("SELECT dst_host AS h FROM ev JOIN start USING (row_id)")
    if src_side:
        host_parts.append("SELECT src_host AS h FROM ev JOIN start USING (row_id)")
        if not dst_side:
            # Host-local start rows (e.g. L4 process events with no srcip/src_host) still anchor on e.host.
            host_parts.append(
                f"SELECT e.host AS h FROM ev e JOIN start USING (row_id) "
                f"WHERE e.src_host IS NULL AND e.srcip IS NULL "
                f"AND e.row_id NOT IN (SELECT row_id FROM win_events WHERE event_id IN ({_VALIDATION}))"
            )
    con.execute(f"""
        CREATE OR REPLACE TEMP TABLE e_host AS
        SELECT DISTINCT h FROM ({' UNION ALL '.join(host_parts)})
        WHERE h IS NOT NULL""")
    addr_parts = []
    if dst_side:
        addr_parts.append("SELECT dstip AS a FROM ev JOIN start USING (row_id)")
        addr_parts.append("SELECT natdst AS a FROM ev JOIN start USING (row_id)")
    if src_side:
        addr_parts.append("SELECT srcip AS a FROM ev JOIN start USING (row_id)")
    addr_parts.append("SELECT addr AS a FROM ties WHERE host IN (SELECT h FROM e_host)")
    con.execute(f"""
        CREATE OR REPLACE TEMP TABLE e_addr AS
        SELECT DISTINCT a FROM ({' UNION ALL '.join(addr_parts)})
        WHERE a IS NOT NULL AND a NOT IN ('-', '::1', '0.0.0.0', '::') AND a NOT LIKE '127.%'""")
    con.execute("""
        CREATE OR REPLACE TEMP TABLE e_acct AS
        SELECT DISTINCT acct AS u FROM ev JOIN start USING (row_id)
        WHERE acct IS NOT NULL AND acct NOT LIKE '%$' AND acct NOT IN ('-', 'system', 'nt authority')""")
    con.execute("""
        CREATE OR REPLACE TEMP TABLE e_lid AS
        SELECT DISTINCT e.host, l AS lid FROM ev e JOIN start USING (row_id) JOIN win_events w USING (row_id),
            unnest([w.data['TargetLogonId'], w.data['LogonId'], w.data['SubjectLogonId']]) AS t(l)
        WHERE l IS NOT NULL AND lower(l) NOT IN ('0x0', '0x3e7', '0x3e4', '0x3e5', '-') AND e.host IS NOT NULL""")
    con.execute("""
        CREATE OR REPLACE TEMP TABLE e_guid AS
        SELECT DISTINCT w.data['ProcessGuid'] AS g FROM start JOIN win_events w USING (row_id)
        WHERE w.data['ProcessGuid'] IS NOT NULL""")
    con.execute("""
        CREATE OR REPLACE TEMP TABLE e_pguid AS
        SELECT DISTINCT w.data['ParentProcessGuid'] AS g FROM start JOIN win_events w USING (row_id)
        WHERE w.data['ParentProcessGuid'] IS NOT NULL""")
    t0, t1 = con.execute("SELECT min(ts), max(ts) FROM ev JOIN start USING (row_id)").fetchone()
    _process_tree(con, t0)
    return {
        "hosts": [h for (h,) in con.execute("SELECT h FROM e_host ORDER BY h").fetchall()],
        "addresses": [a for (a,) in con.execute("SELECT a FROM e_addr ORDER BY a").fetchall()],
        "accounts": [u for (u,) in con.execute("SELECT u FROM e_acct ORDER BY u").fetchall()],
        "t0": t0, "t1": t1,
    }


# A service's file as its process' image: "%SystemRoot%\PSEXESVC.exe" -k is c:\windows\psexesvc.exe
# (lower case first - a 4697 never matched the written file before, gotcha #77).
_SVC_FILE = (r"nullif(regexp_extract(replace(lower(w.data['ServiceFileName']), '%systemroot%', 'c:\windows'), "
             r"'^\"?([^\"]*?\.exe)', 1), '')")


def _process_tree(con, t0) -> None:
    """`e_tree`: every process descending from the starting point (BackTracker and King 2005 take the
    transitive closure): its own processes, those of its logon sessions, and those started from a
    service installed in them - PsExec's service runs as SYSTEM, outside the session, so only its file
    ties it - then their children, grandchildren and so on, by Sysmon's ParentProcessGuid.
    `e_up`: every ancestor of the starting point's processes."""
    con.execute(f"""
        CREATE OR REPLACE TEMP TABLE e_svc AS
        SELECT DISTINCT e.host, {_SVC_FILE} AS f
        FROM ev e JOIN win_events w USING (row_id)
        WHERE w.event_id IN (4697, 7045) AND w.data['ServiceFileName'] IS NOT NULL AND e.ts >= $t0
          AND {_SVC_FILE} IS NOT NULL
          AND (e.row_id IN (SELECT row_id FROM start)
               OR EXISTS (SELECT 1 FROM e_lid x WHERE x.host = e.host AND x.lid = w.data['SubjectLogonId']))""",
                {"t0": t0})
    con.execute("""
        CREATE OR REPLACE TEMP TABLE e_tree AS
        WITH RECURSIVE seed AS (
            SELECT g FROM e_guid
            UNION
            SELECT w.data['ProcessGuid'] FROM ev e JOIN win_events w USING (row_id)
            WHERE w.event_id = 1 AND e.ts >= $t0 AND (
                EXISTS (SELECT 1 FROM e_lid x WHERE x.host = e.host AND x.lid = w.data['LogonId'])
                OR EXISTS (SELECT 1 FROM e_svc v WHERE v.host = e.host AND v.f = lower(w.data['Image'])))),
        d(g) AS (
            SELECT g FROM seed WHERE g IS NOT NULL
            UNION
            SELECT w.data['ProcessGuid'] FROM win_events w JOIN d ON w.data['ParentProcessGuid'] = d.g
            WHERE w.event_id = 1)
        SELECT DISTINCT g FROM d""", {"t0": t0})
    con.execute("""
        CREATE OR REPLACE TEMP TABLE e_up AS
        WITH RECURSIVE a(g) AS (
            SELECT g FROM e_pguid
            UNION
            SELECT w.data['ParentProcessGuid'] FROM win_events w JOIN a ON w.data['ProcessGuid'] = a.g
            WHERE w.event_id = 1 AND w.data['ParentProcessGuid'] IS NOT NULL)
        SELECT DISTINCT g FROM a""")


# Each link as (kind, a, b, port, acct) over `ev e` (with `w`, the Windows event, for L4). Forward
# reads rows at or after t0, backward at or before t1; neither reads the starting rows themselves.
_IMAGE = "coalesce(w.data['Image'], w.data['NewProcessName'], e.action)"


def _links_sql(direction: str) -> str:
    when = "e.ts >= $t0" if direction == "forward" else "e.ts <= $t1"
    not_start = "e.row_id NOT IN (SELECT row_id FROM start)"
    in_addr = "IN (SELECT a FROM e_addr)"
    in_host = "IN (SELECT h FROM e_host)"
    # coalesce: a NULL IN (...) is NULL, and NOT of it would drop the row (a firewall row with no
    # translated destination is most rows).
    src_is = f"(coalesce(e.srcip, '') {in_addr} OR coalesce(e.src_host, '') {in_host})"
    dst_is = (f"(coalesce(e.dstip, '') {in_addr} OR coalesce(e.natdst, '') {in_addr} "
              f"OR coalesce(e.dst_host, '') {in_host})")
    src_label = "coalesce(e.src_host, e.srcip)"
    dst_label = "coalesce(e.dst_host, e.natdst, e.dstip)"
    if direction == "forward":
        l1 = f"{src_is} AND NOT {dst_is}"
        # L2 forward: either the compromised host/address signed in on another host, OR the same
        # compromised account returned to this host from a new source address (backdoor re-entry)
        # while excluding the starting rows' own source addresses so side='peer' does not echo.
        start_src = "SELECT DISTINCT srcip FROM ev WHERE row_id IN (SELECT row_id FROM start) AND srcip IS NOT NULL"
        l2 = (f"(coalesce(e.srcip, '') {in_addr} AND e.host NOT {in_host}) "
              f"OR (e.host {in_host} AND e.acct IN (SELECT u FROM e_acct) "
              f"AND e.srcip IS NOT NULL AND e.srcip NOT {in_addr} AND e.srcip NOT IN ({start_src}))")
        l3 = f"e.host NOT {in_host} AND (e.srcip IS NULL OR e.srcip NOT {in_addr})"
        l4 = ("EXISTS (SELECT 1 FROM e_lid x WHERE x.host = e.host "
              "AND x.lid = coalesce(w.data['LogonId'], w.data['SubjectLogonId'], w.data['TargetLogonId'])) "
              "OR w.data['ProcessGuid'] IN (SELECT g FROM e_tree)")
    else:
        l1 = f"{dst_is} AND NOT {src_is}"
        l2 = f"e.host {in_host} AND (e.srcip IS NULL OR e.srcip NOT {in_addr})"
        l3 = f"e.host NOT {in_host}"
        l4 = ("(w.event_id = 1 AND w.data['ProcessGuid'] IN (SELECT g FROM e_up)) "
              "OR (w.event_id = 4624 AND EXISTS (SELECT 1 FROM e_lid x WHERE x.host = e.host "
              "AND x.lid = w.data['TargetLogonId']))")
    return f"""
        SELECT 'L1' AS kind, {src_label} AS a, {dst_label} AS b, e.dstport AS port, NULL AS acct, e.row_id
        FROM ev e WHERE {when} AND {not_start} AND e.dstip IS NOT NULL AND {l1}
        UNION ALL
        SELECT 'L2', {src_label}, e.host, NULL, e.acct, e.row_id
        FROM ev e WHERE {when} AND {not_start} AND e.action = 'auth_success' AND e.host IS NOT NULL AND {l2}
        UNION ALL
        SELECT 'L3', e.acct, e.host, NULL, e.acct, e.row_id
        FROM ev e WHERE {when} AND {not_start} AND e.acct IN (SELECT u FROM e_acct)
          AND e.action IN ('auth_success', 'process_created') AND e.host IS NOT NULL AND {l3}
        UNION ALL
        SELECT 'L4', e.host, {_IMAGE}, NULL, e.acct, e.row_id
        FROM ev e JOIN win_events w USING (row_id)
        WHERE {when} AND {not_start} AND e.host IS NOT NULL AND ({l4})
    """


# The same pairs over the whole evidence, whatever the starting point, for F2 / F3 / F5.
_PAIRS_SQL = f"""
    SELECT 'L1' AS kind, coalesce(e.src_host, e.srcip) AS a, coalesce(e.dst_host, e.natdst, e.dstip) AS b,
           e.dstport AS port, NULL AS acct, e.ts
    FROM ev e WHERE e.dstip IS NOT NULL AND e.ts IS NOT NULL
    UNION ALL
    SELECT 'L2', coalesce(e.src_host, e.srcip), e.host, NULL, e.acct, e.ts
    FROM ev e WHERE e.action = 'auth_success' AND e.host IS NOT NULL AND e.ts IS NOT NULL
    UNION ALL
    SELECT 'L3', e.acct, e.host, NULL, e.acct, e.ts
    FROM ev e WHERE e.action IN ('auth_success', 'process_created') AND e.acct IS NOT NULL
      AND e.host IS NOT NULL AND e.ts IS NOT NULL
    UNION ALL
    SELECT 'L4', e.host, {_IMAGE}, NULL, e.acct, e.ts
    FROM ev e JOIN win_events w USING (row_id) WHERE e.host IS NOT NULL AND e.ts IS NOT NULL
"""

_KEY = ("l.kind = p.kind AND l.a IS NOT DISTINCT FROM p.a AND l.b IS NOT DISTINCT FROM p.b "
        "AND l.port IS NOT DISTINCT FROM p.port AND l.acct IS NOT DISTINCT FROM p.acct")


def leads(con, index: dict[int, str], start: list[int], direction: str = "forward",
          side: str = "all") -> dict:
    """The leads from a starting point (row ids of `ev`), ordered by how many facts hold, then by
    time. {"start": its entities and time, "leads": [...], "total": how many leads there are}."""
    if direction not in ("forward", "backward"):
        raise ValueError(direction)
    ent = _entities(con, start, side, direction)
    if ent["t0"] is None:
        return {"start": _start_view(ent), "leads": [], "total": 0}
    params = {"t0": ent["t0"]} if direction == "forward" else {"t1": ent["t1"]}
    con.execute(f"CREATE OR REPLACE TEMP TABLE lead_rows AS {_links_sql(direction)}", params)
    con.execute("""
        CREATE OR REPLACE TEMP TABLE lead AS
        SELECT kind, a, b, port, acct, count(DISTINCT row_id) AS n
        FROM lead_rows GROUP BY ALL""")
    total = con.execute("SELECT count(*) FROM lead").fetchone()[0]
    first_day = con.execute("SELECT min(ts)::DATE FROM ev").fetchone()[0]
    rows = con.execute(f"""
        WITH lr AS (
            SELECT l.kind, l.a, l.b, l.port, l.acct, e.row_id, e.ts, e.case_id, e.case_row, e.verdict,
                   e.bytes_sent, e.row_id IN (SELECT row_id FROM marks) AS marked
            FROM lead_rows l JOIN ev e USING (row_id)),
        g AS (
            SELECT kind, a, b, port, acct, count(DISTINCT row_id) AS n, min(ts) AS first, max(ts) AS last,
                   count(DISTINCT row_id) FILTER (WHERE verdict IN {DENY_VERDICTS}) AS refused,
                   sum(bytes_sent) AS bytes, bool_or(marked) AS f1,
                   list(DISTINCT ts::DATE) AS days,
                   min(hour(ts) * 60 + minute(ts)) AS m_min, max(hour(ts) * 60 + minute(ts)) AS m_max,
                   list([case_id, case_row::VARCHAR] ORDER BY ts, row_id)[1:{ROW_LIMIT}] AS refs
            FROM lr GROUP BY kind, a, b, port, acct),
        p AS (SELECT p.* FROM ({_PAIRS_SQL}) p SEMI JOIN lead l ON l.kind = p.kind
              AND l.a IS NOT DISTINCT FROM p.a AND l.b IS NOT DISTINCT FROM p.b),
        s AS (
            SELECT l.kind, l.a, l.b, l.port, l.acct, min(p.ts) AS p_first,
                   count(DISTINCT p.ts::DATE) AS p_days,
                   count(DISTINCT p.ts::DATE) FILTER (WHERE NOT list_contains(l.days, p.ts::DATE)) AS o_days,
                   min(hour(p.ts) * 60 + minute(p.ts)) FILTER (WHERE NOT list_contains(l.days, p.ts::DATE)) AS o_min,
                   max(hour(p.ts) * 60 + minute(p.ts)) FILTER (WHERE NOT list_contains(l.days, p.ts::DATE)) AS o_max
            FROM g l JOIN p ON {_KEY}
            GROUP BY l.kind, l.a, l.b, l.port, l.acct)
        SELECT g.kind, g.a, g.b, g.port, g.acct, g.n, g.first, g.last, g.refused, g.bytes, g.f1,
               s.p_first, s.p_days, s.o_days, s.o_min, s.o_max, g.m_min, g.m_max, g.refs
        FROM g LEFT JOIN s ON s.kind = g.kind AND s.a IS NOT DISTINCT FROM g.a AND s.b IS NOT DISTINCT FROM g.b
                          AND s.port IS NOT DISTINCT FROM g.port AND s.acct IS NOT DISTINCT FROM g.acct
    """).fetchall()
    accounts = set(ent["accounts"])
    out = []
    for (kind, a, b, port, acct, n, first, last, refused, nbytes, f1, p_first, p_days, o_days,
         o_min, o_max, m_min, m_max, refs) in rows:
        facts = []
        if f1:
            facts.append({"id": "F1", "text": FACTS["F1"]})
        if p_first is not None and p_first == first and first.date() > first_day:
            facts.append({"id": "F2", "text": FACTS["F2"]})
        if p_days == 1:
            facts.append({"id": "F3", "text": FACTS["F3"]})
        if acct and accounts and acct not in accounts and not acct.endswith("$"):
            facts.append({"id": "F4", "text": f"{FACTS['F4']} ({', '.join(sorted(accounts))})"})
        if o_days and o_min is not None and (m_min < o_min or m_max > o_max):
            facts.append({"id": "F5", "text": f"{FACTS['F5']} ({_hm(o_min)}-{_hm(o_max)} on {o_days} days)"})
        out.append({
            "kind": kind, "link": KINDS[kind], "direction": direction, "from": a, "to": b,
            "port": port, "account": acct, "count": n, "refused": refused, "bytes": nbytes,
            "first": _fmt_ts(first) or None, "last": _fmt_ts(last) or None, "facts": facts,
            "events": [{"case_id": c, "row_id": int(r)} for c, r in refs],
            "_order": (-len(facts), first or datetime.max, kind, str(a), str(b), str(port), str(acct)),
        })
    out.sort(key=lambda x: x["_order"])
    for x in out:
        del x["_order"]
    return {"start": _start_view(ent), "leads": out[:LEAD_LIMIT], "total": total}


def _hm(minutes: int) -> str:
    return f"{minutes // 60:02d}:{minutes % 60:02d}"


def _start_view(ent: dict) -> dict:
    return {"hosts": ent["hosts"], "addresses": ent["addresses"], "accounts": ent["accounts"],
            "first": _fmt_ts(ent["t0"]) or None, "last": _fmt_ts(ent["t1"]) or None}


# How many of a lead's events come back described (time, addresses, account, event, the line).
SAMPLE = 20
_RAW_CHARS = 300


def _describe(con, ids: list[int]) -> dict[int, dict]:
    """Global row id -> the event as the Timeline shows it."""
    if not ids:
        return {}
    from .event_queries import EVENT_TYPES
    con.execute("CREATE OR REPLACE TEMP TABLE wanted AS SELECT unnest(from_json(?, '[\"BIGINT\"]')) AS row_id",
                [json.dumps(sorted(set(ids)))])
    rows = con.execute(f"""
        SELECT r.row_id, r.case_id, r.case_row, r.ts, r.srcip, r.dstip, r.dstport, r.username, r.hostname,
               r.action, r.verdict, substr(r.raw, 1, {_RAW_CHARS})
        FROM raw_events r JOIN wanted USING (row_id)""").fetchall()
    return {g: {"case_id": c, "row_id": int(r), "ts": _fmt_ts(ts) or None, "src": src, "dst": dst, "port": port,
                "account": user, "host": host, "action": action,
                "event": EVENT_TYPES.get(action, action) if action else None, "verdict": verdict, "raw": raw}
            for g, c, r, ts, src, dst, port, user, host, action, verdict, raw in rows}


def task_leads(company_id: str, project_id: str, start: dict, direction: str = "forward",
               side: str = "all") -> dict:
    """The leads of a task from a starting point: a finding group ({case_id, key}) or events
    ({events: [{case_id, row_id}]}) - the rows of an accepted suggestion, a Timeline row, or a
    lead the analyst confirmed (side "peer"). Each lead says how many of its events the analyst
    already marked, and describes its first SAMPLE events."""
    from ..findings import review
    from ..store import storage
    from . import case_views, projects
    if storage.load_project(company_id, project_id) is None:
        raise LookupError(project_id)
    cases = sorted((m for m in projects.cases_of(company_id, project_id) if case_views.holds_findings(m)),
                   key=lambda m: (m.get("uploaded_at") or "", m["case_id"]))
    files = {m["case_id"]: m.get("original_filename") for m in cases}
    con, index = open_task([m["case_id"] for m in cases])
    try:
        if start.get("key"):
            if start.get("case_id") not in index.values():
                raise LookupError(start.get("case_id"))
            rows = finding_rows(con, index, start["case_id"], start["key"])
        else:
            rows = global_rows(index, [(e["case_id"], e["row_id"]) for e in start.get("events") or []])
        if not rows:
            raise ValueError("the starting point has no events in this task")
        res = leads(con, index, rows, direction, side)
        by_case = {v: k for k, v in index.items()}
        wanted = [(by_case[e["case_id"]] << _SHIFT) + e["row_id"]
                  for lead in res["leads"] for e in lead["events"][:SAMPLE]]
        described = _describe(con, wanted)
    finally:
        con.close()
    state = {cid: review.events_current(cid) for cid in files}
    for lead in res["leads"]:
        for e in lead["events"]:
            e["status"] = state[e["case_id"]].get(e["row_id"], {}).get("status")
        marks = [e["status"] for e in lead["events"]]
        lead["decided"] = {"attack": marks.count(review.ATTACK_EVENT), "unrelated": marks.count(review.NOT_RELATED)}
        lead["sample"] = [{**described[g], "case_file": files.get(described[g]["case_id"]),
                           "status": state[e["case_id"]].get(e["row_id"], {}).get("status")}
                          for e in lead["events"][:SAMPLE]
                          if (g := (by_case[e["case_id"]] << _SHIFT) + e["row_id"]) in described]
    res["direction"], res["side"] = direction, side
    return res


def confirmed_events(case_id: str, manifest: dict) -> list[dict]:
    """The case's events the analyst marked "Attack event" from a lead, described as the Timeline
    shows them, with who marked them and where the walk came from (AT-D7)."""
    from ..findings import review
    from .event_queries import EVENT_TYPES
    state = review.events_current(case_id)
    rows = sorted(r for r, s in state.items() if s["status"] == review.ATTACK_EVENT)
    if not rows or not db.db_path(case_id).exists():
        return []
    con = db.connect(case_id, read_only=True)
    try:
        found = con.execute(f"""
            SELECT row_id, ts, srcip, dstip, dstport, username, hostname, action, product, substr(raw, 1, {_RAW_CHARS})
            FROM raw_events WHERE row_id IN (SELECT unnest(from_json(?, '["BIGINT"]')))
            ORDER BY ts NULLS LAST, row_id""", [json.dumps(rows)]).fetchall()
    finally:
        con.close()
    # `drawn`: the Attack path draws an event from its source address; one without (a process, a
    # session's own event) is on the Attack timeline only.
    return [{"case_id": case_id, "case_file": manifest.get("original_filename"), "row_id": int(r),
             "drawn": src is not None and (dst is not None or host is not None),
             "ts": _fmt_ts(ts) or None, "src": src, "dst": dst, "port": port, "account": user, "host": host,
             "event": EVENT_TYPES.get(action, action) if action else None, "product": prod, "raw": raw,
             "actor": state[int(r)]["actor"], "marked_at": state[int(r)]["ts"], "origin": state[int(r)]["origin"]}
            for r, ts, src, dst, port, user, host, action, prod, raw in found]


def describe_events(company_id: str, project_id: str, refs: list[dict]) -> list[dict]:
    """A page of a lead's events as the Timeline shows them, each with the analyst's decision on it:
    read per case, in the order given. Only the task's own evidence is read."""
    from ..findings import review
    from ..store import storage
    from . import projects
    from .event_queries import EVENT_TYPES
    if storage.load_project(company_id, project_id) is None:
        raise LookupError(project_id)
    files = {m["case_id"]: m.get("original_filename") for m in projects.cases_of(company_id, project_id)}
    wanted: dict[str, list[int]] = {}
    for e in refs:
        if e["case_id"] not in files:
            raise LookupError(e["case_id"])
        wanted.setdefault(e["case_id"], []).append(int(e["row_id"]))
    found: dict[tuple[str, int], dict] = {}
    for cid, rows in wanted.items():
        if not db.db_path(cid).exists():
            continue
        state = review.events_current(cid)
        con = db.connect(cid, read_only=True)
        try:
            for r, ts, src, dst, port, user, host, action, verdict, raw in con.execute(f"""
                    SELECT row_id, ts, srcip, dstip, dstport, username, hostname, action, verdict,
                           substr(raw, 1, {_RAW_CHARS})
                    FROM raw_events WHERE row_id IN (SELECT unnest(from_json(?, '["BIGINT"]')))""",
                    [json.dumps(rows)]).fetchall():
                found[(cid, int(r))] = {
                    "case_id": cid, "case_file": files[cid], "row_id": int(r), "ts": _fmt_ts(ts) or None,
                    "src": src, "dst": dst, "port": port, "account": user, "host": host, "action": action,
                    "event": EVENT_TYPES.get(action, action) if action else None, "verdict": verdict,
                    "raw": raw, "status": state.get(int(r), {}).get("status")}
        finally:
            con.close()
    return [found[(e["case_id"], int(e["row_id"]))] for e in refs if (e["case_id"], int(e["row_id"])) in found]
