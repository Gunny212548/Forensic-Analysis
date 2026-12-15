"""A case's events as the Timeline, the finding page and the MCP tools read them, with the facts
shown beside each (layer C, gotcha #56): what each event is, the SigmaHQ marks on it, a feed
listing, a source's or an account's profile.

Moved out of store/db.py on 2026-11-30, the code unchanged (docs/specs/store_split.md): the store
is where a case lives and how it is opened; reading it for a screen is this layer's.
"""

import re

import duckdb

from ..detection.rules import DENY_VERDICTS
from ..ingest import winevent
from ..store.db import _fmt_ts, connect, db_path, event_filter


# Layer A (docs/specs/rules_review.md, D12): what an event is, named from the
# `action` its log source profile wrote. The one place these words live - the
# events table and the MCP tools both read `event` from here. An action not
# listed is shown as written.
EVENT_TYPES = {
    "auth_failed": "Sign-in failed",
    # pam_unix's report of a failure sshd also reports - not a second attempt.
    "pam_auth_failure": "PAM failure report (same attempt as sshd's)",
    "auth_success": "Sign-in succeeded",
    "invalid_user": "Unknown account",
    "connection": "Connection opened",
    "password_changed": "Password changed",
    "session_open": "Session opened",
    "session_close": "Session closed",
    "shell_session_open": "Shell opened",
    "shell_session_close": "Shell closed",
    "ssh_probe": "SSH probe",
    "ssh_enabled": "SSH enabled",
    "ssh_disabled": "SSH disabled",
    # A later Check Point Log Exporter record of a connection already logged
    # (same loguid) - not a second connection (checkpoint_le.py, IAI-85).
    "log_update": "Log update (same connection)",
    # Windows Security and Sysmon events (winevent.py), named from each
    # event's Microsoft page and the Sysmon page's event headings.
    **winevent.TYPE_NAMES,
}


_WIN_UNTYPED = re.compile(r"^(\d{1,5}) ([\w.-]+): ")


_EVENT_COLS = ["row_id", "ts", "ts_raw", "srcip", "dstip", "dstport", "username", "hostname",
               "action", "verdict", "app", "risk", "raw"]
_EXT_EVENT_COLS = ["bytes_recv", "domain", "url", "http_method", "http_status", "user_agent", "file_hash"]


def list_raw(case_id: str, limit: int, offset: int, order: str = "row",
             since=None, until=None, q: str | None = None) -> list[dict]:
    """One page of events, each with its event type (`event`, layer A) and its
    layer C facts (`context`); inside an event-time window and/or search filter."""
    if not db_path(case_id).exists():
        return []
    cond, params = event_filter(since, until, q)
    con = connect(case_id, read_only=True)
    try:
        return _events(con, cond, params, order, limit, offset)
    finally:
        con.close()


def search_events(case_id: str, *, ip: str | None = None, username: str | None = None,
                  host: str | None = None, action: str | None = None,
                  since=None, until=None, limit: int = 50, offset: int = 0) -> dict:
    """Pivot (SP 800-86 6.4.2): every event that shares an address, an account
    or a host with what the analyst is following, optionally inside a time
    window, in time order. `ip` matches either side of the event; `since` and
    `until` are naive GMT+7 datetimes, the zone every event was stored in."""
    where, params = [], []
    if ip:
        where.append("(srcip = ? OR dstip = ?)")
        params += [ip, ip]
    if username:
        where.append("lower(username) = lower(?)")
        params.append(username)
    if host:
        where.append("lower(hostname) = lower(?)")
        params.append(host)
    if action:
        where.append("action = ?")
        params.append(action)
    if since is not None:
        where.append("ts >= ?")
        params.append(since)
    if until is not None:
        where.append("ts <= ?")
        params.append(until)
    cond = " AND ".join(where) or "TRUE"
    if not db_path(case_id).exists():
        return {"total": 0, "rows": []}
    con = connect(case_id, read_only=True)
    try:
        total = con.execute(f"SELECT count(*) FROM raw_events WHERE {cond}", params).fetchone()[0]
        return {"total": total, "rows": _events(con, cond, params, "time", limit, offset)}
    finally:
        con.close()


def events_by_id(case_id: str, row_ids: list[int]) -> list[dict]:
    """The events with these row ids, in time order - what a citation points at."""
    if not row_ids or not db_path(case_id).exists():
        return []
    con = connect(case_id, read_only=True)
    try:
        return _events(con, "row_id IN (SELECT unnest(?))", [sorted(set(row_ids))], "time",
                       len(set(row_ids)), 0)
    finally:
        con.close()


def _events(con, cond: str, params: list, order: str, limit: int, offset: int) -> list[dict]:
    """The one query behind every list of events, so the table, the timeline
    and the MCP tools describe an event the same way.

    Layer C (rules_review.md, D12): what is unusual about an event, stated as
    a fact and never as a verdict - so no threshold of ours is applied, and
    none of it is a finding. Computed for the page only, at read time: it
    replaced three rules (R2001 refused repeatedly, R3000 the vendor's app
    risk, R3006 a listed scanner refused) that turned these facts into
    thousands of findings to review. `cond` is built by the callers above from
    fixed fragments; every value in it is a bound parameter."""
    from ..detection.rules import DENY_VERDICTS
    from ..store import db as _db

    present_cols = _db.raw_columns(con)
    ext_cols = [c for c in _EXT_EVENT_COLS if c in present_cols]
    sel_cols = _EVENT_COLS + ext_cols

    # Time order puts rows with no parsed time last, and the row id breaks
    # ties so a page boundary never moves between two requests.
    sort, outer = (("ts NULLS LAST, row_id", "page.ts NULLS LAST, page.row_id") if order == "time"
                   else ("row_id", "page.row_id"))
    rows = con.execute(
        f"""
        WITH page AS (
            SELECT {", ".join(sel_cols)}
            FROM raw_events WHERE {cond} ORDER BY {sort} LIMIT ? OFFSET ?
        ),
        refused AS (
            SELECT srcip, count(*) AS n FROM raw_events
            WHERE verdict IN {DENY_VERDICTS}
              AND srcip IN (SELECT srcip FROM page WHERE srcip IS NOT NULL)
            GROUP BY srcip
        )
        SELECT page.*, refused.n
        FROM page LEFT JOIN refused USING (srcip)
        ORDER BY {outer}
        """,
        [*params, limit, offset],
    ).fetchall()
    from ..detection import profiles

    out = [dict(zip(sel_cols + ["src_refused"], r)) for r in rows]
    listed = _listed(con, {ip for r in out for ip in (r["srcip"], r["dstip"]) if ip})
    # The source's behaviour profile, one line, where it has failures or
    # refusals to describe (profiles.py) - it replaces the bare refused count.
    profile_line = profiles.context_lines(con, {r["srcip"] for r in out if r["srcip"]})
    account_line = profiles.account_lines(con, {r["username"] for r in out if r["username"]})
    # The profile line already states the refusals; the bare count is only for
    # a case processed before profiles existed.
    has_profiles = con.execute("SELECT count(*) FROM duckdb_tables() "
                               "WHERE table_name = 'profile_source'").fetchone()[0] > 0
    marks = _sigma_marks(con, [r["row_id"] for r in out])
    for row in out:
        row["sigma"] = marks.get(row["row_id"], [])
        row["ts"] = _fmt_ts(row["ts"]) or None  # zone-stamped, as list_findings
        row["event"] = EVENT_TYPES.get(row["action"], row["action"])
        if row["event"] is None and row["hostname"] and (w := _WIN_UNTYPED.match(row["raw"] or "")):
            row["event"] = f"Windows event {w.group(1)} ({w.group(2)})"
        ctx = []
        if row["srcip"] in profile_line:
            ctx.append(profile_line[row["srcip"]])
        if row["username"] and row["username"].lower() in account_line:
            ctx.append(account_line[row["username"].lower()])
        if not has_profiles and row["src_refused"]:
            # A case processed before profiles existed. A zip case holds several
            # files in one table, so the count is over the evidence item, not
            # over one file of it.
            ctx.append(f"source refused {row['src_refused']:,} times in this evidence item")
        # The vendor's application risk is a property of the application,
        # not something unusual about the event: it travels as `risk` and
        # the table shows it beside the application name.
        for side in ("srcip", "dstip"):
            if row[side] in listed:
                ctx.append(f"{'source' if side == 'srcip' else 'destination'} listed "
                           f"by {listed[row[side]]}")
        row["context"] = ctx
        del row["src_refused"]
    return out


def _sigma_marks(con, row_ids: list[int]) -> dict[int, list[dict]]:
    """row_id -> the SigmaHQ rules that mark it (docs/specs/sigma_windows.md S-D4): medium and below,
    threat hunting, an in-house rule's twin. Each names its author (DRL 1.1). A case processed
    before SigmaHQ ran has no marks."""
    if not row_ids or not con.execute("SELECT count(*) FROM duckdb_tables() "
                                      "WHERE table_name = 'sigma_marks'").fetchone()[0]:
        return {}
    from ..detection import sigma, sigma_generic

    rules = sigma.by_rid()
    out: dict[int, list[dict]] = {}
    for row_id, rid, level in con.execute(
            "SELECT row_id, rid, level FROM sigma_marks WHERE row_id IN (SELECT unnest(?)) ORDER BY row_id, rid",
            [row_ids]).fetchall():
        r = rules.get(rid, {})
        out.setdefault(row_id, []).append({
            "rid": rid, "title": r.get("title", rid), "level": level, "author": r.get("author"),
            "url": r.get("url"),
            "twin_of": sigma.TWINS.get(r.get("id")) or sigma_generic.TWINS.get(r.get("id"))})
    return out


def _listed(con, ips: set[str]) -> dict[str, str]:
    """address -> the feeds that list it. A case processed before the `ioc`
    table existed simply has no listings."""
    if not ips:
        return {}
    try:
        rows = con.execute(
            "SELECT value, string_agg(DISTINCT source, ', ' ORDER BY source) FROM ioc "
            "WHERE type = 'ip' AND value IN (SELECT unnest(?)) GROUP BY value",
            [sorted(ips)],
        ).fetchall()
    except duckdb.CatalogException:
        return {}
    return dict(rows)


def account_origins(case_id: str, accounts: list[str]) -> dict[str, dict[str, list[list]]]:
    """Where each account was seen, over its flagged events: `hosts` - the
    computers whose logs hold them (`hostname`, the machine that wrote the
    event) - and `sources` - the addresses they came from (`srcip`), each as
    [[value, events], ...], most events first. "NT AUTHORITY\\SYSTEM" or a local
    "Administrator" is a different account on every computer, so a ranking that
    names one must say which computers it means and from where (the user,
    2026-10-27). Its own query, not part of risk_scores(): that one feeds the
    narrative's prompt, which must not move."""
    if not accounts or not db_path(case_id).exists():
        return {}
    con = connect(case_id, read_only=True)
    out: dict[str, dict[str, list[list]]] = {}
    try:
        for key, column in (("hosts", "hostname"), ("sources", "srcip")):
            rows = con.execute(
                f"""
                SELECT r.username, r.{column}, count(DISTINCT r.row_id) AS n
                FROM findings f
                JOIN raw_events r USING (row_id)
                WHERE r.username IN (SELECT unnest(?)) AND r.{column} IS NOT NULL AND r.{column} <> ''
                GROUP BY r.username, r.{column}
                ORDER BY r.username, n DESC, r.{column}
                """,
                [accounts],
            ).fetchall()
            for user, value, n in rows:
                out.setdefault(user, {"hosts": [], "sources": []})[key].append([value, n])
    finally:
        con.close()
    return out


def source_profiles(case_id: str, ips: list[str], limit: int = 20) -> list[dict]:
    """Per-source behavioural profile, computed over every row of the case.

    The findings sent to the model say *what* a source did; this says how it
    behaved over time, which is what separates an account's own user from an
    intruder. Without it the model had "login success from 171.100.141.170,
    count 20" and no way to tell 20 logins spread over four working days
    (the owner) from 12 logins inside one hour (not the owner) - so it
    guessed, and guessed alarming.

    Costs one query and ~15 tokens per source in the prompt; the input side
    is not the capped resource.
    """
    if not ips or not db_path(case_id).exists():
        return []
    con = connect(case_id, read_only=True)
    try:
        placeholders = ", ".join("?" * len(ips))
        rows = con.execute(
            f"""
            SELECT srcip,
                   count(*)                                        AS events,
                   count(*) FILTER (WHERE action = 'auth_success') AS auth_ok,
                   count(*) FILTER (WHERE action = 'auth_failed')  AS auth_fail,
                   count(*) FILTER (WHERE verdict = 'allow')       AS allowed,
                   -- Shares rules.DENY_VERDICTS rather than restating it: the
                   -- hand-copied list here was missing reset-both,
                   -- reset-client, reset-server and block-url, so the deny
                   -- counts in the table handed to the model undercounted
                   -- every Palo Alto reset.
                   count(*) FILTER (WHERE verdict IN {DENY_VERDICTS}) AS denied,
                   count(DISTINCT date_trunc('day', ts))           AS days_active,
                   date_diff('day', min(ts), max(ts))              AS span_days,
                   min(ts)::VARCHAR                                AS first_seen,
                   max(ts)::VARCHAR                                AS last_seen
            FROM raw_events
            WHERE srcip IN ({placeholders})
            GROUP BY srcip
            ORDER BY count(*) DESC, srcip
            LIMIT ?
            """,
            [*ips, limit],
        ).fetchall()
        cols = ["srcip", "events", "auth_ok", "auth_fail", "allowed", "denied",
                "days_active", "span_days", "first_seen", "last_seen"]
        return [dict(zip(cols, r)) for r in rows]
    finally:
        con.close()
