"""The attack graph in SQL and its risk ranking (gotchas #10, #16, #80): who reached what, as which
account, drawn from the analyst's confirmed groups only; the story of one edge; what a node is,
from the evidence alone; the accumulated risk of each entity.

Moved out of store/db.py on 2026-11-30, the code unchanged (docs/specs/store_split.md).
"""

import ipaddress
import json
import re

from ..detection.rules import RULE_LABELS
from ..detection.severity import WEIGHT, level_of
from ..store.db import _fmt_ts, connect, db_path, entity_sql
from .event_queries import EVENT_TYPES, _listed


_IP_LIKE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


def _kept_sql(con, keys: list[str] | None) -> str:
    """The WHERE term that keeps only the finding groups named in `keys`
    (finding_key); '' for every finding. The attack path is drawn from the
    groups the analyst confirmed (the user, 2026-10-28), and keys are matched on
    the same spelling finding_key() writes."""
    if keys is None:
        return ""
    # One JSON string into a temp table: binding the Python list itself cost
    # 0.43 s for 526 keys (DuckDB 1.5.6), the JSON 0.01 s. A read-only
    # connection may still create a temp table; it goes when the connection closes.
    con.execute("CREATE OR REPLACE TEMP TABLE kept_keys AS "
                "SELECT unnest(from_json(?, '[\"VARCHAR\"]')) AS k", [json.dumps(keys)])
    src, user = entity_sql(con)
    return (f" AND f.rid || '|' || coalesce({src}, '') || '|' || coalesce({user}, '')"
            f" IN (SELECT k FROM kept_keys)")


# An event the analyst confirmed from a lead (docs/specs/attack_tracking.md AT-D7) is drawn beside the
# confirmed groups under this name. No rule rated it, so it carries the middle Sigma level: it
# neither falls off a busy graph's edge budget first nor outranks a rule's high or critical.
ANALYST_RID = "ANALYST"
ANALYST_LABEL = "Confirmed from a lead"


def _kept_events(con, events: list[int] | None) -> bool:
    """`kept_events (row_id)` in the connection: the events the analyst confirmed. True when any."""
    if not events:
        return False
    con.execute("CREATE OR REPLACE TEMP TABLE kept_events AS "
                "SELECT unnest(from_json(?, '[\"BIGINT\"]')) AS row_id", [json.dumps(sorted(set(events)))])
    return True


def account_key(user: str) -> tuple[str, str]:
    """(the account, the spelling): Sysmon writes DOMAIN\\user, a 4769 user@REALM, the Security
    log the bare name - one account, keyed on the bare name in lower case."""
    name = user.rsplit("\\", 1)[-1]
    return name.split("@")[0].lower(), name


def tally_accounts(tally: dict[str, dict[str, int]]) -> list[str]:
    """An edge's accounts from {account: {spelling: events}}: each in the spelling most of its
    events use, the account with most events first (ties by name)."""
    named = [(min(s.items(), key=lambda x: (-x[1], x[0]))[0], sum(s.values())) for s in tally.values()]
    return [a for a, _ in sorted(named, key=lambda a: (-a[1], a[0]))]


def accounts_label(accounts: list[str]) -> str:
    """The end of an edge's label: " · as adm.hd +4 accounts"."""
    if not accounts:
        return ""
    return f" · as {accounts[0]}" + (f" +{len(accounts) - 1} accounts" if len(accounts) > 1 else "")


def build_graph(case_id: str, limit: int | None = 14, keys: list[str] | None = None,
                tally_out: bool = False, events: list[int] | None = None,
                extra_hosts: dict[str, str] | None = None) -> dict:
    """Build the attack graph directly from findings, in SQL.

    The graph is not interpretation - it is structure that already exists in
    the findings table: who talked to whom, under which rule, how often,
    tagged with which technique. Asking the model to re-emit it cost output
    tokens that the narrative needed, capped the edge count at whatever fit
    the budget, and let node names drift from the evidence. Derived here it
    is exact, complete, free, and every edge traces back to real rows.

    Returns the {nodes, edges} shape the frontend already renders. With
    `keys`, only those finding groups are drawn (_kept_sql).

    A row with no destination address went *to the computer that logged it*
    (`hostname`: a Windows logon's Computer, a syslog line's host), so that
    computer is the edge's target and the account rides on the edge
    (`accounts`, "as ..." in the label); only a row with neither - an Entra
    sign-in - still points at the account. An address is drawn as its host
    when the case's Windows events tie it to that one computer
    (_host_addresses, gotcha #80): RDS01's 10.20.0.40 opening FS01 is then
    RDS01 -> FS01, the pivot it is, not two unrelated nodes.

    `tally_out` adds `account_tally` and `rule_label` to each edge, for joining cases.
    `events`: rows the analyst confirmed from a lead, drawn as ANALYST_RID (AT-D7).
    """
    if not db_path(case_id).exists() or (keys == [] and not events):
        return {"nodes": [], "edges": []}

    con = connect(case_id, read_only=True)
    listed: dict[str, str] = {}
    action_rows: list = []
    try:
        kept = _kept_sql(con, keys)
        with_events = _kept_events(con, events)
        own = _host_addresses(con, extra_hosts=extra_hosts)
        rows = con.execute(
            f"""
            SELECT src, dst, dst_host, rid, username,
                   max(lvl), count(*), arg_min(mitre, row_id), min(row_id),
                   min(ts), max(ts), list(DISTINCT fkey ORDER BY fkey)
            FROM ({_graph_rows_sql(con, kept, with_events)})
            GROUP BY src, dst, dst_host, rid, username
            ORDER BY 1, 2, 4, 5 NULLS FIRST
            """
        ).fetchall()
        action_rows = con.execute(
            f"""
            SELECT host, rid, max(lvl), count(*), arg_min(mitre, row_id), min(row_id),
                   min(ts), max(ts), list(DISTINCT fkey ORDER BY fkey)
            FROM ({_host_actions_sql(con, kept, with_events)})
            GROUP BY host, rid
            ORDER BY 1, 3 DESC, 7 NULLS LAST, 2
            """
        ).fetchall()
        # Which feeds list each address, for the node's line under its name (IAI-61).
        listed = _listed(con, {n for src, dst, *_ in rows for n in (src, dst) if _IP_LIKE.match(n or "")})
    finally:
        con.close()

    # Several rules commonly fire on the same pair (a port scan is also a
    # burst of blocks); merge them into one edge rather than drawing
    # parallel lines between the same two nodes.
    pairs: dict[tuple[str, str], dict[str, dict]] = {}
    accounts_of: dict[tuple[str, str], dict[str, dict[str, int]]] = {}
    # When each pair's events happened, and the finding groups behind it (finding_key) - the
    # side panel of the Explore view opens those groups (2026-11-23).
    span: dict[tuple[str, str], list] = {}
    keys_of: dict[tuple[str, str], set[str]] = {}
    hosts = set(own.values())
    for src, dst, dst_host, rid, user, lvl, n, mitre, first, ts_min, ts_max, fkeys in rows:
        if dst_host:
            hosts.add(dst)
        s = span.setdefault((src, dst), [None, None])
        if ts_min is not None and (s[0] is None or ts_min < s[0]):
            s[0] = ts_min
        if ts_max is not None and (s[1] is None or ts_max > s[1]):
            s[1] = ts_max
        # Only finding groups: an event confirmed from a lead (`event|<row>`) is no finding to open.
        keys_of.setdefault((src, dst), set()).update(k for k in fkeys or [] if not k.startswith("event|"))
        h = pairs.setdefault((src, dst), {}).setdefault(
            rid, {"rid": rid, "lvl": lvl, "n": 0, "mitre": list(mitre or []), "first": first})
        h["lvl"] = max(h["lvl"], lvl)
        h["n"] += n
        if first < h["first"]:
            h["mitre"], h["first"] = list(mitre or []), first
        if user and user != dst:
            key, name = account_key(user)
            spellings = accounts_of.setdefault((src, dst), {}).setdefault(key, {})
            spellings[name] = spellings.get(name, 0) + n

    edges = []
    for (src, dst), by_rule in pairs.items():
        hits = sorted(by_rule.values(), key=lambda h: (-h["lvl"], -h["n"]))
        parts = [f"{ANALYST_LABEL if h['rid'] == ANALYST_RID else RULE_LABELS.get(h['rid'], h['rid'])} "
                 f"x{h['n']}" for h in hits[:2]]
        if len(hits) > 2:
            parts.append(f"+{len(hits) - 2} more")
        tally = accounts_of.get((src, dst), {})
        accounts = tally_accounts(tally)
        rule_label = " / ".join(parts)
        label = rule_label + accounts_label(accounts)
        mitre: list[str] = []
        for h in hits:
            for m in h["mitre"]:
                if m and m not in mitre:
                    mitre.append(m)
        edge = {
            "from": src,
            "to": dst,
            "label": label,
            "mitre": mitre[:4],
            "lvl": hits[0]["lvl"],
            "level": level_of(hits[0]["lvl"]),
            "count": sum(h["n"] for h in hits),
            "rules": [h["rid"] for h in hits],
            # A spray's edge holds hundreds: the ten with most events, and how many there were.
            "accounts": accounts[:10],
            "account_count": len(accounts),
            "first": _fmt_ts(span[(src, dst)][0]) or None,
            "last": _fmt_ts(span[(src, dst)][1]) or None,
            "keys": sorted(keys_of.get((src, dst), ())),
        }
        if tally_out:
            # For joining cases (projects.graph): every account with its spellings' event
            # counts, and the label without the accounts, to be relabelled once joined.
            edge["account_tally"] = tally
            edge["rule_label"] = rule_label
        edges.append(edge)

    # Most severe first, so if a busy case overflows the edge budget it is
    # the informational noise that falls off, never the attack.
    edges.sort(key=lambda e: (-e["lvl"], -e["count"]))
    if limit is not None:
        edges = edges[:limit]
    # Assign chronological step numbers (1, 2, ...) over the kept edges so analysts can read the
    # sequence at a glance.
    for step_no, e in enumerate(
        sorted(edges, key=lambda x: (x["first"] is None, x["first"] or "", -x["lvl"], x["from"], x["to"])), 1
    ):
        e["step"] = step_no

    # Host-local confirmed actions (e.g. LSASS dump, Defender tampered, PsExec process creation)
    # that have no srcip or stay on one computer.
    actions_by_host: dict[str, list[dict]] = {}
    for host, rid, lvl, n, mitre, _first_row, ts_min, ts_max, fkeys in action_rows:
        hosts.add(host)
        actions_by_host.setdefault(host, []).append({
            "rid": rid,
            "label": ANALYST_LABEL if rid == ANALYST_RID else RULE_LABELS.get(rid, rid),
            "lvl": lvl,
            "level": level_of(lvl),
            "count": n,
            "mitre": [m for m in (mitre or []) if m][:4],
            "first": _fmt_ts(ts_min) or None,
            "last": _fmt_ts(ts_max) or None,
            "keys": sorted(k for k in (fkeys or []) if not k.startswith("event|")),
        })

    names: list[str] = []
    for e in edges:
        for n in (e["from"], e["to"]):
            if n not in names:
                names.append(n)
    for host in sorted(actions_by_host):
        if host not in names:
            names.append(host)
    targets = {e["to"] for e in edges}
    addresses: dict[str, list[str]] = {}
    for addr, host in sorted(own.items()):
        addresses.setdefault(host, []).append(addr)
    nodes = []
    for n in names:
        node = {"id": n, "label": n, "type": "ip" if _IP_LIKE.match(n) else "entity",
                **node_facts(n, n in targets and n not in hosts, listed.get(n), addresses.get(n))}
        if actions_by_host.get(n):
            node["actions"] = actions_by_host[n]
        nodes.append(node)
    return {"nodes": nodes, "edges": edges}


_NATDST_SQL = ("coalesce(nullif(regexp_extract(r.raw, '(?:^| )tranip=([0-9.]+)', 1), ''), "
               "nullif(nullif(regexp_extract(r.raw, 'xlatedst:\"*([0-9.]+)', 1), ''), '0.0.0.0'))")


def _graph_rows_sql(con, kept: str, events: bool = False) -> str:
    """One row per (finding, event) the attack graph draws, with the edge it belongs to: `src`
    and `dst` as build_graph names them (an address as its host when host_addr ties it to one,
    gotcha #80; DNAT translated destination when present) and the finding's key (`fkey`,
    finding_key's spelling). Needs host_addr (_host_addresses) and, with `kept`, kept_keys
    (_kept_sql) in the connection. With `events`, the analyst's confirmed events too
    (kept_events, _kept_events), keyed `event|<row_id>`."""
    k_src, k_user = entity_sql(con)
    analyst = f"""
            UNION ALL
            SELECT coalesce(hs.host, r.srcip),
                   coalesce(hnat.host, hd.host, {_NATDST_SQL}, r.dstip, r.hostname, r.username),
                   hnat.host IS NOT NULL OR hd.host IS NOT NULL
                     OR ({_NATDST_SQL} IS NULL AND r.dstip IS NULL AND r.hostname IS NOT NULL),
                   '{ANALYST_RID}', r.username, {WEIGHT['medium']}, []::VARCHAR[], r.row_id, r.ts,
                   'event|' || r.row_id
            FROM kept_events k
            JOIN raw_events r USING (row_id)
            LEFT JOIN host_addr hs ON hs.addr = r.srcip
            LEFT JOIN host_addr hd ON hd.addr = r.dstip
            LEFT JOIN host_addr hnat ON hnat.addr = {_NATDST_SQL}
            WHERE r.srcip IS NOT NULL""" if events else ""
    return f"""
        SELECT * FROM (
            SELECT coalesce(hs.host, r.srcip)                           AS src,
                   coalesce(hnat.host, hd.host, {_NATDST_SQL}, r.dstip, r.hostname, r.username) AS dst,
                   hnat.host IS NOT NULL OR hd.host IS NOT NULL
                     OR ({_NATDST_SQL} IS NULL AND r.dstip IS NULL AND r.hostname IS NOT NULL) AS dst_host,
                   f.rid, r.username, f.lvl, f.mitre, r.row_id, r.ts,
                   f.rid || '|' || coalesce({k_src}, '') || '|' || coalesce({k_user}, '') AS fkey
            FROM findings f
            JOIN raw_events r USING (row_id)
            LEFT JOIN host_addr hs ON hs.addr = r.srcip
            LEFT JOIN host_addr hd ON hd.addr = r.dstip
            LEFT JOIN host_addr hnat ON hnat.addr = {_NATDST_SQL}
            WHERE r.srcip IS NOT NULL{kept}{analyst}
        )
        WHERE dst IS NOT NULL AND src <> dst"""


def _host_actions_sql(con, kept: str, events: bool = False) -> str:
    """Confirmed findings and lead events that happened on a single computer (no srcip, or src = dst)
    so host-local post-intrusion actions (LSASS dump, Defender tamper, PsExec process) stay visible
    on their host node."""
    k_src, k_user = entity_sql(con)
    local_cond = (f"(r.srcip IS NULL OR coalesce(hs.host, r.srcip) = "
                  f"coalesce(hnat.host, hd.host, {_NATDST_SQL}, r.dstip, r.hostname, r.username))")
    analyst = f"""
            UNION ALL
            SELECT r.hostname AS host, '{ANALYST_RID}' AS rid, {WEIGHT['medium']} AS lvl,
                   []::VARCHAR[] AS mitre, r.row_id, r.ts, 'event|' || r.row_id AS fkey
            FROM kept_events k
            JOIN raw_events r USING (row_id)
            LEFT JOIN host_addr hs ON hs.addr = r.srcip
            LEFT JOIN host_addr hd ON hd.addr = r.dstip
            LEFT JOIN host_addr hnat ON hnat.addr = {_NATDST_SQL}
            WHERE r.hostname IS NOT NULL AND {local_cond}""" if events else ""
    return f"""
        SELECT r.hostname AS host, f.rid, f.lvl, f.mitre, r.row_id, r.ts,
               f.rid || '|' || coalesce({k_src}, '') || '|' || coalesce({k_user}, '') AS fkey
        FROM findings f
        JOIN raw_events r USING (row_id)
        LEFT JOIN host_addr hs ON hs.addr = r.srcip
        LEFT JOIN host_addr hd ON hd.addr = r.dstip
        LEFT JOIN host_addr hnat ON hnat.addr = {_NATDST_SQL}
        WHERE r.hostname IS NOT NULL AND {local_cond}{kept}{analyst}"""


def edge_events(case_id: str, src: str, dst: str, keys: list[str] | None = None,
                with_accounts: bool = False, events: list[int] | None = None,
                extra_hosts: dict[str, str] | None = None) -> dict:
    """What happened on one edge of the attack graph (src -> dst as build_graph names them):
    each kind of event on it, in the order it first happened, with the programs, ports,
    accounts and verdicts it carried. With `keys`, only those finding groups (the confirmed
    ones, as build_graph is drawn). {"total": distinct events, "summary": [...]}.

    Accounts are counted as build_graph counts them (account_key: DOMAIN\\user and user@REALM
    are one; the edge's own target is not one of its accounts). `with_accounts` adds each
    step's `account_keys`, so a task can join cases without counting an account twice."""
    if not db_path(case_id).exists() or (keys == [] and not events):
        return {"total": 0, "summary": []}
    con = connect(case_id, read_only=True)
    try:
        kept = _kept_sql(con, keys)
        with_events = _kept_events(con, events)
        _host_addresses(con, extra_hosts=extra_hosts)
        con.execute(
            "CREATE OR REPLACE TEMP TABLE edge_rows AS SELECT DISTINCT row_id FROM "
            f"({_graph_rows_sql(con, kept, with_events)}) "
            "WHERE src = ? AND dst = ?", [src, dst])
        total = con.execute("SELECT count(*) FROM edge_rows").fetchone()[0]
        steps = con.execute(
            """
            SELECT r.action, count(*), min(r.ts), max(r.ts),
                   list(DISTINCT r.program ORDER BY r.program) FILTER (WHERE r.program IS NOT NULL),
                   list(DISTINCT r.dstport ORDER BY r.dstport) FILTER (WHERE r.dstport IS NOT NULL),
                   list(DISTINCT r.username) FILTER (WHERE r.username IS NOT NULL AND r.username <> ?),
                   list(DISTINCT r.verdict ORDER BY r.verdict) FILTER (WHERE r.verdict IS NOT NULL)
            FROM edge_rows e
            JOIN raw_events r USING (row_id)
            GROUP BY r.action
            ORDER BY min(r.ts) NULLS LAST, r.action NULLS LAST
            """, [dst]).fetchall()
    finally:
        con.close()
    summary = []
    for a, n, t0, t1, progs, ports, users, verdicts in steps:
        accounts = sorted({account_key(u)[0] for u in users or []})
        step = {"event": EVENT_TYPES.get(a, a) if a else None, "action": a, "count": n,
                "first": _fmt_ts(t0) or None, "last": _fmt_ts(t1) or None,
                "programs": (progs or [])[:5], "program_count": len(progs or []),
                "ports": (ports or [])[:8], "port_count": len(ports or []),
                "account_count": len(accounts), "verdicts": verdicts or []}
        if with_accounts:
            step["account_keys"] = accounts
        summary.append(step)
    return {"total": total, "summary": summary}


def _host_addresses(con, win: bool | None = None, extra_hosts: dict[str, str] | None = None) -> dict[str, str]:
    """address -> the computer it belongs to, as the Windows events say:
      - the computer's own Sysmon 3, its end of a connection - SourceIp when it opened it
        (Initiated true), DestinationIp when it took it;
      - the computer's own account (NAME$) signing in (4624) or asking for a TGT (4768) from
        the address - Windows computers do so from boot on, every day - when a computer of that
        name logged events in the case.
    Only an address one computer claims: a DHCP address two hosts held in turn stays an address,
    and so does a loopback. Also left in the connection as `host_addr`, for build_graph's join;
    a case with no Windows events has none. `win` says whether `win_events` exists, for a
    connection where it is a view over several cases (tracking.py); None looks for the table.
    `extra_hosts` adds cross-case ties for addresses not already mapped locally."""
    con.execute("CREATE OR REPLACE TEMP TABLE host_addr (addr VARCHAR, host VARCHAR)")
    if win is None:
        win = bool(con.execute("SELECT count(*) FROM duckdb_tables() WHERE table_name = 'win_events'").fetchone()[0])
    if win:
        con.execute(
            """
            INSERT INTO host_addr
            WITH own AS (
                SELECT CASE WHEN lower(trim(w.data['Initiated'])) = 'true' THEN r.srcip ELSE r.dstip END AS addr,
                       r.hostname AS host
                FROM raw_events r
                JOIN win_events w USING (row_id)
                WHERE r.action = 'network_connection' AND r.hostname IS NOT NULL
                  AND lower(trim(w.data['Initiated'])) IN ('true', 'false')
                UNION ALL
                SELECT r.srcip, h.hostname
                FROM raw_events r
                JOIN win_events w USING (row_id)
                JOIN (SELECT DISTINCT hostname FROM raw_events WHERE hostname IS NOT NULL) h
                  ON lower(split_part(h.hostname, '.', 1)) =
                     lower(rtrim(split_part(regexp_replace(r.username, '^.*\\\\', ''), '@', 1), '$'))
                WHERE (r.username LIKE '%$' OR r.username LIKE '%$@%')
                  AND ((w.event_id = 4624 AND r.action = 'auth_success')
                       OR (w.event_id = 4768 AND trim(w.data['Status']) = '0x0'))
            )
            SELECT addr, min(host)
            FROM own
            WHERE addr IS NOT NULL AND addr NOT IN ('-', '::1', '0.0.0.0', '::') AND addr NOT LIKE '127.%'
            GROUP BY addr
            HAVING count(DISTINCT lower(split_part(host, '.', 1))) = 1
            """
        )
    own = dict(con.execute("SELECT addr, host FROM host_addr").fetchall())
    if extra_hosts:
        by_short = {h.split(".", 1)[0].lower(): h for h in own.values()}
        added = [(addr, by_short.get(host.split(".", 1)[0].lower(), host))
                 for addr, host in extra_hosts.items() if addr and host and addr not in own]
        if added:
            con.executemany("INSERT INTO host_addr VALUES (?, ?)", added)
            own.update(added)
    return own


# RFC 1918's private blocks, loopback and link-local. Not ipaddress.is_private: that also counts
# the documentation ranges (RFC 5737) as private, where the synthetic quarters put their attackers.
_INTERNAL = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                                                "127.0.0.0/8", "169.254.0.0/16")]


def node_facts(name: str, is_account: bool, listed_by: str | None,
               addresses: list[str] | None = None) -> dict:
    """What the attack graph says about a node (IAI-61): only what the evidence does - an address
    internal or external and the feeds listing it, or an account / host name, a host with the
    addresses its own logs give it. `kind` picks its icon, `external` / `listed_by` its callouts,
    `about` its tooltip. No role such as "domain controller": there is no asset inventory to say
    so (CLAUDE.md, *Decisions*)."""
    if _IP_LIKE.match(name):
        try:
            external = not any(ipaddress.ip_address(name) in net for net in _INTERNAL)
        except ValueError:
            external = True
        about = "external address" if external else "internal address"
        return {"kind": "address", "external": external, "listed_by": listed_by,
                "about": f"{about} · listed by {listed_by}" if listed_by else about}
    # A non-address source is a workstation name (a 4776's); a host target is the computer that
    # logged the event; any other target is the account signed in to.
    kind = "account" if is_account else "host"
    about = f"{kind} · {', '.join(addresses)}" if addresses else kind
    return {"kind": kind, "external": False, "listed_by": None, "about": about}


# Roles an entity can play in a finding. Scored separately because a
# source-filtered export (see CLAUDE.md gotcha #9) has exactly one srcip -
# ranking sources there is meaningless while ranking destinations is not.
_RISK_ROLES = {"sources": "srcip", "destinations": "dstip", "accounts": "username"}


def risk_scores(case_id: str, limit: int = 8, keys: list[str] | None = None) -> dict:
    """Risk-based ranking: accumulate finding severity per entity.

    Borrowed from how modern SIEMs triage - instead of treating every rule
    hit as its own alert, sum the severity an entity attracts across all
    rules and rank by that. With 25,579 findings on one file, "which rule
    fired" is not an answer to "where do I look first"; this is.

    Returns {"sources": [...], "destinations": [...], "accounts": [...]},
    each a list of {entity, score, findings, rules, max_lvl} sorted by score.
    With `keys`, only those finding groups are scored (_kept_sql).
    """
    if not db_path(case_id).exists() or keys == []:
        return {role: [] for role in _RISK_ROLES}

    con = connect(case_id, read_only=True)
    out: dict[str, list[dict]] = {}
    try:
        kept = _kept_sql(con, keys)
        for role, column in _RISK_ROLES.items():
            # Score per rule, then sum - with the per-rule count dampened by a
            # log. A flat sum(lvl) ranks purely by volume: on the customer's
            # beaconing case it put a scanned host with three noisy rules
            # (score 79,500) above the actual C2 destination. Diminishing
            # returns on repeats, and one term per distinct rule, ranks by
            # "how many different ways is this entity implicated" instead.
            rows = con.execute(
                f"""
                WITH per_rule AS (
                    SELECT r.{column} AS entity,
                           f.rid      AS rid,
                           max(f.lvl) AS lvl,
                           count(*)   AS n
                    FROM findings f
                    JOIN raw_events r USING (row_id)
                    WHERE r.{column} IS NOT NULL AND r.{column} <> ''{kept}
                    GROUP BY r.{column}, f.rid
                )
                SELECT entity,
                       cast(round(sum(lvl * (1 + ln(n)))) AS BIGINT) AS score,
                       sum(n)               AS findings,
                       max(lvl)             AS max_lvl,
                       list(DISTINCT rid)   AS rules
                FROM per_rule
                GROUP BY entity
                ORDER BY score DESC, entity
                LIMIT ?
                """,
                [limit],
            ).fetchall()
            out[role] = [
                {"entity": e, "score": sc, "findings": n, "max_lvl": mx,
                 "max_level": level_of(mx),
                 "rules": sorted(rl)}
                for e, sc, n, mx, rl in rows
            ]
    finally:
        con.close()
    return out
