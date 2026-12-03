"""Severity: what level a finding is, and why - each step backed by a standard.

Two layers, applied in this order after the rules have run:

1. **Behaviour -> level (Sigma).** Every rule declares one of the five levels
   of the Sigma rules specification (v2.1.0, `level` field), chosen by that
   spec's own definitions:

     informational  enrichment only; "no case or alert should be triggered"
     low            "notable event but rarely an incident"; matters in volume
                    or in combination with other events
     medium         "relevant event that should be reviewed manually on a
                    more frequent basis"
     high           "should trigger an internal alert and requires a prompt
                    review"
     critical       "highly relevant event that indicates an incident" -
                    reserved for when the probability "borders certainty"

   The per-rule choice lives next to the rule (`rules.RULE_LEVEL`). No single
   rule is `critical`: one log event almost never reaches near-certainty on
   its own, which is exactly what layer 2 is for.

   A row the firewall refused is capped at `medium`, whatever the rule. In the
   ODNI Cyber Threat Framework a blocked attempt never crossed the intrusion
   boundary between Engagement and Presence, so it cannot be a prompt-review
   alert on its own (a C2 beacon that was denied every time is an attempt,
   not an established channel).

2. **Attack path -> escalation (ODNI CTF progression).** A finding is raised
   when the path it sits on shows the attack crossed the intrusion boundary
   (Presence) or went on to Effect. Each pattern is a sentence an analyst
   can check against the rows, and raises to the level its evidence earns:

     credential-compromise  high. A source brute-forced an account (R2000)
                            and later logged in to it from that same source -
                            T1110 -> T1078. The login is R2008; this raises
                            the attack's own rows to match. Not critical: the log cannot tell
                            an attacker who guessed the password from an
                            owner who mistyped it three times, and Sigma keeps
                            critical for near-certainty.
     attack-breadth         high. One source or account is reached by three
                            or more ATT&CK tactics from four or more rules
                            within 7 days - Splunk Enterprise Security's risk
                            incident rule "ATT&CK Tactic Threshold Exceeded
                            for Object Over Previous 7 days" (`mitre_tactic_id_
                            count >= 3 and source_count >= 4`), its numbers
                            unchanged. Refused rows neither count nor rise.
     compromised-host       critical. One source host shows two *different*
                            Presence/Effect behaviours: beaconing (R2007),
                            allowed traffic to a known-bad address (R3003),
                            allowed malware-flagged traffic (R3002) or a large
                            outbound transfer (R3001), counted only where the
                            firewall let them through. Each has an innocent
                            reading alone; two independent ones on the same
                            host do not.

   Escalated rows are recorded in `escalations` (row_id, rid, pattern) and
   their `findings.lvl` raised to the pattern's weight, so everything that
   orders or scores by `lvl` (the graph, risk ranking, the AI's top-N) sees
   the escalation without knowing it exists.

`findings.lvl` holds the level's *weight*, not a free number: each level is
worth twice the one below it, so in `graph_queries.risk_scores()` one `high` finding
outweighs a `medium` and a `low` together. The weight only orders and scores;
the label shown anywhere is always `level_of(lvl)`.
"""

import duckdb

LEVELS = ("informational", "low", "medium", "high", "critical")

WEIGHT = {"informational": 1, "low": 2, "medium": 4, "high": 8, "critical": 16}

# Patterns that raise a finding, with the level they raise it to and the
# one-line reason the UI shows. Keep the wording factual - it is quoted to
# the analyst as the why.
PATTERNS = {
    "credential-compromise": (
        "high",
        "This source brute-forced the account, then logged in to it",
    ),
    "compromised-host": (
        "critical",
        "This host shows two or more different post-intrusion behaviours",
    ),
    "attack-breadth": (
        "high",
        "This source or account was reached by three or more ATT&CK tactics from four or more rules "
        "within 7 days",
    ),
}

# Splunk ES's tactic threshold (docs/standards/siem-detection-methods.md section 8), as its SPL has it.
BREADTH_TACTICS, BREADTH_RULES, BREADTH_DAYS = 3, 4, 7


def level_of(lvl: int | None) -> str | None:
    """The Sigma level for a stored weight."""
    if lvl is None:
        return None
    for name in reversed(LEVELS):
        if lvl >= WEIGHT[name]:
            return name
    return "informational"


# Everything an authentication attack leaves on the (source, account) pair.
# Single sign-in events are not findings since 2026-10-20 (rules.py, layer A);
# the successful login itself is R2008, which is already high.
_AUTH_RULES = "('R2000', 'R2005', 'R2006', 'R2008', 'R2009')"


def _breadth_sql(con) -> str:
    """P8, Splunk RBA's tactic rule: the findings of a source or an account (the entity its finding is
    keyed on) within any 7 days that reach BREADTH_TACTICS tactics from BREADTH_RULES distinct rules.
    A finding's tactics are rule_meta.finding_tactics' (a SigmaHQ rule's its author's), written to a
    temp table first; a finding with no technique still counts as a rule. Measured 2026-11-27 on
    Mekong (2 entities), the blind quarter (9), bruteforce-pivot (2), Lotus (0): every finding in every
    window an attack's."""
    from ..store import db
    from .rule_meta import finding_tactics
    from .rules import DENY_VERDICTS

    con.execute("CREATE OR REPLACE TEMP TABLE fa_tactics (rid VARCHAR, mitre VARCHAR[], tactic VARCHAR)")
    pairs = con.execute("SELECT DISTINCT rid, coalesce(mitre, []::VARCHAR[]) FROM findings").fetchall()
    rows = [(rid, list(m), t) for rid, m in pairs for t in (finding_tactics(rid, list(m)) or [None])]
    if rows:
        con.executemany("INSERT INTO fa_tactics VALUES (?, ?, ?)", rows)   # one row per (rule, tags)
    ks, ku = db.entity_sql(con)
    has_http = "http_status" in db.raw_columns(con)
    not_denied = (
        f"((r.verdict IS NULL AND (r.http_status IS NULL OR r.http_status < 400)) "
        f"OR (r.verdict IS NOT NULL AND r.verdict NOT IN {DENY_VERDICTS}))"
        if has_http
        else f"(r.verdict IS NULL OR r.verdict NOT IN {DENY_VERDICTS})"
    )
    return f"""
        INSERT INTO escalations
        WITH ft AS (
          SELECT f.row_id, f.rid, r.ts, {ks} AS s, {ku} AS u, t.tactic
          FROM findings f JOIN raw_events r USING (row_id)
          JOIN fa_tactics t ON t.rid = f.rid AND t.mitre = coalesce(f.mitre, []::VARCHAR[])
          WHERE r.ts IS NOT NULL AND {not_denied}),
        e AS (SELECT 'src' AS k, s AS v, row_id, rid, ts, tactic,
                     CASE WHEN rid LIKE 'SIGMA-%' THEN 'SIGMA:' || coalesce(tactic, '') ELSE rid END AS src_rule
              FROM ft WHERE s IS NOT NULL
              UNION ALL
              SELECT 'user', u, row_id, rid, ts, tactic,
                     CASE WHEN rid LIKE 'SIGMA-%' THEN 'SIGMA:' || coalesce(tactic, '') ELSE rid END
              FROM ft WHERE u IS NOT NULL),
        w AS (SELECT k, v, ts AS t0,
                     count(DISTINCT tactic) OVER win AS nt, count(DISTINCT src_rule) OVER win AS nr
              FROM e WINDOW win AS (PARTITION BY k, v ORDER BY ts
                                    RANGE BETWEEN CURRENT ROW AND INTERVAL {BREADTH_DAYS} DAY FOLLOWING)),
        q AS (SELECT DISTINCT k, v, t0 FROM w WHERE nt >= {BREADTH_TACTICS} AND nr >= {BREADTH_RULES})
        SELECT DISTINCT e.row_id, e.rid, 'attack-breadth'
        FROM e ASOF JOIN q ON e.k = q.k AND e.v = q.v AND e.ts >= q.t0
        WHERE e.ts <= q.t0 + INTERVAL {BREADTH_DAYS} DAY
    """


def _escalations(has_http: bool = False) -> list[tuple[str, str]]:
    # Imported here, not at the top: rules imports this module for WEIGHT.
    from .rules import DENY_VERDICTS, generic_sql

    # Rows that make a host's compromise likely, counted only where the
    # firewall let them through - a beacon or malware download that was
    # refused every time never crossed the intrusion boundary. A product rule
    # counts as the generic rule it matches the same behaviour as (PAN-MAL-1 is
    # R2007's beaconing), so one behaviour is one, whichever rule flagged it.
    behaviour = generic_sql("f.rid")
    not_denied = (
        f"((r.verdict IS NULL AND (r.http_status IS NULL OR r.http_status < 400)) "
        f"OR (r.verdict IS NOT NULL AND r.verdict NOT IN {DENY_VERDICTS}))"
        if has_http
        else f"(r.verdict IS NULL OR r.verdict NOT IN {DENY_VERDICTS})"
    )
    post_intrusion = (
        f"(({behaviour} IN ('R2007', 'R3003', 'R3002', 'R3001', 'R3007', 'R3008', 'R3009', 'R4004') "
        f"  AND {not_denied}) "
        f" OR f.rid IN ('WIN-HOST-2', 'WIN-HOST-4') "
        f" OR (f.rid IN ('WIN-MAL-2', 'WIN-HOST-3') AND coalesce(f.lvl, {WEIGHT['high']}) >= {WEIGHT['high']}))"
    )
    return [
        # The success must come *after* the attack started (within 24h), from the
        # attacking source itself: the owner logging in from their usual
        # address while someone else sprays the account is not a compromise
        # (the Azure case, gotcha #13) - which is why this pairs on the
        # source, not the account. Covers both single-account brute-force (R2000)
        # and password spraying (R2009 / *-BRUTE-2). Not a pair that signed in
        # before the failures began (Q140, Javed & Paxson §4.2).
        ("credential-compromise", f"""
            INSERT INTO escalations
            SELECT f.row_id, f.rid, 'credential-compromise'
            FROM findings f
            JOIN raw_events r USING (row_id)
            JOIN (
                SELECT DISTINCT a.srcip, a.u_lo
                FROM (
                    SELECT r.srcip, lower(r.username) AS u_lo,
                           min(r.ts) AS first_attack, max(r.ts) AS last_attack
                    FROM findings f
                    JOIN raw_events r USING (row_id)
                    WHERE {behaviour} IN ('R2000', 'R2009')
                      AND r.srcip IS NOT NULL AND r.username IS NOT NULL
                    GROUP BY r.srcip, lower(r.username)
                ) a
                JOIN raw_events s
                  ON s.srcip = a.srcip AND lower(s.username) = a.u_lo
                WHERE s.action = 'auth_success'
                  AND s.ts > a.first_attack
                  AND s.ts <= a.last_attack + INTERVAL 24 HOUR
                  AND NOT EXISTS (SELECT 1 FROM raw_events o
                                  WHERE o.srcip = a.srcip AND lower(o.username) = a.u_lo
                                    AND o.action = 'auth_success' AND o.ts < a.first_attack)
            ) hit ON r.srcip = hit.srcip AND lower(r.username) = hit.u_lo
            WHERE {behaviour} IN {_AUTH_RULES}
        """),
        # Two *different* post-intrusion behaviours on the same host within 7 days
        # (untimed fallback if ts IS NULL): one beaconing pair produces hundreds of
        # R2007 rows and is still a single behaviour.
        ("compromised-host", f"""
            INSERT INTO escalations
            WITH ev AS (
                SELECT f.row_id, f.rid, r.ts,
                       coalesce(nullif(f.entity_src, ''), r.srcip,
                                nullif(upper(split_part(coalesce(r.hostname, ''), '.', 1)), '')) AS host_key,
                       {behaviour} AS beh
                FROM findings f
                JOIN raw_events r USING (row_id)
                WHERE {post_intrusion}
            ),
            ev_k AS (SELECT * FROM ev WHERE host_key IS NOT NULL),
            w AS (
                SELECT host_key, ts AS t0,
                       count(DISTINCT beh) OVER (
                           PARTITION BY host_key ORDER BY ts
                           RANGE BETWEEN CURRENT ROW AND INTERVAL {BREADTH_DAYS} DAY FOLLOWING
                       ) AS nb
                FROM ev_k WHERE ts IS NOT NULL
            ),
            q AS (SELECT DISTINCT host_key, t0 FROM w WHERE nb >= 2),
            timed AS (
                SELECT e.row_id, e.rid
                FROM ev_k e ASOF JOIN q ON e.host_key = q.host_key AND e.ts >= q.t0
                WHERE e.ts IS NOT NULL AND e.ts <= q.t0 + INTERVAL {BREADTH_DAYS} DAY
            ),
            untimed AS (
                SELECT e.row_id, e.rid
                FROM ev_k e
                JOIN (SELECT host_key FROM ev_k WHERE ts IS NULL
                      GROUP BY host_key HAVING count(DISTINCT beh) >= 2) u
                  ON e.host_key = u.host_key
                WHERE e.ts IS NULL
            )
            SELECT DISTINCT row_id, rid, 'compromised-host'
            FROM (SELECT * FROM timed UNION ALL SELECT * FROM untimed)
        """),
    ]


def escalate(con: duckdb.DuckDBPyConnection) -> dict[str, int]:
    """Layer 2: raise findings on a successful attack path.
    Returns {pattern: findings escalated} for the manifest."""
    from ..store import db
    has_http = "http_status" in db.raw_columns(con)
    out: dict[str, int] = {}
    for name, sql in _escalations(has_http=has_http) + [("attack-breadth", _breadth_sql(con))]:
        before = con.execute("SELECT count(*) FROM escalations").fetchone()[0]
        con.execute(sql)
        after = con.execute("SELECT count(*) FROM escalations").fetchone()[0]
        if after > before:
            out[name] = after - before
    # Only ever raises: a finding two patterns touch keeps the higher one.
    whens = " ".join(f"WHEN '{p}' THEN {WEIGHT[lvl]}" for p, (lvl, _) in PATTERNS.items())
    con.execute(
        f"""
        UPDATE findings SET lvl = greatest(findings.lvl, e.w)
        FROM (SELECT row_id, rid, max(CASE pattern {whens} END) AS w
              FROM escalations GROUP BY row_id, rid) e
        WHERE findings.row_id = e.row_id AND findings.rid = e.rid
        """
    )
    return out


def summary(con: duckdb.DuckDBPyConnection) -> dict:
    """Rows per level, each row counted once at its highest level (a row can
    match several rules - gotcha #6). Shape kept from the old 0-15 summary so
    manifests written before the change still read."""
    cuts = ", ".join(
        f"count(*) FILTER (WHERE lvl >= {WEIGHT[name]}"
        + (f" AND lvl < {WEIGHT[LEVELS[i + 1]]}" if i + 1 < len(LEVELS) else "")
        + f") AS {name}"
        for i, name in enumerate(LEVELS)
    )
    row = con.execute(
        f"""
        SELECT coalesce(max(lvl), 0) AS max_lvl, {cuts}
        FROM (SELECT row_id, max(lvl) AS lvl FROM findings GROUP BY row_id)
        """
    ).fetchone()
    out = {"max_lvl": row[0], "max_level": level_of(row[0]) if row[0] else None}
    out.update(zip(LEVELS, row[1:]))
    return out
