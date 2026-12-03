"""The sign-in rules every product with sign-ins shares (docs/specs/per_product_rules.md D18, D19).

Written once on a product's **attempts**, not its events: one row per attempt to sign in, however
many log lines record it - Windows' 4625 + a DC's 4771 / 4776 (gotcha #65), sshd's "Invalid user"
before its "Failed password", rsyslog's "message repeated N times". Each product builds its attempts
(its own documentation, its own quirks) into TEMP TABLE `<t>_attempts`

    attempt_id BIGINT, ts TIMESTAMP, account VARCHAR, outcome 'fail' | 'success',
    source VARCHAR, source_kind 'address' | 'workstation' | 'console', rows BIGINT[]

and `<t>_attempt_rows` (attempt_id, row_id) - the evidence rows a finding names. The rules below
then read nothing else, so a behaviour has one definition whichever product logged it:

  B1 <P>-BRUTE-1  one account, one source, failures in an hour above the evidence's own line
                  (sign-in episodes that ended in a success; Javed & Paxson 2013 §3.1)
  B2 <P>-BRUTE-2  one source, many accounts - TRW over accounts (Jung et al. 2004 §4, adapted)
  B3 <P>-BRUTE-3  one account, several sources in an hour (computer accounts "...$" left out)
  B5 <P>-BRUTE-4  low-and-slow: CUSUM over the site's failures per 100 attempts (Javed & Paxson §4.1)
  B4 <P>-AUTH-1   a success from a source B1-B3 flagged, for that account or any the sprayer tried

The SQL, the lines and their records are those of the Windows rules (story 5a / 5d,
docs/specs/windows_rules.md), moved here unchanged on 2026-11-27 - Windows' findings must not move.
"""

import math

from . import lines
from .severity import WEIGHT

MIN_FAILURES = 2   # B1: one failed sign-in is an event, not guessing (D14)
MIN_SOURCES = 2    # B3: "from one or more remote IPs" - several, so at least two
B5_DELTA = 1       # the shift to detect: one more failure per 100 attempts (Q88; the paper's 10 never sees W3)


def sshd_attempts(t: str) -> str:
    """OpenSSH's sign-ins as attempts (Linux, VMware ESXi - its auth.log is sshd / PAM lines), from
    the decoded rows (decode._SSHD_PATTERNS, OpenSSH auth.c / auth-pam.c):

    - a "Failed password ..." / "error: PAM: Authentication failure ..." is a failed attempt,
      "Accepted ..." a success; pam_unix's own report of the same check is not an attempt
      (`pam_auth_failure`, gotcha #57);
    - "Invalid user X from A" is sshd noting an unknown name as the client connects; the password
      tries that follow are "Failed password for invalid user X from A". The notice joins the first
      such failure of the same sshd process (else the same address and name) within 60 s - one
      attempt, its two lines. A notice with no failure after it is a failed attempt of its own (the
      name was tried; trying names that do not exist is part of spraying, R2009's reading);
    - rsyslog's "message repeated N times: [ ... ]" is N attempts of one line.
    """
    return f"""
    CREATE OR REPLACE TEMP TABLE {t}_attempts AS
    WITH e AS (
      SELECT row_id, ts, lower(username) AS account, srcip AS source, action,
             nullif(regexp_extract(raw, 'sshd\\[([0-9]+)\\]', 1), '') AS pid,
             least(99999, greatest(1, coalesce(try_cast(
               regexp_extract(raw, 'message repeated ([0-9]+) times', 1) AS INT), 1))) AS times
      FROM product_events
      WHERE action IN ('auth_failed', 'auth_success', 'invalid_user') AND ts IS NOT NULL
        AND username IS NOT NULL AND username <> '' AND srcip IS NOT NULL
    ),
    fold AS (
      SELECT i.row_id AS notice, arg_min(f.row_id, f.ts) AS fail_row
      FROM e i JOIN e f ON i.action = 'invalid_user' AND f.action = 'auth_failed'
                       AND f.account = i.account AND f.source = i.source
                       AND f.ts BETWEEN i.ts AND i.ts + INTERVAL 60 SECOND
                       AND (i.pid IS NULL OR f.pid IS NULL OR f.pid = i.pid)
      GROUP BY i.row_id
    ),
    one AS (
      SELECT e.*, list_concat([e.row_id], coalesce(n.notices, [])) AS rows
      FROM e
      LEFT JOIN (SELECT fail_row, list(notice ORDER BY notice) AS notices FROM fold GROUP BY fail_row) n
        ON n.fail_row = e.row_id
      WHERE e.row_id NOT IN (SELECT notice FROM fold)
    )
    SELECT row_id * 100000 + k AS attempt_id, ts, account,
           CASE WHEN action = 'auth_success' THEN 'success' ELSE 'fail' END AS outcome,
           source, 'address' AS source_kind, rows
    FROM one, range(one.times) AS r(k)
    """


def row_attempts(t: str) -> str:
    """A log that writes one line per sign-in attempt (Microsoft Entra ID: the MFA events of one
    sign-in "appear as one line item", Sign-in log activity details): each `auth_failed` /
    `auth_success` row is an attempt. Accounts compared lower-cased (Entra reports "Joe@x" and
    "joe@x" as one person, R2009's reading)."""
    return f"""
    CREATE OR REPLACE TEMP TABLE {t}_attempts AS
    SELECT row_id AS attempt_id, ts, lower(username) AS account,
           CASE WHEN action = 'auth_success' THEN 'success' ELSE 'fail' END AS outcome,
           srcip AS source, 'address' AS source_kind, [row_id] AS rows
    FROM product_events
    WHERE action IN ('auth_failed', 'auth_success') AND ts IS NOT NULL
      AND username IS NOT NULL AND username <> '' AND srcip IS NOT NULL
    """


def _params(rec: dict, unit: str) -> dict:
    if rec["method"] == "no-line":
        note = f"no line: {rec['members']} legitimate {unit}, minimum {rec['minimum']:g}"
    else:
        note = f"line above {rec['above']:g} and at least {rec['minimum']:g}, from {rec['members']} legitimate {unit}"
    return {"above": rec["above"], "minimum": rec["minimum"], "note": note}


def build(product: str, prefix: str, t: str, attempts_sql: str) -> dict:
    """The sign-in rules of one product. `attempts_sql` creates TEMP TABLE `<t>_attempts` (the
    columns above) from the product's rows (`product_events`); `<t>_attempt_rows` is derived."""
    A, AR = f"{t}_attempts", f"{t}_attempt_rows"
    b1, b2, b3, b4, a1 = (f"{prefix}-BRUTE-1", f"{prefix}-BRUTE-2", f"{prefix}-BRUTE-3", f"{prefix}-BRUTE-4",
                          f"{prefix}-AUTH-1")

    def attempts(con) -> None:
        con.execute(attempts_sql)
        con.execute(f"CREATE OR REPLACE TEMP TABLE {AR} AS SELECT attempt_id, unnest(rows) AS row_id FROM {A}")

    # B1's legitimate members: each sign-in episode that ended in a success - the
    # failures of that account from that source in the hour before the success and
    # after its previous one (Q66). Only episodes with a failure in them: an episode
    # of none says nothing about how often people mistype.
    episodes = f"""
    WITH s AS (
      SELECT account, source, ts,
             lag(ts) OVER (PARTITION BY account, source ORDER BY ts) AS prev
      FROM {A} WHERE outcome = 'success'
    )
    SELECT count(*) AS v
    FROM s JOIN {A} f
      ON f.outcome = 'fail' AND f.account = s.account AND f.source = s.source
     AND f.ts < s.ts AND f.ts >= s.ts - INTERVAL 1 HOUR AND (s.prev IS NULL OR f.ts > s.prev)
    GROUP BY s.account, s.source, s.ts
    """

    # B3's legitimate members: accounts (not computers), over the failures that were
    # followed by a success of the same account from the same source within the hour
    # - the owner's own mistypes; v = the most distinct such sources in any hour.
    owner_failures = f"""
    WITH f AS (
      SELECT f.* FROM {A} f
      WHERE f.outcome = 'fail' AND NOT f.account LIKE '%$'
        AND EXISTS (SELECT 1 FROM {A} s
                    WHERE s.outcome = 'success' AND s.account = f.account AND s.source = f.source
                      AND s.ts > f.ts AND s.ts <= f.ts + INTERVAL 1 HOUR)
    ),
    w AS (
      SELECT account, (SELECT count(DISTINCT g.source) FROM f g
                       WHERE g.account = f.account AND g.ts BETWEEN f.ts AND f.ts + INTERVAL 1 HOUR) AS n
      FROM f
    )
    SELECT max(n) AS v FROM w GROUP BY account
    """

    def prepare_brute_1(con):
        attempts(con)
        rec = lines.evidence_line(con, episodes, MIN_FAILURES,
                                  "sign-in episodes (account, source) that ended in a success; value = "
                                  "failed attempts in the hour before the success")
        return _params(rec, "episodes"), rec

    def prepare_brute_2(con):
        attempts(con)
        # TRW over accounts (Jung et al. 2004 §4, adapted from hosts to accounts -
        # per_product_rules.md B2): each source's first attempt at each account it
        # tries is a success or a failure.
        con.execute(f"""
            CREATE OR REPLACE TEMP TABLE trw_{t}_accounts_walk AS
            WITH tried AS (
              SELECT source AS srcip, account, ts, attempt_id, outcome = 'fail' AS failed,
                     row_number() OVER (PARTITION BY source, account ORDER BY ts, attempt_id) AS k
              FROM {A})
            SELECT srcip, account AS dstip, ts, failed,
                   row_number() OVER (PARTITION BY srcip ORDER BY ts, attempt_id) AS n
            FROM tried WHERE k = 1""")
        rec = lines.decide(con, f"trw_{t}_accounts")
        rec["population"] = "sign-in sources; target = each account a source tries (TRW on accounts)"
        return {}, rec

    def prepare_brute_3(con):
        attempts(con)
        rec = lines.evidence_line(con, owner_failures, MIN_SOURCES,
                                  "accounts (computer accounts left out) whose failures were followed by a "
                                  "success from the same source within the hour; value = most distinct "
                                  "such sources in any hour")
        return _params(rec, "accounts"), rec

    def prepare_brute_4(con):
        """B5 low-and-slow (W-D5, Q88): Javed & Paxson's site analyzer over the case's attempts.
        Writes TEMP TABLE <t>_b5_epochs (epoch, first_event, last_event, start_ts, end_ts) - the
        coordinated attack epochs - and <t>_b5_attempts (attempt_id, event_no)."""
        attempts(con)
        n, delta = lines.CUSUM_N, B5_DELTA
        # The paper runs on data "filtered to remove high-rate brute-forcers that can be detected
        # pointwise" (§3.1, Fig. 5, footnote 3): the attempts B1-B3 flagged are left out.
        att = con.execute(f"""
            SELECT attempt_id, ts, source, outcome = 'fail' FROM {A} a
            WHERE NOT EXISTS (SELECT 1 FROM findings f JOIN {AR} r ON r.row_id = f.row_id
                              WHERE r.attempt_id = a.attempt_id
                                AND f.rid IN ('{b1}', '{b2}', '{b3}'))
            ORDER BY ts, attempt_id""").fetchall()
        # §5's cleaning: sources that never succeed, and sources failing >= 95% of >= 20 attempts.
        per = {}
        for _, _, src, failed in att:
            f, tt = per.get(src, (0, 0))
            per[src] = (f + failed, tt + 1)
        dropped = {s for s, (f, tt) in per.items() if f == tt or (tt >= 20 and f / tt >= 0.95)}
        # ... and automations (§5): a source's attempts in a 3-day window, when there are >= 50 and
        # their clock is not a person's - a job with a stale password is a misconfigured automation.
        t0 = att[0][1] if att else None
        windows = {}
        for a in att:
            windows.setdefault((a[2], (a[1] - t0).days // lines.AUTOMATION_WINDOW_DAYS), []).append(a[1])
        machine = {k for k, ts in windows.items() if len(ts) >= lines.AUTOMATION_MIN and lines.automated(ts)}
        clean = [a[3] for a in att if a[2] not in dropped
                 and (a[2], (a[1] - t0).days // lines.AUTOMATION_WINDOW_DAYS) not in machine]
        ys_clean = [sum(clean[i:i + n]) for i in range(0, len(clean) - n + 1, n)]
        events = len(att) // n
        rec = {"method": "cusum", "source": lines.CUSUM_SOURCE, "attempts": len(att), "events": events,
               "normal_events": len(ys_clean), "sources_left_out_of_normal": len(dropped),
               "automation_windows_left_out_of_normal": len(machine),
               "parameters": {"n": n, "delta": delta, "in_control_arl_target": lines.CUSUM_ARL}}
        con.execute(f"CREATE OR REPLACE TEMP TABLE {t}_b5_epochs (epoch INT, first_event INT, last_event INT, "
                    "start_ts TIMESTAMP, end_ts TIMESTAMP)")
        con.execute(f"CREATE OR REPLACE TEMP TABLE {t}_b5_attempts AS "
                    "SELECT unnest($1::BIGINT[]) AS attempt_id, unnest($2::INT[]) AS event_no",
                    [[a[0] for a in att[:events * n]], [i // n for i in range(events * n)]])
        if len(ys_clean) < lines.MIN_LEGIT:
            rec.update(note=f"{len(ys_clean)} events of {n} ordinary attempts - under {lines.MIN_LEGIT}, "
                            "the normal failure rate cannot be modelled; not run", epochs=0)
            return {"note": rec["note"]}, rec
        fit = lines.beta_binomial(ys_clean, n)
        mu = fit["mean"]
        m = lines.CUSUM_SCALE
        c = max(1, round(m * (mu + delta / 2)))   # m (mu + k), k = delta / 2 to the nearest 1/m (§4.1)
        h, arl_in = lines.cusum_h(fit["pmf"], c, m)
        arl_out = lines.cusum_arl(fit["pmf"], c - m * delta, h, m)
        back = 0 if math.isinf(arl_out) else max(0, round(arl_out) - 1)
        ys = [sum(a[3] for a in att[i * n:(i + 1) * n]) for i in range(events)]
        _, runs = lines.cusum_run(ys, mu, c, h, m)
        epochs = []
        for first, last in runs:
            first = max(0, first - back)
            if epochs and first <= epochs[-1][1] + 1:
                epochs[-1] = (epochs[-1][0], last)
            else:
                epochs.append((first, last))
        # §4.1's singleton filter: still alarming without the source of most failures in the epoch?
        kept = []
        for first, last in epochs:
            fails = {}
            for a in att[first * n:(last + 1) * n]:
                if a[3]:
                    fails[a[2]] = fails.get(a[2], 0) + 1
            top = max(fails, key=fails.get)
            ys_minus = [sum(a[3] and a[2] != top for a in att[i * n:(i + 1) * n]) for i in range(events)]
            flags, _ = lines.cusum_run(ys_minus, mu, c, h, m)
            if any(flags[first:last + 1]):
                kept.append((first, last))
        if kept:
            con.execute(f"INSERT INTO {t}_b5_epochs SELECT unnest($1::INT[]), unnest($2::INT[]), unnest($3::INT[]), "
                        "unnest($4::TIMESTAMP[]), unnest($5::TIMESTAMP[])",
                        [list(range(1, len(kept) + 1)), [f for f, _ in kept], [l for _, l in kept],
                         [att[f * n][1] for f, _ in kept], [att[(l + 1) * n - 1][1] for _, l in kept]])
        note = (f"CUSUM over failures per {n} attempts: normal mean {mu:.2f} from {len(ys_clean)} events "
                f"({fit['fit']}), k = {c / m - mu:.2f}, H = {h / m:g} (in-control ARL {arl_in:.0f} events)")
        rec.update(fit=fit["fit"], mean=round(mu, 4), var=round(fit["var"], 4), rho=round(fit["rho"], 4),
                   k=round(c / m - mu, 4), H=h / m, in_control_arl=None if math.isinf(arl_in) else round(arl_in, 1),
                   out_of_control_arl=None if math.isinf(arl_out) else round(arl_out, 2),
                   epochs=len(kept), singleton_epochs=len(epochs) - len(kept), note=note)
        return {"note": note}, rec

    rules = [
        # B1 password guessing: one account, one source, failures within an hour
        # (T1110.001, DET0551 AN1521-AN1523; Microsoft 4771 / 4776: many 0x18 /
        # 0xC000006A "in a short window" may indicate brute force).
        (b1, f"""
            INSERT INTO findings
            SELECT r.row_id, '{b1}', NULL,
                   'Password guessing against ' || g.account || ' from ' || g.source_kind || ' ' || g.source ||
                   ' (' || g.n || ' failed sign-ins within an hour; ' || $note || ')',
                   ['T1110.001'], g.source, g.account
            FROM (
              WITH f AS (SELECT * FROM {A} WHERE outcome = 'fail'),
              w AS (SELECT attempt_id, account, source, ts,
                           count(*) OVER (PARTITION BY account, source ORDER BY ts
                               RANGE BETWEEN CURRENT ROW AND INTERVAL 1 HOUR FOLLOWING) AS n
                    FROM f),
              hit AS (SELECT * FROM w WHERE n > $above AND n >= $minimum)
              SELECT f.attempt_id, f.account, f.source, any_value(f.source_kind) AS source_kind, max(h.n) AS n
              FROM f JOIN hit h ON h.account = f.account AND h.source = f.source
                               AND f.ts BETWEEN h.ts AND h.ts + INTERVAL 1 HOUR
              GROUP BY f.attempt_id, f.account, f.source) g
            JOIN {AR} r USING (attempt_id)
            QUALIFY row_number() OVER (PARTITION BY r.row_id, g.source, g.account ORDER BY g.n DESC, g.attempt_id) = 1
        """),
        # B2 password spraying: one source failing across many accounts - TRW over
        # accounts decides it (T1110.003, DET0487 AN1336 / AN1339).
        (b2, f"""
            INSERT INTO findings
            SELECT r.row_id, '{b2}', NULL,
                   'Password spray from ' || a.source_kind || ' ' || a.source || ': TRW decided sprayer after ' ||
                   t.n_decided || ' new accounts from ' || strftime(t.episode_start, '%Y-%m-%d %H:%M') ||
                   ' (' || t.hosts || ' accounts tried in the evidence)',
                   ['T1110.003'], a.source, ''
            FROM {A} a
            JOIN trw_{t}_accounts t ON t.srcip = a.source AND t.decision = 'scanner'
            JOIN {AR} r USING (attempt_id)
            WHERE a.outcome = 'fail' AND a.ts >= t.episode_start
            QUALIFY row_number() OVER (PARTITION BY r.row_id, a.source ORDER BY a.attempt_id) = 1
        """),
        # B3 one account failing from several sources within an hour - guessing
        # spread over many addresses (T1110.001, AN1521 "from one or more remote
        # IPs"). Computer accounts ("...$") left out: a machine signs in from its
        # own addresses.
        (b3, f"""
            INSERT INTO findings
            SELECT r.row_id, '{b3}', NULL,
                   'Distributed guessing against ' || g.account || ' from ' || g.n ||
                   ' sources within an hour (' || $note || ')',
                   ['T1110.001'], '', g.account
            FROM (
              WITH f AS (SELECT * FROM {A} WHERE outcome = 'fail' AND NOT account LIKE '%$'),
              w AS (SELECT f.attempt_id, f.account, f.ts,
                           (SELECT count(DISTINCT g.source) FROM f g
                            WHERE g.account = f.account AND g.ts BETWEEN f.ts AND f.ts + INTERVAL 1 HOUR) AS n
                    FROM f),
              hit AS (SELECT * FROM w WHERE n > $above AND n >= $minimum)
              SELECT f.attempt_id, f.account, max(h.n) AS n
              FROM f JOIN hit h ON h.account = f.account AND f.ts BETWEEN h.ts AND h.ts + INTERVAL 1 HOUR
              GROUP BY f.attempt_id, f.account) g
            JOIN {AR} r USING (attempt_id)
            QUALIFY row_number() OVER (PARTITION BY r.row_id, g.account ORDER BY g.n DESC, g.attempt_id) = 1
        """),
        # B5 low-and-slow guessing (T1110.001; Javed & Paxson §4.1-4.2): the failed attempts of a
        # coordinated epoch whose (source, account) had never signed in before (nor within 5 minutes
        # after — an owner mistyping on a fresh dynamic VPN/DHCP IP and immediately signing in),
        # nor the source as an account one letter away (a forgotten user name, §4.2). Requiring
        # `first_ok <= a.ts + 5 min` ensures a low-and-slow attack that eventually succeeds hours
        # or days later is NOT hidden while preserving zero-FP owner-typo filtering on dynamic IPs.
        (b4, f"""
            INSERT INTO findings
            WITH ok AS (SELECT source, account, min(ts) AS first_ok FROM {A} WHERE outcome = 'success' GROUP BY 1, 2),
            p AS (SELECT a.attempt_id, a.account, a.source, a.source_kind, e.epoch, e.start_ts, e.end_ts
                  FROM {A} a JOIN {t}_b5_attempts b USING (attempt_id)
                  JOIN {t}_b5_epochs e ON b.event_no BETWEEN e.first_event AND e.last_event
                  WHERE a.outcome = 'fail'
                    AND NOT EXISTS (SELECT 1 FROM ok WHERE ok.source = a.source AND ok.first_ok <= a.ts + INTERVAL 5 MINUTE
                                    AND (ok.account = a.account OR levenshtein(ok.account, a.account) = 1))),
            s AS (SELECT epoch, count(*) AS n, count(DISTINCT source) AS sources, count(DISTINCT account) AS accounts
                  FROM p GROUP BY epoch)
            SELECT r.row_id, '{b4}', NULL,
                   'Low-and-slow guessing: failed sign-in for ' || p.account || ' from ' || p.source_kind || ' ' ||
                   p.source || ' during a site-wide rise in failures ' || strftime(p.start_ts, '%Y-%m-%d %H:%M') ||
                   ' - ' || strftime(p.end_ts, '%Y-%m-%d %H:%M') || ' (' || s.n || ' such failures from ' ||
                   s.sources || ' sources against ' || s.accounts || ' accounts; this pair had not signed in before; ' ||
                   $note || ')',
                   ['T1110.001'], '', p.account
            FROM p JOIN s USING (epoch) JOIN {AR} r USING (attempt_id)
            QUALIFY row_number() OVER (PARTITION BY r.row_id, p.account ORDER BY p.epoch, p.attempt_id) = 1
        """),
        # B4 failures, then a success: an account signed in from a source the rules
        # above flagged within 24 hours after the flagged failures - for that account
        # (guessing), or for any account the sprayer tried (T1110 DET0463 AN1275 / AN1276,
        # AN1522, AN1524). A pair that signed in before the failures began is noted as
        # likely the owner (Javed & Paxson §4.2) and capped to medium so owner mistypes
        # do not page at high.
        (a1, f"""
            INSERT INTO findings
            SELECT r.row_id, '{a1}',
                   CASE WHEN EXISTS (SELECT 1 FROM {A} o
                                     WHERE o.outcome = 'success' AND o.account = s.account
                                       AND o.source = s.source AND o.ts < p.first_flag)
                        THEN {WEIGHT['medium']} ELSE NULL END,
                   'Signed in as ' || s.account || ' from ' || s.source || ' after ' || p.rids ||
                   ' flagged failures from that source' ||
                   CASE WHEN EXISTS (SELECT 1 FROM {A} o
                                     WHERE o.outcome = 'success' AND o.account = s.account
                                       AND o.source = s.source AND o.ts < p.first_flag)
                        THEN ' - this account had signed in from this source before the failures began '
                             || '(likely the owner)'
                        ELSE '' END,
                   ['T1078'], s.source, s.account
            FROM {A} s
            JOIN (SELECT a.source, a.account, min(a.ts) AS first_flag, max(a.ts) AS last_flag,
                         string_agg(DISTINCT f.rid, ', ' ORDER BY f.rid) AS rids,
                         bool_or(f.rid = '{b2}') AS spray
                  FROM findings f
                  JOIN {AR} ar ON ar.row_id = f.row_id
                  JOIN {A} a ON a.attempt_id = ar.attempt_id
                  WHERE f.rid IN ('{b1}', '{b2}', '{b3}')
                  GROUP BY a.source, a.account) p
              ON p.source = s.source
             -- A sprayer's own computer account signs in from its address all day (W-D10, Q98):
             -- the spray branch leaves out computer accounts ("...$", Microsoft 4769).
             AND (p.account = s.account OR (p.spray AND coalesce(s.account, '') NOT LIKE '%$'))
            JOIN {AR} r ON r.attempt_id = s.attempt_id
            WHERE s.outcome = 'success'
              AND s.ts > p.first_flag
              AND s.ts <= p.last_flag + INTERVAL 24 HOUR
            QUALIFY row_number() OVER (PARTITION BY r.row_id ORDER BY p.first_flag) = 1
        """),
    ]
    return {
        "RULES": rules,
        "ATTEMPTS": attempts,   # builds <t>_attempts and <t>_attempt_rows (the checks call it)
        "PREPARE": {b1: prepare_brute_1, b2: prepare_brute_2, b3: prepare_brute_3, b4: prepare_brute_4},
        "ENTITY": (b1, b2, b3, b4, a1),
        "LEVEL": {b1: "medium", b2: "medium", b3: "medium", b4: "medium", a1: "high"},
        "LABELS": {b1: "password guessing", b2: "password spray", b3: "distributed guessing",
                   b4: "low-and-slow guessing", a1: "login after failures"},
        # The generic sign-in rules' family (R2) and behaviour (escalations, VERIS).
        "FAMILY": {r: "R2" for r in (b1, b2, b3, b4, a1)},
        "EQUIVALENT": {b1: "R2000", b2: "R2009", b3: "R2005", a1: "R2008"},
        # The generic sign-in rules stop on the product's rows. R2006 (one account, many sources
        # succeeding within an hour) goes with them: on Windows it flagged a domain controller's own
        # machine account signing in from its addresses.
        "SUPERSEDES": ("R2000", "R2005", "R2006", "R2008", "R2009"),
    }
