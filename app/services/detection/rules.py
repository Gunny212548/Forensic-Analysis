"""Detection rules, expressed as SQL over the canonical raw_events table.

Each rule is one INSERT ... SELECT that writes matching rows into findings.
Correlation rules (repeated failures, port scans) are just a join against a
GROUP BY ... HAVING subquery, which is where SQL pays off: they run in
milliseconds over millions of rows instead of building dictionaries of every
event in Python.

A single row can match several rules and get several findings - that is
intentional (a login failure that is also part of a brute-force burst is
both).

Rules insert lvl as NULL. The level is declared once per rule in RULE_LEVEL
(a Sigma level) and written by apply_rules(), then raised by
severity.escalate() for findings on a successful attack path.

Rule id conventions:
  R2xxx  correlation / aggregate
  R3xxx  single-event, network/firewall

What is a rule and what is not (docs/specs/rules_review.md, the user's D12/D13 of
2026-10-20). A rule answers "does this fit a known attack pattern?" - layer B.
"What is this event?" (layer A) is the event's own `action` / `verdict`,
written by the log source profile; the former R1000-R1004 named exactly that
and made every login a finding to review, so they are gone. "Is it unusual
here?" (layer C) is a fact shown on the event (event_queries.list_raw), never a finding;
R2001 (refused repeatedly), R3000 (the vendor's app risk) and R3006 (a listed
scanner refused) moved there. Their metadata stays in rule_meta.py, status
`deprecated`, so cases processed before still show what their findings were.

Correlation rules use exact sliding time windows via `ASOF JOIN` / backward
`RANGE` windows (with untimed fallbacks where applicable).
"""

import duckdb

from ..ingest.products import PRODUCTS
from .common import DENY_VERDICTS, IPV4_RE, NON_PUBLIC_IPV4_RE  # noqa: F401 - re-exported
from .severity import WEIGHT

# IPV4_RE / NON_PUBLIC_IPV4_RE (common.py): what R2007 treats as a public IPv4 destination,
# written into its SQL below verbatim (tests/check_profiles.py checks it).

# R2009: distinct accounts one source failed against. Measured 2026-10-20 over
# every source with a failed sign-in in the store and in the Entra export
# KM23 (rules_review.md): all 71 sources in the customers' own logs failed
# against exactly 1 account; the recorded attacks reached 4 (both synthetic
# scenarios) and 31 (Splunk's Entra spray capture). 3 sits above everything
# ordinary that was seen and below every attack. 71 sources from two real
# files is a small sample, hence status experimental.
SPRAY_MIN_ACCOUNTS = 3

# High-signal web exploit / traversal / webshell / sensitive-config regex (OWASP / ATT&CK DET0080 AN0220).
# Single quotes are SQL-escaped ('') for direct interpolation into DuckDB string literals.
_WEB_EXPLOIT_RE = (
    r"(\.\./|\.\.\\|%2e%2e|%252e%252e|"
    r"/etc/passwd|/etc/shadow|win\.ini|boot\.ini|"
    r"union(\s|%20|\+|/\*[^*]*\*/)+(all(\s|%20|\+|/\*[^*]*\*/)+)?select|"
    r"(''|%27)(\s|%20|\+)*(or|and)(\s|%20|\+)*(''?1''?(=|%3d)''?1|true)|"
    r"(waitfor(\s|%20|\+)+delay|benchmark\s*\(|sleep\s*(?:\(|%28)\s*\d+\s*(?:\)|%29))|"
    r"(\$\{|%24%7b)jndi:(ldap|rmi|dns|iiop)s?://|"
    r"xp_cmdshell|"
    r"(\?|&)(cmd|exec|command|shell)=[^&]*(?:whoami|\bid\b|uname|\bcat\b|\bcurl\b|\bwget\b|bash|\bsh\b|powershell|cmd\.exe|\bnc\b|python|perl|php|passwd|shadow|;|%3b|\||%7c|`|\$\(|%20|\+)|"
    r"/(?:\.env|\.git/(?:config|head)|wp-config\.php|actuator/env|phpinfo\.php)(?:$|\?))"
)

# High-signal cloud / IAM audit operations (AWS CloudTrail, Azure Activity, GCP Audit, Okta).
# Split into destructive log impairment (high, T1562.008), high-risk IAM/MFA (high, T1098),
# and dual-use/routine config writes (medium).
_CLOUD_IMPAIR_HIGH = (
    "'stoplogging', 'deletetrail', 'deleteflowlogs', 'deletealarm', 'deletedetector', "
    "'deleteactivitylogalert', 'deletesink', "
    "'microsoft.insights/activitylogalerts/delete', 'microsoft.insights/diagnosticsettings/delete'"
)
_CLOUD_IMPAIR_MED = (
    "'updatetrail', 'puteventselectors', 'updatesink', 'updatediagnosticsetting', "
    "'microsoft.insights/diagnosticsettings/write'"
)
_CLOUD_IAM_HIGH = (
    "'createaccesskey', 'createserviceaccountkey', 'attachuserpolicy', 'attachrolepolicy', "
    "'putuserpolicy', 'putrolepolicy', 'updateassumerolepolicy', 'createpolicyversion', "
    "'createloginprofile', 'updateloginprofile', 'deactivatemfadevice', 'deletevirtualmfadevice', "
    "'setiampolicy', 'user.mfa.factor.deactivate', 'system.mfa.factor.deactivate'"
)
_CLOUD_IAM_MED = (
    "'addusertogroup', 'microsoft.authorization/roleassignments/write'"
)
_CLOUD_IMPAIR_OPS = f"{_CLOUD_IMPAIR_HIGH}, {_CLOUD_IMPAIR_MED}"
_CLOUD_IAM_OPS = f"{_CLOUD_IAM_HIGH}, {_CLOUD_IAM_MED}"
_CLOUD_MED_OPS = f"{_CLOUD_IMPAIR_MED}, {_CLOUD_IAM_MED}"

RULES: list[tuple[str, str]] = [
    # ---------- R2xxx: correlation (sliding time windows + untimed fallback) ----------
    ("R2000", """
        INSERT INTO findings
        WITH ev AS (
          SELECT row_id, srcip, ts FROM raw_events
          WHERE action = 'auth_failed' AND srcip IS NOT NULL
        ),
        w AS (
          SELECT srcip, ts AS t0,
                 count(*) OVER (PARTITION BY srcip ORDER BY ts
                                RANGE BETWEEN CURRENT ROW AND INTERVAL 1 HOUR FOLLOWING) AS n
          FROM ev WHERE ts IS NOT NULL
        ),
        q AS (SELECT srcip, t0, max(n) AS n FROM w WHERE n >= 3 GROUP BY srcip, t0),
        timed AS (
          SELECT e.row_id, e.srcip, q.n
          FROM ev e ASOF JOIN q ON e.srcip = q.srcip AND e.ts >= q.t0
          WHERE e.ts IS NOT NULL AND e.ts <= q.t0 + INTERVAL 1 HOUR
        ),
        untimed AS (
          SELECT e.row_id, e.srcip, a.n
          FROM ev e JOIN (SELECT srcip, count(*) AS n FROM ev WHERE ts IS NULL
                          GROUP BY srcip HAVING count(*) >= 3) a ON e.srcip = a.srcip
          WHERE e.ts IS NULL
        )
        SELECT row_id, 'R2000', NULL,
               'Repeated brute-force from ' || srcip || ' (' || n || ' attempts in 1h)',
               ['T1110.001']
        FROM (SELECT * FROM timed UNION ALL SELECT * FROM untimed)
    """),
    # A scan is a source being *refused* across many ports within a 1-hour sliding window
    # (untimed fallback when ts IS NULL), restricted to denied rows on both inner and outer WHERE.
    ("R2002", f"""
        INSERT INTO findings
        WITH ev AS (
          SELECT row_id, srcip, dstport, ts FROM raw_events
          WHERE dstport IS NOT NULL AND srcip IS NOT NULL AND verdict IN {DENY_VERDICTS}
        ),
        w AS (
          SELECT srcip, ts AS t0,
                 count(DISTINCT dstport) OVER (PARTITION BY srcip ORDER BY ts
                                               RANGE BETWEEN CURRENT ROW AND INTERVAL 1 HOUR FOLLOWING) AS n
          FROM ev WHERE ts IS NOT NULL
        ),
        q AS (SELECT srcip, t0, max(n) AS n FROM w WHERE n >= 10 GROUP BY srcip, t0),
        timed AS (
          SELECT e.row_id, e.srcip, q.n
          FROM ev e ASOF JOIN q ON e.srcip = q.srcip AND e.ts >= q.t0
          WHERE e.ts IS NOT NULL AND e.ts <= q.t0 + INTERVAL 1 HOUR
        ),
        untimed AS (
          SELECT e.row_id, e.srcip, a.n
          FROM ev e JOIN (SELECT srcip, count(DISTINCT dstport) AS n FROM ev WHERE ts IS NULL
                          GROUP BY srcip HAVING count(DISTINCT dstport) >= 10) a ON e.srcip = a.srcip
          WHERE e.ts IS NULL
        )
        SELECT row_id, 'R2002', NULL,
               'Port scan pattern from ' || srcip || ' (' || n || ' distinct destination ports refused)',
               ['T1046']
        FROM (SELECT * FROM timed UNION ALL SELECT * FROM untimed)
    """),

    # Service sweep: the equivalent of R2002 for logs that name the service
    # ("http", "FW1_ica_services") instead of a numeric port, in a 1-hour sliding window.
    ("R2003", f"""
        INSERT INTO findings
        WITH ev AS (
          SELECT row_id, srcip, app, ts FROM raw_events
          WHERE app IS NOT NULL AND srcip IS NOT NULL AND verdict IN {DENY_VERDICTS}
            AND NOT starts_with(app, '/')
            AND NOT starts_with(lower(app), 'http://')
            AND NOT starts_with(lower(app), 'https://')
        ),
        w AS (
          SELECT srcip, ts AS t0,
                 count(DISTINCT app) OVER (PARTITION BY srcip ORDER BY ts
                                           RANGE BETWEEN CURRENT ROW AND INTERVAL 1 HOUR FOLLOWING) AS n
          FROM ev WHERE ts IS NOT NULL
        ),
        q AS (SELECT srcip, t0, max(n) AS n FROM w WHERE n >= 20 GROUP BY srcip, t0),
        timed AS (
          SELECT e.row_id, e.srcip, q.n
          FROM ev e ASOF JOIN q ON e.srcip = q.srcip AND e.ts >= q.t0
          WHERE e.ts IS NOT NULL AND e.ts <= q.t0 + INTERVAL 1 HOUR
        ),
        untimed AS (
          SELECT e.row_id, e.srcip, a.n
          FROM ev e JOIN (SELECT srcip, count(DISTINCT app) AS n FROM ev WHERE ts IS NULL
                          GROUP BY srcip HAVING count(DISTINCT app) >= 20) a ON e.srcip = a.srcip
          WHERE e.ts IS NULL
        )
        SELECT row_id, 'R2003', NULL,
               'Service sweep from ' || srcip || ' (' || n || ' distinct services refused)',
               ['T1046']
        FROM (SELECT * FROM timed UNION ALL SELECT * FROM untimed)
    """),

    # Policy gap: a source the firewall is overwhelmingly blocking still got
    # some traffic through. That is what a bypassed/implied rule looks like
    # from the logs alone, without knowing the firewall's rule semantics. The
    # ratio guard keeps ordinary users (a few blocked sites, lots of normal
    # browsing) from matching.
    # Untagged: it used to carry T1133, which ATT&CK defines as
    # "external-facing remote services ... such as VPNs, Citrix" - an allowed
    # connection is that only when the service is one, and nothing here knows
    # (rules_review.md). A policy observation, not an adversary technique.
    ("R2004", f"""
        INSERT INTO findings
        SELECT e.row_id, 'R2004', NULL,
               'Traffic ALLOWED from ' || e.srcip ||
               ' despite ' || a.denies || ' blocks from the same source (possible policy gap)',
               []::VARCHAR[]
        FROM raw_events e
        JOIN (SELECT srcip,
                     count(*) FILTER (WHERE verdict IN {DENY_VERDICTS}) AS denies,
                     count(*) FILTER (WHERE verdict = 'allow')          AS allows
              FROM raw_events WHERE srcip IS NOT NULL
              GROUP BY srcip
              HAVING count(*) FILTER (WHERE verdict IN {DENY_VERDICTS}) >= 20
                 AND count(*) FILTER (WHERE verdict = 'allow') >= 1
                 AND count(*) FILTER (WHERE verdict IN {DENY_VERDICTS})
                     >= 3 * count(*) FILTER (WHERE verdict = 'allow')) a
          ON e.srcip = a.srcip
        WHERE e.verdict = 'allow'
    """),

    # Distributed guessing: one account, failures arriving from many different
    # sources within a 7-day sliding window (preserves Entra KM23 multi-day rotating IPs, Q141).
    ("R2005", """
        INSERT INTO findings
        WITH ev AS (
          SELECT row_id, username, srcip, ts FROM raw_events
          WHERE action = 'auth_failed' AND username IS NOT NULL AND srcip IS NOT NULL
        ),
        w AS (
          SELECT username, ts AS t0,
                 count(DISTINCT srcip) OVER (PARTITION BY username ORDER BY ts
                                             RANGE BETWEEN CURRENT ROW AND INTERVAL 7 DAY FOLLOWING) AS n
          FROM ev WHERE ts IS NOT NULL
        ),
        q AS (SELECT username, t0, max(n) AS n FROM w WHERE n >= 5 GROUP BY username, t0),
        timed AS (
          SELECT e.row_id, e.username, q.n
          FROM ev e ASOF JOIN q ON e.username = q.username AND e.ts >= q.t0
          WHERE e.ts IS NOT NULL AND e.ts <= q.t0 + INTERVAL 7 DAY
        ),
        untimed AS (
          SELECT e.row_id, e.username, a.n
          FROM ev e JOIN (SELECT username, count(DISTINCT srcip) AS n FROM ev WHERE ts IS NULL
                          GROUP BY username HAVING count(DISTINCT srcip) >= 5) a ON e.username = a.username
          WHERE e.ts IS NULL
        )
        SELECT row_id, 'R2005', NULL,
               'Distributed password guessing against ' || username || ' from ' || n || ' distinct sources',
               ['T1110.001']
        FROM (SELECT * FROM timed UNION ALL SELECT * FROM untimed)
    """),

    # Successful logins to one account from >=4 distinct sources within any 1-hour sliding window
    # (upgraded from fixed clock-hour bucketing to prevent hour-boundary splits).
    ("R2006", """
        INSERT INTO findings
        WITH ev AS (
          SELECT row_id, username, srcip, ts FROM raw_events
          WHERE action = 'auth_success' AND username IS NOT NULL AND srcip IS NOT NULL AND ts IS NOT NULL
        ),
        w AS (
          SELECT username, ts AS t0,
                 count(DISTINCT srcip) OVER (PARTITION BY username ORDER BY ts
                                             RANGE BETWEEN CURRENT ROW AND INTERVAL 1 HOUR FOLLOWING) AS n
          FROM ev
        ),
        q AS (SELECT username, t0, max(n) AS n FROM w WHERE n >= 4 GROUP BY username, t0)
        SELECT e.row_id, 'R2006', NULL,
               'Successful logins for ' || e.username || ' from ' || q.n ||
               ' distinct sources within one hour',
               ['T1078']
        FROM ev e ASOF JOIN q ON e.username = q.username AND e.ts >= q.t0
        WHERE e.ts <= q.t0 + INTERVAL 1 HOUR
    """),

    # The login that followed the attack: a success for an account from a
    # source that had just hit R2000's 1-hour brute-force burst (>=3 failures)
    # and failed on that account during that burst, within 24h after the burst.
    ("R2008", """
        INSERT INTO findings
        WITH ev AS (
          SELECT row_id, srcip, username, ts FROM raw_events
          WHERE action = 'auth_failed' AND srcip IS NOT NULL AND ts IS NOT NULL
        ),
        w AS (
          SELECT row_id, srcip, ts AS t_end,
                 count(*) OVER (PARTITION BY srcip ORDER BY ts
                                RANGE BETWEEN INTERVAL 1 HOUR PRECEDING AND CURRENT ROW)
                 - count(*) OVER (PARTITION BY srcip, ts ORDER BY row_id
                                  ROWS BETWEEN 1 FOLLOWING AND UNBOUNDED FOLLOWING) AS n
          FROM ev
        ),
        q AS (
          SELECT srcip, t_end, max(n) AS n, min(row_id) AS end_row_id
          FROM w WHERE n >= 3 GROUP BY srcip, t_end
        ),
        f_burst AS (
          SELECT f.srcip, f.username, q.t_end, q.n,
                 CASE WHEN f.ts = q.t_end THEN greatest(q.end_row_id, f.row_id) ELSE q.end_row_id END AS end_row_id
          FROM ev f ASOF JOIN q ON f.srcip = q.srcip AND f.ts <= q.t_end
          WHERE f.username IS NOT NULL AND q.t_end <= f.ts + INTERVAL 1 HOUR
        ),
        q_user AS (
          SELECT srcip, username, t_end, max(n) AS n, min(end_row_id) AS end_row_id
          FROM f_burst GROUP BY srcip, username, t_end
        ),
        succ AS (
          SELECT row_id, srcip, username, ts FROM raw_events
          WHERE action = 'auth_success' AND srcip IS NOT NULL AND username IS NOT NULL AND ts IS NOT NULL
        )
        SELECT s.row_id, 'R2008', NULL,
               'Login succeeded for ' || s.username || ' from ' || s.srcip ||
               ' after ' || q.n || ' failed attempts from the same source',
               ['T1078']
        FROM succ s ASOF JOIN q_user q
          ON s.srcip = q.srcip AND s.username = q.username AND s.ts >= q.t_end
        WHERE s.ts <= q.t_end + INTERVAL 24 HOUR
          AND (s.ts > q.t_end OR s.row_id > q.end_row_id)
    """),

    # Password spraying (ATT&CK T1110.003): one source failing against >=3 distinct accounts
    # within a 24-hour sliding window (untimed fallback when ts IS NULL).
    ("R2009", f"""
        INSERT INTO findings
        WITH ev AS (
          SELECT row_id, srcip, lower(username) AS u, ts FROM raw_events
          WHERE action IN ('auth_failed', 'invalid_user')
            AND srcip IS NOT NULL AND username IS NOT NULL
        ),
        w AS (
          SELECT srcip, ts AS t0,
                 count(DISTINCT u) OVER (PARTITION BY srcip ORDER BY ts
                                         RANGE BETWEEN CURRENT ROW AND INTERVAL 24 HOUR FOLLOWING) AS n
          FROM ev WHERE ts IS NOT NULL
        ),
        q AS (SELECT srcip, t0, max(n) AS n FROM w WHERE n >= {SPRAY_MIN_ACCOUNTS} GROUP BY srcip, t0),
        timed AS (
          SELECT e.row_id, e.srcip, q.n
          FROM ev e ASOF JOIN q ON e.srcip = q.srcip AND e.ts >= q.t0
          WHERE e.ts IS NOT NULL AND e.ts <= q.t0 + INTERVAL 24 HOUR
        ),
        untimed AS (
          SELECT e.row_id, e.srcip, a.n
          FROM ev e JOIN (SELECT srcip, count(DISTINCT u) AS n FROM ev WHERE ts IS NULL
                          GROUP BY srcip HAVING count(DISTINCT u) >= {SPRAY_MIN_ACCOUNTS}) a ON e.srcip = a.srcip
          WHERE e.ts IS NULL
        )
        SELECT row_id, 'R2009', NULL,
               'Password spray from ' || srcip || ' (' || n || ' distinct accounts failed)',
               ['T1110.003']
        FROM (SELECT * FROM timed UNION ALL SELECT * FROM untimed)
    """),

    # Beaconing: C2 gives itself away by *regularity*, not volume. Measure
    # the interval between consecutive connections for each src->dst pair and
    # flag the pairs whose intervals barely vary (coefficient of variation =
    # stddev/mean, i.e. jitter). Nothing threshold-based can express this -
    # in the customer corpus R3000 flagged 12,281 rows of that host's traffic
    # and buried the four destinations that mattered.
    #
    # Measured on real data: the true beacons sat at CV 0.43-0.55 and ordinary
    # bursty browsing at 0.89-0.94, so 0.6 separates them with room to spare.
    # >=30 connections and a 30s-1h period keep out short bursts and daily
    # jobs.
    #
    # Restricted to egress: the destination must be a public IPv4 address.
    # Internal traffic is periodic by nature and drowns the signal - the
    # first version flagged 16,599 rows of one file that turned out to be
    # Windows Delivery Optimization peer-to-peer updates
    # (ms-update-optimization-p2p, port 7680, 10.x -> 10.x) across 44 host
    # pairs. Beaconing that matters leaves the network; the cost is that
    # internal C2 and lateral beaconing are out of scope.
    #
    # Even on egress, periodic *legitimate* traffic (update checks,
    # telemetry, keepalives) looks identical from the logs alone - this rule
    # localises, the analyst confirms what the destination actually is.
    # NOTE: raw string - the IPv4 regexes below contain \\. and Python treats
    # an unrecognised escape in a normal string as a SyntaxWarning that is
    # scheduled to become a SyntaxError, which would stop this module (and
    # therefore the whole app) from importing at all.
    ("R2007", r"""
        INSERT INTO findings
        SELECT e.row_id, 'R2007', NULL,
               'Beaconing pattern ' || e.srcip || ' -> ' || e.dstip ||
               ' (' || b.n || ' connections at ~' || cast(round(b.avg_gap) AS INT) ||
               's intervals, jitter ' || cast(round(b.cv * 100) AS INT) || '%)',
               ['T1071']
        FROM raw_events e
        JOIN (
          WITH gaps AS (
            SELECT srcip, dstip,
                   date_diff('second',
                             lag(ts) OVER (PARTITION BY srcip, dstip ORDER BY ts),
                             ts) AS gap
            FROM raw_events
            WHERE ts IS NOT NULL AND srcip IS NOT NULL AND dstip IS NOT NULL
          )
          -- count(*) here counts *intervals*, and there is one fewer
          -- interval than there are connections, so n+1 is what the
          -- description should say - it used to report 388 for a pair with
          -- 389 rows.
          SELECT srcip, dstip, count(*) + 1 AS n, avg(gap) AS avg_gap,
                 stddev_pop(gap) / nullif(avg(gap), 0) AS cv
          FROM gaps
          WHERE gap > 0
          GROUP BY srcip, dstip
          HAVING count(*) >= 30
             AND avg(gap) BETWEEN 30 AND 3600
             AND stddev_pop(gap) / nullif(avg(gap), 0) < 0.6
        ) b ON e.srcip = b.srcip AND e.dstip = b.dstip
        WHERE regexp_matches(e.dstip, '^[0-9]{1,3}(\.[0-9]{1,3}){3}$')
          -- Non-public destinations, all of which are periodic by nature or
          -- not a real endpoint: RFC1918, loopback, link-local, multicast,
          -- 0.0.0.0/8, CGNAT 100.64/10 (turns up in ISP-side logs) and the
          -- 240-255 reserved range. The last branch (25[0-5]\.) is also what
          -- already excludes the limited broadcast address 255.255.255.255,
          -- and 169\.254\. covers the link-local directed broadcast
          -- 169.254.255.255 - both appear in the FortiGate corpus as DHCP
          -- and autoconfiguration chatter.
          AND NOT regexp_matches(e.dstip,
              '^(0\.|10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.|22[4-9]\.|23[0-9]\.|24[0-9]\.|25[0-5]\.)')
          -- Same reasoning applied to the *source*, which had no guard at
          -- all: 0.0.0.0 is not a host, it is "no address yet" - a DHCP
          -- client broadcasting DISCOVER on a timer before it has a lease -
          -- and 255.255.255.255 is never a real sender. 214 rows of
          -- 0.0.0.0 -> 255.255.255.255 exist in the corpus; they are caught
          -- today only by the destination branch above, so make the
          -- intent explicit rather than incidental.
          AND e.srcip NOT IN ('0.0.0.0', '255.255.255.255')
          -- Deliberately NOT excluded: a destination merely *ending* in .255.
          -- Without the subnet mask a flow log cannot say whether that is a
          -- directed broadcast, and in this corpus the .255 destinations
          -- R2007 flags (47.246.167.255, 52.123.168.255) are ordinary public
          -- unicast hosts in /16-or-shorter allocations. Subnet-directed
          -- broadcast on a genuinely internal /24 is a known residual gap,
          -- but every internal case of it is already excluded as RFC1918.
    """),

    # ---------- R3xxx: single-event / cumulative network, firewall, multi-IOC ----------
    ("R3001", """
        INSERT INTO findings
        WITH single AS (
          SELECT row_id, srcip, dstip, bytes_sent AS total_bytes, false AS cum
          FROM raw_events WHERE bytes_sent > 50000000
        ),
        ev AS (
          SELECT row_id, srcip, dstip, ts, bytes_sent
          FROM raw_events
          WHERE bytes_sent > 0 AND bytes_sent <= 50000000
            AND srcip IS NOT NULL AND dstip IS NOT NULL AND ts IS NOT NULL
        ),
        w AS (
          SELECT srcip, dstip, ts AS t0,
                 sum(bytes_sent) OVER (PARTITION BY srcip, dstip ORDER BY ts
                                       RANGE BETWEEN CURRENT ROW AND INTERVAL 1 HOUR FOLLOWING) AS s
          FROM ev
        ),
        q AS (SELECT srcip, dstip, t0, max(s) AS s FROM w WHERE s > 50000000 GROUP BY srcip, dstip, t0),
        cum AS (
          SELECT e.row_id, e.srcip, e.dstip, q.s AS total_bytes, true AS cum
          FROM ev e ASOF JOIN q ON e.srcip = q.srcip AND e.dstip = q.dstip AND e.ts >= q.t0
          WHERE e.ts <= q.t0 + INTERVAL 1 HOUR
        )
        SELECT row_id, 'R3001', NULL,
               CASE WHEN cum THEN 'Cumulative large outbound transfer (' || total_bytes || ' bytes in 1h) '
                    ELSE 'Large outbound transfer (' || total_bytes || ' bytes) ' END ||
               coalesce(srcip, '?') || ' -> ' || coalesce(dstip, '?'),
               ['T1041']
        FROM (SELECT * FROM single UNION ALL SELECT * FROM cum)
    """),
    # Known-bad destination: the case's traffic met an address a public or
    # customer-supplied feed already attributes to malware infrastructure.
    # This is the one rule whose verdict comes from outside the log - which
    # is also why the source and note are quoted into the description: an
    # indicator is only as good as the feed behind it, and the analyst has to
    # be able to weigh that.
    #
    # Split by verdict, for the reason gotcha #23 gives for R2002/R2003: the
    # rows that are evidence of a *live* channel are the ones the firewall let
    # through. The original single rule fired at lvl 13 / T1071 regardless of
    # verdict, and on the FortiGate corpus all 24 of its hits were on denied
    # traffic (e.g. six NetBIOS UDP/137 queries to 207.90.244.13, all
    # verdict='deny') - which the AI layer then narrated as hosts that
    # "communicated with a known-bad external IP", Command and Control,
    # confidence high. The firewall had stopped every one of them.
    ("R3003", f"""
        INSERT INTO findings
        SELECT e.row_id, 'R3003', NULL,
               'Traffic ALLOWED to known-bad indicator ' || e.dstip ||
               ' [' || i.source ||
               CASE WHEN i.note <> '' THEN ': ' || i.note ELSE '' END || ']',
               ['T1071']
        FROM raw_events e
        JOIN ioc i ON e.dstip = i.value AND i.type = 'ip'
        WHERE e.verdict IS NULL OR e.verdict NOT IN {DENY_VERDICTS}
    """),

    # Same indicator match, but the firewall refused the connection. Worth
    # knowing - a host trying to reach malware infrastructure is a host to
    # look at (malware beaconing attempt, DNS/NetBIOS leakage, stale config) -
    # but nothing was established, so it is not the emergency R3003 is.
    # Medium, one level below R3003's high (see RULE_LEVEL).
    #
    # Tag kept as T1071 rather than dropped: ATT&CK techniques describe
    # attempted behaviour, not outcomes, so an attempt to speak C2 protocol is
    # still T1071 - but the severity and the word "BLOCKED" leading the
    # description are what the narrative reads, and both now say what actually
    # happened.
    ("R3005", f"""
        INSERT INTO findings
        SELECT e.row_id, 'R3005', NULL,
               'BLOCKED connection attempt to known-bad indicator ' || e.dstip ||
               ' (denied by policy) [' || i.source ||
               CASE WHEN i.note <> '' THEN ': ' || i.note ELSE '' END || ']',
               ['T1071']
        FROM raw_events e
        JOIN ioc i ON e.dstip = i.value AND i.type = 'ip'
        WHERE e.verdict IN {DENY_VERDICTS}
    """),

    # Same, inbound: the source of this traffic is a listed attacker. Lower
    # severity than R3003 because feeds like blocklist.de list any host that
    # has ever probed anyone - being scanned by one is routine background
    # noise, whereas talking *to* C2 infrastructure is not. Split on verdict
    # for the same reason as R3003, one tier down each: traffic from a listed
    # host that was let in is the one to look at.
    ("R3004", f"""
        INSERT INTO findings
        SELECT e.row_id, 'R3004', NULL,
               'Traffic ALLOWED from known-bad indicator ' || e.srcip ||
               ' [' || i.source ||
               CASE WHEN i.note <> '' THEN ': ' || i.note ELSE '' END || ']',
               ['T1595']
        FROM raw_events e
        JOIN ioc i ON e.srcip = i.value AND i.type = 'ip'
        WHERE e.verdict IS NULL OR e.verdict NOT IN {DENY_VERDICTS}
    """),

    # (R3006, a listed source refused at the perimeter, is a layer C fact now:
    # event_queries.list_raw shows the listing on the event.)

    ("R3002", """
        INSERT INTO findings
        SELECT row_id, 'R3002', NULL,
               'Traffic flagged ''' || category || ''' (' ||
               coalesce(srcip, '?') || ' -> ' || coalesce(dstip, '?') || ')',
               ['T1105']
        FROM raw_events
        WHERE category IS NOT NULL
          AND regexp_matches(lower(category),
                             'malware|virus|spyware|botnet|command-and-control|\\bc2\\b')
    """),

    # ---------- R3007-R3009: Multi-type offline threat intel (Wave 2) ----------
    ("R3007", """
        INSERT INTO findings
        WITH doms AS (
          SELECT DISTINCT domain, string_split(rtrim(lower(domain), '.'), '.') AS parts
          FROM raw_events WHERE domain IS NOT NULL
        ),
        suf AS (
          SELECT domain, array_to_string(parts[i:], '.') AS suffix
          FROM (SELECT domain, parts, unnest(range(greatest(1, len(parts) - 15), len(parts))) AS i
                FROM doms WHERE len(parts) >= 2)
        ),
        m AS (
          SELECT s.domain, i.value AS ioc_val, i.source, i.note,
                 row_number() OVER (PARTITION BY s.domain ORDER BY length(i.value) DESC, i.source) AS rk
          FROM suf s
          JOIN ioc i ON i.type = 'domain' AND s.suffix = i.value
        )
        SELECT e.row_id, 'R3007', NULL,
               'Known-bad domain indicator ' || e.domain || ' (matched ' || m.ioc_val || ') [' || m.source ||
               CASE WHEN m.note <> '' THEN ': ' || m.note ELSE '' END || ']',
               ['T1071']
        FROM raw_events e
        JOIN m ON e.domain = m.domain AND m.rk = 1
        WHERE e.domain IS NOT NULL
    """),
    ("R3008", """
        INSERT INTO findings
        WITH m AS (
          SELECT e.row_id, e.file_hash, i.source, i.note,
                 row_number() OVER (PARTITION BY e.row_id ORDER BY i.source) AS rk
          FROM raw_events e
          JOIN ioc i ON i.type = 'hash' AND lower(e.file_hash) = i.value
          WHERE e.file_hash IS NOT NULL
        )
        SELECT row_id, 'R3008', NULL,
               'Known-bad file hash indicator ' || file_hash || ' [' || source ||
               CASE WHEN note <> '' THEN ': ' || note ELSE '' END || ']',
               ['T1105']
        FROM m WHERE rk = 1
    """),
    ("R3009", """
        INSERT INTO findings
        WITH cand AS (
          SELECT row_id, url,
                 rtrim(regexp_replace(lower(url), '^https?://', ''), '/') AS u_norm,
                 CASE WHEN domain IS NOT NULL AND starts_with(url, '/')
                      THEN rtrim(lower(rtrim(domain, '.') || url), '/') END AS u_full
          FROM raw_events WHERE url IS NOT NULL
        ),
        m AS (
          SELECT c.row_id, c.url, i.value AS ioc_val, i.source, i.note,
                 row_number() OVER (PARTITION BY c.row_id ORDER BY i.source) AS rk
          FROM cand c
          JOIN ioc i ON i.type = 'url' AND (c.u_norm = i.value OR c.u_full = i.value)
        )
        SELECT row_id, 'R3009', NULL,
               'Known-bad URL indicator ' || url || ' [' || source ||
               CASE WHEN note <> '' THEN ': ' || note ELSE '' END || ']',
               ['T1105']
        FROM m WHERE rk = 1
    """),

    # ---------- R4xxx: Cross-vendor Universal Detection pack (Wave 3) ----------
    ("R4001", f"""
        INSERT INTO findings
        SELECT row_id, 'R4001',
               CASE WHEN http_status BETWEEN 300 AND 399 THEN {WEIGHT['medium']} ELSE NULL END,
               'Web exploit / traversal probe from ' || coalesce(srcip, '?') || ': ' ||
               substr(coalesce(url, app), 1, 160),
               ['T1190']
        FROM raw_events
        WHERE coalesce(url, CASE WHEN starts_with(coalesce(app, ''), '/') THEN app END) IS NOT NULL
          AND regexp_matches(lower(coalesce(url, app)), '{_WEB_EXPLOIT_RE}')
    """),
    ("R4002", """
        INSERT INTO findings
        WITH ev AS (
          SELECT row_id, srcip, ts, http_status,
                 coalesce(url, app, '?') AS target,
                 lower(split_part(regexp_replace(coalesce(url, app, ''), '^https?://[^/]+', '', 'i'), '?', 1)) AS path_key
          FROM raw_events
          WHERE srcip IS NOT NULL AND ts IS NOT NULL
            AND (http_status IN (401, 403) OR http_status BETWEEN 200 AND 299)
        ),
        scored AS (
          SELECT row_id, srcip, ts, http_status, target, path_key,
                 count(*) FILTER (WHERE http_status IN (401, 403)) OVER (
                   PARTITION BY srcip, path_key ORDER BY ts
                   RANGE BETWEEN INTERVAL 1 HOUR PRECEDING AND CURRENT ROW
                 ) - count(*) FILTER (WHERE http_status IN (401, 403)) OVER (
                   PARTITION BY srcip, path_key, ts ORDER BY row_id
                   ROWS BETWEEN 1 FOLLOWING AND UNBOUNDED FOLLOWING
                 ) AS prior_fails
          FROM ev
        )
        SELECT row_id, 'R4002', NULL,
               'HTTP ' || http_status || ' access to ' || substr(target, 1, 120) ||
               ' from ' || srcip || ' after ' || prior_fails || ' HTTP 401/403 failures within 1h',
               ['T1110']
        FROM scored
        WHERE http_status BETWEEN 200 AND 299
          AND prior_fails >= 3
          AND NOT regexp_matches(path_key, '(/favicon\\.ico|/robots\\.txt|\\.(ico|css|js|png|jpe?g|gif|svg|webp|woff2?|ttf|map))$')
    """),
    ("R4003", """
        INSERT INTO findings
        WITH ev AS (
          SELECT row_id, srcip, split_part(url, '?', 1) AS path, ts
          FROM raw_events
          WHERE http_status IN (403, 404) AND srcip IS NOT NULL AND url IS NOT NULL
        ),
        w AS (
          SELECT srcip, ts AS t0,
                 count(DISTINCT path) OVER (PARTITION BY srcip ORDER BY ts
                                            RANGE BETWEEN CURRENT ROW AND INTERVAL 1 HOUR FOLLOWING) AS n
          FROM ev WHERE ts IS NOT NULL
        ),
        q AS (SELECT srcip, t0, max(n) AS n FROM w WHERE n >= 20 GROUP BY srcip, t0),
        timed AS (
          SELECT e.row_id, e.srcip, q.n
          FROM ev e ASOF JOIN q ON e.srcip = q.srcip AND e.ts >= q.t0
          WHERE e.ts IS NOT NULL AND e.ts <= q.t0 + INTERVAL 1 HOUR
        ),
        untimed AS (
          SELECT e.row_id, e.srcip, a.n
          FROM ev e JOIN (SELECT srcip, count(DISTINCT path) AS n FROM ev WHERE ts IS NULL
                          GROUP BY srcip HAVING count(DISTINCT path) >= 20) a ON e.srcip = a.srcip
          WHERE e.ts IS NULL
        )
        SELECT row_id, 'R4003', NULL,
               'Web path enumeration from ' || srcip || ' (' || n || ' distinct 403/404 paths)',
               ['T1595.003']
        FROM (SELECT * FROM timed UNION ALL SELECT * FROM untimed)
    """),
    ("R4004", f"""
        INSERT INTO findings
        WITH d0 AS (
          SELECT row_id, srcip, ts, rtrim(lower(domain), '.') AS dom,
                 split_part(rtrim(lower(domain), '.'), '.', 1) AS lbl,
                 len(string_split(rtrim(lower(domain), '.'), '.')) AS n_lbl,
                 regexp_matches(
                   rtrim(lower(domain), '.'),
                   '\\.(co|or|go|ac|in|mi|net)\\.th$|\\.(co|org|ac|gov|me|net)\\.uk$|\\.(com|net|org|edu|gov)\\.au$|\\.(co|or|ne|go|ac)\\.jp$|\\.(co|or|go|ac|web|sch|net)\\.(id|kr)$|\\.(co|org|net|ac|gov)\\.(nz|za|in|il|ke)$|\\.(com|net|org|edu|gov)\\.(sg|my|cn|hk|tw|br|mx|tr|za|vn|id|ph|in|nz)$'
                 ) AS is_2lvl
          FROM raw_events
          WHERE domain IS NOT NULL
            AND NOT ends_with(rtrim(lower(domain), '.'), '.in-addr.arpa')
            AND NOT ends_with(rtrim(lower(domain), '.'), '.ip6.arpa')
            AND NOT starts_with(lower(domain), '_dmarc.')
            AND NOT starts_with(lower(domain), '_acme-challenge.')
            AND NOT contains(lower(domain), '._domainkey.')
            AND NOT regexp_matches(rtrim(lower(domain), '.'),
                '\\.(local|internal|lan|corp|home|localhost|localdomain|intranet|test|example|invalid|amazonaws\\.com|cloudfront\\.net|akamaiedge\\.net|akamaized\\.net|akamai\\.net|edgekey\\.net|edgesuite\\.net|akadns\\.net|googleapis\\.com|googleusercontent\\.com|googlevideo\\.com|1e100\\.net|azureedge\\.net|msedge\\.net|trafficmanager\\.net|windows\\.net|azure\\.com|microsoft\\.com|office365\\.com|fastly\\.net|cloudflare\\.net|aaplimg\\.com|icloud\\.com|apple\\.com|fbcdn\\.net|windowsupdate\\.com|sophosxl\\.net|mcafee\\.com|trendmicro\\.com|eset\\.com|spamhaus\\.org|uribl\\.com|mimecast\\.com|pphosted\\.com)$')
        ),
        d1 AS (
          SELECT row_id, srcip, ts, dom, lbl,
                 CASE WHEN is_2lvl THEN regexp_extract(dom, '([^.]+\\.[^.]+\\.[^.]+)$', 1)
                      ELSE regexp_extract(dom, '([^.]+\\.[^.]+)$', 1) END AS base
          FROM d0
          WHERE (NOT is_2lvl AND n_lbl >= 3) OR (is_2lvl AND n_lbl >= 4)
        ),
        d AS (
          SELECT row_id, srcip, ts, dom, lbl, base,
                 replace(substr(dom, 1, greatest(0, length(dom) - length(base) - 1)), '.', '') AS sub_nodot
          FROM d1
          WHERE base <> ''
        ),
        long_lbl AS (
          SELECT row_id, {WEIGHT['medium']} AS lvl,
                 'long encoded subdomain (' || length(lbl) || ' chars): ' || dom AS why
          FROM d
          WHERE length(lbl) >= 45
            AND regexp_matches(lbl, '[a-z]') AND regexp_matches(lbl, '[0-9]')
            AND len(list_distinct(string_split(lbl, ''))) >= 10
        ),
        tun_w AS (
          SELECT srcip, base, ts AS t0,
                 count(DISTINCT dom) OVER (PARTITION BY srcip, base ORDER BY ts
                                           RANGE BETWEEN CURRENT ROW AND INTERVAL 1 HOUR FOLLOWING) AS n,
                 avg(length(sub_nodot)) OVER (PARTITION BY srcip, base ORDER BY ts
                                              RANGE BETWEEN CURRENT ROW AND INTERVAL 1 HOUR FOLLOWING) AS avg_len
          FROM d WHERE srcip IS NOT NULL AND ts IS NOT NULL
        ),
        tun_q AS (
          SELECT srcip, base, t0, max(n) AS n, max(avg_len) AS avg_len
          FROM tun_w WHERE n >= 30 AND avg_len >= 20 GROUP BY srcip, base, t0
        ),
        tun_hit AS (
          SELECT d.row_id, {WEIGHT['high']} AS lvl,
                 'tunneling pattern to ' || d.base || ' (' || q.n || ' distinct subdomains in 1h, avg subdomain ' ||
                 cast(round(q.avg_len) AS INT) || ' chars)' AS why
          FROM d ASOF JOIN tun_q q ON d.srcip = q.srcip AND d.base = q.base AND d.ts >= q.t0
          WHERE d.srcip IS NOT NULL AND d.ts IS NOT NULL AND d.ts <= q.t0 + INTERVAL 1 HOUR
        ),
        hits AS (
          SELECT row_id, max(lvl) AS lvl, arg_max(why, lvl) AS why
          FROM (SELECT row_id, lvl, why FROM tun_hit UNION ALL SELECT row_id, lvl, why FROM long_lbl)
          GROUP BY row_id
        )
        SELECT row_id, 'R4004', lvl, 'Suspicious DNS ' || why, ['T1071.004']
        FROM hits
    """),
    ("R4005", f"""
        INSERT INTO findings
        WITH raw_j AS (
          SELECT row_id, srcip, username, action, app,
                 try_cast(extras AS JSON) AS ej
          FROM raw_events
        ),
        ev AS (
          SELECT row_id, srcip, username,
                 lower(coalesce(
                   nullif(json_extract_string(ej, '$."eventName"'), ''),
                   nullif(json_extract_string(ej, '$."operationName.value"'), ''),
                   nullif(json_extract_string(ej, '$."operationName"'), ''),
                   nullif(json_extract_string(ej, '$."eventType"'), ''),
                   nullif(json_extract_string(ej, '$."protoPayload.methodName"'), ''),
                   nullif(json_extract_string(ej, '$."gcp.audit.method_name"'), ''),
                   nullif(action, ''),
                   nullif(app, '')
                 )) AS op,
                 lower(coalesce(
                   nullif(json_extract_string(ej, '$."errorCode"'), ''),
                   nullif(json_extract_string(ej, '$."status.value"'), ''),
                   nullif(json_extract_string(ej, '$."outcome.result"'), ''),
                   ''
                 )) AS err_code,
                 nullif(json_extract_string(ej, '$."protoPayload.status.code"'), '') AS gcp_code
          FROM raw_j
        ),
        norm AS (
          SELECT row_id, srcip, username, op, err_code, gcp_code,
                 CASE WHEN contains(op, '.') AND NOT starts_with(op, 'user.') AND NOT starts_with(op, 'system.')
                           AND NOT contains(op, '/')
                      THEN regexp_extract(op, '[^.]+$', 0)
                      ELSE op END AS op_key
          FROM ev
          WHERE op IS NOT NULL
        )
        SELECT row_id, 'R4005',
               CASE WHEN err_code IN ('accessdenied', 'accessdeniedexception', 'unauthorizedoperation',
                                      'client.unauthorizedoperation', 'forbidden', 'failed', 'failure', 'deny')
                         OR (gcp_code IS NOT NULL AND gcp_code <> '0')
                         OR op_key IN ({_CLOUD_MED_OPS})
                    THEN {WEIGHT['medium']} ELSE NULL END,
               'High-risk cloud / IAM control-plane operation ''' || op || ''' by ' ||
               coalesce(username, srcip, '?'),
               CASE WHEN op_key IN ({_CLOUD_IMPAIR_OPS}) THEN ['T1562.008'] ELSE ['T1098'] END
        FROM norm
        WHERE op_key IN ({_CLOUD_IMPAIR_OPS}, {_CLOUD_IAM_OPS})
    """),
]


# Short human labels per rule, used to name edges in the SQL-built attack
# graph (graph_queries.build_graph). The sign-in rules are deliberately protocol-neutral:
# they used to say "SSH" because auth.log was the only source, but CSV auth
# exports (Azure AD sign-ins) now set `action` too, and an SSH label on a web
# sign-in propagates straight into the AI narrative. The `descr` written into findings is a full
# sentence with IPs in it - far too long to sit on an edge - so keep a terse
# form here. Add one whenever you add a rule; a rule with no entry falls
# back to its id.
RULE_LABELS: dict[str, str] = {
    "R2000": "brute-force",
    "R2002": "port scan",
    "R2003": "service sweep",
    "R2004": "allowed despite blocks",
    "R2005": "distributed guessing",
    "R2006": "multi-source logins",
    "R2007": "beaconing",
    "R2008": "login after brute force",
    "R2009": "password spray",
    "R3001": "large transfer",
    "R3002": "malware-flagged",
    "R3003": "known-bad destination (allowed)",
    "R3004": "known-bad source (allowed)",
    "R3005": "known-bad destination (blocked)",
    "R3007": "known-bad domain",
    "R3008": "known-bad file hash",
    "R3009": "known-bad URL",
    "R4001": "web exploit / traversal",
    "R4002": "HTTP auth fail then 2xx",
    "R4003": "web path enumeration",
    "R4004": "DNS tunneling / DGA",
    "R4005": "cloud / IAM control change",
}


# Each rule's level, as defined by the Sigma rules specification (see
# severity.py for the definitions quoted). This replaces the hand-picked
# 0-15 numbers the rules used to carry, which had no standard behind them.
# Ask of every new rule: on its own, without any other evidence, is this
# "rarely an incident" (low), "review regularly" (medium) or "alert and
# review promptly" (high)? Nothing here is critical - see severity.py.
RULE_LEVEL: dict[str, str] = {
    # Scanning that the firewall refused: the internet does this to every
    # public address all day, but a sustained sweep is still worth a look.
    "R2002": "low",
    "R2003": "low",
    # A real attack attempt, but nothing says it worked yet.
    "R2000": "medium",
    "R2005": "medium",
    "R2009": "medium",
    "R3005": "medium",
    # Risky or unusual on their own, and each has a common innocent reading:
    # a backup upload, a scanner the policy happened to let through.
    "R3001": "medium",
    "R3004": "medium",
    # Evidence that something crossed the perimeter or is talking out:
    # each one deserves an alert and a prompt look.
    "R2004": "high",
    "R2006": "high",
    "R2007": "high",
    "R2008": "high",
    "R3002": "high",
    "R3003": "high",
    "R3007": "high",
    "R3008": "high",
    "R3009": "high",
    "R4001": "high",
    "R4002": "high",
    "R4003": "low",
    "R4004": "high",
    "R4005": "high",
}


# What a rule id looks like: a generic R-rule (R2000) or a product rule
# (PAN-SCAN-1, <PRODUCT>-<AREA>-<n>, docs/specs/per_product_rules.md). For checking
# the shape of input; whether the rule exists is rule_meta's to say.
# A SigmaHQ rule is SIGMA- and the rule's whole UUID (docs/specs/sigma_windows.md S-D6).
RULE_ID_PATTERN = (r"(?:R\d{4}|[A-Z]{2,4}-[A-Z]{3,5}-\d{1,3}"
                   r"|SIGMA-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})")

# The product a rule is written for (docs/specs/per_product_rules.md, D11). Such a
# rule reads `product_events` - the rows of its product only - instead of
# raw_events, so it can never match another product's rows; it is skipped when
# the case holds none. A rule absent here is generic and reads every row: the
# R-rules, until story 4 retires them.
RULE_PRODUCT: dict[str, str] = {}

# A product whose log records one session more than once: the SQL (over raw_events) giving the
# row_id of one row per session, which is then that product's `product_events` - its rules, lines and TRW count
# sessions, not log lines. Every row stays in raw_events and on the Timeline; only what the rules
# count changes. FortiGate's statistics logs (logid 20) repeat a long session every ~2 minutes
# with its byte count so far (gotcha #90). A product absent here: product_events is its rows.
PRODUCT_CONNECTIONS: dict[str, str] = {}

# The rule family confidence counts (confidence.py, gotcha #20): an R-rule's is
# its first two characters (R2 correlation / R3 network). A product rule is in
# the family of the generic rule it matches the same behaviour as, so a scan
# flagged by both R2002 and PAN-SCAN-1 is one family, not two - until story 4
# retires the generic rules and re-bases families.
RULE_FAMILY: dict[str, str] = {}


def family_sql(rid: str) -> str:
    """SQL for the family of the rule id expression `rid`."""
    whens = " ".join(f"WHEN '{r}' THEN '{f}'" for r, f in sorted(RULE_FAMILY.items()))
    return f"CASE {rid} {whens} ELSE substr({rid}, 1, 2) END" if whens else f"substr({rid}, 1, 2)"


# Story 4 (D13): a generic rule no longer runs on the rows of a product whose
# own rules match the same behaviour - generic rule id -> those products. It
# still runs on every other row (Entra, Cisco; Windows', FortiGate's, Linux's and ESXi's
# for the behaviours their rules do not cover yet). Filled from the product modules below.
# Extended universal rules (R3007-R3009, R4001-R4005) operate on OCSF/ECS extended columns
# (`domain`, `url`, `http_status`, `file_hash`, `extras`) populated by Universal Ingest (`product IS NULL`);
# built-in non-matching product tables stay clean in products.matrix().
_EXT_SKIP_BUILTINS = {
    "paloalto", "checkpoint", "fortigate", "cisco", "windows",
    "linux", "esxi", "entra", "exchange", "supabase",
}
RULE_SUPERSEDED: dict[str, set[str]] = {
    "R3007": set(_EXT_SKIP_BUILTINS),
    "R3008": set(_EXT_SKIP_BUILTINS),
    "R3009": set(_EXT_SKIP_BUILTINS),
    "R4001": set(_EXT_SKIP_BUILTINS),
    "R4002": set(_EXT_SKIP_BUILTINS),
    "R4003": set(_EXT_SKIP_BUILTINS),
    "R4004": set(_EXT_SKIP_BUILTINS),
    "R4005": set(_EXT_SKIP_BUILTINS),
}

# A product rule -> the generic rule matching the same behaviour, for whatever
# counts behaviours rather than rule ids (escalation patterns, VERIS actions).
RULE_EQUIVALENT: dict[str, str] = {}


def generic_sql(rid: str) -> str:
    """SQL for the generic rule id that the rule id expression `rid` stands for."""
    whens = " ".join(f"WHEN '{r}' THEN '{g}'" for r, g in sorted(RULE_EQUIVALENT.items()))
    return f"CASE {rid} {whens} ELSE {rid} END" if whens else rid


# A rule that draws a line (lines.py, D16): run before its SQL, it returns the
# SQL's named parameters ($above, $minimum) and the line's record, which the
# case keeps (apply_rules' `lines`).
RULE_PREPARE: dict = {}
def _ext_applies(req_cols: tuple[str, ...], exists_sql: str, ioc_type: str | None = None):
    """Short-circuit extended universal rules on legacy 16-col DBs and non-matching cases."""
    def _check(con, _rid: str, cache: dict) -> bool:
        if "__raw_cols" not in cache:
            cache["__raw_cols"] = {r[0] for r in con.execute("DESCRIBE raw_events").fetchall()}
        cols = cache["__raw_cols"]
        if any(c not in cols for c in req_cols):
            return False
        if ioc_type:
            ik = f"__ioc_{ioc_type}"
            if ik not in cache:
                cache[ik] = bool(con.execute(
                    "SELECT EXISTS (SELECT 1 FROM ioc WHERE type = ?)", [ioc_type]
                ).fetchone()[0])
            if not cache[ik]:
                return False
        if exists_sql not in cache:
            cache[exists_sql] = bool(con.execute(f"SELECT EXISTS ({exists_sql})").fetchone()[0])
        return cache[exists_sql]
    return _check


# rid -> applies(con, rid, cache): False when the rule cannot match anything in this case, so it is
# not run (SigmaHQ's rules with no event of their logsource, and extended universal rules on cases
# without the required columns or non-null values).
RULE_APPLIES: dict = {
    "R3007": _ext_applies(("domain",), "SELECT 1 FROM raw_events WHERE domain IS NOT NULL", "domain"),
    "R3008": _ext_applies(("file_hash",), "SELECT 1 FROM raw_events WHERE file_hash IS NOT NULL", "hash"),
    "R3009": _ext_applies(("url", "domain"), "SELECT 1 FROM raw_events WHERE url IS NOT NULL", "url"),
    "R4001": _ext_applies(("url",), "SELECT 1 FROM raw_events WHERE url IS NOT NULL OR starts_with(coalesce(app, ''), '/')"),
    "R4002": _ext_applies(("http_status", "url"), "SELECT 1 FROM raw_events WHERE http_status IN (401, 403)"),
    "R4003": _ext_applies(("http_status", "url"), "SELECT 1 FROM raw_events WHERE http_status IN (403, 404) AND url IS NOT NULL"),
    "R4004": _ext_applies(("domain",), "SELECT 1 FROM raw_events WHERE domain IS NOT NULL"),
    "R4005": _ext_applies(
        ("extras",),
        f"SELECT 1 FROM raw_events WHERE extras IS NOT NULL "
        f"OR lower(coalesce(action, '')) IN ({_CLOUD_IMPAIR_OPS}, {_CLOUD_IAM_OPS}) "
        f"OR regexp_extract(lower(coalesce(action, '')), '[^.]+$', 0) IN ({_CLOUD_IMPAIR_OPS}, {_CLOUD_IAM_OPS}) "
        f"OR lower(coalesce(app, '')) IN ({_CLOUD_IMPAIR_OPS}, {_CLOUD_IAM_OPS}) "
        f"OR regexp_extract(lower(coalesce(app, '')), '[^.]+$', 0) IN ({_CLOUD_IMPAIR_OPS}, {_CLOUD_IAM_OPS})",
    ),
}
# Rules whose SQL writes the finding's entity (entity_src, entity_user) after mitre.
RULE_ENTITY: set = set()


def apply_rules(con: duckdb.DuckDBPyConnection, on_rule=None, rules=None,
                rule_product=None, lines: dict | None = None,
                rule_superseded=None, failures: dict | None = None) -> dict[str, int]:
    """Runs every rule against the case's raw_events, filling findings.
    Returns {rule_id: rows_matched} so the pipeline can log/report it.
    `on_rule(done, total)` is called after each rule, for progress (FR-2.5).
    `lines`, when given, receives each line-drawing rule's record.
    `failures`, when given, receives {rule_id: error} of the SigmaHQ rules that failed: one of
    SigmaHQ's rules failing is listed on the case and the others run (docs/specs/sigma_windows.md
    S-D9); one of ours failing is a bug and fails the case, as before.
    `rules` / `rule_product` / `rule_superseded` replace the module's (tests)."""
    rules = RULES if rules is None else rules
    rule_product = RULE_PRODUCT if rule_product is None else rule_product
    rule_superseded = RULE_SUPERSEDED if rule_superseded is None else rule_superseded
    present = _products_present(con)
    matched: dict[str, int] = {}
    sessions: set[str] = set()   # products whose one-row-per-session table this run built
    applies_cache: dict = {}
    raw_cols = {r[0] for r in con.execute("DESCRIBE raw_events").fetchall()}
    applies_cache["__raw_cols"] = raw_cols
    has_null_product = (
        True if "product" not in raw_cols else bool(con.execute(
            "SELECT EXISTS (SELECT 1 FROM raw_events WHERE product IS NULL)"
        ).fetchone()[0])
    )
    for i, (rid, sql) in enumerate(rules, 1):
        product = rule_product.get(rid)
        if product is not None:
            if product not in present or (rid in RULE_APPLIES
                                          and not RULE_APPLIES[rid](con, rid, applies_cache)):
                if on_rule:
                    on_rule(i, len(rules))
                continue
            # The value is one of products.PRODUCTS' ids (checked), never input.
            p = _product_id(product)
            if p in PRODUCT_CONNECTIONS:
                # Built once per run, not per rule: the windows over the product's rows are the
                # costly part. Only row ids are kept; the view reads the rows from raw_events.
                if p not in sessions:
                    con.execute(f"CREATE OR REPLACE TEMP TABLE product_sessions_{p} AS "
                                f"SELECT row_id FROM ({PRODUCT_CONNECTIONS[p]})")
                    sessions.add(p)
                con.execute(f"CREATE OR REPLACE TEMP VIEW product_events AS SELECT * FROM raw_events "
                            f"WHERE product = '{p}' AND row_id IN (SELECT row_id FROM product_sessions_{p})")
            else:
                con.execute(f"CREATE OR REPLACE TEMP VIEW product_events AS "
                            f"SELECT * FROM raw_events WHERE product = '{p}'")
        else:
            sup = rule_superseded.get(rid, set())
            if not has_null_product and present and present <= sup:
                if on_rule:
                    on_rule(i, len(rules))
                continue
            if rid in RULE_APPLIES and not RULE_APPLIES[rid](con, rid, applies_cache):
                if on_rule:
                    on_rule(i, len(rules))
                continue
            if present & sup:
                # A generic rule on every row but the superseding products' (story 4).
                out = ", ".join(f"'{_product_id(p)}'" for p in sorted(sup))
                con.execute("CREATE OR REPLACE TEMP VIEW generic_events AS SELECT * FROM raw_events "
                            f"WHERE product IS NULL OR product NOT IN ({out})")
                sql = sql.replace("raw_events", "generic_events")
        if rid not in RULE_ENTITY:
            # A rule that names no entity writes the five columns it always has; the row's own
            # srcip / username key its finding (docs/specs/finding_entities.md E-D1).
            sql = sql.replace("INSERT INTO findings", "INSERT INTO findings (row_id, rid, lvl, descr, mitre)", 1)
        params = None
        if rid in RULE_PREPARE:
            params, record = RULE_PREPARE[rid](con)
            # A preparation that draws no line (it builds tables) returns no record.
            if lines is not None and record is not None:
                lines[rid] = record
        before = con.execute("SELECT count(*) FROM findings").fetchone()[0]
        if rid.startswith("SIGMA-"):
            try:
                con.execute(sql)
            except duckdb.Error as e:
                if failures is not None:
                    failures[rid] = f"{type(e).__name__}: {str(e)[:200]}"
        else:
            con.execute(sql, params or None)
        after = con.execute("SELECT count(*) FROM findings").fetchone()[0]
        if after > before:
            matched[rid] = after - before
        if on_rule:
            on_rule(i, len(rules))

    whens = " ".join(f"WHEN '{rid}' THEN {WEIGHT[lvl]}" for rid, lvl in RULE_LEVEL.items())
    # A rule may write a lower weight when the event itself says so (WIN-MAL-2: Defender
    # remediated the threat); it can never raise its rule's declared level.
    con.execute(f"UPDATE findings SET lvl = least(coalesce(lvl, {WEIGHT['critical']}), "
                f"CASE rid {whens} ELSE {WEIGHT['low']} END)")
    # A refused connection never crossed the intrusion boundary (ODNI CTF:
    # Engagement, not Presence), so no rule can make it a prompt-review
    # alert - a C2 beacon denied every time is an attempt, not a channel.
    # For ECS/CEF/LEEF/WAF logs that carry `http_status` without setting an
    # explicit `verdict`, HTTP 4xx/5xx error responses are also capped to medium
    # (proxy-allowed egress with `verdict='allow'` to a C2 returning 404 keeps high).
    deny_cond = (
        f"(r.verdict IN {DENY_VERDICTS} OR (r.verdict IS NULL AND r.http_status >= 400))"
        if "http_status" in raw_cols
        else f"r.verdict IN {DENY_VERDICTS}"
    )
    con.execute(
        f"""
        UPDATE findings SET lvl = {WEIGHT['medium']}
        FROM raw_events r
        WHERE findings.row_id = r.row_id
          AND findings.lvl > {WEIGHT['medium']}
          AND {deny_cond}
        """
    )
    return matched


def _product_id(product: str) -> str:
    if product not in PRODUCTS:
        raise ValueError(f"unknown product {product!r}")
    return product


def _products_present(con: duckdb.DuckDBPyConnection) -> set[str]:
    """The products of the case's rows; empty for a store from before the
    product column (pipeline.mark_products)."""
    cols = {r[0] for r in con.execute("DESCRIBE raw_events").fetchall()}
    if "product" not in cols:
        return set()
    return {r[0] for r in con.execute(
        "SELECT DISTINCT product FROM raw_events WHERE product IS NOT NULL").fetchall()}


# Product rule sets (D11), registered below. They import nothing from this module - the
# vocabulary they share is common.py - so importing any of them first is safe. They run
# after the generic rules, which stay until story 4 retires them.
from . import (rules_checkpoint, rules_esxi, rules_firewall, rules_fortigate,  # noqa: E402
               rules_entra, rules_linux, rules_paloalto, rules_sigma, rules_sigma_generic,
               rules_supabase, rules_windows)

_GENERIC = dict(RULES)
# SigmaHQ's high / critical rules last: Windows then non-Windows generic (S-D9, Wave 4).
for _mod in (rules_paloalto, rules_checkpoint, rules_fortigate, rules_windows, rules_linux, rules_esxi,
             rules_entra, rules_supabase, rules_sigma, rules_sigma_generic):
    if getattr(_mod, "CONNECTIONS", None):
        PRODUCT_CONNECTIONS[_mod.PRODUCT] = _mod.CONNECTIONS
    for _rid, _sql in _mod.RULES + rules_firewall.from_generic(_mod.FROM_GENERIC, _GENERIC):
        RULES.append((_rid, _sql))
        if _mod.PRODUCT is not None:
            RULE_PRODUCT[_rid] = _mod.PRODUCT
    RULE_PREPARE.update(_mod.PREPARE)
    RULE_APPLIES.update(getattr(_mod, "APPLIES", {}))
    RULE_ENTITY.update(getattr(_mod, "ENTITY", ()))
    RULE_FAMILY.update(_mod.FAMILY)
    RULE_EQUIVALENT.update(_mod.EQUIVALENT)
    for _generic in _mod.SUPERSEDES:
        RULE_SUPERSEDED.setdefault(_generic, set()).add(_mod.PRODUCT)
    RULE_LEVEL.update(_mod.LEVEL)
    RULE_LABELS.update(_mod.LABELS)
