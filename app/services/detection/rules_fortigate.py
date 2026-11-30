"""FortiGate rules (docs/specs/per_product_rules.md story 7, D11-D17; gotcha #90).

The firewall rules every firewall shares (rules_firewall.py) on FortiGate traffic-log rows: a
destination service is its `dstport`; a refusal is `action=deny` ("Session was denied"), an
allowed session `accept` / `close` / `timeout` / `client-rst` / `server-rst` / `start`
(decode._forti_verdict, gotcha #45). `ip-conn` ("Failed connection attempts") and `dns` ("DNS
query return error") are neither, as a Check Point Detect is neither (FortiOS 7.2.4 Log
Reference, messages 13-16, p. 1196-1207).

**One row per session (D17).** FortiOS writes a statistics log for a long session - message 20,
LOG_ID_TRAFFIC_STAT, "Forward traffic statistics" - with the session's `duration` and byte
counts so far, then its end log (13, LOG_ID_TRAFFIC_END_FORWARD; 14 local). On a customer's
FortiGate-200F (480,298 rows, two hours) 6,025 sessions carried 7.7 statistics logs each, about
every 135 s: R2007's beaconing test found 781 pairs over the rows and 216 over the sessions, and
the rows' `sentbyte` summed to 2.27 TB against 39.2 GB over the sessions. CONNECTIONS keeps the
session's last row - its end log, or the last statistics log of a session the evidence cuts off -
so the rules, the lines and TRW count sessions. A session is one `sessionid` with one source,
destination and port whose start (`ts - duration`) moves by no more than 60 s: on that file the
start moved by 2 s at the 99th percentile, and 11 of 16,083 repeated ids started up to a day
apart - a reused id, two sessions. A row without a `sessionid` is its own session.

Not written (the case shows "no rule yet"): a FortiGate verdict rule - the traffic log's
`utmaction` ("Security action performed by UTM") and `crscore` ("Threat Weight score") are
documented by name only; FortiGate sign-ins are in its event log, which has no reader. Data
transfer waits for Q70 with PAN-DATA-1 / CP-DATA-1; R3001 and R3002 keep running on FortiGate's
rows, row by row.
"""

from . import rules_firewall

PRODUCT = "fortigate"
_SHARED = rules_firewall.build(PRODUCT, "FGT", service="dstport", unit="ports")

# Seconds a session's start (ts - duration) may move between its logs and still be one session.
SESSION_START_SLACK = 60

# The row_id of each session's row. Only the columns the grouping needs are carried: `raw` is read
# once here and never copied (a 10 GB upload is ~20 M rows).
CONNECTIONS = f"""
    WITH r AS (
      SELECT row_id, ts, srcip, dstip, dstport,
             regexp_extract(raw, '(?:^| )sessionid=([0-9]+)', 1) AS sid,
             epoch(ts) - coalesce(try_cast(regexp_extract(raw, '(?:^| )duration=([0-9]+)', 1) AS BIGINT), 0)
               AS start
      FROM raw_events WHERE product = '{PRODUCT}'),
    s AS (
      SELECT *, CASE WHEN start - lag(start) OVER (PARTITION BY sid, srcip, dstip, dstport
                                                   ORDER BY start, ts, row_id) > {SESSION_START_SLACK}
                     THEN 1 ELSE 0 END AS new_session
      FROM r),
    g AS (
      SELECT *, sum(new_session) OVER (PARTITION BY sid, srcip, dstip, dstport ORDER BY start, ts, row_id) AS grp
      FROM s),
    k AS (
      SELECT row_id, sid, row_number() OVER (PARTITION BY sid, srcip, dstip, dstport, grp
                                             ORDER BY ts DESC, row_id DESC) AS last
      FROM g)
    SELECT row_id FROM k WHERE sid = '' OR last = 1
"""

RULES: list[tuple[str, str]] = _SHARED["RULES"]
FROM_GENERIC = _SHARED["FROM_GENERIC"]
PREPARE = _SHARED["PREPARE"]
LEVEL = _SHARED["LEVEL"]
LABELS = _SHARED["LABELS"]
FAMILY = _SHARED["FAMILY"]
EQUIVALENT = _SHARED["EQUIVALENT"]
SUPERSEDES = _SHARED["SUPERSEDES"]
