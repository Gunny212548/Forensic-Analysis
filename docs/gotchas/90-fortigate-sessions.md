# Gotcha #90

**90. A FortiGate traffic log records a long session many times - count sessions, not lines
(2026-11-27, story 7 of `docs/specs/per_product_rules.md`).** FortiOS writes a statistics log for a
long session - message 20, LOG_ID_TRAFFIC_STAT, "Forward traffic statistics" (FortiOS 7.2.4 Log
Reference) - carrying its `duration` and its byte counts *so far*, then the session's end log
(13 forward, 14 local). Every one of those lines is a row. A rule that counts rows counts the
session again every couple of minutes.

Measured on a customer's FortiGate-200F (`D:/Trafficlog`, the 436 MB file of 2026-03-02 23:13 -
03-03 01:12, 480,298 rows; counts only):
- 46,211 statistics logs (9.6%) of 6,025 sessions, 7.7 each (max 59), one about every 135 s
  (p10 120, p90 166); 5,240 of those sessions also have their end log, the rest are cut off by the
  file's end.
- R2007 (beaconing, over rows) found 781 (source, destination) pairs; over the sessions 216 - the
  difference is the statistics logs' own two-minute timer. Through the pipeline with the public-
  destination filter: R2007 243 suggestions on `main`, FGT-MAL-1 177 on sessions. On the 09:18-10:22
  file (1,000,173 rows, working hours): R2007 432, FGT-MAL-1 52 - 380 pairs were the timer.
- `sentbyte` summed over the rows: 2.27 TB; once per session: 39.2 GB (×58) - every statistics
  log repeats the bytes so far. R3001 flagged 351 rows for 6 sessions.
- No `start` logs (log-at-session-start off), `ip-conn` 7,614 and `dns` 2,563 (message 11) - "Failed
  connection attempts" and "DNS query return error", neither a refusal nor an allow.

What the rules count now (`rules_fortigate.CONNECTIONS`, `rules.PRODUCT_CONNECTIONS`): one row per
session - the last row of a `sessionid` with one source, destination and port, its end log or the
last statistics log; the session's rows are split where their start (`ts - duration`) moves by more
than 60 s (p99 2 s on that file; 11 of 16,083 repeated ids started up to a day apart - an id reused).
`apply_rules` builds it once per run into `product_sessions_fortigate` - row ids only, so a 10 GB
upload's rows are not copied - and points `product_events` at those rows, so the rules, the lines (`rules_firewall`'s preparations now read `product_events`) and TRW
(`lines.trw(rows=)`) count the same sessions. Every row stays in `raw_events` and on the Timeline.
**Check Point too:** a Log Exporter connection's later update logs share its `loguid` and are
`log_update` rows without a verdict (gotcha #59). The verdict rules never counted them, but the
beaconing test (CP-MAL-1, R2007's SQL) counts every row with a time: a connection with 40 update logs
120 s apart was a beacon (`tests/check_firewall_rules.py`, which fails without the fix). Check Point's
CONNECTIONS leaves the update rows out. On the files there are it moved nothing: the Lotus quarter
(166,268 rows, 24,356 updates) scored the same - CP-MAL-1 the I2 beacon and the Zabbix decoy, I3 / I6
missed as before - and the customer's 5-minute export the same 6 / 7 scan suggestions.
**Palo Alto has no CONNECTIONS:** its 36 exports hold only `end` and `drop` logs; a repeated Session
ID came back at least 300 s later (median ~10 h) - a reused id, a new session - and drops carry id 0.
Parity OK on `Logtest` (67 files, 4,029 findings) and `D:/logtest` (385 cases, 0 drift).

`sessionid`, `logid` and `duration` have no canonical column; they are read from `raw` (the line's
first 2,000 characters - the longest line on that file was 1,357, `duration` at most at 971).

Still counted by row on FortiGate: R3001 and R3002 (no FortiGate data-transfer or verdict rule yet,
Q70) - their suggestions collapse per source, so only their event counts repeat.

**The internet's background scanning is a finding, by design:** FGT-SCAN-2's TRW decided 460
external scanners in those two hours, every one refused at the customer's 15 public addresses
(median 11 of the 15; ports 22, 8080, 3389, 6379). The behaviour is S2 and the level is low; how many
to show the analyst is a product decision, not a rule defect.
