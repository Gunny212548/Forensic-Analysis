# Gotcha #103

**103. Built-in rule, escalation & ReDoS logic hardening (2026-12-03, `tests/check_logic_hardening.py`).**

- **FortiGate `sessionid=0` collapse (`rules_fortigate.py`).** FortiOS emits `sessionid=0` on every denied/dropped packet that never established a session. `CONNECTIONS` previously had `WHERE sid = '' OR last = 1`, which collapsed all denied traffic for a `(srcip, dstip, dstport)` tuple into a single row and broke denial counts for `FGT-SCAN-*`. Now `WHERE sid IN ('', '0') OR last = 1`.
- **Check Point Log Exporter unquoted fields (`rules_checkpoint.py`).** `_field(name)` previously required at least one double-quote (`'+`) matching ManageEngine EventLog Analyzer exports (`loguid:""abc""`), silently returning empty strings on native syslog Check Point Log Exporter (`loguid:abc;`). Relaxed to `'*` so both formats parse identically.
- **Supabase same-second causal order & public bucket 400 (`rules_supabase.py`).**
  - `_AUTH_FAIL_BEFORE_OK_SQL` uses `RANGE BETWEEN INTERVAL 1 HOUR PRECEDING AND CURRENT ROW`, which in DuckDB includes peer rows at the exact same timestamp even if they have a higher `row_id`. Subtracting same-second `401/403` rows with `row_id > current` (`ROWS BETWEEN 1 FOLLOWING AND UNBOUNDED FOLLOWING`) restores strict causal order.
  - `SUPA-DATA-2` previously treated HTTP `400` on `/object/public/<bucket>/...` as proof that the bucket is private, but Supabase Storage returns `400 {"error":"not_found"}` for missing objects in genuinely public buckets. Restricted private-bucket inference to `401`/`403` (plus `/sign/` and `/authenticated/`).
- **Auth template `*-BRUTE-4` & `*-AUTH-1` (`rules_auth.py`).**
  - `*-BRUTE-4` previously dropped any `(source, account)` pair that *ever* succeeded anywhere in the case, hiding low-and-slow attacks that eventually guessed the right password. Restricting solely to `first_ok < e.start_ts` caused 23 FPs on dynamic VPN IPs where an employee mistyped once and signed in 8-40s later inside a 2-month epoch (`windows_rules`). Now excludes pairs with `min(ts) <= a.ts + INTERVAL 5 MINUTE`, which preserves owner-typo filtering on dynamic IPs while still flagging prior low-and-slow failures when an attacker succeeds hours/days later.
  - `*-AUTH-1` now enforces a 24-hour upper bound (`s.ts <= p.last_flag + INTERVAL 24 HOUR`) to match `R2008`, and caps `(likely the owner)` rows (prior success before `first_flag`) to `WEIGHT['medium']` while keeping them flagged for analyst review (preserving `tests/check_signin_rules.py` Q140).
- **Generic `R2007` overnight silence & Windows rule calibration (`rules.py`, `rules_windows.py`).**
  - `R2007` now filters `gap > 0 AND gap <= 3600` (backported from `WIN-MAL-1`, gotcha #67) so overnight/weekend gaps no longer inflate jitter and hide business-hours-only C2 beacons on firewalls.
  - `WIN-HOST-2` adds a 5-minute correlation window (`wr.ts <= a.ts + INTERVAL 5 MINUTE`) and excludes known AV/EDR engines (`msmpeng`, `nissrv`, `mpcmdrun`, `csfalconservice`, `sentinelagent`, `cb`, `cylancesvc`, `savservice`).
  - `WIN-INTEL-2` raises `LEVEL["WIN-INTEL-2"]` to `"high"`, emitting `high` on successful sign-ins and `medium` on failed attempts (matching its ADS).
  - `WIN-LAT-3` aligns `LEVEL["WIN-LAT-3"]` to `"medium"` (consistent with `WIN-LAT-1/2/4`).
  - `WIN-LAT-1/2/4` intentionally retain `pd.days = 1` (Story 5g W-D16 Q120: multi-day deployment services must not be flagged).
- **Escalation hardening (`severity.py`).**
  - `attack-breadth` deduplicates overlapping same-tactic `SIGMA-*` rules (`'SIGMA:' || coalesce(tactic, '')`) when counting `nr >= 4` distinct rules so noisy overlapping Sigma rules in one tactic cannot self-escalate.
  - `credential-compromise` now includes `R2009` (`*-BRUTE-2` password spray), compares `lower(username)`, and enforces a 24-hour upper bound after `last_attack`.
  - `compromised-host` expands `post_intrusion` to `R3007`/`R3008`/`R3009`/`R4004`/`WIN-HOST-2`/`WIN-HOST-4` plus high-severity `WIN-MAL-2`/`WIN-HOST-3` (`>= WEIGHT['high']` so remediated Defender hits do not escalate), uses a 7-day `ASOF JOIN` sliding window (with untimed fallback), and normalizes `host_key` across `entity_src`, `srcip`, and uppercase short `hostname`.
- **ReDoS guard hardening (`custom_profiles.py`).** `check_regex_safe()` now inspects adjacent overlapping unbounded quantifiers via ASCII character-class intersection (rejecting `[a-z]+[a-z]+`, `\w+\w+`, `\d+\d+` while still allowing disjoint `\S+\s+`), and `_iter_parsed()` checks single-line execution time (`> 0.25s`) in addition to the 100-line batch budget.
