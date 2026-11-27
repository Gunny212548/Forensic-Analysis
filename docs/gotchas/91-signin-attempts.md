# Gotcha #91

**91. A sign-in rule counts attempts, and a pattern that names rule ids misses every product's twin
(2026-11-27, D19, story 6 of `docs/specs/per_product_rules.md`).**

The sign-in rules are one template (`rules_auth.py`): B1-B5 and the login after them, on a
product's attempts table. Windows' rules moved there unchanged - `check_windows_rules` 69 / 69 and
parity on every Windows file unchanged. Linux (`rules_linux.py`) and ESXi (`rules_esxi.py`) give
`rules_auth.sshd_attempts`:
- sshd writes "Invalid user X from A" when an unknown name connects, then each password try as
  "Failed password for invalid user X from A": one attempt, two lines. R2009 counted both. The
  notice joins the first failure of the same sshd process (else address and name) within 60 s; a
  notice with no failure after it is a failure of its own.
- rsyslog's "message repeated N times: [ Failed password ... ]" is N attempts; the decoder reads it
  as one `auth_failed` row, so the attempts repeat that row N times (attempt_id = row_id * 100000 + k).
- pam_unix's "authentication failure" is the same check sshd reports (`pam_auth_failure`, #57).

Measured: nightfall-auth.log the same rows under the new ids; the real ESXi auth.log (776 lines) 58 ->
42 flagged - R2000 had flagged 3 failures two years apart and 3 spread over a day.

**Entra: a Failure is not always a guess.** The CSV export's `Status` = Failure covers a disabled
account (50057) and a Conditional Access block (53003) as well as a wrong password (50126). The CSV
profile now reads `Sign-in error code` as the Azure Monitor profile read `status.errorCode`
(`logsources.Profile.failure_codes`, applied on both ingest paths): KM23's 14 failures were 9
guesses. Its guessing is slow - one account from rotating cloud addresses over four days - which no
hour window and no CUSUM of 91 rows sees: Entra keeps R2005 / R2006 (Q141).

**The credential-compromise escalation named R2000 / R2008 by id** (`severity._escalations`), so no
product rule ever escalated - Windows' never had, against gotcha #63's "escalations count
behaviours". It counts behaviours now (`generic_sql`), so Linux / ESXi escalate as the R-rules did
(nightfall: 17 rows, as before) - except Windows: counting it there raised this PC's owner's own
mistyped passwords (`D:/logtest/this-pc/Security.evtx`, WIN-BRUTE-1 12 / WIN-AUTH-1 36) to credential
compromise. **Q140 (the user, 2026-11-27):** the pattern leaves out a pair that signed in before the
failures began (Javed & Paxson §4.2) and Windows is in: the synthetic Windows quarter escalates 283
rows, every one W6 / W7's; this PC's log none. **Parity does not see escalations** (it compares
rows, flagged and per-rule counts): measure them apart, as here.

**Baseline re-taken 2026-11-27** (676 entries, 5 updated): nightfall-auth.log (R2000 / R2009 / R2008 ->
LNX-BRUTE-1 / -2 / LNX-AUTH-1, the same 12 rows), azuread_signin.jsonl (R2000 31 + R2009 31 ->
ENT-BRUTE-2 31, the same rows), the ESXi auth.log (58 -> 42), KM23 (38 -> 33: R2005 14 -> 9, ENT-BRUTE-3
2) and, from gotcha #90, the Check Point export (CP-INTEL-2 9 -> 3: three connections, each an accept
and two update logs). Every other file of Logtest, `D:/logtest` and the samples unchanged - every
Windows file included, run folder by folder (the whole `D:/logtest` run was stopped once for low memory).
