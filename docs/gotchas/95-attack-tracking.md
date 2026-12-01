# Gotcha #95

**95. Following the attacker is by link, not by rule (docs/specs/attack_tracking.md, 2026-11-30).** The
user's requirement: the system must reconstruct an attack it has no rule for, without being changed
for each new incident. `case/tracking.py` walks from a confirmed event - an accepted suggestion or a
Timeline row - to the leads before and after it, over every case of the task attached to one
in-memory DuckDB (`open_task`). The analyst chooses each step (`POST .../leads`,
`POST /cases/{id}/events/review`); a lead is never a suggestion and never gates the report.

What was paid for while building it:

- **An address is a computer only when the evidence ties it.** The Windows ties (gotcha #80) do not
  cover a Linux server, so web01 stayed `10.20.100.10` and the walk stopped at it. sshd's
  "Accepted ... from X port P" and the firewall session from X with source port P (FortiGate
  `srcport=`, Check Point `s_port`; King 2005 §3.2) tie the host to the session's translated
  destination (`tranip=` / `xlatedst`), nearest within `_PORT_TIE_SECONDS`. A PAN-OS CSV export
  keeps only its first 14 columns in `raw` (pipeline.py), so Palo Alto gives no port tie.
  The mockup generator first wrote different client ports on the two sides - real logs do not;
  check a generator against what the tie reads before blaming the tie.
- **`NULL IN (...)` is NULL, and `NOT` of it drops the row.** Most firewall rows have no translated
  destination: the L1 forward link lost every connection until each side was `coalesce(x, '')`.
- **A domain controller that only checked a credential is not where the account went.** A 4776 /
  4768 / 4769 / 4771 on DC01 made DC01 an entity, and all of its traffic a lead (`_VALIDATION`).
- **PsExec's process is outside the session.** Its service runs as SYSTEM, so ntdsutil on DC01 was
  unreachable from adm.it's logon until L4 took the transitive closure (BackTracker, King 2005):
  processes of the session, those started from a service file installed in it (`4697
  ServiceFileName` = Sysmon 1 `Image`, `%systemroot%` lowered first as gotcha #77 found), then every
  descendant by `ParentProcessGuid`.
- **A lead's pair can also be ordinary work.** The attacker's 03:41 SSH web01 -> app01 as deploy is
  the CI job's path every working day: the lead holds 29 events, one of them the attack, and only F5
  (outside the pair's hours) separates it - F2 (new) and F3 (one day) do not hold. A lead on more than
  one day is decided event by event, and "What happened next" follows only the events marked attack.
- **Measured on the chain mockups** (`D:/mockup-logs/chain-A|B|C`, `chain3/track_in_dev.py`):
  every stage reached; across 11 hops the leads above the true next step were attack steps too,
  except two - adm.hd's helpdesk sign-ins to WS036 / WS021 in set A (new pairs, one day each). The
  mockups were written by the same hand as the code, so they are not a blind test.
- **Review fixes (2026-11-30).** A lead carries up to 1,000 of its events (`ROW_LIMIT`) and the panel
  pages them through `POST .../leads/events`; it is decided as a whole only when it falls on one day
  and every event came back - a 5,000-row lead once marked 200 silently. A Timeline row's own event
  can be marked from its panel ("This event"), so an event past a lead's first 1,000 is still
  reachable. An `event|` key never enters an edge's finding `keys` (the Explore panel linked it as a
  finding); an event with no source address is on the Attack timeline only (`drawn` false). The
  Dashboard's activity, the task's step states and the report (section 7 as `E<n>`, the gate's
  `confirmed_events`, the draft's change check) count lead events.
