# Gotcha #94

**94. A per-case cache must not be stamped on a customer-wide file (2026-11-30, branch
`ux-round2`).** The Dashboard (`overview._case_facts`) and the Findings rows
(`findings_index.case_rows`) cache each case's facts against a fingerprint of the files they were
built from. Both fingerprints included `finding_ids.registry_path(company_id)`, the **customer's**
FD-id registry. Every new case of the customer appends its ids to that file, so one upload made
**every** case of the customer cold again.

- **Measured** on the dev container with 200 evidence items in 4 customers:
  - A cold Dashboard took 43-65 s (about 0.2-0.3 s per evidence item); a warm one 0.15 s.
  - One upload into a customer of 51 items took the next Dashboard to **16.7 s**.
  - After stamping only the overview, it still took 7.3 s, because `findings_index` had the same
    stamp. After both, it took **0.47 s**.
  - On the 5,611-case store of 2026-11-04, this is the "Dashboard took minutes".
- **Fix:**
  - `finding_ids.stamp(case_id)` is the case's own `assigned` entries (key, FD id, ts). It changes
    only when the case's own ids do, for example when an old case is first handed ids.
  - `finding_ids._assigned` parses the registry once per change of the file (an index by case),
    because `created()` / `lookup()` used to read the whole registry for every case.
  - `check_workflow` uploads a new case of the customer last, and checks that an earlier case's
    facts and rows are the same cached objects. That check fails on the old code.
- **Still open: the cold build** (`docs/OPEN.md`). After a restart or a deploy every case is cold.
  - Per case, `collapsed_findings` runs twice: once for the facts and once through
    `findings_view`.
  - Each case opens its DuckDB file about 5.5 times, at about 19 ms per open.
  - About 0.3 s per item means about 30 min for 5,611 items. Warming the cache at start-up, or
    keeping the facts on disk, is a decision about memory and CPU on this PC.
- The rule: a cache keyed per case is stamped on that case's files and on that case's slice of
  any shared file, never on the shared file itself.
