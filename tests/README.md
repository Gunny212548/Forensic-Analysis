# Ground-truth regression scenario

`gen_usecase.py` writes a synthetic incident ("Nightfall") whose every rule
hit is known in advance, so the rule engine can be graded exactly rather
than eyeballed. Use it after touching `decode.py`, `rules.py`, or the ingest
pipeline.

```bash
python tests/gen_usecase.py /tmp/usecase
python tests/check_parity.py /tmp/usecase     # asserts the table below, exits 1 on drift
```

`check_parity.py` compares per-file `rows / flagged / per-rule` counts against
`baseline.json` and prints every difference, so the expected counts below do
not have to be checked by eye. Point it at a corpus directory to check real
data, and pass `--update` when a change in the numbers is intended:

```bash
python tests/check_parity.py "D:/forensic system/Logtest"
python tests/check_parity.py "D:/forensic system/Logtest" --update
```

To look at one case by hand instead:

```bash
curl -s -X POST http://localhost:8091/api/upload -F "file=@/tmp/usecase/nightfall-auth.log"
curl -s -X POST http://localhost:8091/api/upload -F "file=@/tmp/usecase/nightfall-firewall.csv"
curl -s http://localhost:8091/api/cases    # compare rules_matched to the table below
```

## The planted attack

1. `10.20.30.40` port-scans `10.10.1.5` — 15 distinct ports, all denied
2. …then brute-forces SSH `root` — 8 failed passwords
3. …tries 3 invalid usernames (admin, oracle, backup)
4. …succeeds: `Accepted password for root`
5. service account `svc_backup` password changed minutes later
6. `10.10.1.5` then talks out to `203.0.113.77` over high-risk SSL:
   3 ordinary sessions, 2 transfers >50MB, 1 flagged as malware

Benign noise is mixed in on purpose: `10.10.1.9` browsing/logging in
normally, plus 5 low-risk allowed firewall rows. **These must produce zero
findings** — they're the false-positive check.

## Expected results

`nightfall-auth.log` — 19 rows, **12** flagged (since 2026-10-20, `docs/specs/rules_review.md`):

| rule | meaning | count |
|---|---|---|
| LNX-BRUTE-1 | password guessing: root 8 times within an hour (was R2000) | 8 |
| LNX-BRUTE-2 | password spray: TRW decided the source after root + 3 unknown names (was R2009) | 11 |
| LNX-AUTH-1 | sign-in after the flagged failures (the root login; was R2008) | 1 |

Since story 6 of `docs/specs/per_product_rules.md` (2026-11-27, gotcha #91) the generic sign-in rules do
not run on Linux / ESXi rows: the shared sign-in rules (`rules_auth.py`) do, on sshd's attempts.

Single sign-in events (failed, succeeded, invalid user, connection, password
change) are no longer findings: they are the event type (layer A), shown on
every event. Until 2026-10-20 they were R1000-R1004 and the file had 19 flagged.

`nightfall-firewall.csv` — 26 rows, **18** flagged (8 rows unflagged: the 5 benign
ones and the 3 ordinary high-risk-app sessions):

| rule | meaning | count |
|---|---|---|
| PAN-SCAN-1 | vertical scan: 15 distinct ports refused within an hour (was R2002) | 15 |
| PAN-DATA-1 | 224 MB within an hour to a destination one host reaches (was R3001, 2 rows; gotcha #92) | 3 |
| PAN-MAL-2 | PAN-DB category `malware` (was R3002) | 1 |

Since story 4 of `docs/specs/per_product_rules.md` (2026-10-22) the generic R2002 / R3002 do not
run on Palo Alto rows: the Palo Alto rules (`rules_paloalto.py`, gotcha #62) match the same
behaviours there. PAN-SCAN-2 (TRW) decides nothing here - the attacker reached one host only.

R2001 (refused repeatedly) and R3000 (high-risk app allowed) are layer C facts
on the event since 2026-10-20 - the events table shows "source refused 15 times in this evidence item"
and the application's vendor risk - and no longer findings (21 flagged before).

A row can match several rules, so per-rule counts sum to more than the
flagged-row count. `flagged_count` is DISTINCT rows.

The firewall CSV carries PAN-OS's documented `Category` (URL category) column
since IAI-92, so PAN-MAL-2's category match reads it rather than a guessed column.

The two JSON twins (IAI-35) carry the same 26 firewall rows:

| file | layout | identified / read by | rows | flagged |
|---|---|---|---|---|
| `nightfall-firewall.json` | pretty-printed array, PAN-OS column names | documented PAN-OS profile (same as the CSV) | 26 | 18 |
| `nightfall-firewall-nested.jsonl.gz` | gzipped JSON-lines, nested generic keys | **unrecognised** - no documented profile, so kept as evidence and not analysed | **0** | **0** |

The JSON array must give **exactly the firewall table above**. The nested file
was read by guessing its keys until IAI-92 (28 rows, 21 flagged); since then
nothing is guessed, and its result is the test that an undocumented file is
identified as unrecognised and produces nothing.

## Expected severity (CLAUDE.md gotcha #26)

Not asserted by `check_parity.py` - check the case's `severity` and
`escalations` on its manifest:

| file | case level | escalation |
|---|---|---|
| `nightfall-auth.log` | high | `credential-compromise` (17 findings: LNX-BRUTE-1 x8, LNX-BRUTE-2 x8 on root, LNX-AUTH-1 x1): `10.20.30.40` brute-forced `root`, then logged in from the same address |
| `nightfall-firewall.csv` | critical | `compromised-host` (3): `10.10.1.5` has both the malware-flagged and the two >50MB transfers |
| both JSON twins | critical | the same as the CSV |

`10.10.1.9`'s ordinary logins produce no finding at all. If either file stops
escalating, or the benign host starts, the attack-path patterns in
`severity.py` have drifted.

## What the AI layer should say

Not exact-matchable, but the analysis should reconstruct the planted chain:
Reconnaissance (T1046) → Credential Access (T1110.001) → Initial Access →
Persistence (T1098) → Command and Control (T1071) → Exfiltration (T1041),
link `10.20.30.40 → root` and `10.10.1.5 → 203.0.113.77`, and describe
`10.10.1.9` as legitimate rather than folding it into the attack.

Known soft spots seen in testing: the model calls RFC1918 addresses
"external", and occasionally tags a successful login T1110.001 instead of
T1078. Treat AI stage labels as a lead, not a verdict — the rule hits above
are the part that must be exact.

## Manual generators & benchmarks (`tests/manual/`)

Scripts not run by `tests/run_checks.py` live under `tests/manual/`:

- `tests/manual/gen_checkpoint_quarter.py` — synthetic 3-month Check Point Log Exporter quarter generator
- `tests/manual/bench_report_summary.py` — manual Ollama report-summary benchmark
- `tests/manual/make_splunk_text.ps1` — Windows-only EVTX-to-Splunk-text lab helper
