---
name: add-detection-rule
description: How to write or change a detection rule: product rules (rules_<product>.py, rules_firewall.build, lines, RULE_ID_PATTERN), SigmaHQ pins, generic R-rules, RULE_LEVEL / RULE_LABELS / RULE_META, the current rule set, and the MITRE-tag and outer-WHERE mistakes not to repeat. Load before touching rules*.py, rule_meta.py, areas.py, lines.py, severity.py or sigma.py.
---

# Extending the rule engine

Moved out of `CLAUDE.md` on 2026-11-04, word for word; `CLAUDE.md` keeps the one-line rules and the gotcha index. **Before changing code a gotcha names, read `docs/gotchas/NN-*.md`.** If this file and the code disagree, the code is the fact - fix this file (doc-keeper).

Then prove it with the `validate-changes` skill: the product's own check, `tests/check_rule_meta.py`, every `tests/check_*.py`, and parity.

**A new rule is a product rule now** (`docs/specs/per_product_rules.md`). Firewall products share
`rules_firewall.build(product, prefix, service, unit)` - vertical / horizontal scan, allowed after
probing, beaconing, feed matches - and add their own in `rules_<product>.py` (Palo Alto's PAN-DB
category, Check Point's Threat Prevention verdict); `rules.py` imports every rule set to register it, so **a rule set never imports `rules.py`**:
the vocabulary they share (`DENY_VERDICTS`, `IPV4_RE`, `NON_PUBLIC_IPV4_RE`, `WEB_EXPLOIT_RE`,
`SUPA_EXPLOIT_URL_RE`) is `common.py` (and shared Sigma helpers live in `sigma_common.py`) -
importing `rules.py` from one made importing it first an `AttributeError` (a cycle, fixed
2026-11-30; `tests/check_products.py` imports each module first, so add a new one to its
`PRODUCT_MODULES`). `rules.py` appends each module's `RULES`,
`PREPARE` (lines), `LEVEL`, `LABELS`, `FAMILY` (confidence family = the generic twin's),
`EQUIVALENT` (the generic rule of the same behaviour, for escalations and VERIS) and
`SUPERSEDES` (generic rules that stop on its rows). A product rule reads `product_events`; a
line-drawing rule binds `$above` / `$minimum` / `$note` (`lines.evidence_line`, `lines.trw`); ids
follow `RULE_ID_PATTERN`. A product whose log records one session in several lines gives `CONNECTIONS` (SQL over
raw_events keeping one row per session) - `apply_rules` builds it once and makes it the product's
`product_events`, so its rules, lines and TRW count sessions (D17, FortiGate, gotcha #90); a rule
or preparation never reads `raw_events` for its product. Every rule needs its behaviour's document read (D14), a `RULE_META`
entry, a place in `areas.py`, and a case in `tests/check_firewall_rules.py`.

**SigmaHQ's rules are not written here** (`docs/specs/sigma_windows.md`, gotcha #79; `docs/specs/universal_detection_v2.md`, gotcha #102). They are
SigmaHQ's, converted at image build into `/opt/sigma/windows_rules.json` (Windows: 2,842 runnable) and `/opt/sigma/generic_rules.json` (non-Windows Web/Proxy/DNS/Cloud/Linux: 553 runnable): `rules_sigma.py` and `rules_sigma_generic.py` hand the high / critical ones to
`apply_rules` as `SIGMA-<uuid>` rules (`RULE_APPLIES` short-circuits both product and generic rules on non-matching cases), `sigma.apply_marks` / `sigma_generic.apply_marks` run the rest as
marks. A single Windows event that SigmaHQ covers is not a new in-house rule (W-D1) - unless it is
a product's own verdict (WIN-MAL-2), in which case add SigmaHQ's twin to `sigma.TWINS`. A SigmaHQ
rule's text is never edited: a filter of ours goes in `sigma.LOCAL_FILTERS` (S-D14, gotcha #84) -
only for a gap the rule's own filter shows, measured on real data, reading only the rule's fields,
decided by the user; it shows on the rule's card and the case's `sigma.local_filters`. **A new
SigmaHQ commit is a new pin**: `SIGMA_COMMIT` and the archive's `--checksum` in the Dockerfile,
then `tests/check_sigma.py` (its `KNOWN_DIFFER` re-measured, never widened silently) and the
baseline's `sigma` sections re-taken and said so.

The generic rules (`R2000`–`R4005`) live in `rules_generic.py` (re-exported and orchestrated by `rules.py`) as `(rule_id, SQL)` pairs — each is one
`INSERT INTO findings SELECT ...` over `raw_events`. Correlation rules join
against a `GROUP BY ... HAVING` subquery. Conventions: `R1xxx` single-event
host/auth, `R2xxx` correlation, `R3xxx` network/firewall. Insert `lvl` as
`NULL`, declare the rule's Sigma level in `RULE_LEVEL` (gotcha #26), and
always populate `mitre`. Two exceptions: a rule may write a *lower* weight when the
event itself says so (`apply_rules` keeps `least(written, declared)` - WIN-MAL-2 when
Defender remediated, WIN-HOST-3's blocked change; gotcha #76), and a product's own verdict
that names no attacker behaviour carries no technique (CP-MAL-2's Anti-Virus, WIN-MAL-2).

Adding a rule needs no engine changes — append to `RULES` and it runs. Add a
`RULE_LEVEL` entry (a rule without one defaults to `low`) and a
matching short entry to `RULE_LABELS` too: that is what names the rule's
edges in the attack graph (`descr` is a full sentence with IPs in it, far too
long for an edge). A rule with no label falls back to its bare id.

**And a `RULE_META` entry in `meta_*.py` (`meta_generic.py`, `meta_firewall.py`, `meta_windows.py`, `meta_auth_supa.py`, assembled by `rule_meta.py`)** (gotchas #29, #104): a fresh UUID v4,
title, Sigma `status`, the ATT&CK techniques its SQL writes, logsource
category, false positives and the ADS sections. `python
tests/check_rule_meta.py` fails until the metadata exists and its
techniques match the SQL - run it with the parity check.

Current set (88 in-house; SigmaHQ's 1,492 Windows + non-Windows high / critical rules run beside them,
`SIGMA-<uuid>`): **Palo Alto** PAN-SCAN-1..3, PAN-MAL-1..2, PAN-INTEL-1..3, PAN-DATA-1 · **Check Point**
CP-SCAN-1..3, CP-MAL-1..2, CP-INTEL-1..3, CP-DATA-1 (gotchas #62, #92) · **FortiGate** FGT-SCAN-1..3, FGT-MAL-1,
FGT-INTEL-1..3, FGT-DATA-1, over one row per session (gotcha #90) · **Linux / ESXi** LNX-BRUTE-1..4, LNX-AUTH-1,
ESX-BRUTE-1..4, ESX-AUTH-1 - the sign-in template (`rules_auth.py`, D19) on sshd's attempts (gotcha #91) · **Entra ID** ENT-BRUTE-1..4, ENT-AUTH-1 · **Supabase** SUPA-SCAN-1..3, SUPA-AUTH-1, SUPA-MAL-1, SUPA-DATA-1..2, SUPA-INTEL-1 (gotcha #99) · **Windows** WIN-BRUTE-1..3,
WIN-AUTH-1 (gotcha #65), WIN-LAT-1..3, WIN-HOST-1..2 (gotcha #66), WIN-MAL-1, WIN-INTEL-1..2
(gotcha #67), WIN-BRUTE-4, WIN-LAT-4 (gotcha #68), WIN-MAL-2 Defender detection, WIN-HOST-3 Defender
turned off (gotcha #76), WIN-HOST-4 log cleared by the session that set something up (story 5h) · **generic** (every `product IS NULL` Universal Ingest row and any product that does not supersede them, gotchas #63, #91, #102): sliding-window R2000 (1h brute-force) · R2002 (1h port scan) · R2003 (1h service sweep) · R2004 (policy gap) · R2005 (7d distributed guessing, kept on Entra Q141) · R2006 (1h sliding multi-source logins) · R2007 (beaconing) · R2008 (login after brute force) · R2009 (24h password spray) · R3001 (single-row or 1h cumulative >50MB transfer) · R3002 (malware category) · R3003-R3005 (IP threat-intel) · R3007-R3009 (domain, file hash, URL offline threat-intel) · R4001 (web exploit/traversal/webshell) · R4002 (HTTP 401/403->2xx) · R4003 (1h 403/404 path enumeration) · R4004 (DNS tunneling / high-entropy subdomain) · R4005 (Cloud/IAM control-plane impairment & persistence). R1000-R1004, R2001, R3000 and R3006 left
the set on 2026-10-20 (gotcha #56). For sliding time windows, compute qualifying window starts (`RANGE BETWEEN CURRENT ROW AND INTERVAL W FOLLOWING`) and join with `ASOF JOIN` (`e.ts >= q.t0` and `e.ts <= q.t0 + INTERVAL W`) so interior burst events are never dropped (gotcha #102).

Three things worth copying when writing new correlation rules:
- **Get the MITRE tag right — it propagates.** `R2001` was originally tagged
  `T1110` (Brute Force) when it actually detects repeated *blocked*
  connections. The AI layer dutifully narrated port-scan denies as
  "brute-force attempts". Retagging it `T1595` (Active Scanning) fixed the
  narrative (retired since, gotcha #86). The AI's review of suggestions and the
  report summary trust the rule engine's labels the same way.
- **Guard aggregates against ordinary behaviour.** `R2004` ("allowed despite
  many blocks") would fire on any user who hits a few blocked sites, so it
  requires >=20 denies *and* denies >= 3x allows. Test new correlation rules
  against `tests/gen_usecase.py`, whose benign rows exist precisely to catch
  this.
- **Write the outer `WHERE` too.** A correlation rule is a join against a
  `GROUP BY ... HAVING` subquery, and it is easy to guard the *threshold* and
  forget that without a `WHERE` on the outer query every row belonging to a
  matching entity gets flagged - its benign rows included. That is exactly
  how R2002/R2003 came to flag 18,972 allowed connections as a port scan
  (gotcha #23). Ask of every new rule: *which rows are the evidence?* and
  filter to those, not just to the entity.
