# How SIEMs and the research detect behaviour in logs (sources read 2026-11-27)

The companion of `detection-behaviours.md` and `brute-force-detection.md`: not *which* behaviour a
rule matches, but the **methods** other systems use to match behaviour - correlation over a
window, ordered sequences, first-seen values, prevalence, beacon scoring, entity risk - and what
each would mean here. Every line cites a document marked read in `SOURCES.md` (2026-11-27);
nothing is from memory. Quotes are short; numbers are the source's own.

**Read this against the system's own constraints**, which no SIEM shares: the analysis is a batch
over one customer's evidence (days to a year), not a live feed with weeks of history; a line comes
from the case's own legitimate members or TRW, never a number set on another customer (D16); the
generic R-rules are converted into product rules, not extended (D13); a rule suggests, the analyst
decides (gotcha #72). Each method below ends with what it would take under those constraints.

## 1. Correlation over a window - the Sigma correlation specification

Sigma correlation rules specification **2.1.0, 2025-08-02** (`sigma-correlation-rules-specification.md`).

| Type | Semantics (the spec) | Needs |
|---|---|---|
| `event_count` | "Counts events occurring in the given time frame ... for each group specified by group-by separately" | group-by, timespan, condition |
| `value_count` | "Counts values in a field defined by `field`" (distinct values per group) | + `field` |
| `temporal` | "All events defined by the rules referred ... must occur in the time frame defined by timespan. The values of fields defined in group-by must all have the same value" | rules, group-by, timespan |
| `temporal_ordered` | "behaves like *temporal* and requires in addition that the events appear in the order provided" | as temporal |
| `value_sum` / `value_avg` | "Check if the `sum` / `average` of a number field match a limit" (added 2025-08-02) | + `field` |
| `value_percentile` | "Check when a certain percentage of observed values occur"; "median is a percentile 50" - how it is computed is not defined | + `field` |

- Conditions: `gt gte lt lte eq neq`; timespan `number + letter` (s, m, h, d).
- `rules` names Sigma rules **or other correlations** ("chain multiple correlations together"); a
  correlation uses only its own `group-by`; `aliases` maps differently named fields of each rule
  to one group-by name. Only the outermost correlation carries level / status.
- The spec's worked example: `event_count` of failed logins (4625) per User, **10m, gte 10**,
  chained into a `temporal_ordered` with a successful login (4624), **10m** - the shape of R2008 /
  WIN-AUTH-1.
- Windows: backends "should" warn that a fixed-boundary window ("all events appear within a full
  hour") "could cause false negatives", and that "the time frame should not be restricted to
  boundaries if this is not required". The spec never says sliding or anchored.

**Here.** The product rules already count in a sliding window (`RANGE BETWEEN CURRENT ROW AND
INTERVAL 1 HOUR FOLLOWING`, e.g. `*-SCAN-1`, `WIN-BRUTE-1/3`, `WIN-HOST-1`). The generic R-rules
do not: R2000, R2002-R2005, R2009 count over the whole evidence item with fixed numbers (≥3, ≥10,
≥20, ≥5), R2006 in clock-hour buckets - exactly the boundary the spec warns about (`rules.py`
docstring: "time windows are the next story"). Under D13 the fix is the product rules of the
products still on them (FortiGate, sshd / PAM, ESXi, Entra), not windows added to the R-rules.
`value_sum` is the shape the waiting `PAN-DATA-1` / `CP-DATA-1` need (§6). SigmaHQ correlation
rules are not converted today (`sigma.py`, `tools/sigma_build.py` have no correlation code).

## 2. Ordered sequences and missing events - Elastic EQL

Elastic EQL syntax reference and the Security rule-type pages.

- `sequence by <field> with maxspan=<t>` - "All events in a matching sequence must occur within
  this duration, **starting at the first event's timestamp**." Per-step `by` joins different
  field names with equal values; `?field` lets a null join.
- `until [ ... ]` - an expiration event: with `A, B until C`, `A, B` and `A, B, C` match, `A, C, B`
  does not (used against PID reuse).
- `with runs=N` - the same step N times in a row (1-100).
- **Missing events** `![ ... ]` - "events in a timespan-constrained sequence that do not meet a
  given condition"; `maxspan` is then mandatory, at least one positive step. Example: a 4624 not
  followed by a 4647 within 5 s per host and user.
- **Not exhaustive:** sequence queries "don't find all potential matches" - one pending sequence
  per state and `by` value; "the most recent sequence overwrites the older one".

**Here.** Every in-house sequence is its own SQL: WIN-AUTH-1 and R2008 (failures, then a
success), WIN-LAT-1 (RDP, then what ran), WIN-LAT-2 (network logon, then a service or task in
that session), WIN-LAT-4 (file copied, then run), WIN-HOST-2 (lsass opened, then a file written,
joined by ProcessGuid), `*-SCAN-3` (refusals, then an allow within an hour). None expresses "A
and **no** B". SQL that enumerates every pair in the window finds what EQL's state machine can
overwrite - a forensic advantage worth keeping if a shared sequence helper is ever written.

## 3. First-seen values - Elastic new terms, Sentinel UEBA

- Elastic **new terms**: alerts "only when the value has never appeared in that baseline period";
  1-3 fields (a new *combination*); `history_window_start` relative (`now-30d`); the page suggests
  14 days for user + host and warns 1-7 days "may generate more false positives".
- Elastic **threshold** with `cardinality`: e.g. ≥50 events and ≥25 distinct `destination.port`
  per `source.ip`, both required.
- Sentinel UEBA reference, ActivityInsights baselines: *first time* user connected from country
  90 days, used app 180, from device 30, accessed resource 180, performed action 180; *uncommon*
  for the user 10 days; *uncommon among peers* country 90, device 180, ISP 30. Dormant account 180
  days, new account 30.
- Hopper (§4.1): a detector of rare edges alone gave "over 24,000 alerts across our data (over
  1,600 alerts / month)" - newness alone is not a finding.

**Here.** Inside one evidence item everything near its start is "new". The in-house form already
avoids that: WIN-LAT-1/2/4 flag a pair seen on **one day of the evidence**, WIN-LAT-3 compares an
account with its own Kerberos use. Generalising needs (a) a minimum span of evidence before the
test is applicable (D12's "not applicable, with the reason"), and (b) a second property beside
newness (Hopper's lesson), e.g. a new destination *and* large volume, a new pair *and* a
credential switch.

## 4. Prevalence - how many internal hosts reach a destination

- Beehive (§3.2.1): popular destinations are whitelisted when "the number of interacting internal
  hosts over time (i.e., a training period of one week) exceeds a threshold" - **100 hosts** cut
  300 M logs a day to 80 M (74%). Raw-IP destinations that are not popular are a feature of their
  own: "legitimate services can usually be reached by their domain names".
- RITA `default_config.hjson` modifiers: prevalence ≤ 0.02 raises a beacon's score by 0.15,
  prevalence ≥ 0.5 lowers it by 0.15.

**Here.** WIN-MAL-1 already leaves out a (process, destination) beaconing on more than half of
the hosts with Sysmon network events (`rules_windows.prepare_mal_1`, ATT&CK AN0076 "rare
domains", rare undefined). The AI review hands over "reached by N internal hosts" (triage facts).
A shared prevalence measure - hosts reaching a destination ÷ hosts seen - would serve beaconing,
data transfer and first-seen destinations alike; as a fraction, not Beehive's 100 (set on ~30,000
hosts).

## 5. Beacon scoring - RITA

`activecm/rita`, `analysis/beacons.go` (main branch, not a release tag) and `default_config.hjson`.
Score = weighted sum, each weight **0.25**, of four sub-scores in [0, 1]:

| Sub-score | Computation |
|---|---|
| Timestamp | over the non-zero intervals between connections (≥4 timestamps, ≥3 intervals): mean of **Bowley skew score** `1 - |(Q1 + Q3 - 2·Q2) / (Q3 - Q1)|` and **MADM score** `(median - MAD) / median` |
| Data size | the same two scores over bytes per connection (≥3) |
| Histogram | connections in 24 bins over the data's span: `max(1 - CV of bin counts, bimodal fit)` |
| Duration | from 6 hours seen: `max(coverage of the span, longest consecutive run / 12 hours)` |

Thresholds 50 / 70 / 90 / 100 (base, low, medium, high); `unique_connection_threshold` 4.

**Here.** R2007 / WIN-MAL-1 / `*-MAL-1` use one statistic - the coefficient of variation of the
intervals < 0.6, ≥30 intervals of 30 s - 1 h (measured: true beacons 0.43-0.55, browsing
0.89-0.94). CV is a mean-and-standard-deviation measure: a few missed beats inflate it. Bowley
skew and MADM are quartile / median measures and tolerate them. Both are computable in DuckDB
(`quantile_cont`). Any change is measured first against the current rule on the Lotus Check Point
quarter (ground truth) and the corpora.

## 6. Data transfer - per-entity volume

- Sigma `value_sum` example: `sum(bytes_sent) > 1000000` by SourceIP and User in 1h.
- Sentinel ML anomalies: "Excessive uploads / downloads via Palo Alto GlobalProtect" - "unusually
  high volume of upload per user account", 14 days of VPN logs, the past day scored.
- Beehive (§3.2.4): a connection (domain) spike is a one-minute window above the 90th percentile
  of every dedicated host's minutes over a week (101 connections, 17 domains); a burst uses the
  75th percentile (26, 6).
- Marchetti et al. 2016 (hosts ranked against their own past and the other hosts) - **not read**
  (403), see `SOURCES.md`.

**Here.** R3001 is one event over 50 MB, any direction - split the upload and it never fires.
`PAN-DATA-1` / `CP-DATA-1` are designed (sum per source -> destination in a window) and wait for
Q70's legitimacy criterion: which members are "ordinary" for transfer volume, chosen by something
that does not depend on the line. Prevalence (§4) offers one candidate - (source, destination)
pairs whose destination many internal hosts reach - to be proposed and measured, not assumed.

## 7. Lateral movement - Hopper

Ho et al., *Hopper: Modeling and Detecting Lateral Movement*, USENIX Security 2021 (extended
report, arXiv 2105.13442).

- Input: successful logins only ("our analysis omits failed logins") - time, source and
  destination machine, target user, client / server, the owner of a client. Cleaned of printing,
  update / logging servers and non-admin logins to domain controllers ("artifacts of Kerberos
  authentication"); automation edges removed (more than 24·D occurrences over D days, on ≥50% of
  days, a non-human user). 784,459,506 logins over 15 months.
- Causality: two logins are linked if they connect in the graph and "occur within TT hours"
  (24 h, the session maximum). The **causal user** is who started the path.
- Alert, clear paths: (1) "at least one login where the actor uses a set of credentials that does
  not match their own" **and** (2) "at least one destination ... that Alice has never accessed in
  the historical training data (e.g., past 30 days)".
- Unclear paths: three features (lowest historical edge frequency before and after the
  credential change, days a path linked start and end), sub-scores = certainty-weighted fraction
  of historical paths less suspicious, multiplied; alert if as suspicious as any of the top
  B × H historical paths (B daily budget, 5).
- 94.5% of 327 attacks, ~9 false positives a day; misses: frequently travelled edges, attribute
  errors. Limits: piggy-backing on legitimate logins, networks where users are highly privileged.

**Here.** WIN-LAT-1 has property (2) in its evidence form (a pair seen on one day). Property (1),
a credential switch, is not tested; the owner of a machine is not known - Beehive (§3.1) infers a
"dedicated" host when "a single user is responsible for the large majority (e.g., 95%) of the
authentication events". The budget scorer needs the 30-day history a short evidence item lacks;
the clear-path rule does not.

## 8. Entity risk - Splunk RBA

Splunk Enterprise Security 7.3, risk-based alerting.

- A risk event carries a risk object (asset, identity, user), a risk score and ATT&CK
  annotations. Score adjustment: `(risk_base_score + sum(additions)) * product(multiplications)`,
  additions first.
- The two default risk incident rules:
  - **ATT&CK Tactic Threshold Exceeded for Object Over Previous 7 days** - SPL
    `where mitre_tactic_id_count >= 3 and source_count >= 4` (the prose says "exceeds 3").
  - **Risk Threshold Exceeded for Object Over 24 Hour Period** - `risk_score > 100`.
- The best-practices page warns of duplicate notables without curation; the pages read give no
  cap on one rule's share - the breadth rule's `source_count` is the only guard.

**Here.** `graph_queries.risk_scores` ranks with diminishing returns per distinct rule (gotcha #16) and
ranks only. `severity.PATTERNS` raises a suggestion on two fixed patterns (credential-compromise,
compromised-host: two or more post-intrusion behaviours). A breadth pattern - an entity reached
by ≥3 tactics from distinct rule families - is RBA's tactic rule in this system's terms
(families, not rows: gotcha #20); it would raise a level, never decide.

## 9. Peer outliers - Beehive

Yen et al., *Beehive*, ACSAC 2013. 15 features per dedicated host per day: new destinations (after
a one-month bootstrap), new destinations without a whitelisted referer, unpopular raw-IP
destinations and their fraction, new user-agents (edit distance), blocked / challenged / consented
domains and connections, connection and domain spikes and bursts. PCA to 95% of the variance;
a K-means variant that needs no k, L1 distance, re-run on the largest cluster until ≥50 outliers a
day. Two weeks at EMC: 784 incidents (56 a day) - 25.25% malware or worth the SOC's look, 39.41%
policy violations, 35.33% unrecognised automation; 8 (1.02%) seen by the existing tools.

**Here.** A third of the outliers were automation and over a third policy: as a rule it would
flood the review. As layer C facts beside a suggestion ("this host is outside its peers on new
destinations") it fits the behaviour profiles, which are never a finding (gotcha #57).

## 10. Indicator removal and silent hosts - ATT&CK

- T1070 Indicator Removal (v3.0, 2026-05-12) -> **DET0184** "Behavioral Detection of Indicator
  Removal Across Platforms": Windows analytic **AN0520** - Sysmon 23 file deletion, Security 1102,
  Sysmon 13 / 14 registry; mutable `TimeWindow` "within X mins after persistence/setup
  activities" (no value).
- No analytic read detects the **absence** of logs (a host that stops logging). 104 (System log
  cleared), 4719 (audit policy changed) and 7036 appear in none of DET0184's analytics.
  T1070.001 and T1562.002 pages came back empty - not read.

**Here.** A clearing after persistence on the same host is a sequence (§2). A host going silent
has no read standard: it would be an internal method, stated as one (D15's per-item gaps already
measure days with no events, per file).

## Sentinel's anomaly rules, for reference

Windows-relevant machine-learning anomalies (Sentinel anomalies reference): attempted brute force
per computer, per account, per account and logon type, per account and failure reason (4625,
21 days training, past day scored); suspicious volume of logins to a computer / account, with
elevated token, by logon type (4624, 21 days); anomalous local account creation (14 days). There
is no RDP rule, no 4688 process rule and no Windows log-clearing rule. The Check Point and Fortinet
UEBA rules compare a device's daily volume with its own 30 days. These baselines assume a live
feed; here the evidence item is the only history.
