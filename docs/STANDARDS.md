# Standards traceability

Every step from upload to report, the published standard it follows, where it
is implemented, and how far it goes. Where no standard exists, the step is
listed as an **internal method**, with the nearest framework named and the
method stated so it can be checked rather than believed.

Status: ✅ implemented · ⚠️ partial · ❌ not yet

| # | Step | Standard | Implemented in | Status |
|---|---|---|---|---|
| 1 | Evidence acquisition and integrity | ISO/IEC 27037:2012, NIST SP 800-86, RFC 3227 (chain of custody), FIPS 180-4 (SHA-256) | `app/services/store/custody.py`, `app/routers/upload.py` | ✅ |
| 1b | Identifying what log a file is (IAI-92) | Sigma logsource taxonomy (`sigma-appendix-taxonomy.md` v2.1.0): category / product / service where defined, a stated custom product where not (no firewall vendor, ESXi or CrowdStrike in it); each log source's own documentation for the marker | `app/services/ingest/identify.py`, `logsources.LOGSOURCE`, `tests/check_identify.py` | ✅ automatic on every upload; 12 log sources and 6 negatives tested (22/22 with the real files). Recognised without a reader yet - Cisco ASA, Cisco FTD (eStreamer), CrowdStrike (marker *observed*: its dictionary needs a Falcon login); Windows event XML, .evtx, Splunk WinEventLog text, Winlogbeat / NXLog / OTRF Export-WinEvents flat JSON, Event Viewer CSV/TXT and PowerShell Export-Csv are read since W1-W5 (Microsoft Event schema, libyal EVTX format, the providers' own message templates, Elastic's winlog fields, NXLog's im_msvistalog fields, OTRF Export-WinEvents.ps1, .NET EventLogRecord/EventLogEntry; gotcha #60) - and unrecognised files are kept as evidence, not analysed |
| 2 | Reading each log format | The log source's own format documentation (PAN-OS Traffic Log Fields, Check Point sk144192, Microsoft Entra sign-in log, Microsoft Graph signIn / signInStatus + AADSTS error codes, RFC 5424 / RFC 3164 (syslog header), Exchange Get-MessageTrace, OpenSSH `auth.c`, Linux-PAM `pam_unix`, FortiOS Log Message Reference) | `app/services/ingest/logsources.py`, `parsers.py` | ⚠️ 4 CSV log sources (PAN-OS, Check Point SmartConsole, Entra, Exchange) + 1 JSON (Entra via Azure Monitor) + 4 line formats (OpenSSH, Linux-PAM, VMware ESXi per Broadcom KB 321910, FortiOS) and ESXi lines read as *observed* (no published format, said so on the case); nothing is guessed since IAI-92 - a documented column an export lacks stays empty and is listed as missing; unreadable JSON records counted and reported; every case reports per-field coverage and rows not loaded |
| 3 | Time | ISO 8601 / RFC 3339, single zone (GMT+7, FR-10.1) | `app/services/ingest/pipeline.py`, `decode.py` | ✅ (a zone-less source is flagged timezone-unconfirmed; an RFC 3164 timestamp's missing year is inferred from the upload date and flagged year-inferred) |
| 4 | Canonical event schema | OCSF / ECS alignment | `app/services/store/db.py`, `custom_profiles.py`, `generic_schemas.py`, `infer.py` | ⚠️ own schema (`raw_events`, 24 columns) extended with OCSF/ECS-aligned `bytes_recv`, `domain`, `url`, `http_method`, `http_status`, `user_agent`, `file_hash`, and `extras` JSON (gotcha #102) |
| 5 | Threat intelligence | OASIS STIX 2.1 / TAXII 2.1 | `app/services/detection/intel.py`, `tools/refresh_intel.py`, `GET /api/rules/intel-status`, `IntelStatusPanel.jsx` | ⚠️ offline CSV/TXT and STIX 2.1 bundles read for IP, domain, URL, and file hash (MD5/SHA1/SHA256) indicators (`R3003`–`R3005`, `R3007`–`R3009`), with keyless public feeds across all 4 IOC types (~250k indicators), optional `ABUSECH_AUTH_KEY` for abuse.ch v2 exports, and offline feed freshness monitoring on Settings (gotcha #104); no TAXII client - export a collection and drop the bundle in |
| 6 | Detection rules | Sigma rules specification v2.1.0 (metadata), Palantir ADS framework (documentation) | `app/services/detection/rule_meta.py` (`meta_*.py`), `rules.py`, `rules_generic.py`, `sigma_common.py` | ✅ metadata; detection stays SQL (hardened per gotcha #103) |
| 6b | SigmaHQ rules (Windows + Non-Windows Generic) | Sigma rules specification v2.1.0 (high / critical "should lead to immediate reviews", low / medium "an informative character" - suggestions vs marks), Sigma taxonomy appendix v2.1.0 (logsource -> channel / event id, field names), Detection Rule License 1.1 (every match names the author), SigmaHQ's regression samples (439 of 445 exact through the pipeline); process creation also from Security 4688 where no Sysmon covers the host - SigmaHQ's own `tests/thor.yml` map (Image <- NewProcessName, ParentImage <- ParentProcessName), Microsoft's event-4688 page, unknown fields under DuckDB's documented three-valued logic (story 6d); non-Windows generic rules (`webserver`, `proxy`, `dns`, `aws_cloudtrail`, `azure`, `gcp`, `okta`, structured `linux` - 553 runnable from the same pinned commit) run strictly on matching `raw_events` + `extras` rows with zero built-in bleed (gotcha #102) | `app/services/detection/sigma.py`, `rules_sigma.py`, `sigma_generic.py`, `rules_sigma_generic.py`, `tools/sigma_build.py`; `docs/specs/sigma_windows.md`, `docs/specs/universal_detection_v2.md` | ✅ Windows + Non-Windows Generic |
| 7 | Technique classification | MITRE ATT&CK, CISA *Best Practices for MITRE ATT&CK Mapping* | `rules.py`, `rule_meta.py` | ✅ |
| 8 | Severity | Sigma `level`; escalation by ODNI Cyber Threat Framework stage | `app/services/detection/severity.py` | ✅ |
| 9 | Confidence | Admiralty Code (NATO 6x6) | `app/services/detection/confidence.py` | ✅ |
| 10 | Attack graph / chain | ATT&CK tactics, ODNI CTF stages; NIST SP 800-86 §6.4.2 (data validated by interpretation before it is relied on) & fn 107 (absence of evidence is not evidence of absence); NIST SP 800-92 §2.3 (missing or inconsistent log content) | `graph_queries.build_graph` + `tracking.task_graph_context` + `projects.task_graph` over confirmed groups & lead events (`case_views.decided`), empty until every suggestion is decided: cross-case IP↔host & DNAT stitching, confirmed host-local actions on nodes, chronological edge `step`, outbound credential-pivot indicator, and per-node `evidence_gaps` (`no_host_log`, `coverage_starts_late`, `coverage_ends_early`, `missing_days`); validated end-to-end by `tests/check_attack_path_benchmark.py` (gotcha #97) | ✅ graph exact across multi-file tasks with gap awareness; ODNI stages not labelled on it |
| 11 | Entity risk ranking | **Internal method** - see below | `graph_queries.risk_scores` | ⚠️ documented here |
| 12 | VERIS classification (was: AI narrative) | VERIS 1.4 (classification), NIST AI RMF 1.0 (governance) | `app/services/report/veris.py` | ✅ VERIS 4A computed from findings, validated against the VERIS schema, exported per case. The AI narrative it was handed to was retired on 2026-11-23 (gotcha #86); AI RMF alignment below |
| 13 | Analyst review audit trail | ISO/IEC 27001:2022 A.8.15 (logging) | `app/services/findings/review.py`, `hashchain.py`, `filelock.py` | ✅ append-only, hash-chained with cross-process advisory file locking (`filelock.py`, gotcha #105); pre-chain decisions sealed |
| 14 | Finding lifecycle and MTTC | NIST SP 800-61 Rev. 3 (CSF 2.0: RS.MA-02, RS.AN-03, RS.MI-01, RS.MI-02) | `app/services/findings/lifecycle.py` | ✅ Open / Investigating / Contained / Resolved; workflow admits Sigma high and critical. Off the screens since 2026-10-27 (gotcha #73): the API and the audit log keep it, the pages follow the analyst's decision |
| 15 | Report export | NIST SP 800-86 (reporting), OASIS STIX 2.1, ATT&CK Navigator layers | `app/services/report/attack_layer.py`, `stix_export.py` | ⚠️ Navigator layer (format 4.5) and STIX 2.1 bundle per case; the human-readable report not yet |
| 16 | Machine access to case data (MCP) | Model Context Protocol 2025-11-25; ISO/IEC 27037 (access to evidence recorded) | `app/mcp_server.py`, `hashchain.py` | ✅ read-only stdio server, 12 tools, every call in a hash-chained access log; no write tools, no free SQL |
| 17 | Finding ids and traceability | **Internal method**: `FD-YYYY-nnnn`, numbered per customer and year, in an append-only hash-chained registry (`hashchain.py`, cross-process `filelock.py`, gotcha #105); every finding lists its source events, each with its file and the evidence digest (ISO/IEC 27037: evidence must be traceable to its source) | `app/services/findings/finding_ids.py`, `case_views.py` | ✅ |
| 18 | Related findings | **Internal method**: findings are chained only through pivot hosts (a target that is also a source) over the whole case, and by account for a spray; a shared final target is not a relation. Nearest framework: ATT&CK tactic progression | `app/services/findings/related.py` | ✅ |
| 19 | Overview detection areas | **Internal method**: every rule belongs to exactly one of six areas by the behaviour it detects; the card's number is findings in the workflow not yet Resolved, `New` is those still Open, `Total` is every finding of the area by Sigma level, the trend is findings first seen per day of event time. Nearest framework: ATT&CK tactics (too coarse on real data - two tactics hold ~98% of findings) | `app/services/detection/areas.py`, `overview.py` | ✅ |
| 20 | Overview evidence coverage | NIST SP 800-92 §2.3 (missing or inconsistent log content): per customer and log source, the files, the first and last event, the days between them holding an event and the days without (a gap is a fact - a quiet period, a log not collected or a filtered export - not a conclusion, as `period.py`); the files whose reading needs attention by the Ingest step's test | `overview.py` (`_coverage_row`, `attention_reason`) | ✅ |
| 21 | Overview ATT&CK tactics | MITRE ATT&CK Enterprise tactics (content v20, `rule_meta.TACTIC_ORDER`, as the Attack timeline step): every tactic in ATT&CK's order, the suggestions whose techniques reach it and the customers they are in | `overview.py`, `rule_meta.tactics_of` | ✅ |
| 23 | Following the attacker from a confirmed event (leads) | Backward and forward tracking from a detection point (King & Chen, BackTracker, SOSP 2003; King et al., multi-host causality, NDSS 2005 §3.1-3.3, §4.1); pivoting (SP 800-86 §6.4.2; Diamond Model §7); a link is matched across files by the connection's own fields (King 2005 §3.2: addresses and port); the order of leads by facts counted, never weighted: a lead that reaches another alert (King 2005 §3.3), its pair new (Hopper; newness alone is never a finding), on one day only (HOLMES §IV-E benign discount; gotcha #77), a credential switch (Hopper §6.1), outside the pair's hours (SP 800-92 §5.2.2 time of day); the analyst chooses each step (Sentinel investigation graph) - `docs/standards/attack-tracking.md` | `app/services/case/tracking.py`, `routers/companies.py` (`POST .../leads`), `routers/cases.py` (`POST .../events/review`), `components/FollowPanel.jsx`; `docs/specs/attack_tracking.md` | ✅ measured on the three chain mockups: every stage reached; across 11 hops two ordinary leads ranked above the true next step (gotcha #95) |
| 22 | Overview top rules | **Internal method** aligned with OCSF 1.9.0 `verdict_id` (2 True Positive / 5 Benign / 1 False Positive), Sigma `falsepositives` and ADS: the ten rules with most suggestions, splitting analyst decisions into `Accepted`, `Benign TP` (`reason_code == "benign_true_positive"`), `False positive`, and `Not decided`, with per-rule `precision` (`accepted / (accepted + false_positive)`) and `behaviour_accuracy` (`(accepted + benign_tp) / decided`) plus an overall `rule_scorecard` (gotcha #97) | `overview.py`, `Overview.jsx` | ✅ |
| 24 | Per-task IOC extraction & export (Task step 6) | OASIS STIX 2.1 (bundle export — `indicator`, SCOs `ipv4-addr`/`ipv6-addr`/`domain-name`/`url`/`file`/`user-account`, `infrastructure`, `report`), NIST SP 800-86 §3.3 & §6.4.3 (extracting artefacts directly from confirmed evidence, never invented by AI) | `app/services/case/task_iocs.py`, `app/routers/companies.py` (`GET .../projects/{pj}/iocs`, `/iocs/export`), `frontend/src/components/TaskIocsPanel.jsx` (gotcha #106) | ✅ SQL extraction over IP/Domain/URL/Hash (incl. Sysmon)/Account/Host, offline staging intel check, opt-in VT/AbuseIPDB, defang, CSV/TXT/STIX 2.1 |

What each implemented step does, and what it does not claim, is recorded in
`CLAUDE.md` gotchas #26 (severity), #27 (log source mapping), #28 (evidence),
#29 (rule metadata) and #30 (confidence).

## Proposed: the analyst flow and upgrades of internal methods (draft, 2026-10-20)

The standards basis of the case flow (six steps from upload to report) and of
a plan to back the internal methods above with standards. Decisions D1-D5 were
taken as recommended (2026-10-20). **Built so far (IAI-89):** the six steps in
this order, each step's standards (`app/services/case/case_flow.py`, served by
`GET /api/cases/{id}/flow` and shown under every step), the state of each step
computed from the case's records, and `tests/check_case_flow.py`, which fails
if a step cites no standard marked read in `docs/standards/SOURCES.md`. The
"Today" column below is what each step's *content* still lacks; a row moves
into the main table when its story is done.

### Analyst flow - one case, six steps

The order of the steps is taken from a standard, not chosen: NIST SP 800-86
divides forensics into Collection -> Examination -> Analysis -> Reporting.
NIST SP 800-61 Rev. 3 allows this: "Organizations should use the incident
response life cycle framework or model that suits them best" (p. 6). What each
step must deliver is taken from the CSF 2.0 outcomes SP 800-61r3 is built on;
step 4 comes from them, because SP 800-86 does not cover containment. ISO/IEC
27043 is said to order an investigation the same way, but it has not been read
(`docs/standards/SOURCES.md`), so it is not relied on.

Which documents were read, the copies (with SHA-256) and the page of every
sentence relied on: **`docs/standards/SOURCES.md`**. ISO documents marked
*(not read)* below are cited as aligned-with only, until a copy is obtained.

| Step | Standard | Done when | Today |
|---|---|---|---|
| 1 Ingest | SP 800-86 Collection, §3.1.2 (tool log); ISO/IEC 27037 (not read); RFC 3227 §2 (UTC vs local), §3.1 (reproducible), §3.2 (clock drift), §4.1; ACPO P3, 5.5 (tasking); SP 800-92 fn 24 (out-of-sync sources); FIPS 180-4; CSF RS.AN-07; each log source's format documentation, RFC 5424 / 3164; ISO 8601 | case `ready`, acquisition digest verified; question, duplicates and assumed zones listed as warnings, never blocks | ✅ rows 1-3; story 3 (gotcha #58): question, re-process, method record (provenance and declared source time left the screen 2026-10-27; the API keeps them) |
| 2 Triage | SP 800-86 Examination; CSF DE.AE-02, DE.AE-08, RS.MA-02, RS.MA-03; Sigma `level`; Admiralty Code; ATT&CK; the AI's explanation of each suggestion: Heuer ch. 8 ACH (method - both hypotheses, absence noted, no conclusion), NIST AI 600-1 Human-AI Configuration (no verdict: automation bias) - `docs/specs/ai_triage_verdicts.md` | no finding in scope left Unreviewed (scope: D2) | ⚠️ review in two places (finding page, Reports tab) |
| 3 Investigate | SP 800-86 Analysis; ISO/IEC 27042 (not read); CSF RS.AN-03, RS.AN-06, RS.AN-08, DE.AE-03; ATT&CK, ODNI CTF | every high/critical finding has an assignee and is past Open | ⚠️ graph per case only; timeline is the AI's (IAI-60, IAI-61) |
| 4 Respond | SP 800-61r3: CSF RS.MI-01, RS.MI-02, RS.MA | every workflow finding Resolved | ✅ row 14 |
| 5 AI narrative | - | - | retired 2026-11-23 (gotcha #86): no screen showed it, and it read rejected findings. The AI's part is now step 2's explanation of each suggestion and the report's summary (step 6) |
| 6 Report | SP 800-86 Reporting; CSF RS.CO-02, RS.CO-03; STIX 2.1; VERIS 1.4; ATT&CK Navigator 4.5 | a report naming the evidence digest | ⚠️ exports only; the gate is shown, not enforced (IAI-55, IAI-72/73) |
| all | CSF RS.AN-06 (actions recorded, integrity and provenance preserved); RFC 3227 (custody); ISO/IEC 27037, ISO/IEC 27001:2022 A.8.15 (logging), A.8.3 (access restriction per customer), A.5.15 (access control - seam only until IAI-14) - all ISO here not read | - | ✅ / ⚠️ A.5.15 |
| screen order | ISO 9241-110:2020 (not read): interaction principles - suitability for the task, self-descriptiveness, conformity with user expectations | - | ❌ |

Every CSF 2.0 subcategory id above was checked against CSWP 29 (Appendix A,
p. 21-22) on 2026-10-20; the text of each is in `docs/standards/SOURCES.md`.

### Backing the internal methods with standards

Three routes. **A - a standard's data model**: the method stays ours, its
result is recorded in a published vocabulary. **B - method validation**: the
method stays ours and is tested and documented the way a forensic lab does it -
SWGDE 18-Q-001 v2.1, whose Section 6 lists what a test record holds (purpose
and scope, who, date, procedure or scenarios, datasets with expected results,
results and anomalies, identified limitations). `tests/gen_usecase.py` and
`tests/check_parity.py` already do the testing; what is missing is that record.
ISO/IEC 27041:2015 covers the same assurance in general terms but has not been
read. **C - a measurement standard**: NIST SP 800-55 Vol. 1 (December 2024),
whose 3.1.1 gives the fields of a measure (unique id, goal, scope, measure,
type, formula, target, implementation evidence, time-based reference). ISO/IEC
27004 is not needed for this.

| Internal method (row) | Route | Result | Order |
|---|---|---|---|
| TP / benign TP / FP at close (14) | A: OCSF 1.9.0 Incident Finding `verdict_id` 2 True Positive / 5 Benign / 1 False Positive. Practice: FIRST CSIRT Services Framework 2.1, 5.2 ("qualified as an information security incident (true positive) or as a false alarm (false positive)"), Microsoft Defender XDR (the same three classes). SP 800-61r3 defines none of them (searched) | standard | 1 |
| Lifecycle status (14) | A: OCSF `status_id` - Open -> New, Investigating and Contained -> In Progress, Resolved -> Resolved | stronger | 1 |
| Rule validation (6) | B: SWGDE 18-Q-001 Section 6, one test record per rule | standard | 2 |
| Related findings (18) | Practice: FIRST 5.2 names "automatically identifying related information security events" as part of triage. A: OCSF `finding_info_list`; export as MITRE Attack Flow 4.0 (STIX 2.1 extension). B: test record on real data - measured on synthetic data only (CLAUDE.md gotcha #51) | practice-backed, validated | 2 |
| Escalation patterns (8), risk ranking (11) | Practice for risk ranking: FIRST 5.2 ("assigning risk scores based on the criticality of affected assets and identities"; "higher criticality should be analyzed before less critical ones"). B: test record per SWGDE Section 6 | practice-backed, validated | 2 |
| MTTC (14) | C: documented with the SP 800-55v1 3.1.1 fields - goal, scope, measure ("average time from creation to Contained"), type (efficiency), formula, target `MTTC_TARGET_HOURS`, implementation evidence (id registry and review log), time-based reference. SP 800-55v1 names mean time to detect and to recovery (p. 23), not to contain | defined to a standard | 3 |
| Acknowledging medium/low by rule (proposal D2) | Sigma 2.1.0: "While `low` and `medium` level events have an informative character, events with `high` and `critical` level should lead to immediate reviews by security analysts"; CSF DE.AE-08; FIRST 5.2 ("Recurring cases that can be automated should be identified and automated") | principle backed, procedure ours | - |
| Detection areas (19) | none found; ATT&CK tactics too coarse on real data. Display only | stays internal | - |

Considered and not recommended: **CISA SSVC** as the finding priority instead
of the risk score - a published decision tree (Track / Track* / Attend / Act),
but designed for vulnerabilities, and its mission-prevalence branch needs an
asset inventory the tool does not have.

OCSF `verdict_id` also offers **Duplicate** and **Insufficient Data**, which
fit cases seen for real (a filtered export, CLAUDE.md gotcha #9). Adding them
as close options is an open decision.

**How far each source was read** is recorded per document in
`docs/standards/SOURCES.md`: the NIST documents, SWGDE, FIRST, Sigma, OCSF and
Attack Flow were read (2026-10-20); the ISO documents were not, and the order in
which to obtain them is listed there.

## Where a standard is only "aligned with"

Stated plainly so the claims stay accurate:

- **CISA NCISS.** The severity escalation uses the same *observed activity*
  stages NCISS takes from the ODNI framework. A full NCISS score also needs
  functional impact, information impact and recoverability, which logs alone
  cannot give (there is no asset inventory). The tool is aligned with NCISS
  observed activity; it does not compute an NCISS score.
- **ODNI to ATT&CK.** No official crosswalk between ODNI stages and ATT&CK
  tactics was found. The mapping in `severity.py` is ours, anchored on the
  intrusion boundary (Engagement | Presence) that ODNI does define.
- **Sigma.** Rules carry Sigma metadata and levels; their detection logic is
  SQL over this tool's schema and is not exported as Sigma `detection:`. That
  needs a shared field taxonomy first (step 4, OCSF).
- **Admiralty Code.** The grade wording is the published scale. Which facts
  earn which grade (documented mapping + verified digest = B, and so on) is
  this tool's rule, written one sentence per grade in `confidence.py`.
- **Audit trails (A.8.15, RFC 3227).** The custody and review logs are
  append-only and hash-chained (`hashchain.py`): an edit, deletion or
  reorder is detected. Review decisions made before chaining existed are
  *sealed* by the first chained decision - protected from then on, with
  nothing able to vouch for them before it. Anyone with write access could
  rebuild a whole chain; preventing that needs a digest held elsewhere or an
  external timestamp, which the tool does not have.

## The AI narrative and NIST AI RMF 1.0

*This section describes the case narrative as it was until 2026-11-23, when it was retired
(gotcha #86).* The AI's two remaining parts - the explanation of each suggestion (`triage.py`,
gotchas #64, #71, #72) and the report's Thai summary (`report_summary.py`, gotcha #83) - keep the
same alignment: computed facts in, one JSON schema, the output checked against those facts, the
analyst deciding.

The model (the profile made active on the LLM page - on the cloud since 2026-11-27, none on this
PC, gotcha #93; a local Ollama `qwen3.5:9b` from 2026-10-14, `qwen2.5:7b-instruct` from 2026-10-12;
Groq-hosted qwen before) writes prose only. Everything a reader could act on
is computed without it. How that maps onto the RMF's four functions -
aligned with, not certified against:

- **GOVERN** - a final report needs every finding reviewed by an analyst
  (FR-5.6 export gate); the review and status history are hash-chained.
  With the local model, case data did not leave the machine; since 2026-11-27
  (gotcha #93) it leaves it whenever the AI runs, only after an admin confirmed
  that host on the LLM page (manage_llm.md M-D3); with no profile active no
  model is called.
- **MAP** - the model is given computed facts: rule-tagged ATT&CK ids,
  Sigma levels, source profiles, risk ranking and the VERIS classification,
  and told not to re-grade or reclassify them (CLAUDE.md gotcha #13).
- **MEASURE** - each analysis records model, finish reason, token usage,
  missing keys, temperature, seed and the SHA-256 of its prompt and schema
  in `_meta`; the same case gives the same narrative (CLAUDE.md gotcha #37).
  `_meta.grounding` lists every address, technique id, e-mail, date or
  stage the prose states that its input did not contain. Graded against
  ground truth with `tests/bench_llm.py` (local models) and the gotcha #5
  sweeps (Groq).
- **MAP (constraint)** - with the local model the response is decoded
  inside a per-case JSON schema: technique ids, ATT&CK stages, timestamps,
  levels, addresses and targets can only be values the evidence contains.
- **MEASURE (traceability)** - every attack-chain stage and timeline entry
  cites the findings it rests on (`refs` -> `finding_keys`, the review unit
  `rid|srcip|username`; the schema allows only findings the prompt carried,
  at least one) and states a `basis`: `fact` or `inference`. Each citation
  opens its finding in the Review tab. `_meta.grounding` also flags an entry
  that names an address none of its cited findings states - a wrong link
  between two real entities, which the schema cannot rule out. The model's
  own `basis` label is not relied on: it called such links `fact` (CLAUDE.md
  gotcha #37).
- **MANAGE** - the attack graph, severity, confidence, VERIS record and all
  exports are produced without the model, so an AI outage or a bad answer
  removes the prose, never the findings.

## Internal methods (no standard exists)

### Entity risk ranking (step 11)

**What it answers:** which source, destination or account to look at first
in a case with thousands of findings.

**Method** (`graph_queries.risk_scores`): for each entity, for each rule that implicates
it, take that rule's level weight `w` (informational 1, low 2, medium 4,
high 8, critical 16 - each level double the one below) and the number of
rows `n`; score = `sum over rules of w * (1 + ln n)`. One term per distinct
rule, with diminishing returns on repeats.

**Why this shape:** a plain sum of severities ranks by traffic volume - on
the customer's beaconing case it put a scanned host with three noisy rules
above the actual command-and-control destination. Counting each rule once,
log-dampened, ranks by *how many different ways* an entity is implicated.
Measured: the three beaconing destinations rank first (CLAUDE.md gotcha #16,
re-checked after the Sigma weights).

**Nearest frameworks:** NIST SP 800-30 Rev. 1 defines risk as likelihood x
impact. This score is a likelihood-side ordering only - impact needs asset
criticality, which the tool does not have. Commercial SIEMs' risk-based
alerting accumulates per-entity risk the same way, but no published standard
fixes a formula.

**Not claimed:** the number is an ordering, not a probability or a risk
level; it is not comparable across cases.

### Finding classification at close: TP / benign TP / FP (step 14)

**Definitions used** (requirements FR-4.7):
- *True positive* - the activity happened and was malicious.
- *Benign true positive* - the activity happened as detected, and it was
  authorised or harmless (an admin's scan, a sanctioned tool).
- *False positive* - the detected activity did not happen as the rule
  describes (a decoding error, a mis-mapped column, a misread verdict).

**Nearest framework:** NIST SP 800-61 Rev. 3 speaks of precursors,
indicators and incidents but does not define these three outcome classes;
they are common SOC practice. Only true positives must pass through
*Contained*, and benign/false positives are excluded from MTTC, so the
metric measures containment that actually happened.

### Rule validation (supports step 6)

**Method:** a rule's Sigma `status` is earned by evidence -
`test` when it fired correctly on real data and its false positives were
examined, `experimental` when it has synthetic hits only or none; `stable`
is reserved until a rule has proven itself across more than one customer
environment. Ground truth is `tests/gen_usecase.py` (single-file corpora)
and `tests/check_attack_path_benchmark.py` (end-to-end 4-file multi-hop
attack-path recall, evidence-gap detection, and rule precision scorecard,
SWGDE 18-Q-001 Section 6; gotcha #97); regression is
`tests/check_parity.py` against `tests/baseline.json`; metadata consistency
is `tests/check_rule_meta.py`.

**Nearest frameworks:** Sigma's status definitions; the ADS framework's
*Validation* section; detection-as-code practice. No standard prescribes a
validation procedure for detection rules.

### Attack-path escalation patterns (supports step 8)

**Method:** three patterns, each a sentence an analyst can check -
*credential-compromise* (a source brute-forced an account, then logged in to
it from that same source) raises to high; *compromised-host* (one source
shows two different allowed post-intrusion behaviours) raises to critical;
*attack-breadth* (one source or account reached by three or more ATT&CK
tactics from four or more rules within 7 days) raises to high.

**attack-breadth is a standard's rule, not ours:** Splunk Enterprise Security
7.3's default risk incident rule "ATT&CK Tactic Threshold Exceeded for Object
Over Previous 7 days" (`mitre_tactic_id_count >= 3 and source_count >= 4`,
`docs/standards/SOURCES.md`), its numbers unchanged; a source is a rule here.
Measured 2026-11-27: every finding it raised on Mekong, the blind quarter and
bruteforce-pivot is an attack's; none on the Lotus firewall quarter.

**Nearest frameworks:** ODNI CTF stages and Sigma's definition of critical
("probability borders certainty"). The patterns themselves - which evidence
combinations reach which stage - are ours, calibrated on the corpus
(CLAUDE.md gotcha #26 records the version that was too loose).
