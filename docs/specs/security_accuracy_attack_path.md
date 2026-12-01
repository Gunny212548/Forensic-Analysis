# Security Hardening, Forensic Accuracy, Multi-Hop Attack Path & Detection Validation (2026-11-30)

**Branch:** `security-hardening` (branched from `attack-tracking` at `e647d1e`)
**Purpose:** Record the full-codebase audit fixes (Batches 1–2), end-to-end multi-hop attack path upgrades (Batch 3), and detection-trust validation layer (Batch 4).

---

## 1. Security Hardening — S1 to S7 (`f5c64d7`)

| ID | Area | Vulnerability / Risk | Fix Implemented | Files |
|---|---|---|---|---|
| **S1** | Report templates | Unsandboxed `jinja2.Environment` rendered uploaded `.docx` skeletons (SSTI / RCE risk) | Replaced with `ImmutableSandboxedEnvironment` via `sandbox_env()` in both skeleton validation and rendering | `app/services/report/report_skeleton.py`, `app/services/report/report.py` |
| **S2** | Auth throttling | `POST /api/auth/password` cleared throttle history on `AccountError`, allowing repeated brute-force attempts | Added `Throttle.release(key, token)` to release only the current slot; audits `password_change_throttled` | `app/services/access/auth.py`, `app/routers/auth.py` |
| **S3** | LLM outbound requests | Numeric/hex/octal IPs and link-local/cloud metadata (`169.254.169.254`, `fe80::/10`) could bypass SSRF checks; HTTP redirects were followed; upstream response bodies echoed on errors | Hardened IP parsing & metadata/link-local refusal, fixed `is_remote()`, set `follow_redirects=False`, dropped raw upstream body echo | `app/services/ai/llm_settings.py`, `app/services/ai/llm.py` |
| **S4** | DOCX skeleton validation | No uncompressed size cap (ZIP bomb); regex XML checks could be bypassed by entity expansion, case tricks, or external relationships | Added `MAX_UNCOMPRESSED = 100 MB` guard, `lxml.etree` parser (`resolve_entities=False, no_network=True, load_dtd=False`), case-insensitive `_LINKED_FIELD`, strict `TargetMode="External"` vs `_HYPERLINK_TYPE` | `app/services/report/report_skeleton.py` |
| **S5** | SVG sanitization | Regex-based `check_svg()` could miss malformed/namespaced SVG tags or event handlers | Rewrote `check_svg()` with strict `lxml.etree` XML parsing (rejects disallowed elements, `on*` handlers, external/script hrefs, DTD/entities) | `app/services/report/report.py` |
| **S6** | Project locking & RBAC | Closed-project checks raced outside `PROJECT_LOCK`; `reprocess` wrote custody before `jobs.submit()`; `authz.can` lacked explicit fail-closed branch | Guarded `provenance`, `reprocess`, `lifecycle`, `upload`, `review`, `review/batch`, `events/review` with `projects.closed_reason()` / manifest reload under `PROJECT_LOCK`; submitted job before custody append; added fail-closed `else: raise Forbidden(...)` & string check in `authz.py` | `app/routers/cases.py`, `app/routers/upload.py`, `app/services/access/authz.py` |
| **S7** | Cross-case DuckDB attach | `tracking.py` built `ATTACH` SQL without strict `valid_case_id()` check, quote escaping, or `DB_CONFIG` | Validated every `case_id` via `storage.valid_case_id()`, escaped single quotes in paths, passed `config=db.DB_CONFIG` | `app/services/case/tracking.py` |

**Verification:** `tests/run_checks.py` — **26/26 passed (1,306 ok)** with new tests in `tests/check_auth.py`, `tests/check_authz.py`, `tests/check_llm_settings.py`, `tests/check_projects.py`, `tests/check_report.py`, `tests/check_tracking.py`.

---

## 2. Forensic & Detection Accuracy — A1 to A10 (`983bf69`)

| ID | Area | Defect | Fix Implemented | Files |
|---|---|---|---|---|
| **A1** | Threat intel CSV | `#`-commented header line used loose matching | Exact CSV column match when stripping leading `#` | `app/services/detection/intel.py` |
| **A2** | JSON streaming parser | JSON tokens or `\uXXXX` escapes split across chunk boundaries threw decode errors | Recovered split tokens when `exc.pos >= len(buf) - 16` or `Invalid \u` by refilling buffer | `app/services/ingest/parsers.py` |
| **A3** | Auth rules (`BRUTE-1..4`) | `rsyslog` `message repeated N times` expanded rows caused duplicate finding rows per `row_id` | Added `QUALIFY row_number() OVER (PARTITION BY r.row_id ...) = 1` | `app/services/detection/rules_auth.py` |
| **A4** | Zip archive provenance | `row_id_last` for zip members could drift from actual stored rows | Queried actual `SELECT max(row_id)` per member | `app/services/ingest/pipeline.py` |
| **A5** | File identification | `[`-prefixed text logs (e.g., syslog/timestamps) failed `_json()` without falling back to line formats | Fell back from `_json()` to `_lines()` when JSON parse fails | `app/services/ingest/identify.py` |
| **A6** | Case merge | Merging compressed, Windows, CSV, or JSON cases produced corrupted outputs or leaked temp files on IO error | Rejected unsupported merge inputs explicitly and cleaned up on IO errors | `app/services/ingest/merge.py` |
| **A7** | Attack tracking links | Backward `side="peer"` missed `src_host`/`srcip` (and host-local `e.host`); L4 forward missed `TargetLogonId`; empty `_SVC_FILE` matched noise | Fixed backward peer resolution, included `TargetLogonId` in L4 forward, wrapped `_SVC_FILE` in `nullif(..., '')` | `app/services/case/tracking.py` |
| **A8** | Host-to-IP mapping | `graph_queries._host_addresses` missed `Initiated='false'`, `DOMAIN\HOST$` / `HOST$@REALM` computer accounts, and FQDN case/suffix duplicates | Matched `Initiated IN ('true', 'false')`, parsed `DOMAIN\HOST$` & `HOST$@REALM`, normalized `lower(split_part(host, '.', 1))` for uniqueness | `app/services/case/graph_queries.py` |
| **A9** | Forensic exports | ATT&CK layer included `Rejected` findings; STIX emitted invalid IP SCO for hostnames / crashed on `review=None`; VERIS misclassified hostnames as external, kept trailing `.:`, or emitted empty `actor` | Filtered `Rejected` from `attack_layer.py`; emitted `domain-name` SCO + `review=None` guard in `stix_export.py`; fixed hostname/trailing `.:`/`actor["unknown"]` in `veris.py` | `app/services/report/attack_layer.py`, `app/services/report/stix_export.py`, `app/services/report/veris.py` |
| **A10** | Time & AI report summary | 10–13 digit Unix epoch `ts_raw` treated as local instead of UTC; `report_summary` ignored profile `max_tokens`, failed on undated findings `min()`/`max()`, or choked on malformed JSON | Treated `^\d{10,13}$` `ts_raw` as UTC; capped summary tokens at `min(COMPLETION_TOKENS, llm.max_tokens())`; guarded undated bounds and malformed JSON | `app/services/ingest/pipeline.py`, `app/services/report/report_summary.py` |

**Verification:** `tests/run_checks.py` — **26/26 passed (1,317 ok)** with new tests in `tests/check_identify.py`, `tests/check_ingest.py`, `tests/check_report.py`, `tests/check_signin_rules.py`, `tests/check_tracking.py`.

---

## 3. End-to-End Multi-Hop Attack Path — P1 to P4 (`8528d0f`)

Addresses multi-file forensic reconstruction where an attacker crosses perimeter NAT, Linux servers, and Windows domain hosts logged in separate evidence files:

- **P1 — Cross-case IP↔Host ties & DNAT resolution:**
  - `tracking.task_ties(case_ids)` (later generalized to `task_graph_context`) resolves IP↔host ties across every case in a task (Windows Sysmon 3 / `HOST$` ties + sshd↔firewall client-port ties) and passes them as `extra_hosts` into `graph_queries.build_graph()` and `edge_events()`.
  - `graph_queries.py` resolves DNAT translated destinations (`natdst` from FortiGate `tranip=` / Check Point `xlatedst=`), stitching `attacker -> external_vip` (firewall) seamlessly to `web01` (internal host).
- **P2 — Host-local actions on nodes:**
  - `_host_actions_sql()` in `graph_queries.py` collects confirmed host-local findings/events (`srcip IS NULL` or `src = dst`, e.g., credential dumping, service install, PowerShell execution) and attaches them to `node["actions"]` — including isolated host-only nodes that have no lateral edges.
  - `AttackGraphExplore.jsx` displays an action pill on `NodeCard` and an **"Actions on this host"** section in `SidePanel`.
- **P3 — Chronological edge steps & un-truncated task merge:**
  - Removed per-case `limit=14` truncation before task-level merge in `projects.py`, unioned `mitre` technique lists, added `max_level` to merged entity risk, and numbered edges chronologically (`step: 1, 2, 3...`) in both interactive `AttackGraphExplore.jsx` and static report SVG `AttackGraph.jsx`.
- **P4 — Credential pivot indicator & UI hardening:**
  - `AttackGraphExplore.jsx` highlights when an outbound edge uses a different account than inbound edges (`New account outbound: ...`), adds safe `ROLE_EN` fallback and selection reconciliation, and uses themed CSS tokens in `frontend/src/styles.css`.

**Verification:** `npm run build` (240 ms) + `tests/run_checks.py tracking projects case_flow report mcp windows_rules` — **6/6 passed (473 ok)** (`tracking`: 47 ok).

---

## 4. Detection Trust & Validation (Batch 4)

Answers *"how does the analyst know what actually happened, whether detection rules are accurate, and where the logs are blind?"*:

### 4.1 Rule Precision Scorecard (`overview.py`, `Overview.jsx`)
- Previously `overview.py` collapsed all analyst rejections into one `rejected` column, mixing **Benign True Positives** (the rule detected the behaviour accurately, e.g., authorised admin/CI activity) with **False Positives** (the rule misfired or decoded wrongly).
- Now splits rejected groups using the hash-chained review log's `reason_code`:
  - `benign_tp`: `status == "Rejected"` and `reason_code == "benign_true_positive"`
  - `false_positive`: `status == "Rejected"` and any other reason (or none)
- Adds two per-rule metrics to `top_rules` (and overall totals in `rule_scorecard`):
  - **`precision`** = `accepted / decided` (attack precision: how often decided suggestions were true attacks)
  - **`behaviour_accuracy`** = `(accepted + benign_tp) / decided` (how often the rule accurately described what happened in the log, excluding only true False Positives)
- `Overview.jsx` (`TopRules`) renders `Accepted | Benign TP | False positive | Not decided | Precision` with a hover title showing `behaviour_accuracy`.

### 4.2 Evidence Gap Awareness on Attack Path (`tracking.py`, `projects.py`, `AttackGraphExplore.jsx`)
- Grounded in **NIST SP 800-92 §2.3** (missing or inconsistent log content) and **NIST SP 800-86 fn 107** (absence of evidence is not evidence of absence).
- `tracking.task_graph_context(case_ids)` computes both cross-case IP↔host ties and per-host log coverage (`first_ts`, `last_ts`, `days_with_events`, `missing_days`) in a single attached-DuckDB pass (`task_ties` delegates to it).
- `projects.py` attaches `evidence_gaps` to every non-external, non-account node in the merged task attack graph:
  - `no_host_log`: node appears in network/peer logs (e.g., an unlogged pivot IP `10.0.9.50`) with zero host-side log rows
  - `coverage_starts_late`: host log coverage starts after confirmed attack activity touching that node
  - `coverage_ends_early`: host log coverage ends before confirmed attack activity touching that node, OR stops ≥ 24 hours before the task's peer host logs end (75th-percentile peer reference end time when ≥ 2 hosts are logged, e.g., ransomware-encrypted hosts falling silent)
  - `missing_days`: internal calendar days with zero events within the host's observed period
- Returns a graph-level `gaps` summary (`nodes_with_gaps`, `no_host_log`, `partial_coverage`) rendered in `AttackGraphExplore.jsx` (`Evidence gap` pill on `NodeCard`, `Evidence gaps` section in `SidePanel`, and a legend summary line).

### 4.4 Real-Scale 1-Month Chain Validation (`D:\mockup-logs\chain-A|B|C`, 2026-12-01)
Evaluated end-to-end (ingest, detection, tracking walk, Attack Path graph, evidence gaps, and Rule Precision Scorecard) across all three 1-month multi-product corpora (~110k–177k rows each, 44–46 hosts) plus multi-case 4-file upload on Chain C:
- **Chain A (FortiGate + Windows, 110,415 rows):** 21 Accepted / 7 Benign TP / 0 FP (`behaviour_accuracy = 1.00`); 4/4 hosts hit, 7 chronological edges with DNAT stitched to `rds01.mekong.local`, host-local actions on all 4 hosts, 0 false evidence gaps.
- **Chain B (Palo Alto + Windows, 83,173 rows):** 82 Accepted / 7 Benign TP / 0 FP (`behaviour_accuracy = 1.00`); 16/16 hosts hit, 17 chronological edges (`#1` phishing download → `#17` ransomware); **14/14 encrypted hosts (`FS01`, `SQL01`, `WS010`–`WS021`, Stage B11)** flagged with `coverage_ends_early` (stopped 3 days early on Oct 28) with 0 false alarms on the 30 unencrypted hosts.
- **Chain C (Check Point + Linux + Windows, 176,892 rows — single zip & 4-case task):** 17 Accepted / 252 Benign TP / 0 FP (`behaviour_accuracy = 1.00`); cross-case Check Point + sshd port ties resolve `web01` & `app01`; full multi-hop path `198.51.100.45 → web01 → app01 → rds01 → fs01` & `rds01 → 198.51.100.210`; Stage C10 backdoor re-entry (`198.51.100.47 → web01` as `deploy`) surfaced at rank #2/6 after adding forward L2 compromised-account re-entry (`tracking.py`).

### 4.3 End-to-End Attack Path Recall Benchmark (`tests/check_attack_path_benchmark.py`)
- Registered in `tests/run_checks.py` (`REPO_SCRATCH`) as a repeatable **SWGDE 18-Q-001 Section 6** validation test record.
- **Ground-truth synthetic 4-file corpus** (same task, processed through real `pipeline.process_case`):
  1. FortiGate traffic log: external attacker `198.51.100.9` → DNAT VIP `203.0.113.12` (`tranip=10.0.5.10` / `web01`), lateral `web01 → app01` (`10.0.6.20`), and `app01 → 10.0.9.50` (unlogged internal host)
  2. `web01` Linux sshd `auth.log`: brute-force + compromise as `deploy`, plus benign IT mistypes (`ops.admin`, `benign_true_positive`) and synthetic noise (`svc.health`, `false_positive`) to exercise the Rule Precision Scorecard
  3. `app01` Linux sshd `auth.log`: daily 11:00 CI noise (`web01 → app01`) + night lateral SSH from `web01`
  4. `dc01.corp.local` (`10.0.1.10`) Windows Security + Sysmon XML: network logon from `app01`, PsExec → `ntdsutil.exe` host-local action, plus unrelated `taskhostw.exe` noise
- **Verified assertions (19/19 ok):**
  - Hop recall (100%): `198.51.100.9 → web01 → app01 → 10.0.9.50` and `app01 → dc01.corp.local` stitched across all 4 files with DNAT resolution
  - Chronological edge `step` ordering (100%): `step(hop1) < step(hop2) < step(hop3) < step(hop4)`
  - Host-local action recall (100%): `ntdsutil.exe` attached directly to `dc01.corp.local` (`node["actions"]`)
  - Noise leakage (0): benign daily CI traffic and unrelated `taskhostw.exe` do not leak onto the Attack Path
  - Evidence gap detection (100%): unlogged internal host `10.0.9.50` flagged with `no_host_log`; logged hosts clean; external attacker IP not flagged
  - Rule Precision Scorecard (100%): `overview.build()` accurately separates `accepted`, `benign_tp`, and `false_positive`, computing exact `precision` and `behaviour_accuracy`

**Verification:** `npm run build` (274 ms) + `tests/run_checks.py attack_path_benchmark tracking projects workflow report` — **5/5 passed (466 ok; `attack_path_benchmark`: 19 ok)**.
