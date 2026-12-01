# AI Forensic Suite — Grounded Cloud/Local LLM Capabilities (2026-12-01)

**Branch:** `ai-forensic-suite` (branched from `main` at `7949068`)
**Status:** Approved for incremental rollout by lowest-impact order (Wave 1 → Wave 2 → Wave 3).
**Standards cited (all read in `docs/standards/SOURCES.md`):**
- NIST AI 600-1 (Confabulation, Human-AI Configuration), NIST AI 100-1 (GOVERN, MEASURE, MANAGE)
- NIST SP 800-86 (§6.3–6.4), NIST SP 800-92 (§2.3, §3.2, §5.2), NIST IR 8354 (§4.5 parsing, §4.8 verification)
- SWGDE 18-Q-001 (§6 validation), ACPO (§2, §6 fact vs opinion), Heuer Ch. 8 (ACH)
- King et al. 2005 (BackTracker), Tsegai et al. (arXiv 2610.10608v1: fresh-context review, no empty-retrieval dismissal)

---

## Core Design Principles

1. **Compute in DuckDB, Reason in LLM:** All counting, deduplication, clustering, timeline ordering, and entity resolution run deterministically in SQL/Python first. The LLM only processes compact structured facts.
2. **Deterministic Verify Gate on Every Output:** Every LLM response passes a programmatic verifier (row-ID existence check, entity grounding check, or read-only dry-run) before reaching the analyst. Ungrounded claims are dropped or flagged.
3. **Human-in-the-Loop (gotcha #72):** The AI explains, proposes, clusters, and critiques; it never decides Accept/Reject or auto-mutates evidence, review logs, or detection rules.
4. **Graceful Degradation (gotcha #93):** Every module returns useful deterministic pre-checks / SQL facts even when no LLM profile is active (`ai_status: "off"`), and runs full LLM analysis via `llm._chat()` whenever an Ollama / OpenAI-compatible (vLLM/SGLang) / Anthropic profile is active.

---

## Phased Rollout (Lowest System Impact First)

### Wave 1 — Pure Read-Only Additive (Zero impact on ingest, rules, storage, or existing review flows)
1. **#5 Adversarial Peer Reviewer** (`app/services/ai/peer_review.py`)
   - Route: `POST /api/companies/{company_id}/projects/{project_id}/ai/peer-review` (`authz.ANALYZE`)
   - Runs deterministic pre-checks first over confirmed `projects.timeline()` + `projects.graph()`:
     - Clock / order anomalies (outbound edge earlier than inbound arrival on the same host)
     - Unexplained credential switches (outbound edge uses a new account with no confirmed credential-access/discovery action on that host)
     - Evidence gaps summary (`no_host_log`, `coverage_starts_late`, `coverage_ends_early`, `missing_days`)
   - Optional fresh-context LLM critique (`causal_gaps`, `clock_anomalies`, `alternative_hypotheses`, `scope_limitations_text`) with strict entity/step grounding check.
2. **#2 Semantic Command Analyzer** (`app/services/ai/command_analyzer.py`)
   - Routes:
     - `POST /api/companies/{company_id}/projects/{project_id}/ai/commands` (`authz.ANALYZE`)
     - `POST /api/cases/{case_id}/ai/explain-command` (`authz.ANALYZE`)
   - Extracts command lines from `win_events` (Sysmon 1 / Security 4688 `CommandLine`) and Linux `sudo` `COMMAND=` lines, normalizes volatile tokens (GUIDs, PIDs, hex, temp paths), deduplicates, filters fleet-common baseline commands, and deterministically decodes PowerShell `-EncodedCommand` / Base64 blobs in Python before LLM semantic tagging.
   - Every result carries verified `(case_id, row_id)` sample references, hosts, and accounts (layer C context only).
3. **#3 Cluster-Level Triage** (`app/services/ai/cluster_triage.py`)
   - Route: `POST /api/companies/{company_id}/projects/{project_id}/ai/clusters` (`authz.ANALYZE`)
   - Groups undecided suggestions by `(rid, area, target_bucket, has_subsequent_activity)` and attaches same-customer historical review counts (`accepted`, `benign_tp`, `false_positive` — strictly isolated per customer, gotcha #40).
   - Sends 1 LLM call per cluster (strict JSON schema + entity grounding check) and returns cluster member keys so the analyst can select a cluster in UI to review/accept.

### Wave 2 — Read-Only Analysis + Actionable Proposals
4. **#6 Closed-Loop Rule & Filter Optimizer** (`app/services/ai/rule_optimizer.py`)
   - Route: `POST /api/companies/{company_id}/ai/rule-optimize` (`authz.CUSTOMERS`)
   - Compares Accepted (TP) vs Rejected (`benign_tp` / `false_positive`) rows for a rule, drafts declarative filter conditions (never raw SQL), and runs a mandatory deterministic dry-run proving `tp_preserved_pct` and `noise_reduced_pct`.
5. **#4 Tool-Calling Forensic Copilot** (`app/services/ai/copilot.py`)
   - Route: `POST /api/companies/{company_id}/projects/{project_id}/ai/investigate` (`authz.ANALYZE`)
   - Bounded (`MAX_STEPS = 8`) read-only tool-calling loop over `get_leads`, `get_process_tree`, `search_events`, `get_host_coverage`, `get_account_history`, hash-chain audited. Every proposed hop must cite verified `(case_id, row_id)` pairs returned by tools; unverified hops are dropped.

### Wave 3 — Controlled Ingest Extension (Highest integration surface — implemented last)
6. **#1 LLM-Assisted Parser Profile Generator** (`app/services/ai/parser_gen.py` + `app/services/ingest/custom_profiles.py`)
   - Routes: `POST /api/cases/{case_id}/parser/draft`, `POST /api/cases/{case_id}/parser/apply` (`authz.REPROCESS`)
   - Drafts declarative CSV/JSON/regex profile from first 30 lines, dry-runs on up to 1,000 lines with ReDoS guards, and applies only after explicit analyst approval (fallback after all built-in profiles).

---

## Verification Record (2026-12-01)

- **Automated suite (`tests/check_ai_forensic_suite.py`, registered in `tests/run_checks.py`):** **43/43 ok** covering all 6 features, ReDoS rejection, IPv4/step grounding gates, customer isolation, RBAC `403`, Closed-project `409`, unverified copilot `row_id` dropping, hash-chained audit logs, and graceful LLM-off fallback.
- **Core regression sweep (`run_checks.py` 12 suites incl. `ingest`, `identify`, `attack_path_benchmark`, `tracking`, `projects`, `workflow`, `report`, `authz`, `case_flow`, `llm_settings`, `customer_isolation`):** **12/12 PASS (807 ok lines)**.
- **Frontend build (`npm run build`):** **PASS (222 ms, 92 modules)**.
- **Real-scale 1-month corpora (`D:\mockup-logs\chain-A|B|C`):**
  - **#3 Cluster Triage:** `chain-C` 269 → 15 clusters (**94.4% fewer LLM calls**, 0.29s), separating attacker (`follow_on_auth_success=True`) from zero-success SSH bots; `chain-B` 89 → 28 clusters (**68.5% fewer calls**, 0.26s).
  - **#2 Semantic Command Analyzer:** 7.3k–7.6k rows → 28–30 rare templates in 0.22–0.43s; decoded `chain-B` PowerShell `-enc` (`IEX (New-Object Net.WebClient).DownloadString()`); surfaced unflagged Linux commands (`/usr/bin/cat /etc/shadow`, `/usr/bin/ls -la /home/deploy/.ssh`) in `chain-C` and all key commands (`procdump64`, `robocopy`, `schtasks`, `PsExec64`, `rclone`, cleanup `rmdir`/`del`) in `chain-A`.
  - **#5 Adversarial Peer Reviewer:** flagged isolated `dc01.mekong.local` (`WIN-AUTH-1` validation-only) on `chain-A` and all 14 silent ransomware-encrypted hosts (`fs01`, `sql01`, `ws010`–`ws021`) in `limitations` on `chain-B`.
