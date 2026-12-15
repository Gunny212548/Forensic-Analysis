# Gotcha #107

**107. 4-Role RBAC (`superadmin` + `admin` isolation), 3-Layer Task-Ordered Queue & LLM Priority Preemption, Post-Close Task Retention Policy, Report Summary Grounding & Investigation UX Polish (2026-12-15, branch `ux-usability-dashboard`).**

- **Report Executive Summary System Prompt & Grounding (`app/services/report/report_summary.py`, `tests/check_report.py`):**
  - Tightened `_FILE` regex with negative lookbehind `(?<![A-Za-z0-9_.])` so Thai text glued before filenames (`ไฟล์auth.log`) is caught cleanly; excluded both `"A"` and `"S"` from `time_refs` (preserving `"F"` citations only); prevented `_TIME` from misreading decimal quantities (`1.30 ชั่วโมง`, `12.50 MB`).
  - Added `hostnames` to `facts()` / `allowed` and attached matching finding refs & timestamps to `edges`; bumped `COMPLETION_TOKENS = 3600`, embedded OpenAI JSON Schema + `reasoning_effort: "none"`, switched parsing to `json_call.parse_json_object`, and wrapped `_ask()` with `llm.interactive_call()` + `PRIORITY_URGENT`.

- **4-Role Employee RBAC & Strict Separation of Duties (`app/services/access/authz.py`, `auth.py`, `app/routers/*.py`, `frontend/src/permissions.js`, `App.jsx`, `Sidebar.jsx`, `Users.jsx`, `tools/create_user.py`, `tests/check_authz.py`):**
  - Added `superadmin` (all 19 permissions; only `superadmin` may create/promote/modify/reset/remove `superadmin` accounts; last enabled `superadmin` protected).
  - Enforced NIST SP 800-53 AC-5 / AC-6(2): `admin` holds `{ACCOUNTS}` ONLY and receives `403` on all customer/case/task/report/finding routes (UI shows `LLM` and `Settings` only, default landing `#/users`).
  - `manager` holds all customer/task/investigation permissions (including Close/Reopen/Delete Incident Tasks) with zero `ACCOUNTS` access.
  - `analyst` holds investigation work + `project:create` (may create tasks under existing customers).

- **3-Layer Queue Ordering & Centralized LLM Priority Preemption (`app/services/store/jobs.py`, `app/services/ai/{llm,json_call,triage,command_analyzer,cluster_triage,peer_review,rule_optimizer,copilot,parser_gen}.py`, `app/routers/ai_forensic.py`, `tests/check_{jobs,triage,ai_forensic_suite}.py`):**
  - **Layer 1 (Ingest — `jobs.py`):** Replaced `queue.Queue` with heapq + `threading.Condition` ordered by `(suspect_first, task_created_at, enqueued_at, seq)`. `_can_start_top()` blocks a newer task from starting while a strictly older task is processing, while allowing multiple files of the *same* oldest task to run concurrently up to `JOB_WORKERS`. `recover()` sorts across all customers by task age instead of alphabetical `company_id`.
  - **Layer 2 (Background AI Review — `triage.py`):** Replaced `_queue` with task-ordered heapq (`(resuming_running_first, task_created_at, case_created_at, seq)`) for both `enqueue()` and `resume()`. Added `_Preempted` + `_await_cancellable(..., timeout=0.05, preempt_for_interactive=True)`: when a P0/P1 analyst request arrives, in-flight P2 HTTP calls are cancelled within ~50 ms (zero failures recorded, zero lost progress) and auto-resume once the interactive call finishes.
  - **Layer 3 (Centralized LLM Scheduler — `llm.py`, `json_call.py`):** 3 priority tiers (`PRIORITY_URGENT = 0`, `PRIORITY_INTERACTIVE = 1`, `PRIORITY_BACKGROUND = 2`) with concurrency gate (Ollama `1`, cloud `2`) and thread-local `llm.call_priority(priority, label)` so `json_call.call_json(sys, user, schema, max_tokens=...)` keeps its exact 4-arg signature (preserving monkeypatched test doubles in `check_ai_forensic_suite.py` and `check_universal_ingest.py`). Added `GET /api/ai/queue` (customer-isolated) and `POST .../ai/commands/tag`.

- **Post-Close Task Data Retention Policy & Legal Hold (`app/services/case/retention.py`, `projects.py`, `app/config.py`, `app/main.py`, `app/routers/{users,companies,upload}.py`, `frontend/src/components/RetentionPolicyPanel.jsx`, `UploadPanel.jsx`, `TaskPage.jsx`, `Tasks.jsx`, `Users.jsx`, `tests/check_retention.py`):**
  - Global policy stored in `AUTH_DIR/retention/policy.json` + hash-chained `log.jsonl` (default `enabled=True`, `30` days after `closed_at`, `1..3650` days). `GET/PUT /api/settings/retention` (`admin`/`superadmin`, customer/project IDs redacted from `admin` audit); `POST /api/settings/retention/sweep` (`superadmin` only).
  - Per-task customer-agreed retention & Legal Hold settable at **New Task** (`POST /api/upload` `retention_days`), **Close Task** (`POST .../close` optional JSON body with inline `ProjectClose` bar), or anytime via `PUT /api/companies/{co}/projects/{pj}/retention` (`manager`/`superadmin`).
  - Precedence: `legal_hold` > global `enabled=False` master kill-switch (pauses all auto-deletion) > task's own `retention_days` (never overwritten by changing global `default_days`) > global `default_days`. Reopening a Closed task clears `closed_at` and cancels the countdown.
  - Upgraded `projects.delete(..., reason, retention_meta)` to also delete `reports/<project_id>/` and `analysis/<project_id>.copilot.log.jsonl`, recording `reason`, `retention`, and `reports_removed` in the hash-chained `customers/<co>/deleted/log.jsonl`.

- **Investigation UX/UI Simplification & SQL-Only Suspicious Commands (`StepBar.jsx`, `TaskPage.jsx`, `ReviewPanel.jsx`, `AiReview.jsx`, `AiForensicPanels.jsx`, `EventsTable.jsx`, `styles.css`):**
  - Compact single-row 7-step `StepBar` on desktop; collapsible `<details class="step-standards">` footer.
  - Unified `rv-control-bar` on Attack events with a clearly separated, elevated `INVESTIGATION TOOLS` action row (`Cluster N undecided [AI]`, `Suspicious & encoded commands [SQL]`, `Lookup IOC (VT / AbuseIPDB) [Intel]`) using inline SVG icons and tactile button styling.
  - 2-row Finding card hierarchy (`rv-head-primary` + quiet `rv-submeta`); decided cards (`Accepted`/`Rejected`) render compactly by default with 1-click `Details ▾` / `Compact ▴`; `AiReview` shows `What happened`, 2-column `Fits an attack` vs `Fits an ordinary cause`, and `Check next`, folding secondary details under `More details ▾`.
  - `EventsTable` split into a clean 2-row toolbar (Scope/File/Search on Row 1; Time Window + Stepper on Row 2).
  - Per user direction, `Suspicious & encoded commands` (`RareCommandsPanel`) runs **100% deterministic SQL + Python Base64 decode (`useLlm: false`)** — instant (<1s) with zero AI calls or GPU contention, letting the analyst inspect detected/decoded commands directly and `Follow from here ▸`.

- **Verification:**
  - `forensic-dev`: `jobs` (56 ok), `triage` (85 ok), `report` (158 ok), `authz` (75 ok) — all PASS.
  - Host Python: `check_retention.py` (44 ok, registered in `tests/run_checks.py`), `check_projects.py`, `check_ai_forensic_suite.py`, `check_universal_ingest.py` — all PASS.
  - Frontend: `vitest` 19/19 files, 58/58 tests PASS (`RetentionPolicyPanel.test.jsx`, `ReviewPanel.test.jsx`, `TaskSubfunctions.test.jsx`, etc.); `vite build` PASS.
