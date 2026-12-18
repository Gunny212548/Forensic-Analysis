# SENTRY-IR (Forensic Analyzer)

Standalone, air-gap-capable **Digital Forensics & Incident Response (DFIR)** log analysis and forensic reconstruction platform powered by **DuckDB**, **FastAPI**, and **React + Vite**.

> **Documentation Index**
> - **คู่มือการติดตั้งและใช้งาน (ภาษาไทย):** [docs/USER_GUIDE_TH.md](docs/USER_GUIDE_TH.md)
> - **Production Operations Runbook:** [docs/operations.md](docs/operations.md)
> - **Developer & Handover Memory (`CLAUDE.md`):** [CLAUDE.md](CLAUDE.md)
> - **Open Items & Roadmap:** [docs/OPEN.md](docs/OPEN.md)
> - **Standards & Sources Traceability:** [docs/STANDARDS.md](docs/STANDARDS.md) · [docs/standards/SOURCES.md](docs/standards/SOURCES.md)
> - **Architecture Decisions, Specs & Gotchas:** [docs/adr/](docs/adr/) · [docs/specs/](docs/specs/) · [docs/gotchas/](docs/gotchas/)

---

## Key Capabilities

- **High-Speed Standalone Ingest (No SIEM/Agent Required)**
  - Single-container deployment running on DuckDB SQL (`~77 MB/s` CSV SQL fast path) with isolated worker subprocesses and per-customer data separation (`customers/<company_id>/`).
  - **Built-in Documented Formats:** Palo Alto PAN-OS Traffic CSV, Check Point SmartConsole CSV & Log Exporter, FortiGate Traffic logs, Windows Security & Sysmon (`.evtx`, XML, Splunk WinEventLog text, Winlogbeat/NXLog JSON, OTRF flat JSON, Event Viewer CSV/TXT & PowerShell `Export-Csv`), Microsoft Defender verdicts, Linux / VMware ESXi `auth.log`, Microsoft Entra ID (CSV & Azure Monitor JSON), Exchange Online message trace, and Supabase HTTP/Storage access logs.
  - **Universal Ingest:** Automatically sniffs and infers schemas for arbitrary CSV/TSV, JSON/NDJSON, KV, XML, ECS, CEF, LEEF, and syslog files with NATO Admiralty reliability grading (`B`/`C`/`D`) and analyst confirmation gates before reporting.
  - All timestamps are normalized to a single canonical timezone (`Asia/Bangkok`, `GMT+7`) while preserving raw source timestamps.

- **Multi-Layer Behavioral Threat Detection**
  - **Per-Product Behavioral Rules & Case-Specific Baselines:** Rules tailored to each product's documented fields across 6 areas (Authentication, Brute Force & Spraying, Scanning & Policy, Malware & C2, Data Transfer, Threat Intelligence). Thresholds are derived statistically from each case's own legitimate population (`2×P99` evidence line, CUSUM for low-and-slow attacks, and TRW for scans/spraying) rather than hardcoded cross-customer numbers.
  - **SigmaHQ Community Rules (Build-Time Compiled to SQL):** Pinned SigmaHQ commit converted at Docker image build time (Windows + 553 non-Windows generic rules across Webserver, Proxy, DNS, AWS CloudTrail, Azure, GCP, Okta, and Linux).
  - **Offline Threat Intelligence & MITRE ATT&CK v20.1:** Local offline IOC matching (`IP`, `Domain`, `URL`, `Hash`) and technique mapping without runtime internet access.

- **7-Step Incident Task Investigation Workflow**
  1. **Evidence** — Upload logs/archives, inspect format & time coverage, verify SHA-256 custody.
  2. **Timeline** — Unified chronological search and filtering across every evidence file in the task.
  3. **Attack Events** — Review system suggestions + AI explanations; analyst confirms (`Accepted`/`Modified`) or rejects (`Rejected`).
  4. **Attack Timeline** — Reconstructed chronological attack sequence built strictly from analyst-confirmed findings.
  5. **Attack Path** — Interactive link-based attack graph (`BackTracker`-inspired cross-file correlation, port/DNAT host linking, transitive process closure, and Evidence Gap alerts).
  6. **IOCs** — Consolidated, defanged indicators of compromise extracted from confirmed findings (exportable as CSV/TXT).
  7. **Report** — Export Thai/English Word (`.docx`) reports, OASIS **STIX 2.1**, **MITRE ATT&CK Navigator 4.5** layers, and **VERIS 1.4** JSON.

- **Governed Human-in-the-Loop AI**
  - Configure cloud OpenAI-compatible, Anthropic, or Ollama LLM profiles via **Manage → LLM** (stored with `0600` permissions in `AUTH_DIR`; when no profile is active, AI is cleanly disabled).
  - AI explains every detection suggestion and drafts grounded executive summaries, but **never makes final forensic decisions**.
  - 3-tier LLM priority queue (`P0` interactive Copilot/Summary → `P1` triage/review → `P2` background review with fast preemption).
  - Read-only MCP server (`app/mcp_server.py`) for external forensic AI integrations.

- **Evidence Integrity, RBAC & Lifecycle Governance**
  - **Chain of Custody:** Streaming SHA-256 on upload, re-hash verification before every run/merge, and append-only hash-chained `custody/{case_id}.jsonl` & review logs (ISO/IEC 27037, NIST SP 800-86, RFC 3227, FIPS 180-4).
  - **4-Role RBAC (NIST SP 800-53 AC-3/5/6):** `superadmin`, `admin` (accounts & settings only, zero customer data access), `manager` (customers, tasks, close/reopen, retention/legal hold), and `analyst` (investigation & review). Optional Google Workspace OIDC/PKCE SSO.
  - **Post-Close Data Retention:** Automated purge of closed Incident Tasks after configurable retention days (default 30 days) with per-task overrides, Legal Hold, and hash-chained disposal logs.

---

## Tech Stack

| Layer | Technology |
|---|---|
| Backend | Python 3.12, FastAPI, Uvicorn, DuckDB, SQLite (WAL customer index), `python-docx` / `docxtpl` |
| Frontend | React 19, Vite 8, `@xyflow/react` (Attack Path graph), Vitest, ESLint |
| Rule Compilation | `pySigma` (Docker build-time only; never imported at runtime) |
| Packaging | Multi-stage `Dockerfile` (non-root `appuser` UID `10001`), Docker Compose |

---

## Quick Start (Docker Compose)

### Prerequisites
- Docker Engine 24+ and Docker Compose v2
- Internet access **at build time only** (to install npm/pip dependencies and fetch the pinned SigmaHQ archive). Once built, case analysis runs completely offline.

### 1. Configure Environment
```bash
git clone <repository-url>
cd forensic-analyzer
cp .env.example .env
```
Review `.env` (for production behind an HTTPS reverse proxy, set `BIND_HOST=127.0.0.1`, `TRUSTED_PROXY_IPS`, and `PUBLIC_URL`; see [docs/operations.md](docs/operations.md)).

### 2. Build and Start the Container
```bash
docker compose up -d --build
```
Check health:
```bash
docker compose ps
curl -s http://127.0.0.1:8091/api/health
```

### 3. Create the Initial `superadmin` Account
There is intentionally no self-signup page. Create your first account inside the container:
```bash
docker exec -it forensic-analyzer-forensic-analyzer-1 \
  python tools/create_user.py add admin@corp.example --name "IR Lead" --role superadmin
```

### 4. (Optional) Populate Offline Threat Intelligence & Report Templates
```bash
# Download offline threat-intel feeds into /data/intel/ (optional ABUSECH_AUTH_KEY in .env)
docker exec forensic-analyzer-forensic-analyzer-1 python tools/refresh_intel.py

# Generate built-in Thai & English .docx report templates (then upload via Manage -> Settings)
docker exec forensic-analyzer-forensic-analyzer-1 python tools/build_report_templates.py
```

### 5. Open the Web Console
Open **http://localhost:8091** and sign in with the account created in Step 3.

---

## Local Development & Testing

### Live-Reload Dev Stack
The dev override runs on port `8092` with its own isolated volumes (`forensic-dev` project) and hot-reloads `app/` on save without touching the production store on `8091`:

```bash
# Start backend dev container (use 127.0.0.1:8092, not localhost, to isolate session cookies)
docker compose -p forensic-dev -f docker-compose.yml -f docker-compose.dev.yml up -d --build

# Start frontend Vite dev server (separate terminal)
cd frontend
npm ci
FA_API=http://127.0.0.1:8092 npm run dev
```

### Running the Test Suites

**Backend checks (inside the dev container — matches CI):**
```bash
# Full backend check suite (all tests/check_*.py in isolated scratch directories)
docker exec -w /app forensic-dev-forensic-analyzer-1 python tests/run_checks.py

# Run specific checks by name
docker exec -w /app forensic-dev-forensic-analyzer-1 python tests/run_checks.py ingest authz retention

# Syntax check shipped code
docker exec -w /app forensic-dev-forensic-analyzer-1 python -m compileall -q app tools
```

**Frontend lint, unit tests, and build:**
```bash
cd frontend
npm run lint
npm test
npm run build
```

**Compose configuration validation:**
```bash
docker compose -f docker-compose.yml config -q
docker compose -f docker-compose.yml -f docker-compose.dev.yml config -q
```

---

## Repository Structure & Handover Map

```text
.
├── app/                          # FastAPI backend application
│   ├── main.py                   # App entrypoint, middleware, security headers, static mount
│   ├── config.py                 # Environment configuration & resource guards
│   ├── mcp_server.py             # Read-only MCP forensic server
│   ├── routers/                  # Modular HTTP routers (auth, upload, cases, companies, findings, llm, report, ...)
│   ├── services/
│   │   ├── access/               # Authentication, 4-role RBAC (authz), Google OIDC, rate limiting
│   │   ├── ai/                   # LLM priority queue, triage, copilot, enrichment, retrieval, parser/rule helpers
│   │   ├── case/                 # 7-step task flow, tracking/graph, IOCs, customer index, retention
│   │   ├── detection/            # Per-product rules, case-specific baselines (lines.py), Sigma SQL, offline intel
│   │   ├── findings/             # Analyst review log, finding IDs, lifecycle, correlation
│   │   ├── ingest/               # Format identification, built-in profiles, Universal Ingest, DuckDB pipeline
│   │   ├── report/               # TH/EN .docx drafts, sandboxed skeleton renderer, STIX 2.1, ATT&CK layer, VERIS
│   │   └── store/                # Custody hash-chain, file locking, DuckDB access, job queue, metrics
│   └── data/                     # Offline MITRE ATT&CK KB & Windows event message templates
├── frontend/                     # React 19 + Vite UI source (builds into static/ inside Docker)
│   └── src/
│       ├── pages/                # Dashboard (Overview), Incident Tasks, TaskPage, Customers, Reports, LLM, Users
│       ├── components/           # Sidebar, StepBar, Timeline, AttackGraph, ReviewPanel, EvidencePanel, ...
│       └── api.js                # API client
├── tools/                        # Operator CLI & build scripts
│   ├── create_user.py            # User account & RBAC CLI
│   ├── refresh_intel.py          # Offline threat-intel feed updater
│   ├── backup_restore.py         # Verified SHA-256 backup & restore for /data and /auth
│   ├── prune_cases.py            # Byte-identical duplicate case pruner
│   ├── backfill_custody.py       # Retroactive SHA-256 custody backfill
│   ├── build_report_templates.py # Generates TH/EN .docx report skeletons
│   └── sigma_build.py            # Build-time SigmaHQ -> SQL compiler
├── tests/                        # Automated check suites & public/synthetic test fixtures
├── docs/                         # Handover documentation & architectural memory
│   ├── USER_GUIDE_TH.md          # Thai installation, administration & investigation manual
│   ├── operations.md             # Production deployment, TLS reverse proxy, backup/restore & monitoring
│   ├── STANDARDS.md              # Mapping of system features to DFIR/security standards
│   ├── OPEN.md                   # Active open items, known defects, and next roadmap steps
│   ├── adr/                      # Architecture Decision Records (ADR-001 .. ADR-007)
│   ├── specs/                    # Feature specifications (RBAC, Universal Ingest, Per-Product Rules, AI, Reports)
│   ├── gotchas/                  # Engineering lessons & root-cause notes (#01 .. #107)
│   └── standards/                # Research summaries & SOURCES.md citation registry
├── CLAUDE.md                     # Detailed architecture map, conventions & development rules for next maintainers
├── .claude/                      # Reusable agent roles & workflow skills for AI-assisted development
├── Dockerfile                    # 3-stage reproducible build (frontend -> sigma -> non-root app)
├── docker-compose.yml            # Production compose stack (port 8091)
├── docker-compose.dev.yml        # Development live-reload override (port 8092)
└── .env.example                  # Annotated environment configuration template
```

### Guide for the Next Maintainer
1. Read **[CLAUDE.md](CLAUDE.md)** first for architectural invariants, line-ending notes, and domain rules.
2. Review **[docs/OPEN.md](docs/OPEN.md)** for pending items and planned product expansions.
3. Consult **[docs/adr/](docs/adr/)** and **[docs/gotchas/](docs/gotchas/)** before changing ingest, DuckDB queries, custody hash chains, or detection rules.
4. Run `tests/run_checks.py` (in Docker) and `npm run lint && npm test` (in `frontend/`) before merging — GitHub Actions (`.github/workflows/ci.yml`) enforces all three gates on `main`.
