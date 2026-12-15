---
name: case-api
description: Every /api route of the forensic analyzer and what it returns, the case manifest's keys, and login / sessions / roles (RBAC) / Sign in with Google. Load before adding or changing a route or router (app/routers/), reading or writing a manifest key, or touching auth.py, authz.py, users.py or the Google sign-in.
---

# Case API, manifest and login

Moved out of `CLAUDE.md` on 2026-11-04, word for word; `CLAUDE.md` keeps the one-line rules and the gotcha index. **Before changing code a gotcha names, read `docs/gotchas/NN-*.md`.** If this file and the code disagree, the code is the fact - fix this file (doc-keeper).

## Routes

The routers are `app/routers/*.py`; the session middleware is in `app/main.py`. Check this list against them when it matters.

**A new route is a plain `def` unless it awaits something** (gotcha #87): an `async def` that does DuckDB or file work holds the event loop and every other request. In a `def` route, a read-check-write needs the lock that guards that state (`storage.CREATE_LOCK`, `storage.case_lock`, `PROJECT_LOCK`) - the thread pool runs routes side by side.

```
POST /api/auth/password                      the account's own password: {current, new}; a
                                             wrong current one is 403 and counts against the
                                             sign-in throttle (429); this session re-issued,
                                             others end; `password_changed` in both logs;
                                             in SELF_API (2026-11-30). /me says has_password
POST /api/auth/login | logout, GET /me        session cookie (see *Login* below);
GET  /api/auth/google/start | callback       Sign in with Google (gotcha #82), open
                                             without a session, answer with redirects;
GET  /api/auth/config                        login + config + health are the
                                             only routes open without a session
GET  /api/upload/check?size=                 FR-2.2 pre-flight: 413/507 before a byte is sent
                                             (gotcha #25) + active `default_retention_days` (#107);
                                             POST `/api/upload` also accepts optional `retention_days`
GET/POST /api/companies                      customers (FR-2.1 requires one)
GET  /api/companies/summary                  Customers page: open/closed cases (shown as
                                             Open / Decided),
                                             highest open severity, last
                                             activity (overview.customers())
GET  /api/companies/{id}/projects            the customer's projects with status and
                                             what each holds, its question and last
                                             activity, Open first (projects.py)
GET  /api/projects                           every customer's projects in one list,
                                             each naming its customer - the Tasks page
                                             (a project is a "task" on screen, 2026-11-23)
POST .../projects/{pj}/close | reopen        manager / superadmin; close only when every
                                             case is processed and every suggestion
                                             decided (gotcha #75); `/close` accepts optional
                                             `{retention_days, legal_hold, legal_hold_reason}` (#107)
PUT  .../projects/{pj}/retention             manager / superadmin: set/clear per-task retention
                                             days (`1..3650` or `null`) and/or `legal_hold` (#107)
PUT  .../projects/{pj}                       rename (on the project and every case)
POST .../projects/{pj}/cases {case_id}       move a case into this project
GET  .../projects/{pj}/deletion, DELETE ...  delete the project with its cases, reports & copilot log
GET  .../projects/{pj}/timeline | graph      the investigation across its cases:
                                             confirmed groups in time order; the
                                             cases' graphs and risk joined (P4);
                                             both empty, with `undecided`, while any
                                             suggestion of its cases is not decided
GET  .../projects/{pj}/flow                  the task page's seven steps over every case
                                             (case_flow.build_task, gotchas #88, #106:
                                             cases, timeline, attack-events, attack-timeline,
                                             attack-path, iocs, report)
GET  .../projects/{pj}/findings              every suggestion of every case, each with
                                             case_id / case_file; per-case AI review
                                             and review chain (task_views.findings)
GET  .../projects/{pj}/events?only_flagged=&limit=&offset=&since=&until=
                                             the task's Timeline: every case's events
                                             in event time, each naming its file
                                             (sort keys merged, then the page read)
POST .../projects/{pj}/leads                 following the attacker (docs/specs/attack_tracking.md,
                                             gotcha #95): {start: {case_id, key} | {events}, direction
                                             forward|backward, side all|peer} -> leads with facts,
                                             decisions and up to 1,000 event refs each; a read, POST
POST .../projects/{pj}/leads/events          a page (<= 200) of a lead's events, described, each with
                                             its decision
GET  .../projects/{pj}/graph/edge?src=&dst=  what happened on one edge of the task's
                                             path, merged over its cases
GET  .../projects/{pj}/iocs?scope=           SQL-extracted deduplicated task IOCs
                                             (`scope=confirmed|flagged`, task_iocs.extract,
                                             gotcha #106): IP, domain, URL, hash (incl.
                                             Sysmon), account, host + offline intel check
GET  .../projects/{pj}/iocs/export?format=&scope=&kind=&defang=
                                             download task IOCs as CSV (formula-safe),
                                             plain/defanged TXT, or OASIS STIX 2.1 bundle
                                             (activity_log `ioc_exported`, gotcha #106)
GET  .../projects/{pj}/report                the report gate, drafts and finals with
                                             their SHA-256 (docs/specs/forensic_report.md)
POST .../projects/{pj}/report/draft          a Word draft (case:analyze): only when every
                                             suggestion is decided (the question is not
                                             required); the AI's Thai summary, the attack
                                             path PNG + SVG the page sends (gotcha #83)
POST .../projects/{pj}/report/final          the analyst's final back (.docx / .pdf),
                                             never required, also on a Closed project
GET  .../projects/{pj}/report/files/{name}   download a draft or a final
GET  /api/reports                            every draft and final of every project,
                                             newest first - the Reports menu page
GET/POST /api/settings/report-skeleton[/{sha}] admin/superadmin: the Word skeleton drafts are filled
                                             into; refused if it links outside the file
GET/PUT /api/settings/retention              admin/superadmin: global post-close task retention
                                             policy (default 30d, master `enabled` switch) +
                                             hash-chained audit (customer/project IDs redacted for
                                             `admin`, gotcha #107)
POST /api/settings/retention/sweep           superadmin only: run retention disposal sweep now (#107)
GET  /api/ai/queue                           `data:read`: live snapshot of LLM priority queue,
                                             task-ordered triage queue & ingest queue (#107)
POST .../projects/{pj}/ai/commands[/tag]     `case:analyze`: extract/decode rare commands & optional
                                             lightweight batch tagger (UI uses deterministic SQL only, #107)
GET  /api/llm                                admin, the LLM page: profiles (no key, key_set,
                                             health), the active one, in use (null: AI off, + off_reason), log,
                                             `kinds` - the formats (ollama / openai /
                                             anthropic) with their default base URL
POST /api/llm/profiles, PUT|DELETE /{id}     a model profile (gotcha #89); DELETE of the
                                             active one 409; moving the active one off
                                             this PC 409 unless confirm_remote
POST /api/llm/profiles/{id}/activate         make it the model in use; off this PC 409
                                             unless confirm_remote; POST /api/llm/off = none active, the AI off (gotcha #93)
POST /api/llm/test | /models                 "Reply with OK" to the typed endpoint (a saved
                                             profile's health); its model list (502 when
                                             the endpoint refuses)
GET  /api/cases[?company_id=] | /{id}        the case list (manifests) | one manifest
                                             (internal `traceback` stripped over HTTP, #105)
GET  /api/cases/{id}/flow                    the six steps and each one's state,
                                             computed on the server (gotcha #52); the
                                             UI reads the task's since #88 - kept for MCP
POST /api/cases/merge                        several line-log cases into one new case
                                             (services/ingest/merge.py; refused across
                                             customers or projects)
GET  /api/cases/{id}/profiles/{kind}[/{value}] behaviour profiles, layer C facts
                                             (gotcha #57)
GET/POST /api/users, PATCH|DELETE /{email},  admin: accounts (routers/users.py),
POST /{email}/password, GET /audit           hash-chained audit (IAI-14)
GET  /api/cases/{id}/events?limit=&offset=   paginated SQL
GET  /api/cases/{id}/findings                collapsed findings + computed
                                             confidence + review status + FD id +
                                             related findings (gotcha #49) + the
                                             AI's advice + ATT&CK tactics + detection
                                             area (the area list in its order too)
DELETE /api/cases/{id}                       admin / manager: every file of the
                                             case, recorded in the customer's
                                             deleted/log.jsonl (docs/specs/case_delete.md)
GET  /api/companies/{id}/deletion            admin / manager: what deleting the
DELETE /api/companies/{id}                   customer removes, then the customer with
                                             every case, recorded in the shared
                                             deleted/customers.jsonl (gotcha #74)
GET  /api/cases/{id}/findings/events?key=    the events behind one finding, each
                                             with its source file (gotcha #49)
GET  /api/findings[?company_id=[&project_id=]] the Findings page: workflow findings
                                             across cases, counts, open_count;
                                             decision= / undecided_count (the badge,
                                             #73); status=open = not Resolved (#51)
POST /api/cases/{id}/review                  one analyst decision (appended); 409 while
                                             the case's project is Closed
POST /api/cases/{id}/events/review           the analyst's decision on events reached from a lead:
                                             {row_ids, action attack|unrelated|unreview, origin}; one
                                             hash-chained `event_review` line; never a suggestion's state
POST /api/cases/{id}/review/batch            accept the ticked suggestions at once:
                                             {finding_keys, action: "accept"}, all or
                                             nothing, one log entry each (2026-11-04);
                                             409 if a key is already decided (a stale
                                             page must not overturn a decision)
GET  /api/cases/{id}/review-log              full decision history
GET  /api/cases/{id}/custody                 evidence digest + chain of custody,
                                             hash chain checked on read
POST /api/cases/{id}/verify                  re-hash the raw file now, log it
GET  /api/cases/{id}/ingest                  question, provenance, method, warnings
PUT  /api/cases/{id}/question | provenance   the investigation's question; one
                                             item's provenance (gotcha #58)
POST /api/cases/{id}/reprocess               run the pipeline again from raw/
POST /api/cases/{id}/ai-review               "Review again": send the suggestions with no AI
                                             advice yet to the model (gotcha #71)
POST /api/cases/{id}/lifecycle               one status change / assignment on a
                                             tracked finding (lifecycle.py)
GET  /api/cases/{id}/stix                    STIX 2.1 bundle download; ready only
GET  /api/cases/{id}/veris                   VERIS 1.4 record download; 409 if no
                                             high/critical finding
GET  /api/cases/{id}/attack-layer            ATT&CK Navigator layer (format 4.5)
                                             download; 409 unless ready
GET  /api/rules/intel-status                 offline threat-intel feed inventory, counts by
                                             IOC type (ip/domain/url/hash), age & staleness (#104)
GET  /api/rules[/{rid}]                      rule metadata: Sigma fields + ADS
                                             documentation (rule_meta.py)
GET  /api/cases/{id}/graph                   the Attack path step: graph_queries.build_graph +
                                             risk_scores of the confirmed groups;
                                             empty, with `undecided`, until every
                                             suggestion is decided (gotcha #10);
                                             edges to the computer reached (#80); each
                                             edge's first / last time and `keys` (the
                                             finding groups behind it)
GET  /api/cases/{id}/graph/edge?src=&dst=    what happened on one edge (the Explore
                                             panel): `summary` by kind of event in the
                                             order each first happened, `total` distinct
                                             events (graph_queries.edge_events) - no event list (the
                                             user, 2026-11-23); confirmed groups only,
                                             `undecided` as /graph
                                             (/analyze and /analysis - the narrative -
                                             retired 2026-11-23, gotcha #86)
MCP (stdio, read-only)                       app/mcp_server.py - 18 tools over the
                                             same views; every call hash-chain
                                             logged to mcp/access.jsonl (#38);
                                             never assigns FD ids (#51)
GET  /api/overview[?company_id=[&project_id=|&scope=open|all|auto]]
                                             one customer, one project of it (#75), or
                                             task scope (`open`/`all`/`auto`, 400 on
                                             invalid, #106); KPIs, detection areas
                                             (every suggestion, undecided, the case
                                             holding most),
                                             attention, suggestions by first-event
                                             day, top entities (an account with its
                                             computers and source addresses), urgent
                                             findings (high / critical not decided),
                                             activity, by_customer / by_project (each
                                             one's own figures, areas and evidence),
                                             coverage + attention_files, tactics (all
                                             15), top_rules (10, with decisions);
                                             MTTC still returned, not shown
                                             (services/case/overview.py; per-case facts
                                             cached on a fingerprint of DuckDB, review
                                             log, custody log and id registry;
                                             gotchas #50, #51, #73)
```

## The manifest

A manifest now carries more than the upload: `company_id`/`company_name`
(always set since FR-2.1), `project_id`/`project_name` (only when the case
was uploaded into a project), `compression` (`gz`/`zip`/null), `size_bytes` (as
uploaded) vs `uncompressed_bytes` (what the 10 GB limit is measured on),
`members`/`skipped_members` for a zip (with each member's `row_id` range),
`progress` while processing, `timings_ms` (per-stage durations in ms, gotcha #104),
`evidence` (SHA-256 of the raw file at
acquisition, gotcha #28), `mapping` (gotcha #27) and `escalations`
(gotcha #26). Cases uploaded before these existed simply lack the keys -
read them with `.get()`.

## Login

**Login (FR-1, IAI-13).** Every `/api/*` route and interactive API doc route
(`/docs`, `/redoc`, `/openapi.json`, gotcha #105) needs a signed-in session except
`/api/health`, `/api/auth/login`, `/api/auth/config`, and Google's `/start` / `/callback` - enforced by one
middleware in `app/main.py` alongside `StreamBodyLimitMiddleware` (chunked body cap),
strict CSP, `Permissions-Policy`, and HTTPS HSTS. The page and its bundle stay public; they hold no data.
- Accounts are made by an administrator with `tools/create_user.py`
  (add / list / remove) and kept in `AUTH_DIR/users.json`, apart from
  customer data (gotcha #41); there is no sign-up page on purpose. Passwords are
  stdlib `scrypt`, so auth added no dependency.
- The session is an HMAC-signed cookie (`fa_session`, HttpOnly, 12h), not
  server state. Every request re-reads the account, so **removing a user
  ends their sessions at once**; what logout cannot do is revoke a copy of
  the cookie taken before it expires - but a password reset does end them (gotcha #47).
  Failed sign-ins are throttled and every sign-in event is audit-logged (gotcha #47).
- **Roles (separation of duties, NIST SP 800-53 AC-5 / AC-6(2)):** superadmin (full access to
  everything — all customer data, task/customer management, plus accounts and system settings;
  only superadmin may manage superadmin accounts), admin (accounts, LLM profiles, report skeletons,
  enrichment keys and operational metrics ONLY — zero access to customer data;
  `PERMISSIONS[ADMIN] = {ACCOUNTS}`), manager (case work + customers and projects — create/delete
  customers, create/rename/move/delete and closes/reopens incident tasks and resolves/reopens
  findings; merge, assign, delete cases; cannot manage accounts or system settings), analyst
  (investigation work only: creates tasks under existing customers, uploads evidence into open
  tasks, reviews findings, follows leads, works own findings up to Contained, drafts reports). One table,
  `authz.PERMISSIONS`; deny by default; a route asks `authz.require`, the UI reads the same table
  through `/api/auth/me` (`frontend/src/permissions.js`) but the server is the gate. Accounts are
  managed on the Users page (admin only, `routers/users.py`), every change hash-chained to
  `AUTH_DIR/audit/accounts.jsonl`; the last admin cannot be removed or demoted.
- **Sign in with Google since 2026-11-02 (`docs/specs/google_login.md`, gotcha #82)**, beside the
  password, not instead of it: OpenID Connect code flow + PKCE run by the server (stdlib, no
  dependency, nothing loaded from Google by the page). Anyone whose ID token's `hd` claim is in
  `GOOGLE_ALLOWED_DOMAINS` may sign in, and gets an analyst account (no password) the first time -
  the user's choice, so **disable, not remove**, keeps someone out. Off unless `GOOGLE_CLIENT_ID`,
  `GOOGLE_CLIENT_SECRET`, `GOOGLE_ALLOWED_DOMAINS` and `PUBLIC_URL` are all set (`.env.example`).
- **The review actor comes from the session, not the request body.** It used
  to be whatever name the browser sent (typed once, kept in localStorage as
  `analyst-name`), which let any client write any name into an audit log
  (FR-7.6). Decisions recorded since carry the account's email; older ones
  keep the name that was typed.
