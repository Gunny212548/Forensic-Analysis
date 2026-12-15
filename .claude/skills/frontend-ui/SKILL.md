---
name: frontend-ui
description: The React / Vite UI in frontend/: file map, the Overview's three levels and what each figure counts, the SENTRY-IR Figma and SOCRadar look with its colour tokens and light / dark themes, the static-SVG attack graph's layout and node rules, and the UI traps already paid for (autofill, cookies across ports). Load before changing anything under frontend/ or styles.css, or before judging how a page should look.
---

# Frontend UI

Moved out of `CLAUDE.md` on 2026-11-04, word for word; `CLAUDE.md` keeps the one-line rules and the gotcha index. **Before changing code a gotcha names, read `docs/gotchas/NN-*.md`.** If this file and the code disagree, the code is the fact - fix this file (doc-keeper).

## Overview (the dashboard)

**Words on screen (2026-11-30): a case is "Evidence" (one uploaded file = one evidence item), a project a
"Task"** - never "case" in text an analyst reads; code, URLs and props keep case / project. The
Dashboard's table column that shows log source and period is "Log sources".

**On screen it is "Dashboard" since 2026-11-24** (the user: "Overview ในความหมายของผมคือ Dashboard") - the
menu item and the page title. Code, `#/dashboard`, `/api/overview` and these docs keep "Overview".
Since the same day it is a dashboard with charts at both levels (gotcha #50's last entry): four
tiles, Suggestions by day (stacked by level), Analyst decisions (segmented bar), Detection areas and
Tasks by stage (bars), ATT&CK tactics, Top rules + Top affected, then the By customer / Tasks table -
`Overview.jsx` `Charts`, `LevelColumns`, `DecisionBar`, `HBars`; `.ov-*` chart styles at the end of
styles.css. The task page's folded "Task dashboard" is unchanged. **Never every customer together**
(the user, 2026-11-24) and **never multiple unrelated tasks combined into one chart** (the user,
2026-12-10, gotcha #106): `#/dashboard` alone is `ChooseCustomer` - a `CustomerCard` per customer,
its own figures from `by_customer`, never summed; inside a customer, `TaskTabs` (`Open tasks (N)`,
individual Task tabs, `Closed (K)`) + `TaskCardGrid` (`.ov-cards`, 16 px gap) isolate charts strictly
to one task at a time; the levels below that describe an all-customers view are history.

**Since 2026-11-23 the Overview has two levels** (`#/dashboard`, `#/dashboard/<co>`; gotcha #88): the
third, one project's, is on the task page - its summary card above the steps and the rest folded
under "Task dashboard" (`Overview.jsx` `TaskOverview`); a project row opens `#/tasks/<co>/<pj>` and
`#/dashboard/<co>/<pj>` redirects there. What follows was written when it had three.

**The Overview had three levels from 2026-10-28 (the user, gotchas #50, #75)** -
`#/dashboard` (every customer), `#/dashboard/<co>` (one customer), `#/dashboard/<co>/<pj>`
(one project). The first two are **overviews and nothing more**: three tiles (open cases of
N, to review, customers - or the customer's open projects of N), the attention banner when
something waits, and one table - **By customer**, or the customer's **Projects** - a row each
with its suggestions per area, not decided of all, the worst not decided, (open) cases and an
Evidence column (log source and period, days without events); a row opens the level below.
Only a project's Overview has the details: the summary card, Evidence coverage, the
detection areas, ATT&CK tactics reached (all 15), severity, top affected, Top rules (with the
analysts' decisions), urgent findings, activity - the SIEM-style sections the user chose on
2026-10-28; EPS, MTTx, a geo map and compliance were left out on purpose (gotcha #50). Cases
in "No project" have no detail page: move them into one. What follows is the detail level:

The Overview was redesigned on 2026-10-19 (gotcha #50) - an attention banner,
a KPI strip (since 2026-10-27 the summary card's right column, SOCRadar layout), the
detection-area cards (eight since 2026-10-26 - the host areas, gotcha #66), a per-day
chart, top affected, urgent findings and recent activity. **Since 2026-10-27 it counts
as the case page counts** (the user: the dashboard must match what a case shows):
the big total is the suggestions not decided, an area card every suggestion in the
area (and how many are not decided) and opens the case holding most of them, the
chart suggestions by the day their first event happened over the whole span, the
urgent list the high / critical findings not decided; no MTTC (gotchas #50, #73). The
case table is no longer on it. No figure is a placeholder. "Top affected"
ranks by accumulated risk score, not by case count: ranked by count, the
benign admin account seen in every seeded case came out first (gotcha #16
again). **The page always says whose data it shows (2026-10-15, the
user's requirement):** the header names the customer, or every customer
when unscoped; each top-affected row and activity line carries its
customer; and top-affected is aggregated *per customer* - the same address
in two customers' cases is two hosts, and used to add up into one row.
A technique card stays *one* card and lists every customer it was seen in:
the same technique is the same behaviour whoever it happened to. **An account on
Top affected names where it was seen** (2026-10-27): "on" the computers whose logs
hold its flagged events and "from" the source addresses - `NT AUTHORITY\SYSTEM` or a
local `Administrator` is a different account on every computer (`event_queries.account_origins`,
a query of its own beside `risk_scores()`).

## The app, its look and the attack graph

The UI is a **Vite + React** app whose source is `frontend/` and whose build
output is `static/` — which is generated, gitignored, and never edited by
hand. `app/main.py` serves `static/index.html` at `/` and the bundle through
the `/static` mount, so `vite.config.js` sets `base: '/static/'` to match.

```
frontend/src/
  App.jsx              session gate + hash router (#/dashboard, #/tasks[/new],
                       #/finding/<case>/<key>, #/reports|attack-graph|timeline
                       [/<case>[/<tab>]], and the menu routes of Sidebar.jsx);
                       the old #/result/<case>[/<key>] redirects (gotcha #51),
                       #/upload -> #/tasks/new (2026-11-23);
                       signed out -> #/login, and signing in always
                       lands on the Overview (the user's call, 2026-10-16)
  api.js               barrel re-export over frontend/src/api/{http,auth,cases,findings,reports,ai}.js (#104)
  format.js            fmtBytes/fmtTime/shortTs + the status & severity maps
  theme.js             light / dark, kept per browser in localStorage fa_theme
  pages/               Overview (#/dashboard[/<co>], two levels; TaskTabs +
                       TaskCardGrid, single-task charts only; TaskOverview) ·
                       Tasks (#/tasks, every customer's projects - "tasks" on
                       screen - + New task) · TaskPage (#/tasks/<co>/<pj>/<step>
                       [/<case>]: the only working page, seven steps over every
                       case — incl. Step 6 IOCs via TaskIocsPanel.jsx, gotchas
                       #88, #106) · Reports (#/reports, every project's
                       report files to download; #/reports/<case> still
                       redirects) · Findings (#/findings deep link kept;
                       removed from Sidebar Work menu, #106) · FindingDetail ·
                       Customers (search + direct Dashboard link + Delete per row) ·
                       CustomerDetail (the customer's tasks, evidence files, move
                       file, and Saved parser profiles revoke, #106) ·
                       [CaseFlow and Cases went on 2026-11-23: #/case/<id>[/<step>]
                       and #/cases redirect, App.jsx caseAddress]
                       EvidencePanel (components/: one file of a task in a side
                       sheet - how it was read, custody, period, method and
                       Re-process, events in file order, exports, Delete) ·
                       Users (the Settings menu item, admin/superadmin: accounts,
                       RetentionPolicyPanel, IntelStatusPanel and ReportSkeleton, #107) · Llm (#/llm, Manage > LLM, admin/superadmin: model
                       profiles as cards + a side-sheet editor, gotcha #89) · Password
                       (#/password, the account's own password, 2026-11-30; the
                       sidebar shows a menu item only to a role with its `need`) · Login ·
                       Placeholder (a menu page not built yet - none today)
  components/          Sidebar (app shell, FR-0, theme button) · StepBar
                       cards.jsx (summary card, area card, stat tile, folding
                       section) · icons.jsx (stroke icons, inline SVG)
                       FollowPanel (following the attacker: leads, facts, Attack
                       event / Not related, wrapped raw log table `.fl-events-wrap` /
                       `.fl-raw-text`, gotchas #95, #106) ·
                       EventsTable (Timeline with 2-row toolbar & From-anchored time-range stepper
                       `.tw-stepper`, #106, #107) · ReviewPanel (Attack events, by area and rule,
                       unified Filter + prominent `INVESTIGATION TOOLS` bar, compact decided cards
                       with `Details ▾`, SQL-only instant Suspicious & encoded commands, #106, #107) ·
                       AiReview (2-column scannable attack/ordinary comparison + `More details ▾`, #107) ·
                       RetentionPolicyPanel (Settings global 30d retention policy + sweep, #107) · FindingEvents · RuleCard (Sigma/ADS) ·
                       Evidence (custody) · Mapping (how each file was read) ·
                       Period · Reprocess · ProfilePanel · Veris ·
                       DeleteCase · DeleteCustomer · AttackGraph ·
                       AttackGraphExplore (filter bar + external `<SidePanel>` in
                       `.agx-stage` outside `.agx-wrap`, #106) · TaskIocsPanel
                       (click-to-copy IOCs + inline VT/AbuseIPDB check, #106) ·
                       EnrichmentPanel (VT/AbuseIPDB key config & Test key status) ·
                       AttackTimelineView (a case's and a project's) · RiskTables
                       (the risk ranking; analysis.jsx's narrative parts went
                       with it on 2026-11-23, gotcha #86) · common.jsx (severity
                       pill, status badge, MITRE tags). Workspace.jsx (left
                       over from #/result) was removed on 2026-10-29; Lifecycle.jsx
                       went with the status workflow's buttons (gotcha #73)
```

It replaced a hand-written 1,212-line `static/index.html`, whose URLs were
kept unchanged so pasted case links survived the rewrite. Neither of its
localStorage keys is read any more: `analyst-name` (the reviewer is the
signed-in account, see `case-api` *Login*) and `fa_recent_uploads` (since IAI-28 the
Upload page's "My recent uploads" were the cases whose `evidence.recorded_by`
is the signed-in account, from `GET /api/cases`; the Upload page and that list went on 2026-11-23 -
the upload is `components/UploadPanel.jsx`, opened from Tasks and from a task's page).

**The upload panel (2026-11-23; updated 2026-12-10, #106; 2026-12-15, #107).** `UploadPanel.jsx` slides in from the right: mode `new` (existing customer + task name + customer-agreed retention days defaulting to global policy `30d` + files + note — Analyst and up via `project:create`; creating a new customer remains Manager/Superadmin via `customer:manage`) or `add` (files and a note into one task - an analyst's too). Each file is one case, sent one after another; the first makes the customer and the
task. No question since 2026-11-24 (the user; `Question.jsx` deleted, gotcha #88). A new task's name may not be one the
customer has (the upload finds a task by name and would file into it silently). **Copy a `FileList`
before clearing its input**: it is live, and clearing `input.value` before React ran the state update
emptied the files chosen with Browse (found on the first real try, 2026-11-23). The
original was kept as `legacy/index.html.orig` until 2026-10-29; it is in git
history now (`git show fb61af5:legacy/index.html.orig`).

**What "no external JS" now means.** The old page took it literally: no build
step and no dependency, because a vis-network CDN import had been removed
after a physics simulation added interactivity nobody needed and read worse in
a report. The constraint that actually matters is **nothing fetched at
runtime**, and Vite satisfies it - every asset is bundled locally, so a case
is still workable air-gapped (gotcha #17). The build needs the network; an
analysis never does. Dependencies are pinned exactly and the Dockerfile builds
the bundle in its own `node:22-slim` stage rather than copying the host's
`static/`, so an image can never ship a stale bundle and the output stays
reproducible - which matters because the output is evidence. Verified: the
in-image build produced a byte-identical bundle hash to the host build. The
SigmaHQ rules follow the same rule since 2026-10-29: the image's `sigma` stage
fetches a pinned commit's archive (checked by SHA-256) and converts it with
pySigma into `/opt/sigma/windows_rules.json`; the app never imports pySigma
(gotcha #79). The archive build and a git checkout gave the same file byte for byte.

**Look and feel follow the SENTRY-IR Figma (since 2026-09-29).** The palette
in `styles.css` `:root` was sampled from the rendered frames (light
`#EEF0F3` page, white panels, amber `#B36B00` as the only action colour - red since 2026-10-27, below), and
the type is IBM Plex Sans / Plex Sans Thai / Plex Mono, bundled via
`@fontsource` so the nothing-fetched-at-runtime rule above still holds.
Plex Sans has no Thai glyphs, and most UI text is Thai, which is why the Thai
cut is there too. Severity, review-status and job colours kept their meanings
and were only re-mapped onto the Figma tokens. The attack graph kept a dark
canvas until IAI-61 (2026-10-29) put it on the panel colours, below. The
whole UI is in English, as the Figma is (since 2026-10-12, see the `sentry-ir-console` skill, *Decisions*).

**The SOCRadar layout, light and dark (2026-10-27, the user's request).** The
user asked for the whole app to look like SOCRadar's dark-web report and
approved a mockup (claude.ai artifact "SENTRY-IR redesign"); it is built in
steps: 1 tokens + theme button + menu, 2 shared summary card / area card /
stat tile / collapsible section (`components/cards.jsx`, icons in `icons.jsx`),
3 Overview, 4 the case page (all four done: a summary card above the steps -
suggestions by the day their first event happened, how many the AI explained
and the analyst decided - the steps as six boxes, and Attack events as one
folding section per detection area with a block per rule, each suggestion
keeping its whole card), 5 the other pages (Findings, Cases and Customers open
on a row of stat tiles - Findings' critical / high tiles are its severity
filter - and every panel and list head is the cards' shape). All five done
2026-10-27. A section folds only when the analyst clicks; its head keeps its
counts. Then, at the user's word ("too much"), the Ingest step became folding
sections: Files read (a file whose reading needs attention - not analysed,
columns guessed or missing, rows not loaded, time unreadable - is always shown,
`Mapping.needsAttention`; the others fold under one line), question, custody and
method open; periods, rules per product, lines and the events table folded
(`lazy`: not fetched until opened). Attack events dropped its "N not decided",
"final report cannot be issued" and "AI explaining N of M" lines, Ingest its
"events read, digest verified" line - the summary card (polled while the AI
runs) and the step box say it; the AI line returns only when explanations are
missing, with Review again. **Say a figure once on a page** (the user). Light stays the default; dark is `[data-theme=dark]` on
`<html>`, set by the button beside the brand (`theme.js`) and kept per browser
in localStorage `fa_theme` - the OS setting is deliberately not followed (no
look the analyst did not ask for). The action colour is red now (`--accent`,
the user's choice over blue, knowing it sits near critical), so **`--accent`
means "act here" only**: amber high severity and warnings, which used to share
it, are `--warn` - give any new severity or warning colour `--warn`, never
`--accent`, or every high reads as a button. A colour belongs in a token with a
value under both themes; a literal hex in a rule is wrong in one of them.

The attack graph is still a **static SVG** with no library
(`components/AttackGraph.jsx`), and its layout keeps the old page's logic,
because these diagrams get screenshotted into reports: nodes in columns by role
(pure sources left, pure sinks right, anything with both in/out in the middle),
and edge labels anchored just past the *source* node rather than at the edge
midpoint — these graphs are usually many sources converging on one target, so
every midpoint lands in the same spot and the labels pile up on top of each other.
**Its look since IAI-61 (2026-10-29, the user's choice between the Figma and a
Microsoft attack-path picture: "three columns, the attack-path look")**: column
heads (SOURCES / PIVOTS / SINKS), round nodes coloured by role with an icon for
the node's kind (address, host, account), the name underneath and callouts
(*On threat feed*, *External*), curved edges in the colour of their highest
finding's level, technique labels in capsules tinted by level (cut at 34
characters, the whole label its tooltip); every colour a token
(`.ag-*` in styles.css). A node says only what the evidence does
(`graph_queries.node_facts`): internal is RFC 1918 / loopback / link-local - not
`ipaddress.is_private`, which also calls the RFC 5737 documentation ranges the
synthetic attackers use private - and no role such as "domain controller".
**What a node is (2026-10-30, gotcha #80):** an edge goes to the address it
reached, else to the computer that logged the event (a Windows logon's Computer),
and only when a row has neither to the account; the account rides on the edge
(`accounts`, "· as adm.hd +4 accounts" at the end of the label). An address is
drawn as its host when the case's own Windows events tie it to that one computer
(its Sysmon 3, its `NAME$` sign-in / TGT), so a pivot reads as one node: the
mockup chain `198.51.100.66 -> rds01 -> fs01 / sql01`. The risk ranking under
the graph still counts the address and each `DOMAIN\user` spelling apart - it
fed the narrative's prompt (retired, gotcha #86) and was left alone.

**The Explore view (2026-11-23, the user's choice).** On the Attack path step - the task page's
since gotcha #88 (`TaskPage.jsx` `TaskAttackPath`, the task's joined graph; the edge panel reads
`GET .../projects/{pj}/graph/edge` and the task's findings through the `loadEdge` / `loadFindings`
props, each finding group named by `refs: [{case_id, key}]`); written below for the case page it
started on (`CaseFlow.jsx` `GraphAndRisk`, gone) - the graph is shown only as **Explore** - the Diagram / Explore
switch was removed the same day at the user's word, so the SVG above is no longer on the case
page (`components/AttackGraphExplore.jsx`): the same `GET /graph` data on a React Flow canvas
(`@xyflow/react` 12.12.1, pinned, bundled into the one chunk, ~190 kB gzip with it -
`vite.config.js` `chunkSizeWarningLimit`). Only the task page's Attack path step has it;
`ReportPanel` keeps the SVG alone, and `svgExport.js` never sees the canvas. It adds nothing to
the graph: cards with the SVG's role colours, icons and callouts (exported from
`AttackGraph.jsx`), edges coloured by level with the first technique as their label; hover a
node and the rest steps back, click a node for its about line and its edges in and out (each
with its time span), click an edge for **what happened on it** (the user, 2026-11-23: "tell me
what happened on the edge I clicked"): its level, first -> last time and how long, techniques,
accounts, then from `GET /graph/edge` the kinds of event in the order each first happened
(e.g. Sign-in failed x420 -> Sign-in succeeded x1, with programs, ports, accounts), the finding
groups behind the edge (`keys`, from `GET /findings`: FD id linking to the finding page, rule,
decision, and the AI's *What happened* - labelled AI, it explains, the decision is the badge,
gotcha #72) - all as the API gave them; a kind with no `action` (firewall lines) reads
"Traffic". No list of the events themselves: it was built and taken out the same day at the
user's word - the finding page holds them. The layout is its own, deterministic: layers by longest path (a chain gets as many
columns as it has steps, where the SVG has three roles), barycenter ordering, and an edge that
skips columns gets a lane of placeholders and is routed through it rather than under the cards
between. A dragged node keeps its place; its edges then draw as a plain curve. Styles are
`.agx-*` in `styles.css`, every colour a token.

Two things the rewrite changed on purpose:
- **`escapeHtml()` is gone.** The old page concatenated `innerHTML`, so every
  filename, company name and rule description had to be escaped by hand. The
  discipline was actually held - audited before porting, no gaps - but JSX
  escapes text nodes for us, so the class of mistake is removed rather than
  guarded.
- **No `window.prompt()`/`alert()`.** Choosing a rejection reason used to mean
  typing a number 1-N into a browser prompt, and the analyst name was another
  prompt. Both are now inline: `reason_code` is a `<select>` fed by the API's
  own `reason_codes`, with the confirm button disabled until one is chosen, so
  FR-4.6 is enforced in the UI instead of discovered as a 400.

**Never gate a form's submit button on React state that autofill feeds.**
Chrome fills a saved account into the login fields without firing input
events, so `Login.jsx`'s button - disabled until `email`/`password` state was
non-empty - sat greyed out beside two visibly filled fields, and the analyst
could not sign in (found 2026-10-05). The inputs are now uncontrolled and
`submit()` reads `form.elements` at click time, which is after Chrome releases
the autofilled values; an empty field is reported as an error instead.

`npm run dev` in `frontend/` serves the UI with hot reload and proxies `/api`
to the container on 8091, so the UI can be worked on against real cases.

**Two instances on one machine log each other out.** Browsers do not scope
cookies by port, so a host-run copy (`uvicorn` on e.g. 8097 with its own
`DATA_DIR`) and the container on 8091 share one `fa_session` cookie on
`localhost`. Signing in to either overwrites it with a token the other's
secret rejects, and the other bounces to the login page on its next request -
which looks exactly like a session bug and is not one (2026-10-05: the
"logged out ~7s after login" was a sign-in on 8091 in another tab). Test the
host copy on `127.0.0.1:<port>` instead, a different host name with its own
cookie jar, or stop the container.
