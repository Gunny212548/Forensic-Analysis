# Gotcha #50

**50. The Overview was redesigned three times in one day, and what the user
rejected is recorded so it is not proposed again (2026-10-19, the user's
request, no story).** The cards follow a reference screenshot the user
supplied (score top right, rows of coloured chips, a trend under them) in the
console's **light** palette - the user chose light over a dark console.
Order now: header (unchanged: title, status line, **the line naming the
customer** - the 2026-10-15 requirement stands - Refresh, Upload) -> a thin
**attention banner that exists only while something waits** -> one KPI strip
(Open findings, mean time to contain against `MTTC_TARGET_HOURS`, default 4,
Open cases, Customers) -> **Detection areas** (six cards) -> findings per day
+ severity + top affected -> most urgent findings + recent activity.
- **Areas** (`services/detection/areas.py`): every one of the 20 rules belongs to exactly
  one of six areas (Authentication, Brute force & spraying, Scanning & policy,
  Malware & C2, Data & applications, Threat intelligence); `check_workflow.py`
  fails when a rule is not placed. The number on a card is workflow findings
  not yet Resolved, the chips are those open ones by level, the trend is
  findings first seen per day of *event* time on one 30-day axis. A card opens
  `#/findings/area=<id>&status=open` (gotcha #51). No 0-10 score: the user declined it, because every
  number must be explainable and no standard formula exists (gotcha #16).
- **Findings per day** uses the id registry's time (when a finding entered the
  workflow), not event time - uploaded events are months old.
- **MTTC** is `lifecycle.summary` per case, summed in `overview.build`; the
  per-case facts are cached on the DuckDB, review-log and custody mtimes.
- **Attention** counts: critical findings unassigned (link: Findings filtered
  `#/findings/severity=critical&unassigned=1`, plus `company_id` when scoped),
  **workflow** findings awaiting review (opens that case's Reports > Findings),
  failed cases (links the newest), and custody / review-log
  problems (a custody chain that no longer verifies, or whose last integrity
  check failed - a later passing check clears it).
- **Rejected by the user - do not re-propose:** a four-tile Attention panel with
  a hint line under every number; a one-line header without the customer line
  and Refresh (reverted at once); a page cut down to attention + KPIs + areas
  (reverted at once). Taken off the page: the case table, the techniques list.
  Cases are reached from Customers or Findings; the ATT&CK Map page is still a
  placeholder. **Jira IAI-20 and IAI-67..70 still describe those on the
  Overview and are stale.**
- `/api/overview` still returns the daily case chart, the case list, the
  techniques and `recent`; the page ignores the first three and tests use `recent`.
- `docs/STANDARDS.md` rows 17-19 state the internal methods (ids, related
  findings, areas).
- **2026-10-27, the SOCRadar layout (the user's request, mockup approved):** the
  same content rearranged, nothing rejected above brought back. The KPI strip is
  the summary card's right column (Open findings big, highest open severity,
  MTTC / open cases / customers under it); last upload, cases processed and
  areas with open findings are fact tiles beside the per-day chart; an area card
  is icon + open count + share of the open findings + the open ones by level,
  greyed when nothing is open (the level chips went into that line); severity is
  counts plus one split bar; most urgent and recent activity are folding
  sections. No caption under the KPI numbers (rejected above), the customer line,
  Refresh and Upload stay.
- **2026-10-27, later: the Overview counts as the case counts (the user: "the
  dashboard does not match the case - the case has lateral movement, the
  Overview shows no number").** Every Lateral movement suggestion was medium, so
  the card - which counted only high / critical findings open in the workflow -
  said 0 beside a case listing 8. Now: an area card's number is every suggestion
  in the area (the line under it: by level, how many not decided, how many open
  in the workflow), and it opens the case holding most of them on Attack events
  (`case_id`; the Findings page lists the workflow only, so it could not show
  them); the big total is suggestions not decided, with Analyst decided under it;
  the chart is suggestions by the day their first event happened over the whole
  span, as on the case page (cut to 30 days it said 110 where the case said 526);
  "areas with suggestions". The banner's "awaiting review" went - the big total
  says it. The workflow's own figures (open 7, critical unassigned, MTTC, open
  cases) stay on the urgent list, the Findings page and the menu badge.
  `check_workflow.py` asserts `undecided`, `case_id` and the whole-span trend.
- **2026-10-27: an account on Top affected names its computers** (the user: "NT AUTHORITY\SYSTEM,
  Administrator - say where they come from"). SYSTEM or a local Administrator is a different account
  on every computer; the row now says "on app01 (5,436) · jump01 (95) · dc1 (91) +3 more" - the
  computers whose logs hold its flagged events (`hostname`, the machine that wrote the event), most
  events first, every full name on hover; "computer not recorded" when the log has none (sshd /
  ESXi lines, gotcha #3). A second line, asked for the same day, names the addresses it came from
  (`srcip`: "from 198.51.100.149 (138) · ..."). `event_queries.account_origins()` is its own query:
  `risk_scores()` feeds the narrative's prompt (analysis_jobs), which must not move.
- **2026-10-28: "By customer" on the unscoped Overview** (the user: with All customers, show what
  each customer holds; chosen over splitting every section by customer and over one mini-board per
  customer). One row per customer under the summary card - suggestions not decided of all, the
  worst not decided, open cases of its cases, every suggestion per area - in the Customers page's
  order; a row opens that customer's Overview, where the section is not shown. `by_customer` in
  `overview.build`; `check_workflow.py` asserts the rows add up to the totals and match each
  customer's own Overview. A customer with no case still has a row ("No case uploaded").
- **2026-10-28, later: three tiles on the unscoped Overview** (the user: with All customers, show
  the open cases, how much is to review, how many customers). Open cases of N / To review /
  Customers, under the header; they leave the summary card there, whose side becomes "Analyst
  decided 22 / 543" - each figure said once. Scoped to one customer, nothing changes (the card
  keeps "Suggestions not decided" with Open cases and Customers under it). The fact tiles beside
  the chart (last upload, cases processed, areas with suggestions) went the same day at the
  user's word, on both views: the line under the title and the area cards already say them.
- **2026-10-28: three SIEM-style sections, both views** (the user asked what a SIEM dashboard
  holds, then for these three, mockups approved). **Evidence coverage** under By customer: per
  customer and log source the files (the case's `periods`), first / last event, days with an event
  of that source of the span and the days without (longest gap named), then every file whose
  reading needs attention - `overview.attention_reason` is the Ingest step's
  `Mapping.needsAttention` in Python, **change both**. **ATT&CK tactics reached** after the area
  cards: all 15 tactics as chevrons in ATT&CK's order, suggestions per tactic (one can reach
  several) and their customers, grey where none. **Top rules** after severity / top affected: the
  ten rules with most suggestions and the decisions on them (accepted includes modified), a rule
  opens the case holding most of its suggestions on Attack events (there is no rule page). Left
  out on purpose: EPS / licence, MTTx (no status moves since Respond went), a geo map (nothing
  fetched at runtime), compliance. `check_workflow.py` checks each against the cases.
- **2026-10-28, last: the unscoped Overview is each customer's overview and nothing more** (the
  user: "ภาพรวมของแต่ละ Customer ไม่ต้องแสดงรายละเอียดต่างๆ"; the table chosen over a card per
  customer). With All customers the page is the header, the three tiles, the attention banner
  when something waits, and By customer - which gained an Evidence column (each log source, its
  period, days without events when there are any). The summary card, evidence coverage, areas,
  tactics, severity, top affected, top rules, urgent findings and activity show only once a
  customer is chosen. Not the cut-down page rejected above: that cut the one Overview there was;
  every detail is still a click away, on the customer's own Overview.
- **2026-11-24: the Overview is the Dashboard, with charts** (the user: "Overview ในความหมายของผมคือ
  Dashboard", then "อยากให้เป็น dashboard มีกราฟและตัวเลขภาพรวม" - reversing 2026-10-28's "each
  customer's overview and nothing more" for both levels). "Dashboard" on screen (menu, title); code,
  `#/dashboard` and `/api/overview` keep Overview. Both levels (every customer, one customer) now show,
  under the header: tiles **Open tasks of N** (a task is the unit since gotcha #88 - it replaced "open
  cases"), **To review**, **Confirmed attack events** (accepted + modified), and Customers when
  unscoped; the banner; then the charts - **Suggestions by day** (columns stacked by Sigma level over
  `trend_days`, `trend_levels` from the area trends split by level, hover a day for its levels),
  **Analyst decisions** (one segmented bar: confirmed / rejected / not decided as shares, "N of M
  decided" - the counts are on the tiles, said once), **Detection areas** (bars, an area opens the task
  holding most of it), **Tasks by stage** (`overview.task_stage` from the Tasks page's own counts: no
  evidence / evidence not ready / deciding / ready for the report / closed - not `build_task`, which
  reads every finding of every case), ATT&CK tactics, Top rules beside Top affected; By customer / the
  customer's Tasks table last. Plain SVG / CSS, every colour a token. Why these: a SOC dashboard leads
  with what needs a decision, then work by stage, then where the attacks are (Vectra, FanRuan, DFIR-IRIS,
  TheHive - read 2026-11-24). Still left out: MTTx, EPS, a geo map, compliance, a 0-10 score.
  `check_workflow.py` asserts each figure adds up (decisions = suggestions, levels per day = the area
  trends, every task in one stage).
- **2026-11-24, later: no Dashboard of every customer together** (the user: "จะไม่มี Dashboard ที่เอา
  ข้อมูลลูกค้ามารวมกัน"). `#/dashboard` with no customer shows the customers' names only (from
  `GET /api/companies`, no figure), and a name opens `#/dashboard/<co>`; the customer select has no "All
  customers". The By customer table and the Customers tile went with it. Nothing chooses a customer for
  the analyst (no remembered choice, no redirect - the IAI-88 lesson). `GET /api/overview` without
  `company_id` still answers (check_workflow reads it) but no screen calls it. **Do not bring back a
  view that adds customers' figures together.**
- **2026-11-24, last: "ทำให้สวยกว่านี้ และ #/dashboard บอกรายละเอียดมากขึ้น"** (the user). `#/dashboard` is a
  **card per customer**, each with that customer's own figures only (`by_customer` gained `tasks`,
  `open_tasks`, `task_stages`, `confirmed`, `last_upload`): the worst suggestion not decided, open tasks /
  to review / confirmed, a decided meter, its tasks by stage, its areas, its evidence and period, its
  last upload - side by side, never summed (the rule above stands). One customer's Dashboard: chart
  panels headed like the folding sections (icon tile), decisions and tasks by stage stacked beside the
  day chart, detection areas beside top affected, then tactics and top rules full width; the customer is
  no longer named on every chevron / rule / entity (the page is one customer's); a SigmaHQ id is cut to
  its first block on the top rules (whole on hover); day-chart ticks are whole numbers.
