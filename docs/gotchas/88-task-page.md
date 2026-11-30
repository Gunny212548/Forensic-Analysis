# 88 - The work happens on the task; there is no case page

**2026-11-23, the user (docs/specs/task_flow.md Q-T1..Q-T4).** Case and task overlapped ("มันซับซ้อนเกินไป
กับการใช้งานดูทับกัน"): a case carried the six steps and its task showed the attack timeline, path and report
again. Now the task page, `#/tasks/<company>/<project>/<step>` (`pages/TaskPage.jsx`), is the only working
page, and a case is only an evidence file.

## What is where

- Six steps over every case of the task: **Cases** (each file opens the evidence panel,
  `components/EvidencePanel.jsx`, at `.../cases/<case_id>`), Timeline, Attack events, Attack timeline,
  Attack path (Explore only), Report. States from `case_flow.build_task` (`GET .../projects/{pj}/flow`);
  the Cases step is the cases' Ingest states, the worst first.
- The Overview's third level is the task page's summary card and its folded "Task dashboard"
  (`Overview.jsx` `TaskOverview`); the Overview has two levels. The Cases menu is gone.
- **No question on screen** (the user, 2026-11-24: "จะไม่มีในส่วนของ คำถาม"): not in the New task
  panel, the task page or the Tasks list, and no "No question recorded" warning (`case_views.ingest_warnings`).
  `PUT /cases/{id}/question` and the project log stay; the report draft shows "-" without one.
- Every Overview link to a case goes straight to its task (`Overview.jsx` `caseLinker`, from the
  overview's `cases`, which carry `company_id` / `project_id`): an evidence problem or a failed file
  opens its evidence panel, an area card / top rule / decision its task's Attack events.
- **An edge's accounts are a set over its cases, never a sum** (2026-11-24): a Windows sign-in is
  logged on the host and on the DC, so the same account is on one edge in two cases, spelled
  `CORP\adm.hd` in one and `adm.hd@corp.local` in the other. The edge panel summed each case's count
  (two cases with 1 and 2 accounts, one shared: 3, not 2) and `projects.graph` kept the most severe
  case's accounts alone. Now `graph_queries.edge_events(with_accounts=True)` and `build_graph(tally_out=True)`
  hand out the accounts themselves, keyed by `graph_queries.account_key`, and the task joins them; the label is
  rebuilt from the joined set (`graph_queries.accounts_label`). Within one case the panel now counts as the
  graph does too: spellings are one account, and the edge's own target is not one of them.
- `GET /cases/{id}/flow`, `/graph` and `/graph/edge` stay for MCP and the checks; the UI no longer calls them.

## Traps

- **A finding key is a case's own.** On the task the same `rid|srcip|username` can be in two cases, so
  `ReviewPanel` (with `task`) knows a suggestion as `case_id|key`: the ticks, the open rule card, the
  scroll target. Decisions still go to the case (`POST /cases/{id}/review`), and a bulk accept is one
  `/review/batch` per case - the review log stays per case (#19, #31).
- **The task timeline pages by sort keys, not rows.** `task_views.events` takes `(ts, row_id[, rid])` of
  each case's first `offset + limit` rows (`finding_queries.time_keys`), merges them, and only then reads the page's
  rows (`event_queries.events_by_id` / `finding_queries.finding_lines`). Reading full rows for every case to offset 60,000 would
  compute the layer C facts of 60,000 rows per page. Ties: the older upload, then the row.
- **A task edge names its finding groups as `refs: [{case_id, key}]`** (`projects.graph`), not `keys`:
  the Explore panel matches them against `GET .../projects/{pj}/findings`.
- **Old addresses redirect** (App.jsx): `#/case/<id>[/<step>]` reads the manifest and goes to that step
  of its task (none or `ingest`: the evidence panel); a case in no task goes to its customer's page to be
  moved; `#/customers/<co>/projects/<pj>` and `#/dashboard/<co>/<pj>` go to the task; `#/cases` to `#/tasks`.
- Measured on a 3-file Windows task (2,173 events, 13 suggestions): flow 0.40 s, findings 0.42 s,
  events page 0.31 s, graph 0.27 s.
