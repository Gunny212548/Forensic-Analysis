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
- The question is edited through the first case's `PUT /cases/{id}/question`, which writes it on the
  task (gotcha #58); before the first file the task's own question is shown.
- `GET /cases/{id}/flow`, `/graph` and `/graph/edge` stay for MCP and the checks; the UI no longer calls them.

## Traps

- **A finding key is a case's own.** On the task the same `rid|srcip|username` can be in two cases, so
  `ReviewPanel` (with `task`) knows a suggestion as `case_id|key`: the ticks, the open rule card, the
  scroll target. Decisions still go to the case (`POST /cases/{id}/review`), and a bulk accept is one
  `/review/batch` per case - the review log stays per case (#19, #31).
- **The task timeline pages by sort keys, not rows.** `task_views.events` takes `(ts, row_id[, rid])` of
  each case's first `offset + limit` rows (`db.time_keys`), merges them, and only then reads the page's
  rows (`db.events_by_id` / `db.finding_lines`). Reading full rows for every case to offset 60,000 would
  compute the layer C facts of 60,000 rows per page. Ties: the older upload, then the row.
- **A task edge names its finding groups as `refs: [{case_id, key}]`** (`projects.graph`), not `keys`:
  the Explore panel matches them against `GET .../projects/{pj}/findings`.
- **Old addresses redirect** (App.jsx): `#/case/<id>[/<step>]` reads the manifest and goes to that step
  of its task (none or `ingest`: the evidence panel); a case in no task goes to its customer's page to be
  moved; `#/customers/<co>/projects/<pj>` and `#/dashboard/<co>/<pj>` go to the task; `#/cases` to `#/tasks`.
- Measured on a 3-file Windows task (2,173 events, 13 suggestions): flow 0.40 s, findings 0.42 s,
  events page 0.31 s, graph 0.27 s.
