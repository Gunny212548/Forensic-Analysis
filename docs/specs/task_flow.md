# The work happens on the Task - design (draft, 2026-11-23)

**Status:** design answered by the user 2026-11-23 (Q-T1..Q-T4 below); not built yet.

## Why

The user, 2026-11-23: "มันซับซ้อนเกินไปกับการใช้งานดูทับกัน" - case and task overlap. Today a case (one
evidence file) carries the six steps - Ingest, Timeline, Attack events, Attack timeline, Attack path,
Report - and its task (a project, gotcha #75) shows an Attack timeline, an Attack path and the Report
again, made from all its cases. A decision can only be made inside each case; the whole attack is
only visible on the task. The user chose (between "work on the Task" and "work on the Case"):
**every piece of analysis lives on the Task, once; a Case is only the evidence file.** Then (Q-T4):
**there is no case page at all** - a file's details open in a panel on the task.

## What goes where

The task page is the only working page, in six steps:

| step | what it holds |
|---|---|
| 1 Cases | every evidence file of the task, its status, + Add evidence; a file opens its **evidence panel** |
| 2 Timeline | the events of every case on one time line, each naming its file |
| 3 Attack events | every suggestion of every case; decisions made here |
| 4 Attack timeline | confirmed groups of every case (`projects.timeline`, exists) |
| 5 Attack path | one graph of every case (`projects.graph`, exists) |
| 6 Report | the task's report (`ReportPanel`, exists) |

The **evidence panel** slides in from the right, as the upload panel does: the file, SHA-256 and
custody, how it was read (log source, columns, rows not loaded), period, method, re-process, delete,
and the file's STIX / VERIS / ATT&CK layer. Today's case page and its six-step `CaseFlow` go.

The question, Open / Closed, rename, close / reopen and delete stay in the task's header.

## What each step needs

1. **Cases** - the task page's current case list (`CasesPanel`); a row opens the evidence panel (the
   Ingest step's components: `Mapping`, `Evidence`, `Period`, `Reprocess`, `DeleteCase`, the exports).
2. **Timeline** - new `GET /api/companies/{co}/projects/{pj}/events?order=time&since=&until=&limit=&offset=`:
   each case's DuckDB is read with the same window and order (`db.list_raw` / `list_findings`, one
   connection at a time) and the pages merged by time in Python, every row naming its case and file.
   Paging deep by offset reads `offset + limit` rows from every case, so the screen pages by **time
   window** (the existing since / until) and keeps offsets small. Times are GMT+7 everywhere (#21).
3. **Attack events** - new `GET /api/companies/{co}/projects/{pj}/findings`: `case_views.findings_view` of
   every case, each finding naming its `case_id` and file, with the review summary over all of them.
   Decisions keep the per-case routes (`POST /cases/{id}/review`, `/review/batch`): the panel sends each
   decision to its case, and a batch accept is split by case. The review log stays per case (#19, #31).
   `ReviewPanel` takes a list of cases instead of one.
4. **Attack timeline** - `GET .../projects/{pj}/timeline` (exists, P4).
5. **Attack path** - `GET .../projects/{pj}/graph` (exists). The Explore view and its edge panel
   (branch `feat/attack-graph-explore`) need a project-level `graph/edge` too - after that branch merges.
6. **Report** - `ReportPanel` (exists, one report per task, R-D1).
- **Step states** - new `case_flow.build_task(co, pj)`: the six states and reasons over every case of the
  task, computed on the server as today (#52). `GET /cases/{id}/flow` stays for MCP.

## Addresses

- Task page: `#/tasks/<company>/<project>/<step>` (`<step>` one of cases, timeline, attack-events,
  attack-timeline, attack-path, report). `#/customers/<co>/projects/<pj>` redirects there.
- Evidence panel: `#/tasks/<company>/<project>/cases/<case_id>` (the Cases step with that file's panel open).
- Old `#/case/<id>[/<step>]`: ingest -> the evidence panel; any other step -> that step of the case's task.
  A case in no task (before Q112) has nowhere to be analysed: its old link opens its customer's page,
  where the case is moved into a task (P3) - then it is in that task like any other.
- Findings and the finding page are unchanged; the finding page's way back is the task's Attack events.

## Not in this story

The word Evidence for Case, tabs vs one long page (the steps keep today's step bar look), MCP tools.

## Questions for the user - answered 2026-11-23

- **Q-T1** The Overview's third level (`#/dashboard/<co>/<pj>`, one project's dashboard) shows a task's
  figures on a page of its own. **Answer: fold it into the task page**; the Overview keeps two levels
  (every customer, one customer) and its rows open the task.
- **Q-T2** The Cases menu lists every case with the step it is on. **Answer: remove it** - evidence is
  found in its task. The menu becomes Overview · Tasks · Findings · Reports · Customers · Settings.
- **Q-T3** Three branches are not committed (Explore, narrative removal + thread pool, Tasks) and touch
  the same files. **Answer: commit them and merge into `main` first** (no push, no 8091 deploy), then
  start this story from the new `main`. (Done: merged as 354e96d.)
- **Q-T4** Keep a small case page for a file's details? **Answer: no case page** ("ไม่จำเป็นต้องมีหน้า
  case แล้ว") - the details open as a side panel from the task's Cases step.
