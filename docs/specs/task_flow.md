# The work happens on the Task - design (draft, 2026-11-23)

**Status:** design answered by the user 2026-11-23 (Q-T1..Q-T4 below); built on branch `task-workspace`
(gotcha #88); merged into `main`, deployed on 8091 and pushed (2026-11-30). Extended on 2026-12-10
(branch `ux-usability-dashboard`, gotcha #106) with a 7th task step (**Step 6: `IOCs`**, before **Step 7:
`Report`**), single-task Dashboard isolation, and removal of `Findings` from the `Work` sidebar menu.

## Why

The user, 2026-11-23: "มันซับซ้อนเกินไปกับการใช้งานดูทับกัน" - case and task overlap. Today a case (one
evidence file) carries the six steps - Ingest, Timeline, Attack events, Attack timeline, Attack path,
Report - and its task (a project, gotcha #75) shows an Attack timeline, an Attack path and the Report
again, made from all its cases. A decision can only be made inside each case; the whole attack is
only visible on the task. The user chose (between "work on the Task" and "work on the Case"):
**every piece of analysis lives on the Task, once; a Case is only the evidence file.** Then (Q-T4):
**there is no case page at all** - a file's details open in a panel on the task.

## What goes where

The task page is the only working page, in seven steps (six originally; `IOCs` added 2026-12-10, gotcha #106):

| step | what it holds |
|---|---|
| 1 Evidence (`cases`) | every evidence file of the task, its status, + Add evidence; a file opens its **evidence panel** |
| 2 Timeline | the events of every case on one time line, each naming its file |
| 3 Attack events | every suggestion of every case; decisions made here |
| 4 Attack timeline | confirmed groups of every case (`projects.timeline`, exists) |
| 5 Attack path | one graph of every case (`projects.graph`, exists) |
| 6 IOCs | SQL-extracted task indicators across all ready files (`task_iocs.extract`), defang, offline intel & opt-in VT/AbuseIPDB, CSV/TXT/STIX 2.1 export (`TaskIocsPanel`) |
| 7 Report | the task's report (`ReportPanel`, exists) |

The **evidence panel** slides in from the right, as the upload panel does: the file, SHA-256 and
custody, how it was read (log source, columns, rows not loaded), period, method, re-process, delete,
and the file's STIX / VERIS / ATT&CK layer. Today's case page and its six-step `CaseFlow` go.

The question, Open / Closed, rename, close / reopen and delete stay in the task's header.

## What each step needs

1. **Cases** - the task page's current case list (`CasesPanel`); a row opens the evidence panel (the
   Ingest step's components: `Mapping`, `Evidence`, `Period`, `Reprocess`, `DeleteCase`, the exports).
2. **Timeline** - new `GET /api/companies/{co}/projects/{pj}/events?order=time&since=&until=&limit=&offset=`:
   each case's DuckDB is read with the same window and order (`event_queries.list_raw` / `list_findings`, one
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
  attack-timeline, attack-path, iocs, report). `#/customers/<co>/projects/<pj>` redirects there.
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

## Where it stands (end of 2026-11-23) - pick up here

Built on branch `task-workspace` (from `main` 47cb5df), committed there as 1145643 and, with the user's
answers of 2026-11-24 (item 4 below), 5a9524a - reviewed, checked in the browser, 21 of 21 checks pass; since
merged, deployed on 8091 and pushed (2026-11-30). Design and traps: gotcha #88.

Done:
- Backend: `app/services/case/task_views.py` (findings, events, edge_story), `case_flow.build_task`,
  `finding_queries.time_keys` / `finding_queries.finding_lines`, `projects.graph` edges carry `refs`; routes
  `GET .../projects/{pj}/flow | findings | events | graph/edge` in `routers/companies.py`.
  `tests/check_projects.py` has 12 new checks - PROJECTS OK.
- Frontend: `pages/TaskPage.jsx`, `components/EvidencePanel.jsx`; `ReviewPanel` / `EventsTable` /
  `AttackGraphExplore` / `StepBar` / `AttackTimelineView` take a task; `Overview.jsx` two levels +
  `TaskOverview`; `CaseFlow.jsx` and `Cases.jsx` deleted (git rm); Cases menu gone; old addresses redirect
  (App.jsx `caseAddress`). `vite build` OK.
- Checked in Chrome on the forensic-tasks container (127.0.0.1:8092, UI via `FA_API=http://127.0.0.1:8092
  npx vite --port 5179`, task "RDS01 intrusion": 3 files, 13 suggestions): every step, the evidence panel,
  a bulk accept across the 3 files, the edge panel, every redirect, no console error. The 13 suggestions
  in that test store are now Accepted.
- Docs: gotcha #88, CLAUDE.md, skills `case-api` and `frontend-ui`.

Next:
1. ~~Read the full check suite's result~~ - done 2026-11-23: all 21 checks pass on the branch (ok 1,142,
   0 FAIL; projects 89, workflow 156, report 122). Re-run after any further change.
2. ~~Restore the test worktree~~ - gone 2026-11-24: every worktree copy and the `forensic-tasks`
   container (with its "RDS01 intrusion" test store) were deleted at the user's word; tests run in the one
   `forensic-dev` container on the main repo (validate-changes skill). A browser check needs a task
   uploaded to it again.
3. A code review of the diff, then show the user, then commit + merge into `main` on their word.
4. Open points raised 2026-11-24. Answered: **no question on screen** (the user: "จะไม่มีในส่วนของ
   คำถาม" - removed from the New task panel, the task page and Tasks, its warning dropped) and **fix
   the attention links** (every Overview link to a case now goes straight to its task, `caseLinker`).
   And **an edge's accounts joined over its cases** (the user: "แก้เลย"): the panel summed each
   case's count and the edge kept the most severe case's accounts alone; now one account however
   many cases saw it or however it is spelled (`graph_queries.account_key`). All three on this branch, not
   committed; checks ingest / projects / workflow / case_flow pass on the host (windows_rules' 3
   SigmaHQ-4688 FAILs are the host's - no `/opt/sigma` - and fail the same on the code before).
5. Then Manage LLM (`docs/specs/manage_llm.md`).
