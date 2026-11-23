# Gotcha #87

**87. A route that awaits nothing is a plain `def` - and a check-then-write in one needs a lock**

The system review of 2026-11-23 found 26 `async def` routes that awaited nothing and did their
work - DuckDB queries, JSON and log files - straight on the event loop. Every other request,
`/api/health` included, waited behind each one.

Measured on the 8091 container, a copy of the store, uvicorn with one worker, four clients
reading `GET /findings` of the Kinnaree Q2 case (526 groups, `findings_view` 0.3 s) for 6 s while
`/api/health` was timed every 50 ms, twice each:

| | `async def` (before) | `def` (after) |
|---|---|---|
| `/api/health` median wait | 1.41 / 1.44 s | 0.003 / 0.004 s |
| worst wait | 1.73 / 1.72 s | 0.29 / 0.33 s |
| `/findings` answered in 6 s | 20 / 20 | 36 / 36 |

So the 26 routes are `def` now: FastAPI runs them in its thread pool. A route that does await -
`asyncio.to_thread`, a body read - stays `async def` and keeps its blocking work in a thread.

**The upload measured less than expected.** A 162 MB `.gz` (400 MB inflated) gave a worst
`/api/health` wait of 68 / 149 ms before and 66 / 66 ms after: `await file.read()` already yielded
between 1 MB chunks. `POST /upload` is a plain `def` all the same, reading `file.file` (Starlette's
spool, gotcha #25) - its digest, gzip count, writes and zip directory are synchronous, and the zip
directory of a large archive was read in one go on the loop.

**What the event loop used to give for free, and a thread pool does not.** An `async def` that
never awaits runs to its end before anything else starts, so a read-check-write inside it was
atomic without a lock. In the pool two of them run at once. Each such route got a lock:

- `POST /api/companies` and the upload's inline "add customer" / "add project" - found by name,
  made if missing - hold `storage.CREATE_LOCK`. Without it, eight simultaneous creates of one
  name made two customers in 2 of 3 runs, eight uploads into one new project name two projects in
  2 of 3 (`check_projects.py`, the lock swapped for a no-op).
- `POST /lifecycle` reads the finding's state, checks the change and appends under
  `storage.case_lock(case_id)` (the per-case RLock the manifest writes use).
- `POST /reprocess` checks the status, writes custody and queues under the same case lock.
- Already locked, and why they were safe: `/review` and `/review/batch` (`PROJECT_LOCK`, which the
  close's gate takes too), `PUT /question` (`investigation`'s lock), `PUT /provenance` (the case
  lock), hash-chained appends (`hashchain._lock`), FD ids (`finding_ids._lock`), the job queue
  (`jobs._guard`), the AI review queue (`triage._guard`).

A new route that reads state and writes from it: either take the lock that guards that state, or
say in a comment why it needs none. **One process only** still holds (gotcha #48): these are
in-process locks.
