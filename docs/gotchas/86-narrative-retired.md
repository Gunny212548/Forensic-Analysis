# Gotcha #86

**86. The AI narrative was retired**

The user's decision of 2026-11-23 (branch `remove-narrative`), after the system review of the same
day found it had no screen left.

**What it was.** `POST /api/cases/{id}/analyze` sent the top distinct findings of a case, with the
attack graph, the risk ranking, source profiles, escalations and the VERIS line, to the model; it
wrote a summary, an attack chain, a timeline and recommendations, decoded inside a per-case JSON
schema and grounding-checked (`analysis.py`, `analysis_jobs.py` for map-reduce on large cases,
`grounding.py`). `GET /analysis` was its poll point, MCP's `get_analysis` its reader,
`tests/bench_llm.py` its benchmark. Gotchas #5, #13, #36 and #37 are its history.

**Why it went.**

1. **Nothing showed it.** The `#/result` workspace that displayed it was retired (gotcha #51); the
   six-step case page never called `/analyze`. Only `api.js`, the Customers page's "AI analysis"
   column (always "-" for a new case) and MCP still touched it.
2. **It read what the analyst had rejected.** The graph and the risk ranking it was handed were
   the confirmed groups only (gotcha #10), but its events came from `db.top_distinct_findings`,
   which never looked at a decision - so a narrative could describe a suggestion the analyst had
   thrown out, beside a graph that left it out.
3. **It went stale silently.** A re-process or a new decision never touched the cached
   `analysis/<case>.json`, and `/analyze` returned the cache unless `force=true`.
4. The report does not need it: its Thai summary is `report_summary.py`, written from the project's
   confirmed groups and checked against them (gotcha #83). `check_report.py` already asserted that
   a cached narrative never reaches a draft.

**What was removed:** the two routes, `analysis.py`, `analysis_jobs.py`, `grounding.py`,
`db.top_distinct_findings` / `distinct_finding_count`, `case_views.veris_line`,
`veris.summary_line`, `storage.save/load_analysis` and the job sidecar helpers, `llm._OtpmPacer`
and `BACKGROUND_RETRY_MAX_WAIT`, the settings only it read (`MAX_EVENTS_FOR_ANALYSIS`,
`OLLAMA_MAX_EVENTS_FOR_ANALYSIS`, `OLLAMA_MAP_COMPLETION_TOKENS`, `ANALYSIS_MAP_MAX_CHUNKS`,
`MAP_COMPLETION_TOKENS`, `ANALYSIS_OTPM_BUDGET`), MCP's `get_analysis` (18 tools now),
`tests/bench_llm.py` / `bench_llm_one.py`, the UI's chain / timeline / grounding components
(`RiskTables` moved to `components/RiskTables.jsx`) and the Customers page's AI analysis column and
tile. A case deletion no longer waits for a narrative job.

**What stays:** `llm.py` (the transport the AI review of suggestions and the report summary use,
Groq and Ollama), `veris.py` (the VERIS export), the risk ranking and the graph,
`authz.ANALYZE` (`case:analyze` - it gates the report draft now). A case analysed before the
retirement still holds `analysis/<case>.json` and maybe `<case>.job.json`; nothing reads them, and
`storage.case_files` still lists them so they go when the case is deleted. `tools/prune_cases.py`
no longer prefers a case with a cached narrative, and lists the case's `<case>.triage.json`, which
it used to leave behind.

If a narrative is wanted again, start from the report summary - one model call over the confirmed
groups, its every reference checked - rather than from git history: the old path's input was the
wrong set (point 2).
