# Gotcha #104

**104. Architecture scale, stability & monolith structure refactor (2026-12-03, `tests/check_arch_scale.py`).**

- **Per-connection DuckDB memory & spill guards (`config.py`, `db.py`).** Every `db.connect()` now applies `SET memory_limit` (`config.DUCKDB_MEMORY_LIMIT`, default `2GB`, validated against an explicit size regex), `SET temp_directory` (`DATA_DIR/tmp/duckdb_spill`), and optional `SET threads` (`config.DUCKDB_THREADS`). These are session-level `SET` statements (like `SET TimeZone`), so they never conflict with `DB_CONFIG` across concurrent connections to the same `.duckdb` file.
- **Isolated worker subprocess (`services/ingest/worker.py`, `jobs.py`, `docker-compose.yml`).** When `config.JOB_SUBPROCESS` is enabled (default `1` in `docker-compose.yml`, `0` in `docker-compose.dev.yml`), `jobs._subprocess_runner()` runs `python -m app.services.ingest.worker <case_id> <path> <kind>` in its own OS process passing `DATA_DIR` / `AUTH_DIR` / resource limits. An OOM kill (`SIGKILL` / exit `137`) or native crash inside DuckDB/EVTX marks only that case `failed` without taking down FastAPI. `FORENSIC_WORKER_SUBPROCESS=1` suppresses daemon triage threads inside the short-lived child; the parent FastAPI process enqueues AI triage once the worker exits 0.
- **Pipeline stage timings & offline Threat Intel freshness (`pipeline.py`, `intel.py`, `routers/rules.py`, `IntelStatusPanel.jsx`).**
  - `process_case()` records `timings_ms` (`verify`, `ingest`, `time_and_products`, `intel`, `rules`, `sigma_marks`, `escalations`, `profiles`, `total`) on every ready case manifest.
  - `intel.status()` + `GET /api/rules/intel-status` (declared *before* `/{rid}` so FastAPI does not swallow it as a rule ID) report offline feed files, indicator counts by type (`ip`/`domain`/`url`/`hash`), oldest age, and `stale` flag against `config.INTEL_STALE_DAYS` (14 days), surfaced read-only on Settings (`IntelStatusPanel.jsx`).
- **Per-customer persistent summary & entity index (`services/case/customer_index.py`, `overview.py`, `case_delete.py`).**
  - Stored strictly inside each customer's own store (`customers/<id>/index.sqlite`, SQLite WAL mode + 5s `busy_timeout`), preserving customer isolation and atomic customer deletion while supporting concurrent threads + subprocesses.
  - Serves `overview._case_facts()` on cold start without opening every case `.duckdb`, validated against the exact `(db, review, custody, finding_ids)` stamp so any mutation auto-refreshes. Carefully round-trips `Counter`, tuple keys in `days_lv`, and `None` keys in `coverage` (`__none__` sentinel). Also indexes `case_entities` for fast cross-case `search_entity()`.
- **Zero-behavior-change monolith splits & deduplication.**
  - `sigma_common.py` shares bundle loading, SQL quoting (`lit`/`quoted`), `author`, `condition`, and `local_filter` across `sigma.py` and `sigma_generic.py`; `common.py` shares `WEB_TRAVERSAL_RE`/`WEB_SQLI_RE`/`WEB_EXPLOIT_RE`/`SUPA_EXPLOIT_URL_RE` across `R4001` and `SUPA-MAL-1`.
  - `rules.py` (1,155 -> 327 lines) extracted generic SQL rules into `rules_generic.py`.
  - `rule_meta.py` (1,790 -> 291 lines) extracted ADS metadata into `meta_generic.py`, `meta_firewall.py`, `meta_windows.py`, and `meta_auth_supa.py`.
  - `custom_profiles.py` (1,356 -> 431 lines) extracted `regex_guard.py`, `field_cleaners.py`, `profile_store.py`, and `csv_sql_ingest.py` behind a 100%-compatible facade.
  - `frontend/src/api.js` (757 -> 8-line barrel) split into domain modules under `frontend/src/api/{http,auth,cases,findings,reports,ai}.js` and verified with `vite build`.
