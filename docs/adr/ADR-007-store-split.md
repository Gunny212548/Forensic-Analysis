# ADR-007: `store/db.py` opens a case; reading it for a screen moves up a layer

Status: Accepted (2026-11-30) · Design: `docs/specs/store_split.md` · Code: `services/store/db.py`,
`services/case/event_queries.py`, `services/case/graph_queries.py`,
`services/findings/finding_queries.py`, `services/case/findings_index.py`

## Context

The architecture check of 2026-11-30 found `store/db.py` at 1,311 lines. About 150 of them were the
store: the path of a case's DuckDB, opening it, its schema, its sizes and spans. The rest read the
case for a screen or a decision, so the bottom layer imported seven `detection/` modules and
`ingest/winevent`. As a result store <-> detection, store <-> ingest and case <-> findings each
imported the other.

## Decision

A pure move. No body changed, no public function was renamed, and there is no re-export. Every
caller imports the new module.

| from `store/db.py` | to |
|---|---|
| `list_raw`, `search_events`, `events_by_id`, `_events`, `_sigma_marks`, `_listed`, `source_profiles`, `account_origins`, `EVENT_TYPES` | `case/event_queries.py` |
| `build_graph`, `edge_events`, `_graph_rows_sql`, `_host_addresses`, `node_facts`, `_kept_sql`, `account_key`, `tally_accounts`, `accounts_label`, `risk_scores` | `case/graph_queries.py` |
| `collapsed_findings`, `list_findings`, `finding_rows`, `finding_lines`, `time_keys`, `entity_members`, `finding_edges`, `escalation_paths`, `_flags`, `FINDING_SELECT` | `findings/finding_queries.py` |
| `findings/findings_index.py` (whole file) | `case/findings_index.py` |

Two places changed from the design during the build:

- **Module names.** They are `event_queries` and `graph_queries`, not `events` and `graph`.
  Callers already hold locals with those names (`events = ...` in `routers/cases.py`,
  `graph = ...` in `case/projects.py`).
- **`finding_queries` lives in `findings/`, not `case/`.** `findings/finding_ids` reads
  `collapsed_findings`, so putting the module in `case/` would have made a new
  findings -> case edge.

## Consequences

- `db.py` is 240 lines. Its only imports from other layers are `config`, `storage` and
  `detection.intel`, the last one for the intel table's schema in `init`. CLAUDE.md now says
  that `store/` is the bottom layer.
- The folder cycles through the store are gone, except two that are by design: the job runner's
  lazy `jobs -> ingest.pipeline`, and the intel schema. `findings/` no longer imports `case/`.
- **Verified unchanged with a golden master.** On a fixed store (9 evidence items in two tasks,
  one with every suggestion accepted), every GET route was dumped on `main` and after each step:
  248 answers, including 46 graph edges. They matched after every step but one difference. The
  Dashboard's technique cards with equal counts swapped places, because they came out of an
  unordered `GROUP BY` through `Counter.most_common`. That defect was older than the move and was
  fixed in its own commit (`c12d99f`). All 25 checks pass after every step.
- **Docs.** Every `db.<moved>` reference in the docs, skills and agents was rewritten to its new
  module. Commit messages before 2026-11-30 keep the old names.
