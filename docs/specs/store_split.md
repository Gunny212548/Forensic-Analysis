# Store split - design (draft, 2026-11-30)

**Status:** approved by the user 2026-11-30 ("ok": Q-SS1 yes, Q-SS2 (a), Q-SS3 yes) and built the
same day. `docs/adr/ADR-007-store-split.md` records what was built and how it was verified,
including the two places that changed from this design: the module names, and `finding_queries`
in `findings/`.

Item 2 of the architecture check of 2026-11-30, with item 3's `findings_index` move folded in.

## Why

`app/services/store/` is meant to be the bottom layer: where a case's data lives and how it is
opened. `store/db.py` is 1,311 lines, though, and only about 150 of them are that. The rest reads
the case for a screen or a decision:

- the timeline's events
- the collapsed findings, with their escalations and confidence
- the attack graph and its edge story
- the risk ranking

To do that, `db.py` imports seven modules of `detection/` (`rules`, `severity`, `rule_meta`,
`intel`, `confidence`, `profiles`, `sigma`) and `ingest/winevent`. So the store depends on the
layers above it. This makes three folder pairs import each other: store and detection, store and
ingest, and case and findings (through `findings_index`).

Nothing fails at run time today (unlike item 1's cycle, fixed in `f8c221d`). The cost is that
every change to the graph, the findings view or the timeline is a change to `store/`. The file
also mixes several reasons to change.

## What moves (the code unchanged, only its module)

Each function moves with its private helpers. Bodies are not edited, except for the import lines
and module names.

| new module | functions (from `store/db.py`) | why there |
|---|---|---|
| **`store/db.py` stays** | `db_path`, `connect`, `init`, `drop`, `entity_sql`, `time_window`, `counts`, `window_counts`, `ts_range`, `finding_key`, `_fmt_ts` | opening a case, its schema, its sizes and spans: what every layer needs |
| **`case/events.py`** | `list_raw`, `search_events`, `events_by_id`, `_events`, `_sigma_marks`, `_listed`, `source_profiles`, `account_origins`, and the event-type names built from `winevent.TYPE_NAMES` | the Timeline and the event facts (layer C, gotcha #56) |
| **`case/finding_queries.py`** | `collapsed_findings`, `list_findings`, `finding_rows`, `time_keys`, `finding_lines`, `entity_members`, `finding_edges`, `escalation_paths`, `_escalation_map`, `_declared_spans`, `_flags` | one suggestion and its rows, level, escalations and confidence (gotchas #19, #26, #30, #69) |
| **`case/graph.py`** | `build_graph`, `_graph_rows_sql`, `edge_events`, `_host_addresses`, `node_facts`, `_kept_sql`, `account_key`, `tally_accounts`, `accounts_label`, `risk_scores` | the attack graph in SQL and its risk ranking (gotchas #10, #16, #80) |
| **`case/findings_index.py`** | the whole of `findings/findings_index.py` | it lists every case's suggestions for the Findings page and the Dashboard, a view over cases, so it reads `case_views` |

After the move, `store/` imports only `config`, `storage` and `detection.intel` (`init` creates
the intel table, `intel.create_table`). `detection/` and `ingest/` no longer reach `store/`'s
views. `findings/` no longer imports `case/`.

## Decisions proposed

- **SS-D1 A pure move.** No body changes, no renames of public functions, no behaviour change.
  Anything that looks worth fixing on the way goes in its own commit afterwards.
- **SS-D2 No re-exports from `db.py`.** Keeping `db.build_graph` as an alias would need `store/`
  to import `case/`, which is the same inversion again. Every caller changes its import instead.
  That is about 15 files under `app/` (routers, `case/`, `mcp_server.py`, `findings/finding_ids`,
  `report/attack_layer`) and five checks.
- **SS-D3 Proof by golden output, not only the checks.** A scratch harness runs every moved
  function on main and on the branch, against the same store, and diffs the JSON. The store is
  the gen_usecase zip, the synthetic Windows quarter and the Check Point quarter. The harness also
  covers every `/api` route that reads them, and the MCP tools. All 25 checks and parity run as
  well (parity should not move: no rule changes). The harness is deleted afterwards, as the ADR-004
  golden master was.
- **SS-D4 One commit per new module**, in the order events -> finding_queries -> graph ->
  findings_index, each with the checks green, so a bisect lands on one move.

## Questions for the user

- **Q-SS1 The path rule.** CLAUDE.md says paths are not moved to tidy up, beyond the move of
  2026-11-04. This design moves four modules' worth of code and one file
  (`findings/findings_index.py` -> `case/`). Recommended: yes, recorded in CLAUDE.md as the second
  move the user asked for.
- **Q-SS2 The docs that name the old places.** About 20 files cite a moved function as
  `db.build_graph()`, `db.list_raw` and so on: 11 gotchas, CLAUDE.md, the skills, three agents,
  two specs and STANDARDS.md.
  - (a) Rewrite every one, as on 2026-11-04 (recommended).
  - (b) Rewrite CLAUDE.md, the skills and the agents only, and add one line in CLAUDE.md saying
    where each old `db.` name went.
- **Q-SS3 An ADR.** `docs/adr/ADR-004-split-routers.md` recorded the last refactor of this kind.
  Recommended: an `ADR-007-store-split.md` written with the build, pointing here.

## Risks

- **A caller missed** is an `AttributeError` at run time, not at import. Mitigation: grep `db\.`
  for every moved name, the golden harness calls every route, and all 25 checks pass.
- **Import cycles inside `case/`.** `case_views` already imports `db`, and `graph` /
  `finding_queries` will be imported by `case_views`, `projects`, `overview` and `task_views`.
  None of them is imported back by the new modules. Mitigation: the architecture scan
  (module-level cycles) is re-run after each commit.
- **The shared working tree.** It is one branch, `store-split`. Merge, deploy and push happen
  only on the user's word.
