# Manage LLM - design (draft, 2026-11-23)

**Status:** built 2026-11-24 on branch `manage-llm` (gotcha #89): the LLM page (Manage > LLM), model
profiles like ARTEX's, admin only; `tests/check_llm_settings.py` 45 checks; checked in the browser on the
dev container. 2026-11-25: all 22 checks pass (1,149 ok lines), reviewed, merged into `main` and deployed
on 8091; not pushed. Open from the review: the report summary sends its own 2,400-token budget
(`report_summary.COMPLETION_TOKENS`) whatever the active profile's max tokens say - a hosted endpoint with
a per-minute output cap refuses it or cuts it off; the user to choose between capping it at the profile's
value and saying on the page that the value is the review's only.

## Today

The model is fixed by `.env` when the app starts (`app/config.py`: `LLM_PROVIDER`, `OLLAMA_*`,
`GROQ_*`, read once at import; `llm.py` reads `config.*`). Changing it means editing `.env` and
recreating the container.

## Answers (2026-11-23)

- **What can be chosen: any OpenAI-compatible endpoint** - a base URL, a model and an optional API
  key (Ollama, Groq, LM Studio, vLLM, ...), not only the Ollama models on this PC.
- **One model for both** uses - the AI review of suggestions (`triage.py`) and the report's Thai
  summary (`report_summary.py`).
- **Order:** after the task page.

## Settled (2026-11-24)

- **M-D1 Admin only**, as the report skeleton (`authz.ACCOUNTS`).
- **M-D2 Where it lives: `AUTH_DIR/llm/`** (the user's choice over `DATA_DIR/llm/`): `settings.json`
  with the key, read by the app only and never returned to the page (write-only field); the
  hash-chained `log.jsonl` of every change, without the key. A backup of customer data carries no key.
- **M-D3 An endpoint off this PC: warn and confirm** (the user's choice over local-only and no
  warning). Data leaves when such a profile is active, so **Set as active** on it (or moving the active
  profile off this PC) shows a red warning naming the host and asks "Send customer data to <host> -
  use it"; the server refuses it otherwise (409) and the log line records that it was confirmed. Off this PC = a public address, or a name that is not localhost, the
  Docker host, a single label or a local suffix (`llm_settings.is_remote`).
- **M-D4 Work under way:** every model call asks which model is in use, so a change applies to
  the next request; a batch already sent finishes on its model; advice already written keeps
  the model that wrote it (gotcha #72); nothing is re-queued.
- **M-D5 Test connection** ("Reply with the word OK." - no customer data) and **List models**
  (Ollama's `/api/tags`, or `/models`) on the endpoint typed, saved or not.
- **M-D6 `.env` stays the default** while no profile is active; "Use .env" goes back to it and keeps
  the profiles. `local-llm` skill and `.env.example` say so.
- **M-D7 Profiles like ARTEX's** (the user, 2026-11-24: "อยากได้ตัวจัดการแบบ ARTEX", after a one-model
  form on Settings): a page of its own, a card per profile, the active one starred, health from its
  last test or call, Set as active / Delete, an editor in a side sheet (name, kind, base URL, model +
  Load models, API key, context window, max tokens out, thinking on/off, Test). Chosen over a fallback
  pool and over all of ARTEX (retry & backoff, rate limits, proxy, headers) - not built.
