# Manage LLM - design (draft, 2026-11-23)

**Status:** asked by the user 2026-11-23 ("ทำหน้า Manage LLM ด้วย เพื่อที่จะเลือกใช้ AI ได้"); the three
answers below given; not designed in detail, not built. To be built **after** the task page
(docs/specs/task_flow.md), on its own branch.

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

## To settle when it is designed

- Admin only, as the report skeleton is (`/api/settings/report-skeleton`) - proposed.
- Where the choice lives: a settings file outside customer data, hash-chained like the skeleton log;
  the API key kept there, never returned to the page (write-only field).
- A remote endpoint sends customer log data off this PC (the rule so far: customer data stays local) -
  the page must say so before such an endpoint is saved.
- What a change does to work under way: the review queue (`triage.enqueue`) and the `ai_review.model`
  each case records; old advice keeps the model that wrote it (gotcha #72).
- Test connection button; Ollama's model list (`/api/tags`) offered when the URL is an Ollama.
- `local-llm` skill and `.env.example` updated; `.env` stays the default when nothing is saved.

## Next (2026-11-24)

Start after the task page (`docs/specs/task_flow.md`, "Where it stands") is merged: design the open points
above with the user (the remote-endpoint warning especially), then a branch of its own.
