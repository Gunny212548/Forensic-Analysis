# Manage LLM - design (draft, 2026-11-23)

**Status:** built 2026-11-24 on branch `manage-llm` (gotcha #89): the LLM page (Manage > LLM), model
profiles like ARTEX's, admin only; `tests/check_llm_settings.py` 45 checks; checked in the browser on the
dev container. 2026-11-25: all 22 checks pass (1,149 ok lines), reviewed, merged into `main` and deployed
on 8091; pushed 2026-11-30. Still open from the review: the report summary sends its own 2,400-token budget
(`report_summary.COMPLETION_TOKENS`) whatever the active profile's max tokens say - a hosted endpoint with
a per-minute output cap refuses it or cuts it off; the user to choose between capping it at the profile's
value and saying on the page that the value is the review's only.

2026-11-26, branch `llm-formats` (M-D8): a profile's format is Ollama, OpenAI (Chat Completions) or
Anthropic, as ARTEX names them, and its base URL is automatic. Before it, an Ollama profile's real calls
went without its API key (Test sent it) - a tunnel with a key passed Test and failed every review with a
401; fixed in its own commit. `tests/check_llm_settings.py` 59 checks; all 22 checks pass (1,163 ok lines);
checked in the browser on 8091, merged into `main` and deployed on 8091 the same day; pushed 2026-11-30.

2026-11-27, branch `cloud-only-llm` (M-D9, M-D10, gotcha #93): no AI on this PC - no profile active is
the AI off, `.env` names no model, an Ollama profile needs its URL. Docs and the full check run
2026-11-30.

## Before (2026-11-23)

The model was fixed by `.env` when the app started (`app/config.py`: `LLM_PROVIDER`, `OLLAMA_*`,
`GROQ_*`, read once at import; `llm.py` read `config.*`). Changing it meant editing `.env` and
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
- **M-D6 `.env` stays the default** while no profile is active *(replaced by M-D9, 2026-11-27)*; "Use .env" goes back to it and keeps
  the profiles. `local-llm` skill and `.env.example` say so.
- **M-D7 Profiles like ARTEX's** (the user, 2026-11-24: "อยากได้ตัวจัดการแบบ ARTEX", after a one-model
  form on Settings): a page of its own, a card per profile, the active one starred, health from its
  last test or call, Set as active / Delete, an editor in a side sheet (name, kind, base URL, model +
  Load models, API key, context window, max tokens out, thinking on/off, Test). Chosen over a fallback
  pool and over all of ARTEX (retry & backoff, rate limits, proxy, headers) - not built.
- **M-D8 Choose the format, the rest automatic** (the user, 2026-11-26: "อยากได้แบบ Automatic ที่เลือกแค่จะเป็น
  ollama หรือ พวก Anthropic", then, shown ARTEX's LLM setting, yes to its way). Three formats, as cards:
  **Ollama** - spoken natively (`/api/chat`, so the context window and the thinking switch still apply),
  a key sent as a bearer when one is set (an Ollama behind an authenticating proxy); **OpenAI** - Chat
  Completions (OpenAI, Groq, OpenRouter, LM Studio, vLLM); **Anthropic** - the Messages API
  (`/v1/messages`, `x-api-key` + `anthropic-version`), the answer's JSON schema as the one tool the model
  must call (`tool_choice`), its input handed back as the JSON text - Anthropic has no JSON mode, and a
  forced tool call is how its API writes inside a schema, as Ollama's `format` does; budget 3000 when the
  profile sets none. **Base URL optional** (`llm_settings.normalize_base_url`): blank is the format's own
  (this PC's Ollama, OpenAI's, Anthropic's); a pasted endpoint path is trimmed (`/chat/completions`,
  `/v1/messages`, and Ollama's `/v1` / `/api/chat`), so a profile copied from ARTEX - whose Ollama format
  goes through `/v1` - works as written. Chosen over three connection cards (Local / Remote Ollama /
  Cloud with the provider guessed from the key): ARTEX's way, and no key is ever tried on a provider to
  see whose it is. Not built: OpenAI's Responses API, the rest of ARTEX's fields (as M-D7).

## Settled (2026-11-27)

- **M-D9 No profile active is the AI off** (the user, 2026-11-27: no AI on this PC, everything on the
  cloud; replaces M-D6). `llm_settings.active()` is the active profile or `None`; `.env` names no model
  (`LLM_PROVIDER`, `OLLAMA_BASE_URL`, `OLLAMA_MODEL`, `GROQ_*` not read). With none: a case is ready
  with `ai_review.status` `off` and the reason (`llm_settings.OFF_REASON`), nothing queued; Review again
  409; the report draft without its summary, saying why; the page's "Use .env" is **Turn the AI off**
  (`POST /api/llm/off`, logged). `.env` keeps only the limits a profile does not set.
- **M-D10 An Ollama has no default URL**: blank used to be this PC's (`host.docker.internal:11434`); now
  it is refused - the server it runs on is typed. OpenAI's and Anthropic's blanks stay their own APIs.
  `extra_hosts` for `host.docker.internal` left `docker-compose.yml`. Every profile is off this PC, so
  making one active always asks M-D3's confirmation.
