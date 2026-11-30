# Gotcha #89

**89. The AI's model is chosen on the LLM page, as profiles like ARTEX's; `.env` is only the
default (2026-11-24, docs/specs/manage_llm.md, branch `manage-llm`).** *Since 2026-11-27 `.env` is not
even that: no profile active is the AI off, and an Ollama needs its URL (gotcha #93, M-D9 / M-D10) -
what follows about `.env` and "this PC's Ollama" is history.* The user asked for a page
to choose the AI ("ทำหน้า Manage LLM ด้วย เพื่อที่จะเลือกใช้ AI ได้"), answered the open points
(any OpenAI-compatible endpoint or an Ollama, one model for both uses, admin only, settings and keys
in `AUTH_DIR`, an endpoint off this PC warned about and confirmed), then, seeing a one-model form on
Settings, asked for "ตัวจัดการแบบ ARTEX" - and chose **profiles** over profiles + a fallback pool and
over everything ARTEX has (retry & backoff, rate limits, proxy, headers).

- **The page** (`pages/Llm.jsx`, menu Manage > LLM, `#/llm`): a card per profile - star on the one in
  use, its kind, a health badge (Working / Failing with the reason / Not tried / No key - a hosted
  endpoint without one), model, host, "Off this PC", context window, tokens out; Set as active and
  Delete (asks once; the active one cannot be deleted - 409). A card opens its editor in a side sheet
  (the upload panel's `up-sheet`): name, kind, base URL, model with Load models, API key, context
  window (Ollama), max tokens out, thinking on/off (Ollama), Test connection, Save. A line on top says
  what is in use - a profile, or `.env`'s model with "Use .env" to go back.
- **Where it lives.** `llm_settings.py` (services/ai). `AUTH_DIR/llm/profiles.json` holds the
  profiles, their keys and which is active (tmp-then-rename, mode 600 where the OS allows);
  `health.json` each profile's last test or call; every change (created / changed / deleted /
  activated / use .env) is a line of the hash-chained `log.jsonl` - who, which endpoint and model,
  whether a key is set or changed, whether it was off this PC and confirmed - **never a key**. Apart
  from customer data, like `users.json` (gotcha #41): a backup of `/data` carries no key.
- **A key goes in and never comes out.** A profile says `key_set` only; the editor's field is a
  `type=password` read from the form at click time (not React state - autofill). Blank on the same
  endpoint keeps the saved key; a different endpoint never inherits it; "Remove the saved key" drops
  it. Test and Load models on a saved profile use its saved key when none is typed.
- **Off this PC = customer data leaves it, which happens when such a profile is active.** So
  **Set as active** on one - or moving the active one off this PC - asks first: a red warning naming the
  host and "Send customer data to <host> - use it"; the server refuses without `confirm_remote` (409)
  and logs that it was confirmed. Creating or editing one that is not active asks nothing - nothing is
  sent. `llm_settings.is_remote`: a public address, or a name that is not localhost,
  `host.docker.internal`, a single label (a Docker service) or a local suffix (`.local`, `.internal`,
  `.lan`, `.home.arpa`, `.localhost`); judged by spelling, not resolved - a public name pointing inward
  is still warned about, which errs the right way.
- **Every model call asks which profile is active** (`llm_settings.active()`, the file re-read when
  its mtime/size changes): `llm._chat` overwrites the payload's `model`, posts to Ollama's native
  `/api/chat` with the profile's `num_ctx` and `think` (the context window is why it is native,
  `config.OLLAMA_API_URL`) or to `<base>/chat/completions` with the key as a bearer; the answer budget is
  the profile's `max_tokens`, else 3000 for Ollama / 950 hosted (`config.OPENAI_MAX_COMPLETION_TOKENS`,
  kept apart because `MAX_COMPLETION_TOKENS` is replaced when `.env` says ollama); the timeout is
  `OLLAMA_TIMEOUT` on this PC / network, `LLM_REMOTE_TIMEOUT` (= `GROQ_TIMEOUT`) off it. Triage and the
  report summary record `llm.model()` / `llm.provider()`. So a change applies to the next request; a
  batch already sent finishes on its model; advice already written keeps the model that wrote it
  (gotcha #72). Each call's outcome is the active profile's health (`_chat` wraps `_send`; a per-minute
  limit is not a failure); written to `health.json` only when it turns from working to failing or back.
- **Test connection** sends "Reply with the word OK." - no customer data - to the endpoint typed, saved
  or not; on a saved profile the result is its health. **Load models** reads Ollama's `/api/tags` or
  `/models`. An endpoint that refuses is a 502 with its answer (`EndpointError`), a malformed field a
  400 (`Refused`) - the first version said 400 for both.
- Admin only (`authz.ACCOUNTS`). Routes `/api/llm[...]` (`routers/llm.py`, the `case-api` skill).
  `tests/check_llm_settings.py` (45 checks, a stand-in Ollama and OpenAI-compatible endpoint on
  127.0.0.1, no model, no network).
- **Formats (2026-11-26, docs/specs/manage_llm.md M-D8).** A profile's `kind` is its format: `ollama`
  (native `/api/chat`), `openai` (Chat Completions) or `anthropic` (`/v1/messages`). The base URL is
  optional and normalised on save, test and model list (`llm_settings.normalize_base_url`): blank is the
  format's own, a pasted endpoint path is trimmed - **an Ollama URL ending `/v1` is how ARTEX writes it**
  (ARTEX talks to Ollama through `/v1`); ours trims it, or `/v1/api/chat` was a 404. Over `/v1` an Ollama
  model's thinking cannot be turned off from here: a qwen3.8 27b spent all 20 tokens of a test reasoning
  and answered nothing (`finish_reason: length`), where `/api/chat` with `think: false` answered "OK".
  **The key goes on every call the way Test sends it** (`llm_settings.headers`): an Ollama profile's real
  calls used to go without it, so an Ollama behind a tunnel with a key passed Test and got a 401 on every
  review. Anthropic: `x-api-key` + `anthropic-version`, never a bearer; the system prompt apart; the
  schema as one forced tool (`llm._to_anthropic`), its input returned as the JSON text and `max_tokens`
  as `length` (`llm._from_anthropic`), so triage and the report summary read it unchanged.
  **An Ollama off this PC is still a self-hosted model**: it gets `OLLAMA_TIMEOUT` (600 s), not the
  hosted 90 s - a 27B model behind a tunnel took 67 s for three suggestions and timed out on its first
  batch. On a thinking model leave Thinking off: its reasoning counts against Max tokens out, and with
  the default 3000 the JSON of three suggestions was cut at 4,431 characters (every one lost).
- Not built, on purpose: a fallback pool, retry & backoff, rate limits, proxy, custom headers (the
  user's scope); a model per use (one for both). A pool would also mean data could go to a model off
  this PC that was not the one confirmed - decide that first if it is ever asked for.
