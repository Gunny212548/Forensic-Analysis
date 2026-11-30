# Gotcha #93

**93. No AI on this PC: no LLM profile active is the AI off, and `.env` names no model
(2026-11-27, docs/specs/manage_llm.md M-D9 / M-D10, branch `cloud-only-llm`).** The user, 2026-11-27:
no AI on this PC, everything on the cloud. The same day a parity run beside 8091, the dev container
and the local qwen3.5:9b left the PC 1.4 GB free and was stopped (the dev container's 8 GB ceiling,
commit 9cc2294); Ollama started from a Claude Code shell had already been stopped for low memory on
2026-10-22.

- **`llm_settings.active()` is the active profile or `None`.** There is no `.env` fallback any more
  (gotcha #89's "no profile active = `.env`" is gone): `LLM_PROVIDER`, `ANALYSIS_PROVIDER`,
  `OLLAMA_BASE_URL`, `OLLAMA_MODEL`, `GROQ_API_KEY` and `GROQ_MODEL` are not read, and
  `config.LLM_MODEL` / `LLM_API_URL` / `LLM_TIMEOUT` / `OLLAMA_API_URL` no longer exist. A container
  whose `.env` still sets them runs as before only while a profile is active - they decide nothing.
  `tests/check_llm_settings.py` sets them all and checks that nothing is in use.
- **With none active, no model is called and every place says why** (`llm_settings.OFF_REASON`):
  `triage.enqueue` writes `ai_review: {status: "off", reason, model: null}` and queues nothing - the
  case is ready, its suggestions without an explanation; `POST /cases/{id}/ai-review` (Review again) is
  409 with the reason; the report summary's `llm._preflight` raises `AnalysisNotConfigured` and the
  draft is made without the summary, its `error` saying so; the review panel shows "AI explanation on
  0 of N suggestions (no LLM profile is active ...)" with Review again, and the task's `ai_review`
  carries the reason. Once a profile is active, Review again sends them.
- **"Use .env" is "Turn the AI off"**: `POST /api/llm/use-env` became `POST /api/llm/off` (the old
  route is a 404/405), logged as `turned the AI off` with the profile that was active. The LLM page
  says "None - the AI is off" when nothing is active.
- **An Ollama profile needs its URL** (M-D10): `default_base_url("ollama")` is `""` and
  `normalize_base_url` refuses a blank one ("an Ollama needs its URL - the server it runs on") - a
  blank used to mean this PC's Ollama (`host.docker.internal:11434`). OpenAI's and Anthropic's blanks
  are still their own APIs. `extra_hosts: host.docker.internal:host-gateway` left
  `docker-compose.yml`; Docker Desktop still resolves the name, a plain Linux engine no longer does.
- **What it means for customer data:** every profile that can be active is now off this PC, so the
  AI runs only after an admin confirmed sending customer log lines to that host (M-D3, gotcha #89) -
  "case data never leaves the machine" (`docs/STANDARDS.md`, 2026-10-12) holds only while the AI is off.
- **The limits a profile does not set** stay in `.env` / `config.py`: `MAX_COMPLETION_TOKENS` (now
  only `config.OPENAI_MAX_COMPLETION_TOKENS`, a hosted Chat Completions budget, gotcha #5),
  `OLLAMA_MAX_COMPLETION_TOKENS`, `OLLAMA_NUM_CTX`, `OLLAMA_TIMEOUT` (an Ollama anywhere loads on its
  first call), `GROQ_TIMEOUT` (`LLM_REMOTE_TIMEOUT`), temperature and seed.
- On 8091 the active profile at the switch was an Ollama behind a Cloudflare quick tunnel
  (`*.trycloudflare.com`): such a URL changes each time the tunnel restarts, and the profile then
  fails every call until its base URL is edited - the card's health says Failing.
- Checks: `check_llm_settings` (the AI off while none is active, `.env` ignored, an Ollama without a
  URL refused, `/use-env` gone), `check_triage` (off with the reason, nothing sent; the reason cleared
  on the next run), `check_report`, `check_case_flow`.
