"""LLM transport: the endpoint switch (Ollama, Anthropic, or any OpenAI-compatible one such as Groq), one
chat call with the per-minute-budget handling, and the errors it raises - for the AI review of
suggestions (triage.py) and the report's summary (report_summary.py).

Which endpoint and model is `llm_settings.active()`: chosen on the LLM page since
2026-11-24 (docs/specs/manage_llm.md), else `.env` as before. Asked on every call, so a change
applies to the next request; a batch already sent finishes on the model it was sent to.

Split out of the narrative's analysis.py (ADR-004); the narrative itself was
retired on 2026-11-23 (gotcha #86). Nothing here knows what a finding is.
"""

import asyncio
import json
import re
import time

import httpx

from ... import config
from . import llm_settings


class AnalysisNotConfigured(Exception):
    pass


class AnalysisError(Exception):
    pass


class AnalysisRateLimited(Exception):
    """Groq refused the request on a per-minute token budget.

    qwen3.8-27b's 1000 OTPM cap is per minute across *all* requests, and the
    API reserves the full max_tokens up front - so one analysis of this size
    consumes almost the whole minute and a second one straight after it is
    rejected outright. That is a wait-and-retry condition, not a failure of
    the analysis, and the analyst needs to be told how long to wait.
    """

    def __init__(self, message: str, retry_after: float | None = None):
        super().__init__(message)
        self.retry_after = retry_after


# Retry a rate-limited call in-place only if the wait is short enough to sit
# inside the HTTP request; anything longer goes back to the analyst as a 429
# telling them when to try again.
AUTO_RETRY_MAX_WAIT = 25.0




def _retry_after_seconds(resp) -> float | None:
    header = resp.headers.get("retry-after")
    if header:
        try:
            return float(header)
        except ValueError:
            pass
    match = re.search(r"try again in ([0-9.]+)s", resp.text)
    return float(match.group(1)) if match else None


def model() -> str:
    """The model in use - what a review line and a report summary record."""
    return llm_settings.active()["model"]


def provider() -> str:
    return llm_settings.active()["provider"]


def max_tokens() -> int:
    """The answer's budget for the endpoint in use (llm_settings.max_tokens)."""
    return llm_settings.max_tokens(llm_settings.active())


def _client() -> httpx.AsyncClient:
    return httpx.AsyncClient(timeout=llm_settings.timeout(llm_settings.active()))


def _to_ollama(payload: dict, s: dict | None = None) -> dict:
    """Translate one OpenAI-shaped request into Ollama's native /api/chat.

    Only the transport differs - same messages, same JSON-object mode, same
    temperature. What the native endpoint adds, and the only reason it is used,
    is options.num_ctx: without it the server truncates the prompt at 4096
    tokens and the system prompt is what disappears (see config.OLLAMA_API_URL).
    """
    body = {
        "model": payload["model"],
        "messages": payload["messages"],
        "stream": False,
        # Thinking-capable models (qwen3.5, gemma4) otherwise reason first and
        # that reasoning counts against num_predict: gemma4:12b spent all 2400
        # tokens thinking and returned empty content (finish "length"). The
        # "/no_think" line in the prompt is a Qwen convention other families
        # ignore; this is the API switch. Accepted by non-thinking models too.
        "think": bool((s or {}).get("think")),   # off unless the profile turns it on
        "options": {
            # Greedy + fixed seed: the same case gives the same narrative
            # (config.OLLAMA_TEMPERATURE). The 0.2 in the payload is Groq's.
            "temperature": config.OLLAMA_TEMPERATURE,
            "seed": config.OLLAMA_SEED,
            "num_predict": payload.get("max_tokens", config.MAX_COMPLETION_TOKENS),
            "num_ctx": llm_settings.num_ctx(s) if s else config.OLLAMA_NUM_CTX,
        },
    }
    if payload.get("_schema"):
        # Structured outputs: Ollama compiles the schema into a grammar and
        # decodes inside it, so an enum value is the only thing that can be
        # written there (grounding.py).
        body["format"] = payload["_schema"]
    elif (payload.get("response_format") or {}).get("type") == "json_object":
        body["format"] = "json"
    return body


def _from_ollama(body: dict, s: dict | None = None) -> dict:
    """Map Ollama's native response back into the OpenAI shape, so
    _content_of/_meta/usage downstream stay provider-agnostic."""
    prompt_tokens = body.get("prompt_eval_count") or 0
    completion_tokens = body.get("eval_count") or 0
    done = body.get("done_reason") or "stop"
    return {
        "choices": [{
            "message": {"content": (body.get("message") or {}).get("content", "")},
            # Ollama says "length" when num_predict ran out - same meaning as
            # OpenAI's, and _meta.truncated still judges by missing keys.
            "finish_reason": "length" if done == "length" else done,
        }],
        "usage": {
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "total_tokens": prompt_tokens + completion_tokens,
            "total_time": round((body.get("total_duration") or 0) / 1e9, 3),
            # The window this call was sent with - the profile's, not .env's (it said 16384 always).
            "num_ctx": llm_settings.num_ctx(s) if s else config.OLLAMA_NUM_CTX,
        },
    }


async def _chat(client, payload: dict, auto_retry_max_wait: float = AUTO_RETRY_MAX_WAIT) -> dict:
    """One chat completion to the model in use (llm_settings.active()), and the outcome kept as
    that profile's health on the LLM page - a working call clears a failure. A per-minute limit
    is not a failure of the endpoint, so it leaves the health alone."""
    s = llm_settings.active()
    started = time.monotonic()
    try:
        body = await _send(client, payload, s, auto_retry_max_wait)
    except AnalysisRateLimited:
        raise
    except Exception as exc:
        llm_settings.record(s.get("id"), False, f"{type(exc).__name__}: {exc}", round(time.monotonic() - started, 2))
        raise
    llm_settings.record(s.get("id"), True, seconds=round(time.monotonic() - started, 2))
    return body


async def _send(client, payload: dict, s: dict, auto_retry_max_wait: float) -> dict:
    """One chat completion, with the per-minute-budget handling that every
    call in this module shares.

    Ollama is spoken natively (_to_ollama), Anthropic through its Messages API
    (_to_anthropic / _from_anthropic), anything else as OpenAI Chat Completions;
    every answer comes back in the OpenAI shape. A local model cannot be
    rate-limited. A 429 from Groq is the OTPM
    reservation, not an error: it reserves the full max_tokens up front, so a
    second call inside the same minute is refused outright. Retry in place when
    the API says the wait is short enough, otherwise hand the wait back to the
    caller to decide - an HTTP request turns it into a 429 + Retry-After, a
    background job sleeps it off.
    """
    url = llm_settings.chat_url(s)
    # The model is the one in use now, whatever the caller wrote (triage.py / report_summary.py
    # record llm.model() beside what it wrote).
    payload = {**payload, "model": s["model"]}
    headers = llm_settings.headers(s)
    if s["kind"] == "ollama":
        # An Ollama behind an authenticating proxy takes the key as a bearer, as Test connection
        # and Load models already sent it - without it every real call was a 401 after a passing test.
        resp = await client.post(url, headers=headers, json=_to_ollama(payload, s))
        if resp.status_code != 200:
            raise AnalysisError(f"Ollama API error {resp.status_code} at {url}: {resp.text[:500]}")
        return _from_ollama(json.loads(resp.content.decode("utf-8")), s)

    if s["kind"] == "anthropic":
        payload = _to_anthropic(payload, s)
    else:
        # Keys starting with "_" are ours (the grounding schema); an OpenAI-compatible endpoint
        # stays on plain JSON mode and only the after-the-fact check applies to it.
        payload = {k: v for k, v in payload.items() if not k.startswith("_")}
    resp = await client.post(url, headers=headers, json=payload)

    if resp.status_code == 429:
        wait = _retry_after_seconds(resp)
        if wait is not None and wait <= auto_retry_max_wait:
            await asyncio.sleep(wait + 1.0)
            resp = await client.post(url, headers=headers, json=payload)

    if resp.status_code == 429:
        wait = _retry_after_seconds(resp)
        when = f" Try again in about {int(wait) + 1}s." if wait else ""
        raise AnalysisRateLimited(
            f"{s['model']} is out of its per-minute budget at {url} "
            f"(a hosted endpoint's rate limit - Groq's qwen3.8-27b, for one, caps output at 1000 tokens "
            f"a minute and one batch uses most of it).{when}",
            wait,
        )

    if resp.status_code != 200:
        raise AnalysisError(f"API error {resp.status_code} at {url}: {resp.text[:500]}")

    body = json.loads(resp.content.decode("utf-8"))
    return _from_anthropic(body) if s["kind"] == "anthropic" else body


ANSWER_TOOL = "answer"


def _to_anthropic(payload: dict, s: dict) -> dict:
    """One OpenAI-shaped request as Anthropic's Messages API takes it: the system prompt apart,
    max_tokens required, and the answer's JSON schema as a tool the model must call - Anthropic
    has no JSON mode, and a forced tool call is how its API writes inside a schema (what Ollama's
    `format` does for the local model). Plain JSON mode gets an object-only schema."""
    msgs = payload.get("messages") or []
    body = {
        "model": payload["model"],
        "max_tokens": payload.get("max_tokens") or llm_settings.max_tokens(s),
        "messages": [{"role": m["role"], "content": m["content"]} for m in msgs if m["role"] != "system"],
    }
    system = "\n\n".join(m["content"] for m in msgs if m["role"] == "system")
    if system:
        body["system"] = system
    if "temperature" in payload:
        body["temperature"] = payload["temperature"]
    schema = payload.get("_schema")
    if not schema and (payload.get("response_format") or {}).get("type") == "json_object":
        schema = {"type": "object"}
    if schema:
        body["tools"] = [{"name": ANSWER_TOOL, "description": "Write the whole answer through this tool, in its shape.",
                          "input_schema": schema}]
        body["tool_choice"] = {"type": "tool", "name": ANSWER_TOOL}
    return body


def _from_anthropic(body: dict) -> dict:
    """Anthropic's answer in the OpenAI shape the callers read (_content_of): the tool call's
    input as the JSON text, else the text blocks; "max_tokens" is "length"."""
    blocks = body.get("content") or []
    call = next((b for b in blocks if b.get("type") == "tool_use"), None)
    if call is not None:
        content = json.dumps(call.get("input") or {}, ensure_ascii=False)
    else:
        content = "".join(b.get("text", "") for b in blocks if b.get("type") == "text")
    usage = body.get("usage") or {}
    prompt_tokens = usage.get("input_tokens") or 0
    completion_tokens = usage.get("output_tokens") or 0
    return {
        "choices": [{"message": {"content": content},
                     "finish_reason": "length" if body.get("stop_reason") == "max_tokens" else "stop"}],
        "usage": {"prompt_tokens": prompt_tokens, "completion_tokens": completion_tokens,
                  "total_tokens": prompt_tokens + completion_tokens},
    }


def _content_of(body: dict) -> tuple[str, str | None]:
    finish_reason = body.get("choices", [{}])[0].get("finish_reason")
    try:
        return body["choices"][0]["message"]["content"], finish_reason
    except (KeyError, IndexError) as exc:
        raise AnalysisError(f"Could not parse the {provider()} response: {exc}") from exc


def _preflight() -> None:
    """Only the endpoint in use has to be configured - running local must not require a Groq
    key, and vice versa. A profile on the LLM page was checked when it was saved
    (llm_settings.create / update); one from `.env` is checked here, as before."""
    s = llm_settings.active()
    if s["source"] == "profile":
        if not s["model"]:
            raise AnalysisNotConfigured("The active profile names no model - see the LLM page.")
        return
    if config.LLM_PROVIDER == "ollama":
        if not config.OLLAMA_MODEL:
            raise AnalysisNotConfigured(
                "OLLAMA_MODEL is not set. Add it to .env and restart the container."
            )
        return
    if config.LLM_PROVIDER != "groq":
        raise AnalysisNotConfigured(
            f"LLM_PROVIDER is set to '{config.LLM_PROVIDER}'; supported values are 'groq' and 'ollama'."
        )
    if not config.GROQ_API_KEY:
        raise AnalysisNotConfigured(
            "GROQ_API_KEY is not set. Add it to .env and restart the container."
        )
