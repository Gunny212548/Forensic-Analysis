"""LLM transport: the endpoint switch (Ollama, Anthropic, or any OpenAI-compatible one such as Groq), one
chat call with the per-minute-budget handling, and the errors it raises - for the AI review of
suggestions (triage.py) and the report's summary (report_summary.py).

Which endpoint and model is `llm_settings.active()`: the profile made active on the LLM page
(docs/specs/manage_llm.md); none active, no call is made - the AI is off (M-D9, 2026-11-27; `.env`
chose one until then). Asked on every call, so a change applies to the next request; a batch
already sent finishes on the model it was sent to.

Split out of the narrative's analysis.py (ADR-004); the narrative itself was
retired on 2026-11-23 (gotcha #86). Nothing here knows what a finding is.
"""

import asyncio
import contextlib
import heapq
import json
import re
import threading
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

# Priority tiers for the centralized LLM scheduler (lower number = higher priority):
# P0: single/fast on-demand analyst requests (Explain command, Copilot, Report summary, Parser)
# P1: on-demand batch tools (Suspicious commands, Cluster triage, Peer review, Rule optimizer)
# P2: automatic background AI review of suggestions (triage.py)
PRIORITY_URGENT = 0
PRIORITY_INTERACTIVE = 1
PRIORITY_BACKGROUND = 2

# Track analyst-initiated interactive LLM calls AND serialize/prioritize all LLM requests
# across FastAPI request threads and the background triage worker thread.
_INTERACTIVE_LOCK = threading.Lock()
_INTERACTIVE_COUNT = 0
_CALL_CTX = threading.local()

_QUEUE_LOCK = threading.Lock()
_QUEUE_SEQ = 0
_QUEUE_WAITERS: list[tuple[int, int, dict]] = []  # heapq of (priority, seq, waiter_dict)
_QUEUE_ACTIVE: dict[int, dict] = {}               # seq -> {priority, label, started_at}


def _queue_limit(kind: str | None) -> int:
    """Single-GPU Ollama strictly runs 1 LLM call at a time; cloud endpoints allow 2."""
    return 1 if kind == "ollama" else 2


def _queue_dispatch_locked(limit: int) -> None:
    """Wake highest-priority non-cancelled waiters while active slots < limit (caller holds _QUEUE_LOCK)."""
    while _QUEUE_WAITERS and len(_QUEUE_ACTIVE) < limit:
        prio, seq, w = heapq.heappop(_QUEUE_WAITERS)
        if w["cancelled"]:
            continue
        w["granted"] = True
        _QUEUE_ACTIVE[seq] = {
            "priority": prio,
            "label": w["label"],
            "started_at": time.monotonic(),
        }
        w["event"].set()


@contextlib.asynccontextmanager
async def _llm_slot(priority: int, label: str, limit: int):
    """Acquire a priority-ordered LLM execution slot, cleanly cancellable via asyncio."""
    global _QUEUE_SEQ
    waiter = {
        "event": threading.Event(),
        "cancelled": False,
        "granted": False,
        "priority": int(priority),
        "label": str(label or "llm"),
        "enqueued_at": time.monotonic(),
    }
    with _QUEUE_LOCK:
        _QUEUE_SEQ += 1
        seq = _QUEUE_SEQ
        waiter["seq"] = seq
        heapq.heappush(_QUEUE_WAITERS, (int(priority), seq, waiter))
        _queue_dispatch_locked(limit)

    try:
        while not waiter["event"].is_set():
            await asyncio.sleep(0.03)
        yield
    except BaseException:
        with _QUEUE_LOCK:
            waiter["cancelled"] = True
            if waiter["granted"] and seq in _QUEUE_ACTIVE:
                _QUEUE_ACTIVE.pop(seq, None)
                _queue_dispatch_locked(limit)
        raise
    else:
        with _QUEUE_LOCK:
            _QUEUE_ACTIVE.pop(seq, None)
            _queue_dispatch_locked(limit)


@contextlib.contextmanager
def call_priority(priority: int, label: str = "interactive"):
    """Bind a default priority & label for LLM calls made inside this thread/block."""
    prev = getattr(_CALL_CTX, "current", None)
    _CALL_CTX.current = (int(priority), str(label or "interactive"))
    try:
        yield
    finally:
        _CALL_CTX.current = prev


def current_priority(default_priority: int = PRIORITY_URGENT, default_label: str = "llm") -> tuple[int, str]:
    """Return the active thread-local (priority, label) or the supplied fallback."""
    cur = getattr(_CALL_CTX, "current", None)
    if cur is not None:
        return cur
    return int(default_priority), str(default_label)


@contextlib.contextmanager
def interactive_call():
    """Mark an interactive (on-demand) LLM request as active so background triage yields."""
    global _INTERACTIVE_COUNT
    with _INTERACTIVE_LOCK:
        _INTERACTIVE_COUNT += 1
    try:
        yield
    finally:
        with _INTERACTIVE_LOCK:
            _INTERACTIVE_COUNT = max(0, _INTERACTIVE_COUNT - 1)


def interactive_active() -> bool:
    """True while any interactive (P0/P1) request is waiting for or running on the model."""
    with _INTERACTIVE_LOCK:
        if _INTERACTIVE_COUNT > 0:
            return True
    with _QUEUE_LOCK:
        if any(a["priority"] < PRIORITY_BACKGROUND for a in _QUEUE_ACTIVE.values()):
            return True
        return any(not w["cancelled"] and prio < PRIORITY_BACKGROUND for prio, _s, w in _QUEUE_WAITERS)


def queue_status() -> dict:
    """Snapshot of active and queued LLM calls across priority tiers for UI/diagnostics."""
    now = time.monotonic()
    with _QUEUE_LOCK:
        active = [
            {"priority": a["priority"], "label": a["label"], "elapsed_s": round(now - a["started_at"], 1)}
            for _seq, a in sorted(_QUEUE_ACTIVE.items())
        ]
        waiting = [
            {"priority": prio, "label": w["label"], "wait_s": round(now - w["enqueued_at"], 1)}
            for prio, _seq, w in sorted(_QUEUE_WAITERS, key=lambda x: (x[0], x[1]))
            if not w["cancelled"]
        ]
    all_items = active + waiting
    return {
        "active": active,
        "waiting": waiting,
        "counts": {
            "urgent": sum(1 for x in all_items if x["priority"] == PRIORITY_URGENT),
            "interactive": sum(1 for x in all_items if x["priority"] == PRIORITY_INTERACTIVE),
            "background": sum(1 for x in all_items if x["priority"] == PRIORITY_BACKGROUND),
        },
        "preempting_background": interactive_active(),
    }




def _retry_after_seconds(resp) -> float | None:
    header = resp.headers.get("retry-after")
    if header:
        try:
            return float(header)
        except ValueError:
            pass
    match = re.search(r"try again in ([0-9.]+)s", resp.text)
    return float(match.group(1)) if match else None


def _in_use() -> dict:
    """The active profile, or AnalysisNotConfigured naming why there is none."""
    s = llm_settings.active()
    if s is None:
        raise AnalysisNotConfigured(llm_settings.OFF_REASON)
    return s


def model() -> str | None:
    """The model in use - what a review line and a report summary record; None while the AI is off."""
    s = llm_settings.active()
    return s["model"] if s else None


def provider() -> str | None:
    s = llm_settings.active()
    return s["provider"] if s else None


def max_tokens() -> int:
    """The answer's budget for the endpoint in use (llm_settings.max_tokens)."""
    return llm_settings.max_tokens(_in_use())


def _client() -> httpx.AsyncClient:
    s = llm_settings.active()
    return httpx.AsyncClient(timeout=llm_settings.timeout(s) if s else config.LLM_REMOTE_TIMEOUT,
                             follow_redirects=False)


def _to_ollama(payload: dict, s: dict | None = None) -> dict:
    """Translate one OpenAI-shaped request into Ollama's native /api/chat.

    Only the transport differs - same messages, same JSON-object mode, same
    temperature. What the native endpoint adds, and the only reason it is used,
    is options.num_ctx: without it the server truncates the prompt at 4096
    tokens and the system prompt is what disappears (see config.OLLAMA_NUM_CTX).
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
            "num_predict": payload.get("max_tokens") or llm_settings.max_tokens(s),
            "num_ctx": llm_settings.num_ctx(s),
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
            # The window this call was sent with - the profile's (it said .env's 16384 always).
            "num_ctx": llm_settings.num_ctx(s),
        },
    }


async def _chat(
    client,
    payload: dict,
    auto_retry_max_wait: float = AUTO_RETRY_MAX_WAIT,
    *,
    priority: int | None = None,
    label: str = "",
) -> dict:
    """One chat completion to the model in use (llm_settings.active()), priority-scheduled
    across all callers (P0 urgent > P1 batch interactive > P2 background triage), with the
    outcome kept as that profile's health on the LLM page."""
    s = _in_use()
    prio = priority if priority is not None else int(payload.get("_priority", PRIORITY_INTERACTIVE))
    lbl = label or str(payload.get("_label") or "llm")
    limit = _queue_limit(s.get("kind"))
    async with _llm_slot(prio, lbl, limit):
        started = time.monotonic()
        try:
            body = await _send(client, payload, s, auto_retry_max_wait)
        except asyncio.CancelledError:
            raise
        except AnalysisRateLimited:
            raise
        except Exception as exc:
            llm_settings.record(s.get("id"), False, f"{type(exc).__name__}: {exc}", round(time.monotonic() - started, 2))
            raise
        llm_settings.record(s.get("id"), True, seconds=round(time.monotonic() - started, 2))
        return body


async def _post_limited(client, url: str, *, headers: dict, json_body: dict) -> tuple[int, dict, bytes]:
    """POST and stream-read up to `llm_settings.MAX_RESPONSE_BYTES` to guard against oversized replies."""
    if hasattr(client, "stream"):
        async with client.stream("POST", url, headers=headers, json=json_body) as resp:
            try:
                raw = await llm_settings.read_response_limited(resp)
            except llm_settings.EndpointError as exc:
                raise AnalysisError(str(exc)) from exc
            return resp.status_code, dict(resp.headers), raw
    resp = await client.post(url, headers=headers, json=json_body)
    raw = resp.content
    if len(raw) > llm_settings.MAX_RESPONSE_BYTES:
        raise AnalysisError(f"endpoint response exceeds {llm_settings.MAX_RESPONSE_BYTES // (1024 * 1024)} MB limit")
    return resp.status_code, dict(resp.headers), raw


def _retry_after_from(headers: dict, text: str) -> float | None:
    header = headers.get("retry-after") or headers.get("Retry-After")
    if header:
        try:
            return float(header)
        except ValueError:
            pass
    match = re.search(r"try again in ([0-9.]+)s", text)
    return float(match.group(1)) if match else None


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
    try:
        llm_settings.validate_connect_url(url)
    except llm_settings.EndpointError as exc:
        raise AnalysisError(str(exc)) from exc
    # The model is the one in use now, whatever the caller wrote (triage.py / report_summary.py
    # record llm.model() beside what it wrote).
    payload = {**payload, "model": s["model"]}
    headers = llm_settings.headers(s)
    if s["kind"] == "ollama":
        # An Ollama behind an authenticating proxy takes the key as a bearer, as Test connection
        # and Load models already sent it - without it every real call was a 401 after a passing test.
        status, _hdrs, raw = await _post_limited(client, url, headers=headers, json_body=_to_ollama(payload, s))
        if status != 200:
            raise AnalysisError(f"Ollama API error {status} at {url}: {raw.decode('utf-8', 'replace')[:500]}")
        try:
            body = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise AnalysisError(f"Invalid JSON from {url}: {exc}") from exc
        return _from_ollama(body, s)

    if s["kind"] == "anthropic":
        payload = _to_anthropic(payload, s)
    else:
        # Keys starting with "_" are ours (the grounding schema); an OpenAI-compatible endpoint
        # stays on plain JSON mode and only the after-the-fact check applies to it.
        payload = {k: v for k, v in payload.items() if not k.startswith("_")}
    status, resp_headers, raw = await _post_limited(client, url, headers=headers, json_body=payload)

    if status == 429:
        wait = _retry_after_from(resp_headers, raw.decode("utf-8", "replace"))
        if wait is not None and wait <= auto_retry_max_wait:
            await asyncio.sleep(wait + 1.0)
            status, resp_headers, raw = await _post_limited(client, url, headers=headers, json_body=payload)

    if status == 429:
        wait = _retry_after_from(resp_headers, raw.decode("utf-8", "replace"))
        when = f" Try again in about {int(wait) + 1}s." if wait else ""
        raise AnalysisRateLimited(
            f"{s['model']} is out of its per-minute budget at {url} "
            f"(a hosted endpoint's rate limit - Groq's qwen3.8-27b, for one, caps output at 1000 tokens "
            f"a minute and one batch uses most of it).{when}",
            wait,
        )

    if status != 200:
        raise AnalysisError(f"API error {status} at {url}: {raw.decode('utf-8', 'replace')[:500]}")

    try:
        body = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise AnalysisError(f"Invalid JSON from {url}: {exc}") from exc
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
    """A profile is active and names a model (it was checked when it was saved,
    llm_settings.create / update); none active is AnalysisNotConfigured with the reason a
    case records (M-D9)."""
    if not _in_use().get("model"):
        raise AnalysisNotConfigured("The active profile names no model - see the LLM page.")
