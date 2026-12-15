"""Shared JSON-calling and grounding helpers for the AI Forensic Suite modules.

All calls go through `llm._chat()` so Ollama (native /api/chat with grammar schema),
OpenAI-compatible endpoints (vLLM / SGLang / OpenAI), and Anthropic (forced tool call)
all work through one active profile managed on the LLM page (`llm_settings.active()`).
"""
from __future__ import annotations

import asyncio
import json
import re

from . import llm, llm_settings

_IPV4_RE = re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?!\.\d|\d)")
_FENCE_RE = re.compile(r"^```(?:json)?\s*|\s*```$", re.IGNORECASE)


def parse_json_object(text: str) -> dict:
    """Parse a JSON object returned by an LLM, tolerating optional markdown code fences."""
    cleaned = _FENCE_RE.sub("", (text or "").strip()).strip()
    if not cleaned:
        raise ValueError("empty response from model")
    try:
        obj = json.loads(cleaned)
    except json.JSONDecodeError:
        start = cleaned.find("{")
        end = cleaned.rfind("}")
        if start == -1 or end <= start:
            raise
        obj = json.loads(cleaned[start:end + 1])
    if not isinstance(obj, dict):
        raise ValueError("model response was not a JSON object")
    return obj


def _build_payload(active: dict, system: str, user: str, schema: dict, max_tokens: int) -> dict:
    budget = min(int(max_tokens), llm_settings.max_tokens(active))
    sys_prompt = system
    if active.get("kind") == "openai" and schema:
        # OpenAI-compatible /v1 endpoints strip `_schema` in llm._chat() and use plain
        # json_object mode, so state the required JSON schema explicitly in the system prompt.
        sys_prompt = (
            f"{system}\n\nReturn ONLY a valid JSON object matching this exact JSON Schema:\n"
            f"{json.dumps(schema, separators=(',', ':'), ensure_ascii=False)}"
        )
    payload = {
        "model": active["model"],
        "messages": [
            {"role": "system", "content": sys_prompt},
            {"role": "user", "content": user},
        ],
        "temperature": 0,
        "max_tokens": budget,
        "response_format": {"type": "json_object"},
        "_schema": schema,
    }
    if active.get("kind") == "openai" and active.get("think") is False:
        payload["reasoning_effort"] = "none"
    return payload


def call_json(
    system: str,
    user: str,
    schema: dict,
    max_tokens: int = 2000,
    *,
    priority: int | None = None,
    label: str | None = None,
) -> tuple[dict | None, dict]:
    """Run one structured JSON chat completion using the active LLM profile.

    Returns `(parsed_dict, meta)` where `meta` always names `{status, model, provider, reason}`.
    Never raises `AnalysisNotConfigured`: when no profile is active, returns `(None, {status: 'off', ...})`
    so callers can still deliver their deterministic SQL/verification outputs gracefully.
    """
    active = llm_settings.active()
    if active is None:
        return None, {"status": "off", "model": None, "provider": None, "reason": llm_settings.OFF_REASON}
    if not active.get("model"):
        return None, {"status": "off", "model": None, "provider": active.get("provider"),
                      "reason": "The active profile names no model - see the LLM page."}

    eff_priority, eff_label = llm.current_priority(llm.PRIORITY_URGENT, "interactive")
    if priority is not None:
        eff_priority = int(priority)
    if label is not None:
        eff_label = str(label)
    payload = _build_payload(active, system, user, schema, max_tokens)
    payload["_priority"] = eff_priority
    payload["_label"] = eff_label

    async def _run():
        async with llm._client() as client:
            return await llm._chat(client, payload)

    try:
        with llm.interactive_call():
            body = asyncio.run(_run())
        text, finish = llm._content_of(body)
        parsed = parse_json_object(text)
        return parsed, {
            "status": "ok",
            "model": active["model"],
            "provider": active.get("provider"),
            "finish_reason": finish,
            "usage": body.get("usage") or {},
        }
    except llm.AnalysisNotConfigured as exc:
        return None, {"status": "off", "model": None, "provider": None, "reason": str(exc)}
    except Exception as exc:
        return None, {
            "status": "error",
            "model": active.get("model"),
            "provider": active.get("provider"),
            "reason": f"{type(exc).__name__}: {exc}",
        }


def call_json_many(
    requests: list[tuple[str, str, dict, int]],
    max_concurrency: int = 2,
    *,
    priority: int | None = None,
    label: str | None = None,
) -> list[tuple[dict | None, dict]]:
    """Run multiple structured JSON completions sharing one HTTP client and bounded concurrency.

    Local Ollama runs sequentially (`concurrency=1`) to avoid GPU contention; cloud OpenAI/Anthropic
    profiles run up to `max_concurrency` requests in parallel for lower wall-clock latency.
    """
    if not requests:
        return []
    active = llm_settings.active()
    if active is None:
        off = {"status": "off", "model": None, "provider": None, "reason": llm_settings.OFF_REASON}
        return [(None, dict(off)) for _ in requests]
    if not active.get("model"):
        off = {"status": "off", "model": None, "provider": active.get("provider"),
               "reason": "The active profile names no model - see the LLM page."}
        return [(None, dict(off)) for _ in requests]

    conc = 1 if active.get("kind") == "ollama" else max(1, int(max_concurrency))
    eff_priority, eff_label = llm.current_priority(llm.PRIORITY_INTERACTIVE, "batch")
    if priority is not None:
        eff_priority = int(priority)
    if label is not None:
        eff_label = str(label)

    async def _run_all():
        sem = asyncio.Semaphore(conc)
        async with llm._client() as client:
            async def _one(system: str, user: str, schema: dict, max_tokens: int):
                payload = _build_payload(active, system, user, schema, max_tokens)
                payload["_priority"] = eff_priority
                payload["_label"] = eff_label
                async with sem:
                    try:
                        body = await llm._chat(client, payload)
                        text, finish = llm._content_of(body)
                        parsed = parse_json_object(text)
                        return parsed, {
                            "status": "ok",
                            "model": active["model"],
                            "provider": active.get("provider"),
                            "finish_reason": finish,
                            "usage": body.get("usage") or {},
                        }
                    except llm.AnalysisNotConfigured as exc:
                        return None, {"status": "off", "model": None, "provider": None, "reason": str(exc)}
                    except Exception as exc:
                        return None, {
                            "status": "error",
                            "model": active.get("model"),
                            "provider": active.get("provider"),
                            "reason": f"{type(exc).__name__}: {exc}",
                        }

            return await asyncio.gather(*(_one(s, u, sc, mt) for s, u, sc, mt in requests))

    with llm.interactive_call():
        return list(asyncio.run(_run_all()))


def find_ungrounded_ips(text: str, allowed_ips: set[str]) -> list[str]:
    """Return IPv4 addresses appearing in `text` that are not present in `allowed_ips`."""
    if not text:
        return []
    found = set(_IPV4_RE.findall(text))
    return sorted(ip for ip in found if ip not in allowed_ips)
