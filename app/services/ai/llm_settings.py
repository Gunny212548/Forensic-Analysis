"""The AI's model profiles - the LLM page (docs/specs/manage_llm.md, gotcha #89).

Like ARTEX's manager (the user, 2026-11-24: "อยากได้ตัวจัดการแบบ ARTEX", profiles chosen over a
pool and retries): any number of profiles - a format (Ollama, OpenAI Chat Completions - OpenAI,
Groq, LM Studio, vLLM, ... - or Anthropic; 2026-11-26), its base URL (blank: the format's own;
an Ollama's is always typed), its model, an optional API key, the context window, the answer's
budget, thinking on or off - and one of them active. One model for both of the AI's uses: the
review of suggestions (triage.py) and the report's Thai summary (report_summary.py). No profile
active: the AI is off, and says so (M-D9, the user, 2026-11-27: the AI moves to the cloud, none
on this PC) - `.env` chose a model until then (the Ollama on this PC, or Groq).

Where it lives (the user, 2026-11-24): in AUTH_DIR, beside users.json and session_secret, apart
from customer data (gotcha #41). `llm/profiles.json` holds the profiles and their keys (read by
the app only; a key is never returned to the page), `llm/health.json` each profile's last test
or call, and every change is a line of the hash-chained `llm/log.jsonl`, which never holds a key.

An endpoint off this PC and its network sends customer log lines to whoever runs it - until now
customer data stayed on this PC. That happens when such a profile is **active**, so activating
one (or changing the one that is active) needs `confirm_remote` (the user: warn and confirm), and
the log line says it was confirmed.
"""

import ipaddress
import json
import os
import re
import secrets
import socket
import threading
import time
from pathlib import Path
from urllib.parse import urlparse

import httpx

from ... import config
from ..store import hashchain, storage

# The format a profile speaks, as ARTEX names it (the user, 2026-11-26: choose the format, the rest
# automatic). "openai" is any Chat Completions endpoint - OpenAI, Groq, OpenRouter, LM Studio, vLLM.
KINDS = ("ollama", "openai", "anthropic")
KIND_NAMES = {"ollama": "Ollama", "openai": "OpenAI (Chat Completions)", "anthropic": "Anthropic"}
# What a case records while no profile is active (triage.enqueue, the report summary, Review again).
OFF_REASON = "no LLM profile is active - an admin makes one active on the LLM page"
ANTHROPIC_VERSION = "2023-06-01"
# Anthropic's answer budget when the profile sets none: the review's measured need, as Ollama's
# (config.OLLAMA_MAX_COMPLETION_TOKENS) - not the 950 a per-minute output cap forced on Groq.
ANTHROPIC_MAX_TOKENS = 3000
# What a pasted URL may end in that is the endpoint, not its base - trimmed, so a URL copied from
# ARTEX or a provider's page works whichever way it was written (ARTEX's normalizeOllamaBaseURL).
# Ollama is spoken natively (/api/chat: its context window and the thinking switch), so its /v1
# goes too.
_ENDPOINT_SUFFIXES = {
    "ollama": ("/v1/chat/completions", "/chat/completions", "/api/chat", "/api/generate", "/api", "/v1"),
    "openai": ("/chat/completions",),
    "anthropic": ("/v1/messages", "/messages", "/v1"),
}


def default_base_url(kind: str) -> str:
    """The base URL a format uses when none is typed: OpenAI's, Anthropic's - an Ollama has none
    (""): it was the Ollama on this PC until 2026-11-27, and no AI runs here now (M-D10)."""
    return {"ollama": "", "openai": "https://api.openai.com/v1", "anthropic": "https://api.anthropic.com"}[kind]


def normalize_base_url(kind: str, raw: str | None) -> str:
    """The base the format's paths are added to: blank -> the format's default; a trailing
    endpoint path (and Ollama's /v1) trimmed."""
    url = (raw or "").strip().rstrip("/")
    if not url:
        if not default_base_url(kind):
            raise Refused("an Ollama needs its URL - the server it runs on")
        return default_base_url(kind)
    trimmed = True
    while trimmed:
        trimmed = False
        for suffix in _ENDPOINT_SUFFIXES[kind]:
            if url.lower().endswith(suffix):
                url = url[: -len(suffix)].rstrip("/")
                trimmed = True
    return url
LOCK = threading.RLock()
_cache: dict = {"stamp": None, "store": None}
_health: dict = {}          # profile id -> {ok, at, error, seconds, by}; mirrored to health.json


class Refused(Exception):
    """A setting that cannot be saved, with the reason the page shows (400)."""


class NotFound(Refused):
    pass


class Conflict(Refused):
    """Allowed in general, not now (409): deleting the active profile."""


class RemoteNotConfirmed(Refused):
    """Customer data would go off this PC and nobody confirmed that (409, naming the host)."""


class EndpointError(Exception):
    """The endpoint answered, but not with what was asked (an error status, not JSON)."""


def _dir() -> Path:
    return Path(config.AUTH_DIR) / "llm"


def store_path() -> Path:
    return _dir() / "profiles.json"


def log_path() -> Path:
    return _dir() / "log.jsonl"


def health_path() -> Path:
    return _dir() / "health.json"


_NUM_LABEL = re.compile(r"^(?:0x[0-9a-f]+|0[0-7]+|\d+)$")


def _is_numeric_ip_host(host: str) -> bool:
    """True for non-canonical numeric IPv4 spellings (decimal 134744072, hex 0x08080808,
    short 127.1, octal 010.0.0.1) that standard DNS/OS resolvers map to IPv4 addresses."""
    if not host:
        return False
    parts = host.split(".")
    if not all(_NUM_LABEL.match(p) for p in parts):
        return False
    try:
        ipaddress.ip_address(host)
        return False  # canonical dotted-quad IPv4
    except ValueError:
        return True


_METADATA_HOSTS = frozenset({
    "metadata.google.internal",
    "metadata.goog",
    "metadata.azure.internal",
    "instance-data",
})
_METADATA_IPS = frozenset({
    ipaddress.ip_address("169.254.169.254"),
    ipaddress.ip_address("fd00:ec2::254"),
})
_CGNAT = ipaddress.ip_network("100.64.0.0/10")
_NAT64 = ipaddress.ip_network("64:ff9b::/96")
MAX_RESPONSE_BYTES = 10 * 1024 * 1024  # 10 MB cap on upstream LLM HTTP responses


def _normalize_ip(ip):
    """Unwrap IPv4-mapped IPv6, 6to4, Teredo, and NAT64 prefixes to their embedded IPv4."""
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return ip.ipv4_mapped
        if ip.sixtofour is not None:
            return ip.sixtofour
        if ip.teredo is not None:
            return ip.teredo[1]
        if ip in _NAT64:
            return ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    return ip


def validate_connect_url(url: str) -> None:
    """Re-validate an endpoint URL (including DNS resolution) immediately before opening
    an outbound connection, defending against DNS rebinding and legacy profiles."""
    u = urlparse(url)
    if u.scheme not in ("http", "https") or not u.hostname:
        raise EndpointError("invalid endpoint URL")
    host = u.hostname.lower().rstrip(".")
    if _is_numeric_ip_host(host) or host in _METADATA_HOSTS:
        raise EndpointError("refused connection to blocked or metadata host")
    try:
        ip = _normalize_ip(ipaddress.ip_address(host))
    except ValueError:
        ip = None
    if ip is not None:
        if _is_blocked_ip(ip):
            raise EndpointError("refused connection to link-local, multicast, metadata or unspecified address")
        return
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        infos = []
    for info in infos:
        try:
            resolved = _normalize_ip(ipaddress.ip_address(info[4][0]))
        except (ValueError, IndexError):
            continue
        if _is_blocked_ip(resolved):
            raise EndpointError("refused connection: host resolves to a blocked or metadata address")


def _is_blocked_ip(ip) -> bool:
    ip = _normalize_ip(ip)
    return (
        ip.is_link_local
        or ip.is_multicast
        or ip.is_unspecified
        or ip in _METADATA_IPS
        or (isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT)
    )


def is_remote(base_url: str) -> bool:
    """True when the endpoint is not on this PC or its local network: a public address, a
    link-local/metadata address, a non-canonical numeric IP, or a name that is not the Docker
    host, localhost, a single label or a local-only suffix. A name is judged by its spelling,
    not resolved - a public name pointing at a private address is still called remote, which
    errs on the side of the warning."""
    host = (urlparse(base_url).hostname or "").lower().rstrip(".")
    if not host or _is_numeric_ip_host(host) or host in _METADATA_HOSTS:
        return True
    try:
        ip = _normalize_ip(ipaddress.ip_address(host))
        if _is_blocked_ip(ip):
            return True
        return not (ip.is_private or ip.is_loopback)
    except ValueError:
        pass
    if host in ("localhost", "host.docker.internal") or "." not in host:
        return False
    return not host.endswith((".local", ".internal", ".lan", ".home.arpa", ".localhost"))


def host_of(base_url: str) -> str:
    return urlparse(base_url).hostname or base_url


# ------------------------------------------------------------------ the store
def _empty() -> dict:
    return {"active": None, "profiles": []}


def _load() -> dict:
    """The profiles, re-read under LOCK when the file changes (every model call asks)."""
    p = store_path()
    with LOCK:
        try:
            st = p.stat()
        except FileNotFoundError:
            _cache.update(stamp=None, store=_empty())
            return _cache["store"]
        stamp = (str(p), st.st_mtime_ns, st.st_size)
        if _cache["stamp"] != stamp:
            for attempt in range(5):
                try:
                    data = json.loads(p.read_text(encoding="utf-8"))
                    break
                except PermissionError:
                    if attempt == 4:
                        raise
                    time.sleep(0.01 * (attempt + 1))
            _cache.update(stamp=stamp, store=data)
        return _cache["store"]


def _write(store: dict) -> None:
    storage.atomic_write_text(store_path(), json.dumps(store, indent=2), mode=0o600)
    _cache.update(stamp=None)


def _find(store: dict, pid: str) -> dict:
    p = next((x for x in store["profiles"] if x["id"] == pid), None)
    if p is None:
        raise NotFound(f"no profile {pid}")
    return p


def active() -> dict | None:
    """The model in use: the active profile, with `remote` and `provider` (what a review line
    and a report record beside the model) - or None: no profile active, the AI is off (M-D9)."""
    store = _load()
    p = next((x for x in store["profiles"] if x["id"] == store.get("active")), None)
    if p is None:
        return None
    s = dict(p)
    s["remote"] = is_remote(s["base_url"])
    s["provider"] = s["kind"]
    return s


# ------------------------------------------------------------------ what a call uses
def chat_url(s: dict) -> str:
    path = {"ollama": "/api/chat", "anthropic": "/v1/messages"}.get(s["kind"], "/chat/completions")
    return s["base_url"].rstrip("/") + path


def headers(s: dict) -> dict:
    """The key as the format wants it: Anthropic's x-api-key with its API version, else a bearer
    (an Ollama behind an authenticating proxy too). No key, no header."""
    if s["kind"] == "anthropic":
        return {"x-api-key": s["api_key"], "anthropic-version": ANTHROPIC_VERSION} if s.get("api_key") \
            else {"anthropic-version": ANTHROPIC_VERSION}
    return {"Authorization": f"Bearer {s['api_key']}"} if s.get("api_key") else {}


def timeout(s: dict) -> float:
    """A model served by Ollama loads on its first call and writes tens of tokens a second -
    wherever it runs; a hosted API answers in seconds (config.OLLAMA_TIMEOUT / LLM_REMOTE_TIMEOUT).
    An Ollama behind a tunnel got the hosted 90 s: a 27B model there took 67 s for three
    suggestions and timed out on the first batch (2026-11-26)."""
    if s["kind"] == "ollama":
        return config.OLLAMA_TIMEOUT
    return config.LLM_REMOTE_TIMEOUT if is_remote(s["base_url"]) else config.OLLAMA_TIMEOUT


def max_tokens(s: dict) -> int:
    """The answer's budget: the profile's own, else Ollama's 3000 (the local model's measured
    need) or the hosted 950 an endpoint with a per-minute output cap survives (config.py)."""
    if s.get("max_tokens"):
        return int(s["max_tokens"])
    if s["kind"] == "anthropic":
        return ANTHROPIC_MAX_TOKENS
    return config.OLLAMA_MAX_COMPLETION_TOKENS if s["kind"] == "ollama" else config.OPENAI_MAX_COMPLETION_TOKENS


def num_ctx(s: dict) -> int:
    """An Ollama's context window: the profile's own, else OLLAMA_NUM_CTX (16384)."""
    return int(s.get("num_ctx") or config.OLLAMA_NUM_CTX)


# ------------------------------------------------------------------ the page's view
def health(pid: str | None) -> dict | None:
    with LOCK:
        if not _health and health_path().exists():
            try:
                _health.update(json.loads(health_path().read_text(encoding="utf-8")))
            except (ValueError, OSError):
                pass
        return dict(_health[pid]) if (pid and pid in _health) else None


def record(pid: str | None, ok: bool, error: str = "", seconds: float | None = None, by: str = "call") -> None:
    """A profile's last test or call. Written to disk only when it changes from working to
    failing or back (a review batch is one call; no write per call while it keeps working)."""
    if not pid:
        return
    with LOCK:
        if not _health and health_path().exists():
            try:
                _health.update(json.loads(health_path().read_text(encoding="utf-8")))
            except (ValueError, OSError):
                pass
        before = _health.get(pid) or {}
        now = {"ok": ok, "at": hashchain.now(), "error": (error or "")[:300], "seconds": seconds, "by": by}
        _health[pid] = now
        if before.get("ok") != ok or by == "test" or not ok:
            try:
                storage.atomic_write_text(health_path(), json.dumps(_health))
            except OSError:
                pass


def public(p: dict) -> dict:
    """A profile as the page may see it: never the key, only whether one is set."""
    return {"id": p.get("id"), "name": p.get("name"), "kind": p["kind"], "kind_name": KIND_NAMES[p["kind"]],
            "base_url": p["base_url"], "host": host_of(p["base_url"]), "model": p["model"],
            "key_set": bool(p.get("api_key")), "remote": is_remote(p["base_url"]),
            "num_ctx": p.get("num_ctx"), "max_tokens": p.get("max_tokens"), "think": bool(p.get("think")),
            "effective_num_ctx": num_ctx(p) if p["kind"] == "ollama" else None,
            "effective_max_tokens": max_tokens(p),
            "updated_by": p.get("updated_by"), "updated_at": p.get("updated_at"),
            "health": health(p.get("id"))}


def view() -> dict:
    """The page: every profile, the active one's id and the one in use - None while the AI is
    off, with the reason a case records."""
    store = _load()
    s = active()
    return {"active": store.get("active"), "profiles": [public(p) for p in store["profiles"]],
            "in_use": public(s) if s else None, "off_reason": None if s else OFF_REASON}


def history() -> list[dict]:
    return hashchain.entries(log_path()) if log_path().exists() else []


# ------------------------------------------------------------------ changes
def _kind_and_url(fields: dict) -> tuple[str, str]:
    """The format and its base URL (blank -> the format's default, an endpoint path trimmed)."""
    kind = (fields.get("kind") or "").strip().lower()
    if kind not in KINDS:
        raise Refused(f"the format must be one of {', '.join(KINDS)}")
    base_url = normalize_base_url(kind, fields.get("base_url"))
    u = urlparse(base_url)
    if u.scheme not in ("http", "https") or not u.hostname:
        raise Refused("the base URL must start with http:// or https:// and name a host")
    if u.query or u.fragment or u.username or u.password:
        raise Refused("the base URL takes no query, fragment or user name - put a key in API key")
    host = u.hostname.lower().rstrip(".")
    if _is_numeric_ip_host(host):
        raise Refused("the base URL must use a standard IP address or hostname")
    if host in _METADATA_HOSTS:
        raise Refused("cloud metadata hostnames are not allowed")
    try:
        ip = _normalize_ip(ipaddress.ip_address(host))
    except ValueError:
        ip = None
    if ip is not None:
        if _is_blocked_ip(ip):
            raise Refused("link-local, multicast, metadata and unspecified addresses are not allowed")
    else:
        # Best-effort DNS resolution guard against metadata/link-local aliases (e.g. nip.io).
        # Offline/air-gapped hosts where DNS cannot resolve still pass for synthetic/test names.
        try:
            infos = socket.getaddrinfo(host, None)
        except OSError:
            infos = []
        for info in infos:
            try:
                resolved = _normalize_ip(ipaddress.ip_address(info[4][0]))
            except (ValueError, IndexError):
                continue
            if _is_blocked_ip(resolved):
                raise Refused("host resolves to a link-local, multicast, metadata or unspecified address")
    return kind, base_url


def _clean(fields: dict) -> dict:
    kind, base_url = _kind_and_url(fields)
    model = (fields.get("model") or "").strip()
    name = (fields.get("name") or "").strip()[:80]
    if not model or len(model) > 200:
        raise Refused("name the model")

    def whole(key, lo, hi):
        v = fields.get(key)
        if v in (None, "", 0):
            return None
        try:
            v = int(v)
        except (TypeError, ValueError):
            raise Refused(f"{key} must be a whole number")
        if not lo <= v <= hi:
            raise Refused(f"{key} must be between {lo:,} and {hi:,}")
        return v
    return {"name": name or model, "kind": kind, "base_url": base_url, "model": model,
            "num_ctx": whole("num_ctx", 2048, 1048576) if kind == "ollama" else None,
            "max_tokens": whole("max_tokens", 64, 65536), "think": bool(fields.get("think")) and kind == "ollama"}


def _confirm(p: dict, confirm_remote: bool) -> None:
    if is_remote(p["base_url"]) and not confirm_remote:
        raise RemoteNotConfirmed(
            f"{host_of(p['base_url'])} is not on this PC or its network: while this profile is active, every "
            "suggestion's log lines and the report's confirmed events are sent there. Confirm to go on.")


def _log(entry: dict) -> None:
    hashchain.append(log_path(), entry)


def create(actor: str, fields: dict) -> dict:
    p = _clean(fields)
    key = (fields.get("api_key") or "").strip()
    now = hashchain.now()
    with LOCK:
        store = _load()
        store = {"active": store.get("active"), "profiles": [dict(x) for x in store["profiles"]]}
        p.update(id=f"llm-{secrets.token_hex(4)}", api_key=key, created_by=actor, created_at=now,
                 updated_by=actor, updated_at=now)
        store["profiles"].append(p)
        _write(store)
        _log({"ts": now, "actor": actor, "action": "created", "profile": p["id"], "name": p["name"],
              "kind": p["kind"], "base_url": p["base_url"], "model": p["model"], "key_set": bool(key),
              "remote": is_remote(p["base_url"])})
    return public(p)


def update(actor: str, pid: str, fields: dict, confirm_remote: bool = False) -> dict:
    """Change a profile. A blank key keeps the saved one while the endpoint stays the same;
    another endpoint never inherits it; `clear_key` drops it. The active profile changed to an
    endpoint off this PC needs `confirm_remote`."""
    new = _clean(fields)
    now = hashchain.now()
    with LOCK:
        store = _load()
        store = {"active": store.get("active"), "profiles": [dict(x) for x in store["profiles"]]}
        p = _find(store, pid)
        if fields.get("clear_key"):
            key = ""
        elif fields.get("api_key"):
            key = fields["api_key"].strip()
        elif p["base_url"] == new["base_url"]:
            key = p.get("api_key", "")
        else:
            key = ""
        is_active = store.get("active") == pid
        moved = new["base_url"] != p["base_url"]
        if is_active and moved:
            _confirm(new, confirm_remote)
        key_changed = key != p.get("api_key", "")
        p.update(new, api_key=key, updated_by=actor, updated_at=now)
        _write(store)
        _log({"ts": now, "actor": actor, "action": "changed", "profile": pid, "name": p["name"], "kind": p["kind"],
              "base_url": p["base_url"], "model": p["model"], "key_set": bool(key), "key_changed": key_changed,
              "remote": is_remote(p["base_url"]), "active": is_active,
              "remote_confirmed": bool(is_active and moved and is_remote(p["base_url"]) and confirm_remote)})
        if moved:
            _health.pop(pid, None)
    return public(p)


def delete(actor: str, pid: str) -> None:
    with LOCK:
        store = _load()
        store = {"active": store.get("active"), "profiles": [dict(x) for x in store["profiles"]]}
        p = _find(store, pid)
        if store.get("active") == pid:
            raise Conflict("this profile is active - make another one active, or turn the AI off, first")
        store["profiles"] = [x for x in store["profiles"] if x["id"] != pid]
        _write(store)
        _log({"actor": actor, "action": "deleted", "profile": pid, "name": p["name"], "model": p["model"]})


def activate(actor: str, pid: str | None, confirm_remote: bool = False) -> dict:
    """Make a profile the one in use (None: none - the AI is off). Applies to the next model call."""
    with LOCK:
        store = _load()
        store = {"active": store.get("active"), "profiles": [dict(x) for x in store["profiles"]]}
        if pid is None:
            was = next((x for x in store["profiles"] if x["id"] == store.get("active")), None)
            store["active"] = None
            _write(store)
            _log({"actor": actor, "action": "turned the AI off",
                  **({"profile": was["id"], "name": was["name"], "model": was["model"]} if was else {})})
        else:
            p = _find(store, pid)
            _confirm(p, confirm_remote)
            store["active"] = pid
            _write(store)
            remote = is_remote(p["base_url"])
            _log({"actor": actor, "action": "activated", "profile": pid, "name": p["name"], "model": p["model"],
                  "base_url": p["base_url"], "remote": remote, "remote_confirmed": bool(remote and confirm_remote)})
    return view()


# ------------------------------------------------------------------ test and the model list
def candidate(fields: dict) -> dict:
    """What a Test or a model list goes to: the fields typed on the page, a profile's saved key
    standing in for a blank one while its endpoint is the one typed."""
    kind, base_url = _kind_and_url(fields)
    key = (fields.get("api_key") or "").strip()
    pid = fields.get("profile_id")
    if not key and pid:
        p = next((x for x in _load()["profiles"] if x["id"] == pid), None)
        if p and p["base_url"] == base_url:
            key = p.get("api_key", "")
    return {"id": pid, "kind": kind, "base_url": base_url, "model": (fields.get("model") or "").strip(),
            "api_key": key, "num_ctx": fields.get("num_ctx"), "think": bool(fields.get("think"))}


async def read_response_limited(resp: httpx.Response, limit: int = MAX_RESPONSE_BYTES) -> bytes:
    """Stream-read an httpx response up to `limit` bytes, raising EndpointError if exceeded."""
    cl = resp.headers.get("content-length", "")
    if cl.isdigit() and int(cl) > limit:
        raise EndpointError(f"endpoint response exceeds {limit // (1024 * 1024)} MB limit")
    chunks: list[bytes] = []
    seen = 0
    async for chunk in resp.aiter_bytes():
        seen += len(chunk)
        if seen > limit:
            raise EndpointError(f"endpoint response exceeds {limit // (1024 * 1024)} MB limit")
        chunks.append(chunk)
    return b"".join(chunks)


async def models(s: dict) -> list[str]:
    """The endpoint's own model list: Ollama's /api/tags, Anthropic's /v1/models, or /models."""
    url = s["base_url"] + {"ollama": "/api/tags", "anthropic": "/v1/models"}.get(s["kind"], "/models")
    validate_connect_url(url)
    try:
        async with httpx.AsyncClient(timeout=10, follow_redirects=False) as c:
            async with c.stream("GET", url, params={"limit": 1000} if s["kind"] == "anthropic" else None,
                                headers=headers(s)) as r:
                status = r.status_code
                raw = await read_response_limited(r) if status == 200 else b""
    except httpx.HTTPError as exc:
        # Name the URL: with the base URL left blank the page never showed which one was tried.
        hint = " - is Ollama running (ollama serve)?" if s["kind"] == "ollama" and not is_remote(url) else ""
        raise EndpointError(f"{url} did not answer ({type(exc).__name__}){hint}") from exc
    if status != 200:
        raise EndpointError(f"{url} answered {status}")
    try:
        body = json.loads(raw.decode("utf-8"))
        if not isinstance(body, dict):
            raise EndpointError(f"{url} returned unexpected non-object JSON")
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise EndpointError(f"{url} returned invalid JSON ({type(exc).__name__})") from exc
    rows = body.get("models") if s["kind"] == "ollama" else body.get("data")
    names = [m.get("name") or m.get("model") or m.get("id") for m in (rows or []) if isinstance(m, dict)]
    return sorted({n for n in names if n})


async def test(s: dict) -> dict:
    """One tiny request - no customer data, only "Reply with the word OK." - and how long it
    took. Never raises: the page shows what went wrong. A saved profile's result is its health."""
    if not s.get("model"):
        return {"ok": False, "error": "name the model first"}
    msgs = [{"role": "user", "content": "Reply with the word OK."}]
    if s["kind"] == "ollama":
        payload = {"model": s["model"], "messages": msgs, "stream": False, "think": bool(s.get("think")),
                   "options": {"num_predict": 20, "temperature": 0}}
    else:
        payload = {"model": s["model"], "messages": msgs, "max_tokens": 20, "temperature": 0}
    started = time.monotonic()
    try:
        validate_connect_url(chat_url(s))
        async with httpx.AsyncClient(timeout=timeout(s), follow_redirects=False) as c:
            async with c.stream("POST", chat_url(s), json=payload, headers=headers(s)) as r:
                status = r.status_code
                raw = await read_response_limited(r) if status == 200 else b""
    except (httpx.HTTPError, EndpointError) as exc:
        out = {"ok": False, "error": f"{type(exc).__name__}: {exc}"[:300], "seconds": round(time.monotonic() - started, 2)}
        record(s.get("id"), False, out["error"], out["seconds"], by="test")
        return out
    seconds = round(time.monotonic() - started, 2)
    out = None
    if status != 200:
        out = {"ok": False, "error": f"{chat_url(s)} answered {status}", "seconds": seconds}
    else:
        try:
            body = json.loads(raw.decode("utf-8"))
            if s["kind"] == "ollama":
                reply = (body.get("message") or {}).get("content")
            elif s["kind"] == "anthropic":
                reply = "".join(b.get("text", "") for b in body["content"] if b.get("type") == "text")
            else:
                reply = body["choices"][0]["message"]["content"]
            reply = reply or ""
            out = {"ok": True, "seconds": seconds, "reply": reply.strip()[:80]}
        except (ValueError, KeyError, IndexError, TypeError):
            out = {"ok": False, "error": "the answer was not a chat completion", "seconds": seconds}
    record(s.get("id"), out["ok"], out.get("error", ""), seconds, by="test")
    return out
