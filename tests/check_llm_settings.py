"""The LLM page (docs/specs/manage_llm.md, llm_settings.py, gotcha #89): model profiles like
ARTEX's - the AI off while none is active (M-D9, gotcha #93), creating, changing and deleting profiles, one active, a
key never coming back out (page, log), a profile off this PC refused until its activation is
confirmed, health from the last test or call, admin only, the change log's hash chain - and that
the model calls (llm._chat) go where the active profile says.

    python tests/check_llm_settings.py [repo dir] [--scratch DIR]

A throwaway DATA_DIR and AUTH_DIR, the real app through FastAPI's TestClient, and a stand-in
for Ollama, an OpenAI-compatible endpoint and Anthropic's Messages API on 127.0.0.1. No model,
no network.
"""
import argparse
import asyncio
import json
import os
import shutil
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ap = argparse.ArgumentParser()
ap.add_argument("repo", nargs="?", default=str(Path(__file__).resolve().parents[1]))
ap.add_argument("--scratch", default=None)
args = ap.parse_args()
scratch = Path(args.scratch or tempfile.mkdtemp(prefix="llm-settings-"))
shutil.rmtree(scratch, ignore_errors=True)
(scratch / "data").mkdir(parents=True)
(scratch / "auth").mkdir(parents=True)

seen: list[dict] = []


class StandIn(BaseHTTPRequestHandler):
    """Ollama's /api/chat and /api/tags; an OpenAI-compatible /v1/chat/completions and /v1/models
    (the latter wanting a key); Anthropic's Messages API under /anth (/anth/v1/messages, and
    /anth/v1/models wanting its x-api-key)."""

    def log_message(self, *a):
        pass

    def _send(self, code, body):
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        seen.append({"method": "GET", "path": self.path, "auth": self.headers.get("Authorization"),
                     "xkey": self.headers.get("x-api-key"), "version": self.headers.get("anthropic-version")})
        if self.path.startswith("/anth/v1/models"):
            if self.headers.get("x-api-key") != "sk-test-123":
                return self._send(401, {"error": "no key"})
            return self._send(200, {"data": [{"id": "claude-b"}, {"id": "claude-a"}]})
        if self.path == "/api/tags":
            return self._send(200, {"models": [{"name": "m2"}, {"name": "m1"}]})
        if self.path == "/v1/models":
            if self.headers.get("Authorization") != "Bearer sk-test-123":
                return self._send(401, {"error": "no key"})
            return self._send(200, {"data": [{"id": "o1"}]})
        self._send(404, {})

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
        seen.append({"method": "POST", "path": self.path, "auth": self.headers.get("Authorization"), "body": body,
                     "xkey": self.headers.get("x-api-key"), "version": self.headers.get("anthropic-version")})
        if self.path == "/anth/v1/messages":
            stop = "max_tokens" if body.get("max_tokens") == 7 else "end_turn"
            if body.get("tools"):
                return self._send(200, {"content": [{"type": "tool_use", "name": body["tools"][0]["name"],
                                                     "input": {"reviews": {"S1": "seen"}}}],
                                        "stop_reason": stop, "usage": {"input_tokens": 9, "output_tokens": 4}})
            return self._send(200, {"content": [{"type": "text", "text": "OK"}], "stop_reason": stop,
                                    "usage": {"input_tokens": 5, "output_tokens": 1}})
        if self.path == "/api/chat":
            return self._send(200, {"message": {"content": "OK"}, "done_reason": "stop",
                                    "prompt_eval_count": 3, "eval_count": 1})
        if self.path == "/v1/chat/completions":
            return self._send(200, {"choices": [{"message": {"content": "OK"}, "finish_reason": "stop"}],
                                    "usage": {}})
        self._send(404, {})


server = ThreadingHTTPServer(("127.0.0.1", 0), StandIn)
threading.Thread(target=server.serve_forever, daemon=True).start()
PORT = server.server_address[1]
LOCAL = f"http://127.0.0.1:{PORT}"

os.environ.update({
    "DATA_DIR": str(scratch / "data"), "AUTH_DIR": str(scratch / "auth"), "TRIAGE_ENABLED": "0",
    # Read until 2026-11-27; set here to prove nothing reads them now (M-D9).
    "LLM_PROVIDER": "ollama", "OLLAMA_BASE_URL": LOCAL, "OLLAMA_MODEL": "env-model", "GROQ_API_KEY": "",
})
sys.path.insert(0, args.repo)

from fastapi.testclient import TestClient  # noqa: E402

from app import config  # noqa: E402
from app.main import app  # noqa: E402
from app.services.access import auth  # noqa: E402
from app.services.ai import llm, llm_settings  # noqa: E402
from app.services.store import hashchain  # noqa: E402

KEY = "sk-test-123"
failures = 0


def check(name: str, ok: bool) -> None:
    global failures
    print(("  ok   " if ok else "  FAIL ") + name)
    failures += 0 if ok else 1


def signed_in(email: str) -> TestClient:
    c = TestClient(app, base_url="http://127.0.0.1")
    r = c.post("/api/auth/login", json={"email": email, "password": "correct horse battery"})
    assert r.status_code == 200, r.text
    return c


def chat(payload: dict) -> dict:
    async def go():
        async with llm._client() as client:
            return await llm._chat(client, payload)
    return asyncio.run(go())


def put(pid, **fields):
    return admin.put(f"/api/llm/profiles/{pid}", json=fields)


auth.create_account("setup", "admin@corp.test", "Admin", "admin", "correct horse battery")
auth.create_account("setup", "ana@corp.test", "Ana", "analyst", "correct horse battery")
admin, analyst = signed_in("admin@corp.test"), signed_in("ana@corp.test")

print("what is off this PC")
cases = {"http://127.0.0.1:11434": False, "http://10.1.2.3:8000/v1": False, "http://192.168.1.5": False,
         "http://host.docker.internal:11434": False, "http://ollama:11434": False, "http://lm.local:1234/v1": False,
         "http://[::1]:11434": False, "http://box.lan:8000": False, "https://api.groq.com/openai/v1": True,
         "http://8.8.8.8/v1": True, "https://llm.example.com/v1": True,
         "http://134744072/v1": True, "http://0x08080808/v1": True, "http://169.254.169.254/v1": True}
check("loopback, private, the Docker host, a single label and a local suffix are on the network; "
      "a public, numeric/hex IP, link-local metadata address or public name is not",
      all(llm_settings.is_remote(u) == want for u, want in cases.items()))

print("no profile: the AI is off - .env names no model (M-D9)")
check("nothing in use, though .env still sets LLM_PROVIDER / OLLAMA_MODEL", llm_settings.active() is None
      and llm.model() is None and llm.provider() is None)
page = admin.get("/api/llm").json()
check("the page: no profile, nothing active, nothing in use, the reason given", page["profiles"] == []
      and page["active"] is None and page["in_use"] is None and page["off_reason"] == llm_settings.OFF_REASON
      and "env" not in page and page["history"] == [])
seen.clear()
try:
    chat({"model": "whatever-the-caller-said", "messages": [{"role": "user", "content": "x"}], "max_tokens": 5})
    called = "no error"
except llm.AnalysisNotConfigured as exc:
    called = str(exc)
check("a model call is refused with the reason, and nothing is sent", called == llm_settings.OFF_REASON and seen == [])
try:
    llm._preflight()
    pre = "no error"
except llm.AnalysisNotConfigured as exc:
    pre = str(exc)
check("the review's and the summary's preflight say the same", pre == llm_settings.OFF_REASON)

print("admin only")
check("an analyst may not read the page", analyst.get("/api/llm").status_code == 403)
check("nor create, test, list or turn the AI off",
      analyst.post("/api/llm/profiles", json={"kind": "ollama", "base_url": LOCAL, "model": "x"}).status_code == 403
      and analyst.post("/api/llm/test", json={"kind": "ollama", "base_url": LOCAL, "model": "x"}).status_code == 403
      and analyst.post("/api/llm/models", json={"kind": "ollama", "base_url": LOCAL}).status_code == 403
      and analyst.post("/api/llm/off").status_code == 403)
check("the old way back to .env is gone", admin.post("/api/llm/use-env").status_code in (404, 405))

print("refused profiles")
bad = [{"kind": "x", "base_url": LOCAL, "model": "m"}, {"kind": "ollama", "base_url": "ftp://h", "model": "m"},
       {"kind": "ollama", "base_url": LOCAL, "model": ""}, {"kind": "openai", "base_url": "http://u:p@h.lan/v1", "model": "m"},
       {"kind": "openai", "base_url": "http://h.lan/v1?k=1", "model": "m"},
       {"kind": "ollama", "base_url": LOCAL, "model": "m", "num_ctx": 100},
       {"kind": "ollama", "base_url": LOCAL, "model": "m", "max_tokens": 10},
       {"kind": "ollama", "base_url": "", "model": "m"},
       {"kind": "openai", "base_url": "http://134744072/v1", "model": "m"},
       {"kind": "openai", "base_url": "http://0x08080808/v1", "model": "m"},
       {"kind": "openai", "base_url": "http://169.254.169.254/latest/meta-data", "model": "m"}]
check("unknown kind, non-http URL, no model, credentials or a query in the URL, a context or budget out of range, "
      "an Ollama with no URL (none on this PC): 400",
      all(admin.post("/api/llm/profiles", json=b).status_code == 400 for b in bad) and not llm_settings.store_path().exists())

print("profiles")
loc = admin.post("/api/llm/profiles", json={"name": "Local qwen", "kind": "ollama", "base_url": LOCAL + "/",
                                            "model": "m1", "num_ctx": 32768, "think": True}).json()
r = admin.post("/api/llm/profiles", json={"name": "LAN vLLM", "kind": "openai", "base_url": f"{LOCAL}/v1",
                                          "model": "o1", "api_key": KEY, "max_tokens": 1200})
check("created, with a key it says is set but does not hold", r.status_code == 200 and r.json()["key_set"] is True
      and KEY not in r.text)
lan = r.json()
groq = admin.post("/api/llm/profiles", json={"name": "Groq", "kind": "openai", "base_url": "https://api.groq.com/openai/v1",
                                             "model": "qwen/qwen3.8-27b"}).json()
check("a profile off this PC can be created (nothing is sent until it is active) and says so", groq["remote"] is True)
page = admin.get("/api/llm")
check("three cards, none active yet, the AI still off", len(page.json()["profiles"]) == 3 and page.json()["active"] is None
      and llm.model() is None)
check("the page never gets a key", KEY not in page.text)
check("the change log never holds a key", KEY not in llm_settings.log_path().read_text(encoding="utf-8"))
check("the store holds it, in AUTH_DIR",
      any(p.get("api_key") == KEY for p in json.loads(llm_settings.store_path().read_text())["profiles"])
      and str(llm_settings.store_path()).startswith(str(scratch / "auth")))
check("an Ollama profile keeps its context and thinking; a hosted one its budget",
      (loc["effective_num_ctx"], loc["think"], lan["effective_max_tokens"], lan["effective_num_ctx"]) == (32768, True, 1200, None))

print("one active")
r = admin.post(f"/api/llm/profiles/{lan['id']}/activate", json={})
check("a profile on this network is set active without a question", r.status_code == 200 and r.json()["active"] == lan["id"])
seen.clear()
chat({"model": "x", "messages": [{"role": "user", "content": "x"}], "max_tokens": 5, "_schema": {"type": "object"}})
check("the next model call goes there: /chat/completions, the key as a bearer, its model, no _schema",
      seen[-1]["path"] == "/v1/chat/completions" and seen[-1]["auth"] == f"Bearer {KEY}"
      and seen[-1]["body"]["model"] == "o1" and "_schema" not in seen[-1]["body"])
check("what a review line records: the model and its kind", (llm.model(), llm.provider()) == ("o1", "openai"))
check("its own answer budget", llm.max_tokens() == 1200)
check("a working call is its health", (llm_settings.health(lan["id"]) or {}).get("ok") is True
      and llm_settings.health(lan["id"])["by"] == "call")
admin.post(f"/api/llm/profiles/{loc['id']}/activate", json={})
seen.clear()
chat({"model": "x", "messages": [{"role": "user", "content": "x"}], "max_tokens": 5})
check("switched: the Ollama profile's context window and thinking go with the call",
      seen[-1]["path"] == "/api/chat" and seen[-1]["body"]["model"] == "m1"
      and seen[-1]["body"]["options"]["num_ctx"] == 32768 and seen[-1]["body"]["think"] is True)
check("an Ollama profile without a key sends none", seen[-1]["auth"] is None)
check("the usage line records the profile's context window, not .env's",
      chat({"model": "x", "messages": [{"role": "user", "content": "x"}], "max_tokens": 5})["usage"]["num_ctx"] == 32768)
proxied = admin.post("/api/llm/profiles", json={"name": "Ollama behind a proxy", "kind": "ollama", "base_url": LOCAL,
                                                "model": "m2", "api_key": KEY}).json()
admin.post(f"/api/llm/profiles/{proxied['id']}/activate", json={})
seen.clear()
chat({"model": "x", "messages": [{"role": "user", "content": "x"}], "max_tokens": 5})
check("an Ollama behind a proxy gets its key as a bearer on a real call, as Test sends it",
      seen[-1]["path"] == "/api/chat" and seen[-1]["auth"] == f"Bearer {KEY}" and seen[-1]["body"]["model"] == "m2")
admin.post(f"/api/llm/profiles/{loc['id']}/activate", json={})
admin.delete(f"/api/llm/profiles/{proxied['id']}")
r = admin.delete(f"/api/llm/profiles/{loc['id']}")
check("the active profile cannot be deleted (409)", r.status_code == 409 and llm.model() == "m1")

print("a profile off this PC")
r = admin.post(f"/api/llm/profiles/{groq['id']}/activate", json={})
check("activating it is refused until confirmed (409), naming the host", r.status_code == 409 and "api.groq.com" in r.text)
check("and the model in use did not change", llm.model() == "m1")
r = admin.post(f"/api/llm/profiles/{groq['id']}/activate", json={"confirm_remote": True})
check("confirmed: it is in use, said to be off this PC", r.status_code == 200 and r.json()["in_use"]["remote"] is True)
last = llm_settings.history()[-1]
check("the log says it was off this PC and confirmed, by whom", last["action"] == "activated" and last["remote"] is True
      and last["remote_confirmed"] is True and last["actor"] == "admin@corp.test")
check("a hosted endpoint gets the hosted timeout", llm_settings.timeout(llm_settings.active()) == config.LLM_REMOTE_TIMEOUT)
check("an Ollama off this PC (a tunnel) gets Ollama's timeout, not the hosted one",
      llm_settings.timeout({"kind": "ollama", "base_url": "https://x.trycloudflare.com"}) == config.OLLAMA_TIMEOUT
      != config.LLM_REMOTE_TIMEOUT)
admin.post(f"/api/llm/profiles/{lan['id']}/activate", json={})
r = put(lan["id"], name="LAN vLLM", kind="openai", base_url="https://llm.example.com/v1", model="o1")
check("moving the active profile off this PC is refused until confirmed (409)", r.status_code == 409
      and llm_settings.active()["base_url"] == f"{LOCAL}/v1")

print("the key: kept, removed, not inherited")
put(lan["id"], name="LAN vLLM", kind="openai", base_url=f"{LOCAL}/v1", model="o2")
check("left blank on the same endpoint, the key is kept", llm_settings.active()["api_key"] == KEY
      and llm_settings.active()["model"] == "o2" and llm_settings.history()[-1]["key_changed"] is False)
put(lan["id"], name="LAN vLLM", kind="openai", base_url=f"{LOCAL}/v1", model="o2", clear_key=True)
check("Remove the saved key removes it, and the log says so", llm_settings.active()["api_key"] == ""
      and llm_settings.history()[-1]["key_changed"] is True and llm_settings.history()[-1]["key_set"] is False)
put(lan["id"], name="LAN vLLM", kind="openai", base_url=f"{LOCAL}/v1", model="o2", api_key=KEY)
put(lan["id"], name="LAN vLLM", kind="openai", base_url="http://other.lan/v1", model="o2")
check("another endpoint does not inherit the key", llm_settings.active()["api_key"] == "")
put(lan["id"], name="LAN vLLM", kind="openai", base_url=f"{LOCAL}/v1", model="o1", api_key=KEY)

print("test connection and the model list")
t = admin.post("/api/llm/test", json={"kind": "openai", "base_url": f"{LOCAL}/v1", "model": "o1", "profile_id": lan["id"]}).json()
check("Test on a saved profile, the key left blank: its saved key stands in, OK, with the time",
      t["ok"] is True and t["reply"] == "OK" and seen[-1]["auth"] == f"Bearer {KEY}")
check("and the result is its health", llm_settings.health(lan["id"])["by"] == "test")
t = admin.post("/api/llm/test", json={"kind": "ollama", "base_url": LOCAL, "model": "m1"}).json()
check("an unsaved Ollama endpoint, its native /api/chat", t["ok"] is True and seen[-1]["path"] == "/api/chat")
check("a test sends no customer data", seen[-1]["body"]["messages"] == [{"role": "user", "content": "Reply with the word OK."}])
t = admin.post("/api/llm/test", json={"kind": "ollama", "base_url": "http://127.0.0.1:9", "model": "m1",
                                      "profile_id": loc["id"]}).json()
check("an endpoint that does not answer: not OK, with the reason, no error page", t["ok"] is False and bool(t["error"]))
check("and that profile's health says Failing", llm_settings.health(loc["id"])["ok"] is False)
m = admin.post("/api/llm/models", json={"kind": "ollama", "base_url": LOCAL}).json()
check("an Ollama's models, from /api/tags, sorted", m == {"models": ["m1", "m2"]})
m = admin.post("/api/llm/models", json={"kind": "openai", "base_url": f"{LOCAL}/v1", "profile_id": lan["id"]})
check("an OpenAI-compatible list, from /models with the profile's saved key", m.json() == {"models": ["o1"]})
m = admin.post("/api/llm/models", json={"kind": "openai", "base_url": f"{LOCAL}/v1"})
check("without the key it wants: 502 with the reason", m.status_code == 502 and "401" in m.text)

print("formats: Ollama, OpenAI Chat Completions, Anthropic - the base URL automatic")
nb = llm_settings.normalize_base_url
check("a URL pasted with its endpoint path is trimmed to the base: Ollama's /v1 (ARTEX's form), /chat/completions, /v1/messages",
      nb("ollama", "https://x.trycloudflare.com/v1") == "https://x.trycloudflare.com"
      and nb("ollama", "http://h:11434/api/chat/") == "http://h:11434"
      and nb("openai", "https://api.groq.com/openai/v1/chat/completions") == "https://api.groq.com/openai/v1"
      and nb("anthropic", "https://api.anthropic.com/v1/messages") == "https://api.anthropic.com")
check("a blank URL is the format's own: OpenAI's, Anthropic's",
      (nb("openai", None), nb("anthropic", " ")) == ("https://api.openai.com/v1", "https://api.anthropic.com"))
try:
    nb("ollama", "")
    blank_ollama = "accepted"
except llm_settings.Refused as exc:
    blank_ollama = str(exc)
check("an Ollama has no default - never the one on this PC (M-D10)", "needs its URL" in blank_ollama)
kinds = admin.get("/api/llm").json()["kinds"]
check("the page lists three formats, each with its default base URL - none for Ollama",
      [k["id"] for k in kinds] == ["ollama", "openai", "anthropic"] and kinds[0]["default_base_url"] == ""
      and kinds[2]["default_base_url"] == "https://api.anthropic.com")
art = admin.post("/api/llm/profiles", json={"kind": "ollama", "base_url": f"{LOCAL}/v1", "model": "m3"}).json()
check("an Ollama copied from ARTEX (base URL ending /v1) is saved as its base, spoken natively",
      art["base_url"] == LOCAL and art["remote"] is False)
cloud = admin.post("/api/llm/profiles", json={"kind": "anthropic", "base_url": "", "model": "claude-x", "api_key": KEY}).json()
check("an Anthropic profile with no URL: Anthropic's, off this PC, its own budget",
      cloud["base_url"] == "https://api.anthropic.com" and cloud["remote"] is True
      and cloud["effective_max_tokens"] == llm_settings.ANTHROPIC_MAX_TOKENS and cloud["kind_name"] == "Anthropic")
check("activating it is refused until confirmed (409)",
      admin.post(f"/api/llm/profiles/{cloud['id']}/activate", json={}).status_code == 409)
anth = admin.post("/api/llm/profiles", json={"kind": "anthropic", "base_url": f"{LOCAL}/anth/v1/messages",
                                             "model": "claude-x", "api_key": KEY}).json()
admin.post(f"/api/llm/profiles/{anth['id']}/activate", json={})
schema = {"type": "object", "properties": {"reviews": {"type": "object"}}, "required": ["reviews"]}
seen.clear()
out = chat({"model": "x", "messages": [{"role": "system", "content": "SYS"}, {"role": "user", "content": "U"}],
            "max_tokens": 50, "temperature": 0.2, "_schema": schema, "response_format": {"type": "json_object"}})
sent = seen[-1]
check("a real call goes to /v1/messages with x-api-key and the API version, never a bearer",
      sent["path"] == "/anth/v1/messages" and sent["xkey"] == KEY and sent["version"] == llm_settings.ANTHROPIC_VERSION
      and sent["auth"] is None)
check("the system prompt apart, the schema as the one tool the model must call, nothing of ours left",
      sent["body"]["system"] == "SYS" and sent["body"]["messages"] == [{"role": "user", "content": "U"}]
      and sent["body"]["tools"][0]["input_schema"] == schema
      and sent["body"]["tool_choice"] == {"type": "tool", "name": sent["body"]["tools"][0]["name"]}
      and not any(k.startswith("_") or k == "response_format" for k in sent["body"]) and sent["body"]["max_tokens"] == 50)
content, finish = llm._content_of(out)
check("the tool call's input comes back as the JSON text the callers parse",
      json.loads(content) == {"reviews": {"S1": "seen"}} and finish == "stop" and out["usage"]["total_tokens"] == 13)
out = chat({"model": "x", "messages": [{"role": "user", "content": "U"}], "max_tokens": 7, "_schema": schema})
check("an answer cut at max_tokens is 'length', as the callers judge truncation", llm._content_of(out)[1] == "length")
t = admin.post("/api/llm/test", json={"kind": "anthropic", "base_url": f"{LOCAL}/anth", "model": "claude-x",
                                      "profile_id": anth["id"]}).json()
check("Test on Anthropic: its text answer, the saved key standing in", t["ok"] is True and t["reply"] == "OK"
      and seen[-1]["xkey"] == KEY)
m = admin.post("/api/llm/models", json={"kind": "anthropic", "base_url": f"{LOCAL}/anth", "profile_id": anth["id"]}).json()
check("Anthropic's model list, from /v1/models with its key, sorted", m == {"models": ["claude-a", "claude-b"]}
      and seen[-1]["xkey"] == KEY)
admin.post(f"/api/llm/profiles/{lan['id']}/activate", json={})
for x in (art, cloud, anth):
    admin.delete(f"/api/llm/profiles/{x['id']}")

print("delete, and the AI turned off")
r = admin.delete(f"/api/llm/profiles/{groq['id']}")
check("a profile not in use is deleted", r.status_code == 200 and len(admin.get("/api/llm").json()["profiles"]) == 2)
check("an unknown profile is 404", admin.delete("/api/llm/profiles/llm-nope").status_code == 404
      and admin.post("/api/llm/profiles/llm-nope/activate", json={}).status_code == 404)
r = admin.post("/api/llm/off")
check("Turn the AI off: no profile active, no model in use", r.status_code == 200 and r.json()["active"] is None
      and r.json()["in_use"] is None and llm.model() is None and llm.provider() is None)
last = llm_settings.history()[-1]
check("the log says who turned it off and which profile was in use", last["action"] == "turned the AI off"
      and last["actor"] == "admin@corp.test" and last["profile"] == lan["id"])
check("the profiles stay for later", len(r.json()["profiles"]) == 2)
v = hashchain.verify(llm_settings.log_path())
check(f"the change log's hash chain holds ({len(llm_settings.history())} lines)", v.get("intact") is True)
check("and never held a key", KEY not in llm_settings.log_path().read_text(encoding="utf-8")
      and KEY not in llm_settings.health_path().read_text(encoding="utf-8"))

server.shutdown()
if not args.scratch:
    shutil.rmtree(scratch, ignore_errors=True)
print("\nLLM SETTINGS OK" if not failures else f"\n{failures} FAILED")
sys.exit(1 if failures else 0)
