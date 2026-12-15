import os

DATA_DIR = os.environ.get("DATA_DIR", "/data")

# Login accounts and the session secret live apart from customer data
# (2026-10-14, CLAUDE.md gotcha #41): resetting, backing up or handing over
# DATA_DIR never touches who can sign in, and the two can be permissioned
# separately. The default is a sibling of DATA_DIR - /data -> /auth, which
# docker-compose mounts as its own volume - rather than a fixed path, so a
# test that points DATA_DIR at a scratch store gets a scratch auth store
# beside it and can never write a throwaway account into the real one.
AUTH_DIR = os.environ.get("AUTH_DIR") or os.path.join(
    os.path.dirname(os.path.abspath(DATA_DIR.rstrip("/\\") or "/")) or "/", "auth")

# Every uploaded log is interpreted and stored in ONE fixed zone: GMT+7.
# A timestamp carrying an offset ("...Z", "...+00:00") is converted into it;
# a timestamp carrying none is taken to already be in it. So `raw_events.ts`
# is always GMT+7 wall-clock time, and comparing two rows from two log sources is
# always valid - which is the whole point, because the deliverable is a
# timeline. `ts_raw` still keeps the source text verbatim, and the
# `timezone-unconfirmed` flag still records that the source never stated a
# zone and this assumption was applied (FR-1.6).
#
# Two spellings of the same thing: DuckDB resolves the named zone through
# ICU, Python uses the fixed offset so the image needs no tzdata. Asia/Bangkok
# has been +07:00 with no DST since 1920, so they cannot disagree.
EVENT_TZ_NAME = "Asia/Bangkok"
EVENT_TZ_OFFSET_HOURS = 7
# Appended when a stored (naive) ts is rendered, so nothing downstream - the
# analyst, or the model writing the narrative - has to guess the zone.
EVENT_TZ_SUFFIX = "+07:00"

# Login (FR-1, app/services/access/auth.py). A session lasts one working shift;
# SESSION_SECRET signs the cookie and, when unset, is generated once and kept
# in AUTH_DIR so sessions survive a container restart.
SESSION_HOURS = int(os.environ.get("SESSION_HOURS", "12"))
# Failed sign-ins allowed per account, and across every account together, in
# one window (docs/specs/login_hardening_design.md). Per account, not per address:
# behind Docker the server sees the bridge gateway as every client (CLAUDE.md
# gotcha #28), so an address limit would throttle everyone as one.
LOGIN_MAX_FAILURES = int(os.environ.get("LOGIN_MAX_FAILURES", "5"))
LOGIN_GLOBAL_MAX_FAILURES = int(os.environ.get("LOGIN_GLOBAL_MAX_FAILURES", "60"))
LOGIN_WINDOW_SECONDS = int(os.environ.get("LOGIN_WINDOW_SECONDS", "900"))

# Reverse-proxy IP/CIDR allowlist (comma-separated, e.g. "127.0.0.1,::1,10.0.0.0/8").
# Only requests from trusted proxies (or direct TLS / https PUBLIC_URL) may promote
# X-Forwarded-Proto to HTTPS for HSTS and Secure cookies.
TRUSTED_PROXY_IPS = os.environ.get("TRUSTED_PROXY_IPS", "127.0.0.1,::1").strip()

# Per-user sliding-window rate limits (requests per minute; 0 disables).
RATE_LIMIT_HEAVY_PER_MIN = max(0, int(os.environ.get("RATE_LIMIT_HEAVY_PER_MIN", "60")))
RATE_LIMIT_AI_PER_MIN = max(0, int(os.environ.get("RATE_LIMIT_AI_PER_MIN", "60")))

# How many cases the pipeline processes at once (services/store/jobs.py). More wait
# in a queue: each ingest holds a DuckDB and a file stream, and ten at once is
# an out-of-memory kill rather than ten times the speed.
JOB_WORKERS = max(1, int(os.environ.get("JOB_WORKERS", "2")))
# Run each case pipeline in an isolated worker subprocess (services/ingest/worker.py)
# so a DuckDB / EVTX out-of-memory kill or native crash cannot take down FastAPI.
JOB_SUBPROCESS = os.environ.get("JOB_SUBPROCESS", "0").strip().lower() in ("1", "true", "yes")
JOB_SUBPROCESS_TIMEOUT = max(60, int(os.environ.get("JOB_SUBPROCESS_TIMEOUT", "3600")))

# Per-connection DuckDB resource guards (services/store/db.py): spill cleanly to
# DATA_DIR/tmp/duckdb_spill instead of exhausting container RAM on large ingests.
DUCKDB_MEMORY_LIMIT = os.environ.get("DUCKDB_MEMORY_LIMIT", "2GB").strip()
DUCKDB_THREADS = max(0, int(os.environ.get("DUCKDB_THREADS", "0")))

# Offline threat-intel feed staleness threshold in days (services/detection/intel.py).
INTEL_STALE_DAYS = max(1, int(os.environ.get("INTEL_STALE_DAYS", "14")))

# The Overview compares mean time to contain (finding created -> Contained, true
# positives only) with this target, in hours (IAI-65).
MTTC_TARGET_HOURS = float(os.environ.get("MTTC_TARGET_HOURS", "4"))
# Where "can't sign in?" points on the login page (FR-1.2) - a mailto: or a
# helpdesk URL. Empty shows the instruction without a link.
IT_CONTACT_URL = os.environ.get("IT_CONTACT_URL", "")

# Sign in with Google (docs/specs/google_login.md, gotcha #82): OpenID Connect's
# authorization code flow with PKCE, the server talking to Google itself. Off
# unless all four are set. PUBLIC_URL is the address analysts open (no trailing
# slash) - the redirect URI registered at Google is PUBLIC_URL +
# /api/auth/google/callback and must match it exactly, so it is not guessed
# from the request (behind a proxy that would read http://...).
# GOOGLE_ALLOWED_DOMAINS: the Google Workspace domains whose people may sign
# in, comma separated; one who has no account yet gets one as an analyst.
GOOGLE_CLIENT_ID = os.environ.get("GOOGLE_CLIENT_ID", "").strip()
GOOGLE_CLIENT_SECRET = os.environ.get("GOOGLE_CLIENT_SECRET", "").strip()
GOOGLE_ALLOWED_DOMAINS = tuple(sorted({d.strip().lower().lstrip("@")
                                       for d in os.environ.get("GOOGLE_ALLOWED_DOMAINS", "").split(",")
                                       if d.strip()}))
PUBLIC_URL = os.environ.get("PUBLIC_URL", "").strip().rstrip("/")

# FR-2.2: 10 GB per file, measured after decompression (see routers/upload.py).
MAX_UPLOAD_BYTES = int(os.environ.get("MAX_UPLOAD_BYTES", str(10 * 1024 * 1024 * 1024)))  # 10GB
# FR-2.2: refuse an upload unless the data disk has this many times its size
# free. An upload is on disk twice before it is processed (Starlette's spool
# file + the raw copy), then DuckDB adds its own, so 2.5x is not padding.
UPLOAD_DISK_FACTOR = float(os.environ.get("UPLOAD_DISK_FACTOR", "2.5"))

# Cap on rows ingested per file; 0 = no cap. Memory is bounded by the staging
# CSV and DuckDB's reader, not by this - the BATCH_SIZE knob that used to sit
# here claimed to bound memory and had had no reader since the staging-CSV
# rewrite, so it was removed rather than left to mislead.
#
# Setting this is not free: it forces every CSV onto the Python ingest path
# (see pipeline.process_case), which decodes differently from the SQL fast
# path - different timestamp formats tried, `program`/`hostname` populated -
# so the same file can produce different findings depending on this value.
# Leave it at 0 unless you are deliberately sampling a huge file.
MAX_ROWS = int(os.environ.get("MAX_ROWS", "0"))

# Which LLM reviews the suggestions (triage.py) and drafts the report summary
# (report_summary.py): the profile made active on the LLM page, and nothing else
# (llm_settings.active(), docs/specs/manage_llm.md M-D9). Until 2026-11-27 `.env`
# chose one while no profile was active (LLM_PROVIDER, OLLAMA_BASE_URL /
# OLLAMA_MODEL - the Ollama on this PC - or GROQ_*); the user moved the AI to the
# cloud that day, so no profile active means the AI is off, with the reason on the
# case (gotcha #93). What follows are the limits a profile does not set itself.

# An Ollama profile is spoken through Ollama's NATIVE chat endpoint (/api/chat),
# not its OpenAI-compatible /v1 one, and the reason is not style:
# /v1/chat/completions has no way to set the context window, ignores an
# "options" block if you send one anyway, and silently truncates the prompt to
# the server default of 4096 - measured as a 12,809-character prompt arriving
# as 2,050 tokens with the SYSTEM prompt (the first message, so the first thing
# dropped) gone. The native endpoint takes options.num_ctx (llm._to_ollama).
# An Ollama profile's context window when it sets none.
OLLAMA_NUM_CTX = int(os.environ.get("OLLAMA_NUM_CTX", "16384"))
# A model served by Ollama loads on its first call and writes tens of tokens a
# second, wherever it runs (llm_settings.timeout).
OLLAMA_TIMEOUT = float(os.environ.get("OLLAMA_TIMEOUT", "600"))

# A hosted OpenAI-compatible profile's answer budget when it sets none: 950 is
# where Groq's qwen3.8-27b 1000 output-tokens-per-minute cap lands (gotcha #5) -
# asking for more stops the answer mid-JSON with finish_reason=length.
OPENAI_MAX_COMPLETION_TOKENS = int(os.environ.get("MAX_COMPLETION_TOKENS", "950"))
# How long a hosted API gets (Groq's 90 s); an Ollama gets OLLAMA_TIMEOUT.
LLM_REMOTE_TIMEOUT = float(os.environ.get("GROQ_TIMEOUT", "90"))

# An Ollama profile's answer budget when it sets none: a model served by Ollama
# pays no per-minute tax; qwen3.5:9b wrote 3000 (2026-10-14).
OLLAMA_MAX_COMPLETION_TOKENS = int(os.environ.get("OLLAMA_MAX_COMPLETION_TOKENS", "3000"))
# Reproducible output: greedy decoding with a fixed seed, so
# the same case, model and prompt give the same text - an evidence report
# that changes on every click cannot be cited. Verified on Ollama 0.34.1:
# two runs at temperature 0 / seed 42 were byte-identical.
OLLAMA_TEMPERATURE = float(os.environ.get("OLLAMA_TEMPERATURE", "0"))
OLLAMA_SEED = int(os.environ.get("OLLAMA_SEED", "42"))

# The AI's review of each suggestion while a case is processed (triage.py,
# docs/specs/ai_triage.md). Off only where no model is wanted at all.
TRIAGE_ENABLED = os.environ.get("TRIAGE_ENABLED", "1").strip().lower() not in ("0", "false", "no", "")
# Suggestions per model call (docs/specs/ai_review_coverage.md C-D5: measured, see gotcha #71).
TRIAGE_BATCH = max(1, int(os.environ.get("TRIAGE_BATCH", "5")))

# Post-close task data retention policy (services/case/retention.py).
# Default is 30 days after Close Task; configurable in Settings (admin/superadmin)
# and per-task override / Legal Hold (manager/superadmin).
RETENTION_ENABLED = os.environ.get("RETENTION_ENABLED", "1").strip().lower() not in ("0", "false", "no", "")
RETENTION_DEFAULT_DAYS = max(1, min(3650, int(os.environ.get("RETENTION_DEFAULT_DAYS", "30"))))
RETENTION_SWEEP_INTERVAL_SECONDS = max(60, int(os.environ.get("RETENTION_SWEEP_INTERVAL_SECONDS", "3600")))
