import logging
import os
import re
import time
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import urlparse

import duckdb
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles

from .routers import ai_forensic as ai_forensic_router
from .routers import auth as auth_router
from .routers import cases as cases_router
from .routers import llm as llm_router
from .routers import companies as companies_router
from .routers import findings as findings_router
from .routers import overview as overview_router
from .routers import report as report_router
from .routers import rules as rules_router
from .routers import upload as upload_router
from .routers import users as users_router
from . import config
from .services.access import auth, authz, ratelimit
from .services.report import report, report_skeleton
from .services.store import jobs, metrics, storage


log = logging.getLogger("forensic")


def _configure_logging() -> None:
    root = logging.getLogger()
    if not root.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
        root.addHandler(handler)
        root.setLevel(logging.INFO)
    forensic_log = logging.getLogger("forensic")
    if forensic_log.level == logging.NOTSET:
        forensic_log.setLevel(logging.INFO)


def on_startup():
    _configure_logging()
    # Accounts belong in AUTH_DIR, not beside customer data (config.py).
    stray = [n for n in ("users.json", "session_secret") if (Path(config.DATA_DIR) / n).exists()]
    if stray:
        log.warning(
            "%s found in DATA_DIR (%s) - accounts now live in AUTH_DIR (%s) and these are "
            "not read; move them there or delete them", ", ".join(stray), config.DATA_DIR,
            config.AUTH_DIR)
    google = {"GOOGLE_CLIENT_ID": config.GOOGLE_CLIENT_ID, "GOOGLE_CLIENT_SECRET": config.GOOGLE_CLIENT_SECRET,
              "GOOGLE_ALLOWED_DOMAINS": config.GOOGLE_ALLOWED_DOMAINS, "PUBLIC_URL": config.PUBLIC_URL}
    missing = [k for k, v in google.items() if not v]
    if missing and len(missing) < len(google):
        # Half set up is off, not a guess at the rest (docs/specs/google_login.md).
        log.warning(
            "Sign in with Google is off: %s not set", ", ".join(missing))
    legacy = storage.ensure_root()
    if legacy:
        # Cases in the pre-2026-10-14 flat layout are invisible until moved
        # into their customers' stores - say so instead of showing an empty app.
        log.warning(
            "%s customer/case record(s) are still in the old shared layout and are not "
            "shown; adding customers or cases is refused until you run: "
            "python tools/migrate_to_customers.py --apply", legacy)
    # Sweep stale DuckDB spill files and orphaned temp files before workers start.
    swept = storage.sweep_tmp()
    if swept:
        log.info("startup temp sweep removed %d stale item(s)", swept)
    # Start the pipeline workers, and queue again whatever a previous run
    # left unfinished (services/store/jobs.py). Not while the store is in the
    # old layout: those cases are not visible to it.
    if not legacy:
        jobs.start()
        # And the AI reviews a stop cut short: only what has no advice yet is sent again
        # (services/ai/triage.py, docs/specs/ai_review_coverage.md C-D4).
        from .services.ai import triage
        triage.resume()
        from .services.case import retention
        retention.start()


def on_shutdown():
    # A deliberate stop (deploy, reboot): running jobs give their attempt back, so
    # only a stop nobody announced counts against a file (services/store/jobs.py).
    from .services.case import retention
    retention.stop()
    from .services.ai import triage
    triage.stop()
    jobs.stop()


# Starlette 1.0 dropped @app.on_event; startup and shutdown run from the lifespan.
@asynccontextmanager
async def lifespan(_app: FastAPI):
    on_startup()
    yield
    on_shutdown()


app = FastAPI(title="Forensic Analyzer", lifespan=lifespan)

STATIC_DIR = Path(__file__).resolve().parent.parent / "static"

app.include_router(auth_router.router)
app.include_router(upload_router.router)
app.include_router(cases_router.router)
app.include_router(findings_router.router)
app.include_router(companies_router.router)
app.include_router(companies_router.tasks_router)
app.include_router(overview_router.router)
app.include_router(rules_router.router)
app.include_router(users_router.router)
app.include_router(users_router.settings_router)
app.include_router(report_router.router)
app.include_router(llm_router.router)
app.include_router(ai_forensic_router.router)


# Everything under /api needs a signed-in user except what the login page
# itself calls. The page and its bundle stay public - they hold no data, and
# the login form is part of them.
# Sign in with Google's two steps are the browser's way in, so they are open too
# (routers/auth.py; docs/specs/google_login.md).
PUBLIC_API = {"/api/health", "/api/ready", "/api/auth/login", "/api/auth/config",
              "/api/auth/google/start", "/api/auth/google/callback"}
# Interactive API docs & OpenAPI schema require a signed-in session (not public).
PROTECTED_DOCS = {"/docs", "/docs/oauth2-redirect", "/redoc", "/openapi.json"}
# What a signed-in account may call whatever its role: who it is, and signing out.
SELF_API = {"/api/auth/me", "/api/auth/logout", "/api/auth/password"}
_STATE_CHANGING = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_REQ_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")

_HEAVY_RATE_PATTERNS = (
    re.compile(r"^/api/upload$"),
    re.compile(r"^/api/cases/merge$"),
    re.compile(r"^/api/cases/[^/]+/(?:reprocess|verify)$"),
    re.compile(r"^/api/cases/[^/]+/mapping/correct$"),
    re.compile(r"^/api/companies/[^/]+/projects/[^/]+/report/final$"),
)
_AI_RATE_PATTERNS = (
    re.compile(r"^/api/llm/(?:test|models)$"),
    re.compile(r"^/api/enrichment/(?:lookup|test)$"),
    re.compile(r"^/api/cases/[^/]+/ai-review$"),
    re.compile(r"^/api/cases/[^/]+/mapping/ask-ai$"),
    re.compile(r"^/api/cases/[^/]+/parser/(?:draft|apply)$"),
    re.compile(r"^/api/cases/[^/]+/ai/"),
    re.compile(r"^/api/companies/[^/]+/(?:projects/[^/]+/)?ai/"),
    re.compile(r"^/api/companies/[^/]+/projects/[^/]+/report/draft$"),
)


def _rate_limit_bucket(method: str, norm_path: str) -> tuple[str, int] | None:
    if method != "POST":
        return None
    for pat in _HEAVY_RATE_PATTERNS:
        if pat.match(norm_path):
            return ("heavy", config.RATE_LIMIT_HEAVY_PER_MIN)
    for pat in _AI_RATE_PATTERNS:
        if pat.match(norm_path):
            return ("ai", config.RATE_LIMIT_AI_PER_MIN)
    return None


def _origin_tuple(url_str: str, *, strict_origin: bool = False) -> tuple[str, str, int] | None:
    try:
        u = urlparse(url_str)
        scheme = (u.scheme or "").lower()
        host = (u.hostname or "").lower()
        if scheme not in ("http", "https") or not host:
            return None
        if strict_origin and (u.username or u.password or u.query or u.fragment or u.path not in ("", "/")):
            return None
        port = u.port or (443 if scheme == "https" else 80)
    except ValueError:
        return None
    return (scheme, host, port)


def _allowed_origins(request: Request) -> set[tuple[str, str, int]]:
    allowed: set[tuple[str, str, int]] = set()
    req_orig = _origin_tuple(str(request.url))
    if req_orig:
        allowed.add(req_orig)
    host_hdr = (request.headers.get("host") or "").strip()
    if host_hdr:
        schemes = {request.url.scheme.lower()}
        if auth.is_https_request(request):
            schemes.add("https")
        for scheme in schemes:
            o = _origin_tuple(f"{scheme}://{host_hdr}")
            if o:
                allowed.add(o)
    if config.PUBLIC_URL:
        pub = _origin_tuple(config.PUBLIC_URL)
        if pub:
            allowed.add(pub)
    return allowed


def _csrf_mismatch(request: Request) -> JSONResponse | None:
    """Reject cross-site state-changing requests carrying a session cookie when Origin or
    Referer is present and does not match the request origin or PUBLIC_URL."""
    if request.method not in _STATE_CHANGING:
        return None
    if auth.COOKIE_NAME not in request.cookies:
        return None
    origin = (request.headers.get("origin") or "").strip()
    referer = (request.headers.get("referer") or "").strip()
    if not origin and not referer:
        return None
    allowed = _allowed_origins(request)
    if origin:
        if origin.lower() == "null":
            return JSONResponse({"detail": "Cross-site request rejected (origin mismatch)"}, status_code=403)
        parsed = _origin_tuple(origin, strict_origin=True)
        if parsed is None or parsed not in allowed:
            return JSONResponse({"detail": "Cross-site request rejected (origin mismatch)"}, status_code=403)
        return None
    parsed_ref = _origin_tuple(referer)
    if parsed_ref is None or parsed_ref not in allowed:
        return JSONResponse({"detail": "Cross-site request rejected (origin mismatch)"}, status_code=403)
    return None


@app.middleware("http")
async def require_login(request: Request, call_next):
    path = request.url.path
    norm_path = path.rstrip("/") or "/"
    # Enforce default / route body caps early on Content-Length for ALL POST/PUT/PATCH routes
    # (including public /api/auth/login), except /api/upload which checks auth first so disk
    # space is never revealed to unauthenticated callers.
    if request.method in ("POST", "PUT", "PATCH") and norm_path != "/api/upload":
        refused = _refuse_oversized_body(norm_path, request.headers.get("content-length", ""), request.method)
        if refused:
            return refused

    if (path.startswith("/api/") and norm_path not in PUBLIC_API) or norm_path in PROTECTED_DOCS:
        user = auth.user_from_token(request.cookies.get(auth.COOKIE_NAME))
        if user is None:
            return JSONResponse({"detail": "Sign-in required"}, status_code=401)
        csrf_refused = _csrf_mismatch(request)
        if csrf_refused is not None:
            return csrf_refused
        request.state.user = user
        # An account with no permissions sees nothing but who it is (IAI-14:
        # deny by default, NIST SP 800-53 AC-6). Admin holds only account:manage
        # (no data:read), so per-route authz.require() enforces strict separation
        # between system administration and customer data.
        if not authz.permissions(user) and norm_path not in SELF_API:
            return JSONResponse({"detail": "Your account has no role that may use this tool - "
                                           "ask an administrator"}, status_code=403)
        bucket_spec = _rate_limit_bucket(request.method, norm_path)
        if bucket_spec is not None:
            bucket, limit = bucket_spec
            rl_key = user.get("email") or (request.client.host if request.client else "unknown")
            allowed, retry_after = ratelimit.limiter.check(bucket, rl_key, limit)
            if not allowed:
                return JSONResponse(
                    {"detail": "Too many requests; please retry shortly"},
                    status_code=429,
                    headers={"Retry-After": str(retry_after)},
                )
        if request.method == "POST" and norm_path == "/api/upload":
            # Refused before the body is read: Starlette spools the whole upload
            # before the handler runs (gotcha #25), so a role that may not upload
            # must not cost 10 GB of disk first.
            if not authz.can(user, authz.UPLOAD):
                return JSONResponse({"detail": f"{user['email']} may not upload - it needs "
                                               f"{' or '.join(authz.NEEDS[authz.UPLOAD])}"}, status_code=403)
            refused = _refuse_oversized_upload(request)
            if refused:
                return refused
    return await call_next(request)


# The report's uploads (routers/report.py), refused from Content-Length before Starlette spools
# the body to disk - the handler's own limit comes too late for that (gotcha #25; code review,
# 2026-11-03: a 10 GB POST to report/final was written to temp disk before its 413).
_MB = 1024 * 1024
DEFAULT_BODY_LIMIT = 5 * _MB
BODY_LIMITS = [
    (re.compile(r"^/api/companies/[^/]+/projects/[^/]+/report/final$"), report.FINAL_MAX + _MB),
    (re.compile(r"^/api/companies/[^/]+/projects/[^/]+/report/draft$"), 2 * report.IMAGE_MAX + _MB),
    (re.compile(r"^/api/settings/report-skeleton$"), report_skeleton.MAX_BYTES + _MB),
]


def _body_limit_for(method: str, path: str) -> int | None:
    if method not in ("POST", "PUT", "PATCH"):
        return None
    norm = path.rstrip("/") or "/"
    if method == "POST" and norm == "/api/upload":
        return config.MAX_UPLOAD_BYTES + MULTIPART_SLACK
    if method == "POST":
        for pattern, limit in BODY_LIMITS:
            if pattern.match(norm):
                return limit
    return DEFAULT_BODY_LIMIT


def _refuse_oversized_body(path: str, length: str, method: str = "POST") -> JSONResponse | None:
    if not length.isdigit():
        return None   # no declared size: StreamBodyLimitMiddleware still enforces the cap
    limit = _body_limit_for(method, path)
    if limit is not None and int(length) > limit:
        return JSONResponse({"detail": f"the request is over {limit // _MB} MB"}, status_code=413)
    return None


# Added after require_login, so it wraps it: the headers go on the 401s too.
# Every asset is self-bundled in Vite (`static/`), so a strict CSP with no external
# origins works air-gapped and provides defense-in-depth against XSS and clickjacking.
SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Content-Security-Policy": (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data: blob:; "
        "font-src 'self' data:; "
        "connect-src 'self'; "
        "object-src 'none'; "
        "base-uri 'none'; "
        "frame-ancestors 'none'"
    ),
}


@app.middleware("http")
async def security_headers(request: Request, call_next):
    raw_id = (request.headers.get("x-request-id") or "").strip()
    req_id = raw_id if _REQ_ID_RE.match(raw_id) else uuid.uuid4().hex[:16]
    request.state.request_id = req_id
    t0 = time.monotonic()
    try:
        response = await call_next(request)
    except _StreamTooLarge:
        raise
    except duckdb.IOException as exc:
        if "lock" in str(exc).lower() or "conflict" in str(exc).lower():
            response = JSONResponse(
                {"detail": "Evidence database is temporarily busy; retry shortly", "request_id": req_id},
                status_code=409,
            )
        else:
            log.exception("[%s] DuckDB IO error on %s %s", req_id, request.method, request.url.path)
            response = JSONResponse(
                {"detail": "Database read error", "request_id": req_id},
                status_code=500,
            )
    except Exception:  # noqa: BLE001
        log.exception("[%s] Unhandled error on %s %s", req_id, request.method, request.url.path)
        response = JSONResponse(
            {"detail": "Internal server error", "request_id": req_id},
            status_code=500,
        )
    metrics.record_http(response.status_code)
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    if response.status_code >= 500 or elapsed_ms >= 5000:
        log.warning(
            "[%s] %s %s -> %s (%d ms)",
            req_id, request.method, request.url.path, response.status_code, elapsed_ms,
        )
    response.headers.setdefault("X-Request-ID", req_id)
    for name, value in SECURITY_HEADERS.items():
        response.headers.setdefault(name, value)
    if request.url.path.startswith("/static/assets/") and response.status_code == 200:
        response.headers.setdefault("Cache-Control", "public, max-age=31536000, immutable")
    if auth.is_https_request(request):
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    return response


class _StreamTooLarge(Exception):
    def __init__(self, limit: int):
        self.limit = limit


class StreamBodyLimitMiddleware:
    """Pure-ASGI streamed byte-counter middleware enforcing body size caps even when
    requests use `Transfer-Encoding: chunked` without a `Content-Length` header."""

    def __init__(self, asgi_app):
        self.asgi_app = asgi_app

    @staticmethod
    def _limit_for(method: str, path: str) -> int | None:
        return _body_limit_for(method, path)

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            await self.asgi_app(scope, receive, send)
            return
        limit = self._limit_for(scope.get("method", ""), scope.get("path", ""))
        if limit is None:
            await self.asgi_app(scope, receive, send)
            return

        seen = 0
        exceeded = False
        response_started = False

        async def guarded_receive():
            nonlocal seen, exceeded
            msg = await receive()
            if msg.get("type") == "http.request":
                seen += len(msg.get("body") or b"")
                if seen > limit:
                    exceeded = True
                    raise _StreamTooLarge(limit)
            return msg

        async def tracked_send(msg):
            nonlocal response_started
            if exceeded:
                return  # suppress Starlette's multipart 400 so we always answer 413
            if msg.get("type") == "http.response.start":
                response_started = True
            await send(msg)

        try:
            await self.asgi_app(scope, guarded_receive, tracked_send)
        except _StreamTooLarge:
            exceeded = True

        if exceeded and not response_started:
            req = Request(scope)
            raw_id = (req.headers.get("x-request-id") or "").strip()
            req_id = raw_id if _REQ_ID_RE.match(raw_id) else uuid.uuid4().hex[:16]
            metrics.record_http(413)
            resp = JSONResponse(
                {"detail": f"Request body exceeds limit ({limit // _MB} MB)", "request_id": req_id},
                status_code=413,
            )
            resp.headers.setdefault("X-Request-ID", req_id)
            for name, value in SECURITY_HEADERS.items():
                resp.headers.setdefault(name, value)
            if auth.is_https_request(req):
                resp.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
            await resp(scope, receive, send)


app.add_middleware(StreamBodyLimitMiddleware)


# Multipart framing (boundaries, part headers, the small form fields) that
# Content-Length counts on top of the file itself.
MULTIPART_SLACK = 64 * 1024


def _refuse_oversized_upload(request: Request) -> JSONResponse | None:
    """FR-2.2 before the body is read - see upload.capacity_problem() for why
    it cannot wait for the handler. Only for signed-in users, so the disk's
    free space is not told to anyone who asks."""
    length = request.headers.get("content-length", "")
    if not length.isdigit():
        return None  # no declared size; the handler's own limit still applies
    problem = upload_router.capacity_problem(max(0, int(length) - MULTIPART_SLACK))
    if problem is None:
        return None
    status, detail = problem
    return JSONResponse({"detail": detail}, status_code=status)


@app.exception_handler(storage.StoreNeedsMigration)
async def needs_migration(_request: Request, exc: storage.StoreNeedsMigration):
    return JSONResponse({"detail": str(exc)}, status_code=503)


@app.exception_handler(duckdb.IOException)
async def duckdb_io_error(request: Request, exc: duckdb.IOException):
    req_id = getattr(request.state, "request_id", None)
    if "lock" in str(exc).lower() or "conflict" in str(exc).lower():
        return JSONResponse(
            {"detail": "Evidence database is temporarily busy; retry shortly", "request_id": req_id},
            status_code=409,
        )
    log.exception("[%s] DuckDB IO error on %s %s", req_id, request.method, request.url.path)
    return JSONResponse({"detail": "Database read error", "request_id": req_id}, status_code=500)


def _dir_writable(path: Path) -> bool:
    try:
        path.mkdir(parents=True, exist_ok=True)
        probe = path / f".ready-{os.getpid()}-{uuid.uuid4().hex[:8]}"
        probe.write_bytes(b"")
        probe.unlink(missing_ok=True)
        return True
    except OSError:
        return False


@app.get("/api/health")
async def health():
    return {"status": "ok"}


@app.get("/api/ready")
def ready():
    """Readiness probe verifying storage writability, migration state, and worker liveness."""
    checks = {
        "data_dir_writable": _dir_writable(Path(config.DATA_DIR)),
        "auth_dir_writable": _dir_writable(Path(config.AUTH_DIR)),
        "migration_ok": storage.legacy_count() == 0,
        "workers_ok": jobs.workers_alive(),
    }
    ok = all(checks.values())
    return JSONResponse(
        {"status": "ready" if ok else "not_ready", "checks": checks},
        status_code=200 if ok else 503,
    )


@app.get("/api/metrics")
def get_metrics(request: Request, format: str | None = None):
    """Admin-only operational metrics (JSON by default, or Prometheus text exposition)."""
    try:
        authz.require(request.state.user, authz.ACCOUNTS)
    except authz.Forbidden as exc:
        raise HTTPException(403, str(exc))
    snap = metrics.snapshot()
    fmt = (format or "").strip().lower()
    if fmt == "prometheus":
        want_prom = True
    elif fmt == "json":
        want_prom = False
    else:
        accept = (request.headers.get("accept") or "").lower()
        idx_plain = accept.find("text/plain")
        idx_json = accept.find("application/json")
        want_prom = idx_plain != -1 and (idx_json == -1 or idx_plain < idx_json)
    if want_prom:
        return PlainTextResponse(
            metrics.render_prometheus(snap),
            media_type="text/plain; version=0.0.4; charset=utf-8",
        )
    return snap


app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.get("/")
async def index():
    index_path = STATIC_DIR / "index.html"
    if not index_path.is_file():
        return JSONResponse({"detail": "Frontend assets are not built"}, status_code=503)
    return FileResponse(
        str(index_path),
        headers={"Cache-Control": "no-cache, no-store, must-revalidate"},
    )
