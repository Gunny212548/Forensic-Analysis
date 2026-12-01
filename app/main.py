import logging
import re
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse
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
from .services.access import auth, authz
from .services.report import report, report_skeleton
from .services.store import jobs, storage


def on_startup():
    # Accounts belong in AUTH_DIR, not beside customer data (config.py).
    stray = [n for n in ("users.json", "session_secret") if (Path(config.DATA_DIR) / n).exists()]
    if stray:
        logging.getLogger("forensic").warning(
            "%s found in DATA_DIR (%s) - accounts now live in AUTH_DIR (%s) and these are "
            "not read; move them there or delete them", ", ".join(stray), config.DATA_DIR,
            config.AUTH_DIR)
    google = {"GOOGLE_CLIENT_ID": config.GOOGLE_CLIENT_ID, "GOOGLE_CLIENT_SECRET": config.GOOGLE_CLIENT_SECRET,
              "GOOGLE_ALLOWED_DOMAINS": config.GOOGLE_ALLOWED_DOMAINS, "PUBLIC_URL": config.PUBLIC_URL}
    missing = [k for k, v in google.items() if not v]
    if missing and len(missing) < len(google):
        # Half set up is off, not a guess at the rest (docs/specs/google_login.md).
        logging.getLogger("forensic").warning(
            "Sign in with Google is off: %s not set", ", ".join(missing))
    legacy = storage.ensure_root()
    if legacy:
        # Cases in the pre-2026-10-14 flat layout are invisible until moved
        # into their customers' stores - say so instead of showing an empty app.
        logging.getLogger("forensic").warning(
            "%s customer/case record(s) are still in the old shared layout and are not "
            "shown; adding customers or cases is refused until you run: "
            "python tools/migrate_to_customers.py --apply", legacy)
    # Start the pipeline workers, and queue again whatever a previous run
    # left unfinished (services/store/jobs.py). Not while the store is in the
    # old layout: those cases are not visible to it.
    if not legacy:
        jobs.start()
        # And the AI reviews a stop cut short: only what has no advice yet is sent again
        # (services/ai/triage.py, docs/specs/ai_review_coverage.md C-D4).
        from .services.ai import triage
        triage.resume()


def on_shutdown():
    # A deliberate stop (deploy, reboot): running jobs give their attempt back, so
    # only a stop nobody announced counts against a file (services/store/jobs.py).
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
app.include_router(report_router.router)
app.include_router(llm_router.router)
app.include_router(ai_forensic_router.router)


# Everything under /api needs a signed-in user except what the login page
# itself calls. The page and its bundle stay public - they hold no data, and
# the login form is part of them.
# Sign in with Google's two steps are the browser's way in, so they are open too
# (routers/auth.py; docs/specs/google_login.md).
PUBLIC_API = {"/api/health", "/api/auth/login", "/api/auth/config",
              "/api/auth/google/start", "/api/auth/google/callback"}
# What a signed-in account may call whatever its role: who it is, and signing out.
SELF_API = {"/api/auth/me", "/api/auth/logout", "/api/auth/password"}


@app.middleware("http")
async def require_login(request: Request, call_next):
    path = request.url.path
    if path.startswith("/api/") and path not in PUBLIC_API:
        user = auth.user_from_token(request.cookies.get(auth.COOKIE_NAME))
        if user is None:
            return JSONResponse({"detail": "Sign-in required"}, status_code=401)
        request.state.user = user
        # An account whose role may not read sees nothing but who it is (IAI-14:
        # deny by default, NIST SP 800-53 AC-6).
        if not authz.can(user, authz.READ) and path not in SELF_API:
            return JSONResponse({"detail": "Your account has no role that may use this tool - "
                                           "ask an administrator"}, status_code=403)
        if request.method == "POST" and path == "/api/upload":
            # Refused before the body is read: Starlette spools the whole upload
            # before the handler runs (gotcha #25), so a role that may not upload
            # must not cost 10 GB of disk first.
            if not authz.can(user, authz.UPLOAD):
                return JSONResponse({"detail": f"{user['email']} may not upload - it needs "
                                               f"{' or '.join(authz.NEEDS[authz.UPLOAD])}"}, status_code=403)
            refused = _refuse_oversized_upload(request)
            if refused:
                return refused
        if request.method == "POST":
            refused = _refuse_oversized_body(path, request.headers.get("content-length", ""))
            if refused:
                return refused
    return await call_next(request)


# The report's uploads (routers/report.py), refused from Content-Length before Starlette spools
# the body to disk - the handler's own limit comes too late for that (gotcha #25; code review,
# 2026-11-03: a 10 GB POST to report/final was written to temp disk before its 413).
_MB = 1024 * 1024
BODY_LIMITS = [
    (re.compile(r"^/api/companies/[^/]+/projects/[^/]+/report/final$"), report.FINAL_MAX + _MB),
    (re.compile(r"^/api/companies/[^/]+/projects/[^/]+/report/draft$"), 2 * report.IMAGE_MAX + _MB),
    (re.compile(r"^/api/settings/report-skeleton$"), report_skeleton.MAX_BYTES + _MB),
]


def _refuse_oversized_body(path: str, length: str) -> JSONResponse | None:
    if not length.isdigit():
        return None   # no declared size: the handler's own limit still applies
    for pattern, limit in BODY_LIMITS:
        if pattern.match(path) and int(length) > limit:
            return JSONResponse({"detail": f"the request is over {limit // _MB} MB"}, status_code=413)
    return None


# Added after require_login, so it wraps it: the headers go on the 401s too.
# Only what is certain to be safe for this bundle: no framing (the review and
# lifecycle buttons must not sit under an attacker's page), no MIME sniffing,
# no referrer to other sites. A script-src CSP is not here - it has not been
# tried against the built bundle in a browser (docs/specs/login_hardening_design.md).
SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "same-origin",
    "Content-Security-Policy": "frame-ancestors 'none'",
}


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    for name, value in SECURITY_HEADERS.items():
        response.headers.setdefault(name, value)
    return response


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


@app.get("/api/health")
async def health():
    return {"status": "ok"}


app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.get("/")
async def index():
    return FileResponse(str(STATIC_DIR / "index.html"))
