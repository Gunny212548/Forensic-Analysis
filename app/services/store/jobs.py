"""Pipeline jobs: a bounded worker pool, and work that survives a restart.

Until now an upload ran its pipeline in whatever thread FastAPI's
BackgroundTasks handed it: five large uploads meant five DuckDB ingests at
once, and a container restart mid-run left the case `processing` forever,
because nothing remembered it had been started.

A job is one small file, `customers/<id>/jobs/<case_id>.json`. It is written
when the case is created - state `receiving` while an upload or merge is still
writing the evidence, `queued` once it is handed to the pool - and deleted when
the work ends (the outcome lives on the case manifest: `ready` or `failed`). So
"a job file exists" means "this case has not finished", and on startup
`recover()` decides what each one needs:

- `receiving`: the restart cut the upload off; the raw file is partial. The case
  is failed with that explanation (there is nothing to re-run).
- manifest already `ready` / `failed`: the process died between finishing the
  case and deleting the file. Nothing is re-run and nothing is overwritten; the
  stale file is removed.
- no manifest: the case was deleted (tools/prune_cases.py) while its job was
  waiting. The file is removed.
- otherwise queued again; custody records `requeued`.

Re-running is safe: process_case re-verifies the evidence digest, drops the
case DuckDB and starts clean (gotcha #28).

**What counts as an attempt.** `attempts` is raised when a worker starts a job and
the file says `running`. A job that was running when the process died is a
*suspect*: it may have caused the stop (out of memory) or merely been beside
the job that did. Suspects are therefore run alone, one at a time, so a second
failure can only be their own. A suspect that has stopped the process
MAX_ATTEMPTS times is abandoned; one that was merely beside the culprit finishes
alone and is never abandoned. A graceful shutdown (`stop()`, from the app's
shutdown hook: a deploy, a reboot) gives the attempt back - only a stop nobody
announced counts.

One process only. The queue is in memory and recovery assumes nothing else is
running a job - the same single-process assumption as the case locks in
storage.py. Do not run two workers of the app on one DATA_DIR.
"""

import heapq
import json
import logging
import os
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterator

from ... import config
from . import custody, storage

log = logging.getLogger("forensic.jobs")

MAX_ATTEMPTS = 3
RECEIVING, QUEUED = "receiving", "queued"


class JobActive(RuntimeError):
    """The case already has a job queued or running."""


_queued: set[str] = set()      # case ids waiting or running, so a job is never queued twice
_running: set[str] = set()     # case ids a worker is executing right now
_children: dict[str, subprocess.Popen] = {}  # active isolated worker subprocesses
_guard = threading.Lock()
_workers: list[threading.Thread] = []
_runner: Callable[[str, Path, str], None] | None = None
_stopping = False
_recovered = False

# Task-ordered priority queue + suspect exclusivity under one Condition:
# - Suspects run alone (priority 0, _active == 0).
# - Normal jobs are ordered by (task_created_at, enqueued_at, seq). A newer task never starts
#   while a strictly older task is still running or queued; multiple files of the SAME oldest
#   task still run concurrently up to JOB_WORKERS.
_gate = threading.Condition()
_pending: list[tuple[int, str, str, int, str, tuple[str, str]]] = []
_seq = 0
_active = 0
_excl = False
_running_tasks: dict[str, tuple[str, tuple[str, str]]] = {}  # case_id -> (task_created_at, task_key)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


# ------------------------------------------------------------------ job files

def _jobs_dir(case_id: str, create: bool = True) -> Path:
    d = storage.case_dir(case_id, "jobs")
    # A case nobody owns resolves to the never-created _unowned store; reading
    # or removing its job must not make that directory exist (storage.py).
    if create and d.parent.name != storage._UNOWNED:
        d.mkdir(parents=True, exist_ok=True)  # stores made before jobs existed lack it
    return d


def _job_path(case_id: str, create: bool = True) -> Path:
    return _jobs_dir(case_id, create) / f"{case_id}.json"


def _write(case_id: str, job: dict) -> None:
    path = _job_path(case_id)
    tmp = path.with_name(f"{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    try:
        tmp.write_text(json.dumps(job, indent=2), encoding="utf-8")
        storage._replace_retry(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def _read_path(path: Path) -> dict | None:
    for attempt in range(20):
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (FileNotFoundError, json.JSONDecodeError):
            return None
        except PermissionError:  # Windows: being swapped by a concurrent _write
            if attempt == 19:
                raise
            time.sleep(0.005 * (attempt + 1))


def _read(case_id: str) -> dict | None:
    return _read_path(_job_path(case_id, create=False))


_failed_cache: dict = {"at": 0.0, "data_dir": None, "count": 0}
_FAILED_CACHE_TTL = 10.0


def _finish(case_id: str) -> None:
    with _guard:
        keep_for_recovery = False
        if _stopping:
            m = storage.load_manifest(case_id)
            keep_for_recovery = m is not None and m.get("status") in ("queued", "processing")
        if not keep_for_recovery:
            try:
                _job_path(case_id, create=False).unlink(missing_ok=True)
            except OSError:
                log.exception("could not remove the job file of %s", case_id)
        _queued.discard(case_id)
        _running.discard(case_id)


def _job_files() -> Iterator[Path]:
    """Every job file, found by where it is, not by asking who owns the case -
    a job whose case is gone has no owner to ask."""
    root = storage.customers_dir()
    for store in (sorted(root.iterdir()) if root.is_dir() else []):
        if storage.valid_company_id(store.name):
            yield from sorted((store / "jobs").glob("case-*.json"))


def pending() -> list[str]:
    """Case ids that have a job file, in every customer's store."""
    return [p.stem for p in _job_files()]


# ---------------------------------------------------------------- submitting

def begin(case_id: str) -> None:
    """The case exists but its evidence is still arriving (upload, merge). If
    the process stops now, recover() fails the case instead of leaving it
    `queued` for ever."""
    storage.require_owner(case_id)
    _write(case_id, {"case_id": case_id, "state": RECEIVING, "attempts": 0,
                     "enqueued_at": _now()})


def cancel(case_id: str) -> None:
    """The upload or merge was refused: its job goes with it."""
    _job_path(case_id, create=False).unlink(missing_ok=True)


def _task_order(case_id: str, job: dict | None = None) -> tuple[str, str, tuple[str, str]]:
    """Return (task_created_at, enqueued_at, (company_id, project_id)) for task-first ordering."""
    manifest = storage.load_manifest(case_id) or {}
    company_id = str(manifest.get("company_id") or "")
    project_id = str(manifest.get("project_id") or "")
    enq = str((job or {}).get("enqueued_at") or manifest.get("created_at") or _now())
    task_ts = ""
    if company_id and project_id:
        proj = storage.load_project(company_id, project_id) or {}
        task_ts = str(proj.get("created_at") or "")
    if not task_ts:
        task_ts = str(manifest.get("created_at") or enq)
    return task_ts, enq, (company_id, project_id)


def _push(case_id: str, job: dict | None = None) -> None:
    global _seq
    suspect = bool((job or {}).get("suspect"))
    task_ts, enq, task_key = _task_order(case_id, job)
    with _gate:
        _seq += 1
        heapq.heappush(_pending, (0 if suspect else 1, task_ts, enq, _seq, case_id, task_key))
        _gate.notify_all()


def submit(case_id: str, path: Path, kind: str) -> None:
    """Record the job, then queue it. Returns at once. Starts the pool if
    nobody has (a submitted job must never sit in a queue nothing reads).
    A case that already has a job queued or running is refused, not
    overwritten: that file is the only record of the run in progress."""
    storage.require_owner(case_id)
    _ensure_workers()
    enq = _now()
    job = {"case_id": case_id, "state": QUEUED, "path": str(path), "kind": kind,
           "attempts": 0, "enqueued_at": enq}
    with _guard:
        if case_id in _queued:
            raise JobActive(f"{case_id} already has a job queued or running")
        _write(case_id, job)
        _queued.add(case_id)
    _push(case_id, job)


def _enqueue(case_id: str, job: dict | None = None) -> bool:
    with _guard:
        if case_id in _queued:
            return False
        _queued.add(case_id)
    _push(case_id, job)
    return True


# ------------------------------------------------------------------- workers

def _ensure_workers(n: int | None = None) -> None:
    with _guard:
        n = n or config.JOB_WORKERS
        while len(_workers) < n:
            t = threading.Thread(target=_work, name=f"job-worker-{len(_workers) + 1}", daemon=True)
            t.start()
            _workers.append(t)


def _can_start_top() -> bool:
    """True when `_pending[0]` may start now (caller holds `_gate`)."""
    if not _pending:
        return False
    if _stopping:
        return True  # drain cleanly on shutdown
    prio, task_ts, _enq, _s, _cid, task_key = _pending[0]
    if prio == 0:  # suspect runs alone
        return _active == 0
    if _excl:
        return False
    # Older-task-first: do not start a newer task while a strictly older task is still running.
    for rt_ts, rt_key in _running_tasks.values():
        if rt_key != task_key and (rt_ts, rt_key) < (task_ts, task_key):
            return False
    return True


def _take() -> tuple[str, bool, str, tuple[str, str]]:
    """Wait for and claim the next eligible job, atomically updating active/running state."""
    global _active, _excl
    with _gate:
        _gate.wait_for(_can_start_top)
        prio, task_ts, _enq, _s, case_id, task_key = heapq.heappop(_pending)
        if _stopping:
            return case_id, False, task_ts, task_key
        _active += 1
        if prio == 0:
            _excl = True
        _running_tasks[case_id] = (task_ts, task_key)
        return case_id, True, task_ts, task_key


def _leave(case_id: str) -> None:
    global _active, _excl
    with _gate:
        _active = max(0, _active - 1)
        _running_tasks.pop(case_id, None)
        if _active == 0:
            _excl = False
        _gate.notify_all()


def _work() -> None:
    while True:
        case_id, claimed, _task_ts, _task_key = _take()
        try:
            if not claimed or _stopping:  # shutting down: the job file stays and is recovered next start
                with _guard:
                    _queued.discard(case_id)
                continue
            try:
                job = _read(case_id)
                if job is None or job.get("state", QUEUED) != QUEUED:
                    with _guard:
                        _queued.discard(case_id)
                    continue
                if storage.load_manifest(case_id) is None:  # deleted while it waited
                    log.warning("job %s: the case no longer exists, dropping it", case_id)
                    _finish(case_id)
                    continue
                with _guard:
                    if _stopping:
                        _queued.discard(case_id)
                        continue
                    _running.add(case_id)
                    job["attempts"] = job.get("attempts", 0) + 1
                    job["running"] = True
                    job["started_at"] = _now()
                    _write(case_id, job)
                try:
                    (_runner or _default_runner)(case_id, Path(job["path"]), job["kind"])
                except Exception as exc:  # noqa: BLE001 - process_case reports its own; this is the backstop
                    log.exception("job %s raised", case_id)
                    storage.update_case(case_id, status="failed",
                                        error=f"{type(exc).__name__}: {exc}")
                _finish(case_id)
            finally:
                _leave(case_id)
        except Exception:  # noqa: BLE001 - a worker must outlive any single job
            log.exception("worker error on %s", case_id)
            with _guard:
                _queued.discard(case_id)
                _running.discard(case_id)


_WORKER_ENV_ALLOW = (
    "PATH", "PATHEXT", "SYSTEMROOT", "TEMP", "TMP", "TMPDIR",
    "LANG", "LC_ALL", "TZ", "PYTHONUTF8", "SIGMA_RULES", "SIGMA_GENERIC_RULES",
)


def _subprocess_env() -> dict[str, str]:
    """Strict allowlist environment for isolated ingest workers: never passes
    SESSION_SECRET, GOOGLE_CLIENT_SECRET, AUTH_DIR, or ABUSECH_AUTH_KEY."""
    env = {k: os.environ[k] for k in _WORKER_ENV_ALLOW if k in os.environ}
    env["DATA_DIR"] = str(config.DATA_DIR)
    env["MAX_ROWS"] = str(config.MAX_ROWS)
    env["DUCKDB_MEMORY_LIMIT"] = str(config.DUCKDB_MEMORY_LIMIT)
    env["DUCKDB_THREADS"] = str(config.DUCKDB_THREADS)
    env["TRIAGE_ENABLED"] = "0"
    env["FORENSIC_WORKER_SUBPROCESS"] = "1"
    return env


def _subprocess_runner(case_id: str, path: Path, kind: str) -> None:
    """Run pipeline.process_case in an isolated worker subprocess so an OOM kill
    or native crash cannot bring down the FastAPI API process."""
    with _guard:
        if _stopping:
            return
    repo_root = str(Path(__file__).resolve().parents[3])
    cmd = [sys.executable, "-m", "app.services.ingest.worker", case_id, str(path), kind]
    proc = subprocess.Popen(
        cmd,
        cwd=repo_root,
        env=_subprocess_env(),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    with _guard:
        if _stopping:
            terminate_now = True
        else:
            terminate_now = False
            _children[case_id] = proc
    if terminate_now:
        try:
            proc.terminate()
            proc.wait(timeout=2.0)
        except (OSError, subprocess.TimeoutExpired):
            try:
                proc.kill()
                proc.wait(timeout=2.0)
            except (OSError, subprocess.TimeoutExpired):
                pass
        return
    try:
        try:
            _out, err = proc.communicate(timeout=config.JOB_SUBPROCESS_TIMEOUT)
        except subprocess.TimeoutExpired:
            proc.kill()
            _out, err = proc.communicate()
            raise RuntimeError(
                f"Worker subprocess timed out after {config.JOB_SUBPROCESS_TIMEOUT}s"
            )
    finally:
        with _guard:
            _children.pop(case_id, None)

    rc = proc.returncode
    if _stopping:
        return
    if rc != 0:
        tail = (err or "").strip()[-1000:]
        if tail:
            log.error("worker subprocess %s exited %s: %s", case_id, rc, tail)
        manifest = storage.load_manifest(case_id) or {}
        if manifest.get("status") != "failed":
            hint = " (likely out-of-memory kill)" if rc in (-9, 137) else ""
            storage.update_case(
                case_id,
                status="failed",
                progress=None,
                error=f"Worker subprocess exited with code {rc}{hint} - check server logs for details",
            )
        return

    # Parent FastAPI owns the long-lived background AI triage thread; serialize with
    # case_lock so a concurrent delete cannot race triage enqueue after ready.
    with storage.case_lock(case_id):
        manifest = storage.load_manifest(case_id)
        if manifest is not None and manifest.get("status") == "ready":
            from ..ai import triage
            from ..ingest import universal
            flagged = manifest.get("flagged_count") or 0
            has_inf = universal.has_inferred(manifest)
            if flagged and not has_inf:
                triage.enqueue(case_id)
            else:
                triage.path(case_id).unlink(missing_ok=True)
                storage.update_case(case_id, ai_review=None)


def _default_runner(case_id: str, path: Path, kind: str) -> None:
    if config.JOB_SUBPROCESS:
        _subprocess_runner(case_id, path, kind)
        return
    from ..ingest import pipeline  # imported late: pipeline pulls in duckdb and the rules
    pipeline.process_case(case_id, path, kind)


# ------------------------------------------------------------ restart / stop

def stop(wait_timeout: float = 5.0) -> None:
    """The app is shutting down on purpose (deploy, reboot). Jobs still running
    give their attempt back, so only an unannounced stop counts against a file,
    and no worker starts anything new. Terminates active worker subprocesses
    and escalates to kill if they do not exit within `wait_timeout`."""
    global _stopping, _recovered
    with _guard:
        _stopping = True
        _recovered = False  # a later start() in this process recovers again
        for case_id in list(_running):
            job = _read(case_id)
            if job and job.get("running"):
                job["attempts"] = max(0, job.get("attempts", 1) - 1)
                job["running"] = False
                job["stopped_at"] = _now()
                _write(case_id, job)
        children = list(_children.values())
    with _gate:
        _gate.notify_all()
    for proc in children:
        try:
            proc.terminate()
        except OSError:
            pass
    if children:
        deadline = time.monotonic() + max(0.1, wait_timeout)
        for proc in children:
            rem = max(0.05, deadline - time.monotonic())
            try:
                proc.wait(timeout=rem)
            except subprocess.TimeoutExpired:
                try:
                    proc.kill()
                    proc.wait(timeout=2.0)
                except (OSError, subprocess.TimeoutExpired):
                    pass


def workers_alive() -> bool:
    """True when either workers have not been started yet (e.g. migration mode) or at least one is alive."""
    with _guard:
        if not _workers:
            return not _recovered
        return any(t.is_alive() for t in _workers)


def stats() -> dict:
    """Current job queue/worker counts and failed case count for `/api/metrics`."""
    now = time.monotonic()
    data_dir = str(config.DATA_DIR)
    with _guard:
        running = len(_running)
        queued = max(0, len(_queued) - running)
        alive = (not _recovered) if not _workers else any(t.is_alive() for t in _workers)
        cached_ok = (
            _failed_cache["data_dir"] == data_dir
            and (now - _failed_cache["at"]) < _FAILED_CACHE_TTL
        )
        failed_cases = _failed_cache["count"]
    if not cached_ok:
        failed_cases = sum(1 for m in storage.list_manifests() if m.get("status") == "failed")
        with _guard:
            _failed_cache["at"] = time.monotonic()
            _failed_cache["data_dir"] = data_dir
            _failed_cache["count"] = failed_cases
    return {
        "queued": queued,
        "running": running,
        "failed_cases": failed_cases,
        "workers_alive": alive,
    }


def recover() -> dict:
    """Decide what every job file left by a previous process needs (module
    docstring). Returns what it did, requeuing oldest tasks first across all customers."""
    out = {"requeued": [], "gave_up": [], "settled": [], "interrupted_uploads": [], "orphans": []}
    ready_to_queue: list[tuple[int, str, str, str, dict]] = []
    for path in _job_files():
        case_id = path.stem
        with _guard:
            if case_id in _queued:  # this process is already running it
                continue
        job = _read_path(path)
        if job is None:
            log.warning("job file %s is unreadable; left in place", path)
            continue
        manifest = storage.load_manifest(case_id)
        if manifest is None:
            log.warning("job %s: its case no longer exists; removing the job", case_id)
            path.unlink(missing_ok=True)
            out["orphans"].append(case_id)
            continue
        if manifest.get("status") in ("ready", "failed"):
            path.unlink(missing_ok=True)  # finished; only the cleanup was missed
            out["settled"].append(case_id)
            continue
        if job.get("state") == RECEIVING:
            storage.update_case(
                case_id, status="failed", progress=None,
                error="The application restarted before this evidence was completely "
                      "written (an upload or a merge was in progress), so the stored copy is "
                      "incomplete. Upload it, or merge, again.")
            custody.record(case_id, "upload_interrupted", "system",
                           reason="restart before the whole file was received")
            path.unlink(missing_ok=True)
            out["interrupted_uploads"].append(case_id)
            continue
        attempts = job.get("attempts", 0)
        was_running = bool(job.get("running"))
        if was_running and attempts >= MAX_ATTEMPTS:
            storage.update_case(
                case_id, status="failed", progress=None,
                error=f"The application stopped {attempts} times while it was processing this "
                      "case (after the first, with nothing else running), so the file itself is "
                      "the likely cause - for example running out of memory. Not retried again.")
            custody.record(case_id, "abandoned", "system", attempts=attempts,
                           reason="the application stopped repeatedly while processing it")
            path.unlink(missing_ok=True)
            out["gave_up"].append(case_id)
            continue
        if was_running:  # suspect: next run is alone (see module docstring)
            job["suspect"] = True
            job["running"] = False
            _write(case_id, job)
        storage.update_case(case_id, status="queued", progress=None)
        custody.record(case_id, "requeued", "system", attempts=attempts, suspect=was_running,
                       reason="restart while the case was queued or processing")
        task_ts, enq, _tkey = _task_order(case_id, job)
        ready_to_queue.append((0 if was_running else 1, task_ts, enq, case_id, job))
    ready_to_queue.sort(key=lambda item: (item[0], item[1], item[2], item[3]))
    for _prio, _tts, _enq, case_id, job in ready_to_queue:
        _enqueue(case_id, job)
        out["requeued"].append(case_id)
    return out


def start(workers: int | None = None, runner: Callable | None = None) -> dict:
    """Start the pool (once) and recover leftover jobs (once per process: a
    second call while jobs run must not requeue them)."""
    global _runner, _stopping, _recovered
    if runner is not None:
        _runner = runner
    _stopping = False
    _ensure_workers(workers)
    if _recovered:
        return {}
    _recovered = True
    result = recover()
    if any(result.values()):
        log.warning("job recovery: %s", {k: len(v) for k, v in result.items() if v})
    return result


def wait_idle(timeout: float = 30.0) -> bool:
    """Block until nothing is queued or running (tests)."""
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        with _guard:
            if not _queued:
                return True
        time.sleep(0.02)
    return False
