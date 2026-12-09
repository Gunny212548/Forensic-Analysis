"""Cross-process + reentrant-thread advisory file locking.

Protects read-modify-write files (`hashchain` JSONL logs, `finding_ids`
registries, and case manifests) across both FastAPI threads and isolated OS
worker subprocesses (`JOB_SUBPROCESS=1`).

Uses a sidecar `<path>.lock` file so atomic `os.replace()` on the target file
never breaks the lock inode, and tracks per-thread hold depth so nested calls
on the same path (e.g. `finding_ids.ensure` -> `hashchain.append_many`) are
reentrant without deadlocking.
"""

from __future__ import annotations

import contextlib
import errno
import os
import threading
import time
from pathlib import Path

try:
    import fcntl as _fcntl
except ImportError:  # Windows
    _fcntl = None  # type: ignore[assignment]

try:
    import msvcrt as _msvcrt
except ImportError:  # POSIX
    _msvcrt = None  # type: ignore[assignment]

_guard = threading.Lock()
_thread_locks: dict[str, threading.RLock] = {}
_local = threading.local()


def _rlock_for(key: str) -> threading.RLock:
    with _guard:
        lk = _thread_locks.get(key)
        if lk is None:
            lk = threading.RLock()
            _thread_locks[key] = lk
        return lk


def _os_lock(fh) -> None:
    if _fcntl is not None:
        _fcntl.flock(fh.fileno(), _fcntl.LOCK_EX)
    elif _msvcrt is not None:
        fh.seek(0)
        if os.fstat(fh.fileno()).st_size == 0:
            fh.write(b"\0")
            fh.flush()
        for attempt in range(6):
            fh.seek(0)
            try:
                _msvcrt.locking(fh.fileno(), _msvcrt.LK_LOCK, 1)
                return
            except OSError as exc:
                if exc.errno == errno.EDEADLK and attempt < 5:
                    time.sleep(0.05 * (attempt + 1))
                    continue
                raise


def _os_unlock(fh) -> None:
    if _fcntl is not None:
        _fcntl.flock(fh.fileno(), _fcntl.LOCK_UN)
    elif _msvcrt is not None:
        fh.seek(0)
        _msvcrt.locking(fh.fileno(), _msvcrt.LK_UNLCK, 1)


@contextlib.contextmanager
def lock(path: Path):
    """Acquire an exclusive thread + OS-process lock for `path` via `<path>.lock`."""
    lock_path = path.with_name(path.name + ".lock")
    key = str(lock_path.resolve())
    rlk = _rlock_for(key)
    depths: dict[str, int] = getattr(_local, "depths", None)
    if depths is None:
        depths = {}
        _local.depths = depths

    with rlk:
        depth = depths.get(key, 0)
        if depth > 0:
            depths[key] = depth + 1
            try:
                yield
            finally:
                depths[key] -= 1
            return

        lock_path.parent.mkdir(parents=True, exist_ok=True)
        fh = open(lock_path, "a+b")
        try:
            _os_lock(fh)
            depths[key] = 1
            try:
                yield
            finally:
                depths.pop(key, None)
                try:
                    _os_unlock(fh)
                except OSError:
                    pass
        finally:
            fh.close()
