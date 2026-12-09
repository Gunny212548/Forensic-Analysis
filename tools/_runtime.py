"""Runtime safety helpers for CLI operator tools under tools/.

When an operator runs `docker exec <container> python tools/<script>.py ...`,
Docker defaults to UID 0 because the container entrypoint drops privileges at
startup via `setpriv` rather than setting `USER` in the Dockerfile. Writing to
`/auth` or `/data` as root would create root-owned `0600` files (such as
`/auth/users.json`) that the non-root `uvicorn` process (`appuser`, 10001:10001)
cannot read.

Calling `drop_root_to_appuser(target_dir)` inside each CLI tool's `main()`
switches real and effective UID/GID to `appuser` whenever running as UID 0 on
POSIX, `appuser` exists, and `target_dir` is owned by and traversable by
`appuser` (such as `/auth` or `/data` in a running container). It is a safe
no-op on Windows, when already non-root, when `appuser` is not defined, or
when running against a root-owned private scratch directory (e.g. `mkdtemp()`
in `tests/run_checks.py`).
"""
from __future__ import annotations

import os
import stat
import sys
from pathlib import Path

APP_USER = "appuser"


def _can_traverse(path: Path, uid: int, gid: int) -> bool:
    try:
        st = path.stat()
    except OSError:
        return False
    mode = stat.S_IMODE(st.st_mode)
    if st.st_uid == uid:
        return bool(mode & stat.S_IXUSR)
    if st.st_gid == gid:
        return bool(mode & stat.S_IXGRP)
    return bool(mode & stat.S_IXOTH)


def _target_owned_by_appuser(target: Path, uid: int, gid: int) -> bool:
    """True when `target`'s nearest existing ancestor is owned by `uid` and
    every parent directory down from `/` is traversable by `(uid, gid)`."""
    cur = Path(os.path.abspath(str(target)))
    while not cur.exists():
        parent = cur.parent
        if parent == cur:
            return False
        cur = parent
    try:
        st = cur.stat()
    except OSError:
        return False
    if st.st_uid != uid:
        return False
    mode = stat.S_IMODE(st.st_mode)
    if not (mode & stat.S_IWUSR and mode & stat.S_IXUSR):
        return False
    for anc in cur.parents:
        if not _can_traverse(anc, uid, gid):
            return False
    return True


def _default_targets() -> list[Path]:
    data_dir = os.environ.get("DATA_DIR", "/data")
    auth_dir = os.environ.get("AUTH_DIR") or os.path.join(
        os.path.dirname(os.path.abspath(data_dir.rstrip("/\\") or "/")) or "/",
        "auth",
    )
    return [Path(data_dir), Path(auth_dir)]


def drop_root_to_appuser(target_dir: str | os.PathLike[str] | None = None) -> None:
    """Drop privileges from root (UID 0) to `appuser` when writing to an
    `appuser`-owned store inside a POSIX container."""
    if os.name != "posix":
        return
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        return
    try:
        import pwd

        pw = pwd.getpwnam(APP_USER)
        uid, gid = pw.pw_uid, pw.pw_gid
    except (ImportError, KeyError):
        return
    if uid == 0:
        return

    targets = [Path(target_dir)] if target_dir is not None else _default_targets()
    if not all(_target_owned_by_appuser(t, uid, gid) for t in targets):
        return

    try:
        os.initgroups(APP_USER, gid)
    except (AttributeError, OSError):
        try:
            os.setgroups([gid])
        except (AttributeError, OSError):
            pass
    try:
        os.setgid(gid)
        os.setuid(uid)
    except OSError as exc:
        print(
            f"error: refusing to run as root (failed to drop privileges to {APP_USER} "
            f"{uid}:{gid}: {exc})",
            file=sys.stderr,
        )
        raise SystemExit(1) from exc
    if os.environ.get("USER") == "root":
        os.environ["USER"] = APP_USER
    if os.environ.get("LOGNAME") == "root":
        os.environ["LOGNAME"] = APP_USER
