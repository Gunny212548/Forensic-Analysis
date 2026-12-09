"""Consistent backup, integrity verification, and restore for DATA_DIR and AUTH_DIR.

Creates a verified `0600` `.tar.gz` archive containing `/data` (excluding
transient `tmp/` and SQLite `-wal`/`-shm` sidecars) and `/auth`, using
`sqlite3.Connection.backup()` for every `.sqlite`/`.db` database so WAL-mode
indexes are snapshotted cleanly. Every archived file is listed in
`backup_manifest.json` with its SHA-256 digest.

    docker exec forensic-analyzer-forensic-analyzer-1 \
        python tools/backup_restore.py backup --out /tmp/fa-backup.tar.gz
    docker exec forensic-analyzer-forensic-analyzer-1 \
        python tools/backup_restore.py verify /tmp/fa-backup.tar.gz
    docker compose run --rm --entrypoint "" -v "$(pwd)/backups:/backups:ro" forensic-analyzer \
        python tools/backup_restore.py restore /backups/fa-backup.tar.gz \
            --data-dir /data --auth-dir /auth --force
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import posixpath
import shutil
import sqlite3
import stat
import sys
import tarfile
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import BinaryIO

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import config  # noqa: E402
from tools._runtime import drop_root_to_appuser  # noqa: E402

MANIFEST_NAME = "backup_manifest.json"
FORMAT_VERSION = 1
SQLITE_EXTS = (".sqlite", ".sqlite3", ".db")
SQLITE_SIDECAR_SUFFIXES = ("-wal", "-shm", "-journal")
SENSITIVE_AUTH_RELPATHS = {
    "users.json",
    "session_secret",
    "revoked_sessions.json",
    "llm/profiles.json",
    "enrichment/enrichment.json",
}
_CHUNK = 1 << 20


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(_CHUNK)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _sha256_stream(stream) -> tuple[str, int]:
    h = hashlib.sha256()
    size = 0
    while True:
        chunk = stream.read(_CHUNK)
        if not chunk:
            break
        h.update(chunk)
        size += len(chunk)
    return h.hexdigest(), size


def _is_sqlite_file(path: Path) -> bool:
    return path.suffix.lower() in SQLITE_EXTS


def _is_sqlite_sidecar(path: Path) -> bool:
    low = path.name.lower()
    return any(low.endswith(ext + suf) for ext in SQLITE_EXTS for suf in SQLITE_SIDECAR_SUFFIXES)


def _snapshot_sqlite_from_copy(src: Path, dst: Path, work_dir: Path) -> None:
    """Copy a SQLite DB + any existing WAL/SHM sidecars into a private writable
    temp dir, then snapshot via sqlite3 online backup (safe on :ro mounts and
    avoids creating root-owned -shm sidecars on appuser-owned stores)."""
    copy_dir = work_dir / f"copy_{dst.stem}"
    copy_dir.mkdir(parents=True, exist_ok=True)
    copy_db = copy_dir / src.name
    shutil.copy2(src, copy_db)
    for suf in ("-wal", "-shm"):
        sidecar = src.with_name(src.name + suf)
        if sidecar.is_file():
            try:
                shutil.copy2(sidecar, copy_dir / sidecar.name)
            except OSError:
                pass
    src_con = sqlite3.connect(str(copy_db), timeout=15.0)
    dst_con = sqlite3.connect(str(dst))
    try:
        src_con.backup(dst_con)
    finally:
        dst_con.close()
        src_con.close()
        shutil.rmtree(copy_dir, ignore_errors=True)


def _snapshot_sqlite(src: Path, dst: Path, work_dir: Path) -> None:
    """Create a consistent WAL-safe snapshot using SQLite's online backup API."""
    # Never open an appuser-owned WAL database directly as root (SQLite may
    # recreate a root-owned -shm sidecar that locks out appuser).
    running_root_on_other_owner = (
        os.name == "posix"
        and hasattr(os, "geteuid")
        and os.geteuid() == 0
        and src.stat().st_uid != 0
    )
    if running_root_on_other_owner:
        _snapshot_sqlite_from_copy(src, dst, work_dir)
        return

    uri = src.resolve().as_uri() + "?mode=ro"
    try:
        src_con = sqlite3.connect(uri, uri=True, timeout=15.0)
    except sqlite3.OperationalError:
        _snapshot_sqlite_from_copy(src, dst, work_dir)
        return
    dst_con = sqlite3.connect(str(dst))
    try:
        src_con.backup(dst_con)
    except sqlite3.OperationalError:
        dst_con.close()
        src_con.close()
        dst.unlink(missing_ok=True)
        _snapshot_sqlite_from_copy(src, dst, work_dir)
        return
    finally:
        try:
            dst_con.close()
        except sqlite3.Error:
            pass
        try:
            src_con.close()
        except sqlite3.Error:
            pass


def _collect_store_files(root: Path, prefix: str, *, exclude_top_tmp: bool) -> list[tuple[str, Path]]:
    if not root.is_dir():
        return []
    out: list[tuple[str, Path]] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        filenames.sort()
        rel_dir = Path(dirpath).relative_to(root)
        if exclude_top_tmp and rel_dir == Path(".") and "tmp" in dirnames:
            dirnames.remove("tmp")
        for fname in filenames:
            fpath = Path(dirpath) / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            if fname.endswith(".tmp") or fname.endswith(".lock") or _is_sqlite_sidecar(fpath):
                continue
            rel_posix = (rel_dir / fname).as_posix() if rel_dir != Path(".") else fname
            out.append((f"{prefix}/{rel_posix}", fpath))
    return out


def _safe_member_name(name: str) -> str:
    if not name or name.startswith("/") or name.startswith("\\") or "\\" in name:
        raise ValueError(f"unsafe archive member path: {name!r}")
    norm = posixpath.normpath(name)
    if norm in (".", "..") or norm.startswith("../") or "/../" in f"/{norm}/":
        raise ValueError(f"path traversal in archive member: {name!r}")
    if ":" in norm.split("/", 1)[0]:
        raise ValueError(f"drive-prefixed archive member: {name!r}")
    return norm


def _open_private_write(path: Path) -> BinaryIO:
    if os.name == "posix":
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        return os.fdopen(fd, "wb")
    return open(path, "wb")


def create_backup(out_path: Path, data_dir: Path, auth_dir: Path) -> dict:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_archive = out_path.with_name(f".{out_path.name}.{os.getpid()}.tmp")
    snap_dir = Path(tempfile.mkdtemp(prefix="fa-backup-snap-"))
    manifest_entries: list[dict] = []
    data_count = 0
    auth_count = 0
    total_bytes = 0

    try:
        items = (
            _collect_store_files(data_dir, "data", exclude_top_tmp=True)
            + _collect_store_files(auth_dir, "auth", exclude_top_tmp=False)
        )
        with _open_private_write(tmp_archive) as raw_fh:
            with tarfile.open(fileobj=raw_fh, mode="w:gz") as tf:
                for arcname, src in items:
                    arcname = _safe_member_name(arcname)
                    if _is_sqlite_file(src):
                        snap_file = snap_dir / f"{len(manifest_entries)}.sqlite"
                        _snapshot_sqlite(src, snap_file, snap_dir)
                        file_to_add = snap_file
                    else:
                        file_to_add = src

                    digest = _sha256_file(file_to_add)
                    size = file_to_add.stat().st_size
                    mode = stat.S_IMODE(src.stat().st_mode)

                    info = tarfile.TarInfo(name=arcname)
                    info.size = size
                    info.mtime = int(src.stat().st_mtime)
                    info.mode = mode
                    with open(file_to_add, "rb") as fh:
                        tf.addfile(info, fh)

                    if arcname.startswith("data/"):
                        data_count += 1
                    elif arcname.startswith("auth/"):
                        auth_count += 1
                    total_bytes += size
                    manifest_entries.append({
                        "path": arcname,
                        "sha256": digest,
                        "size": size,
                        "mode": f"{mode:04o}",
                    })

                manifest = {
                    "format_version": FORMAT_VERSION,
                    "created_at": datetime.now(timezone.utc).isoformat(),
                    "data_files": data_count,
                    "auth_files": auth_count,
                    "total_files": len(manifest_entries),
                    "total_bytes": total_bytes,
                    "files": manifest_entries,
                }
                manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=False) + "\n").encode("utf-8")
                minfo = tarfile.TarInfo(name=MANIFEST_NAME)
                minfo.size = len(manifest_bytes)
                minfo.mtime = int(datetime.now(timezone.utc).timestamp())
                minfo.mode = 0o600
                tf.addfile(minfo, io.BytesIO(manifest_bytes))

        if os.name == "posix":
            os.chmod(tmp_archive, 0o600)

        # Verify before moving into final destination.
        verify_archive(tmp_archive)
        os.replace(tmp_archive, out_path)
        if os.name == "posix":
            os.chmod(out_path, 0o600)
        return manifest
    finally:
        tmp_archive.unlink(missing_ok=True)
        shutil.rmtree(snap_dir, ignore_errors=True)


def _open_tar_read(archive_path: Path | None, fileobj: BinaryIO | None):
    if fileobj is not None:
        fileobj.seek(0)
        return tarfile.open(fileobj=fileobj, mode="r:gz")
    if archive_path is None or not archive_path.is_file():
        raise FileNotFoundError(f"backup archive not found: {archive_path}")
    return tarfile.open(archive_path, "r:gz")


def verify_archive(archive_path: Path | None, *, fileobj: BinaryIO | None = None) -> dict:
    seen_names: set[str] = set()
    actual_digests: dict[str, tuple[str, int]] = {}
    manifest: dict | None = None

    with _open_tar_read(archive_path, fileobj) as tf:
        for member in tf.getmembers():
            norm = _safe_member_name(member.name)
            if norm in seen_names:
                raise ValueError(f"duplicate archive member: {norm}")
            seen_names.add(norm)
            if member.isdir():
                continue
            if not member.isfile():
                raise ValueError(f"unsupported non-file archive member: {norm}")
            fh = tf.extractfile(member)
            if fh is None:
                raise ValueError(f"unreadable archive member: {norm}")
            try:
                if norm == MANIFEST_NAME:
                    manifest = json.loads(fh.read().decode("utf-8"))
                else:
                    if not (norm.startswith("data/") or norm.startswith("auth/")):
                        raise ValueError(f"unexpected archive entry outside data/ and auth/: {norm}")
                    actual_digests[norm] = _sha256_stream(fh)
            finally:
                fh.close()

    if not isinstance(manifest, dict) or not isinstance(manifest.get("files"), list):
        raise ValueError(f"missing or invalid {MANIFEST_NAME}")

    expected_paths: set[str] = set()
    for entry in manifest["files"]:
        path = _safe_member_name(str(entry.get("path") or ""))
        if not (path.startswith("data/") or path.startswith("auth/")):
            raise ValueError(f"manifest lists invalid path: {path}")
        if path in expected_paths:
            raise ValueError(f"duplicate manifest entry: {path}")
        expected_paths.add(path)
        if path not in actual_digests:
            raise ValueError(f"missing archived file listed in manifest: {path}")
        got_sha, got_size = actual_digests[path]
        if got_size != entry.get("size"):
            raise ValueError(f"size mismatch for {path}: expected {entry.get('size')}, got {got_size}")
        if got_sha != entry.get("sha256"):
            raise ValueError(f"checksum mismatch for {path}: expected {entry.get('sha256')}, got {got_sha}")

    extra = sorted(set(actual_digests) - expected_paths)
    if extra:
        raise ValueError(f"unexpected unlisted file(s) in archive: {', '.join(extra[:5])}")

    return manifest


def _write_stream_file(dest: Path, src_stream, *, sensitive: bool) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(f".{dest.name}.{os.getpid()}.restore.tmp")
    try:
        if sensitive and os.name == "posix":
            fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as out_fh:
                shutil.copyfileobj(src_stream, out_fh, _CHUNK)
            os.chmod(tmp, 0o600)
        else:
            with open(tmp, "wb") as out_fh:
                shutil.copyfileobj(src_stream, out_fh, _CHUNK)
        os.replace(tmp, dest)
        if sensitive and os.name == "posix":
            os.chmod(dest, 0o600)
    finally:
        tmp.unlink(missing_ok=True)


def _prune_stray_files(
    root: Path,
    prefix: str,
    expected_paths: set[str],
    *,
    exclude_top_tmp: bool,
) -> int:
    """Remove files present on disk that are not in the verified backup manifest."""
    if not root.is_dir():
        return 0
    pruned = 0
    for dirpath, dirnames, filenames in os.walk(root, topdown=False):
        cur = Path(dirpath)
        rel_dir = cur.relative_to(root)
        if exclude_top_tmp and (rel_dir == Path("tmp") or (rel_dir.parts and rel_dir.parts[0] == "tmp")):
            continue
        for fname in filenames:
            rel_posix = (rel_dir / fname).as_posix() if rel_dir != Path(".") else fname
            arc_key = f"{prefix}/{rel_posix}"
            if arc_key not in expected_paths:
                fpath = cur / fname
                try:
                    fpath.unlink()
                    pruned += 1
                except OSError:
                    pass
        if cur != root:
            if exclude_top_tmp and rel_dir == Path("tmp"):
                continue
            try:
                if not any(cur.iterdir()):
                    cur.rmdir()
            except OSError:
                pass
    return pruned


def restore_archive(
    archive_path: Path | None,
    data_dir: Path,
    auth_dir: Path,
    *,
    fileobj: BinaryIO | None = None,
) -> dict:
    manifest = verify_archive(archive_path, fileobj=fileobj)
    expected_paths = {_safe_member_name(str(e["path"])) for e in manifest["files"]}
    data_root = data_dir.resolve()
    auth_root = auth_dir.resolve()
    data_root.mkdir(parents=True, exist_ok=True)
    auth_root.mkdir(parents=True, exist_ok=True)

    restored = 0
    with _open_tar_read(archive_path, fileobj) as tf:
        for member in tf.getmembers():
            norm = _safe_member_name(member.name)
            if member.isdir() or norm == MANIFEST_NAME:
                continue
            if norm.startswith("data/"):
                rel = norm[len("data/"):]
                base = data_root
                sensitive = False
            elif norm.startswith("auth/"):
                rel = norm[len("auth/"):]
                base = auth_root
                sensitive = rel in SENSITIVE_AUTH_RELPATHS
            else:
                raise ValueError(f"unexpected archive entry: {norm}")

            dest = (base / rel).resolve()
            if not dest.is_relative_to(base):
                raise ValueError(f"refusing path escape during restore: {norm}")

            fh = tf.extractfile(member)
            if fh is None:
                raise ValueError(f"unreadable archive member: {norm}")
            try:
                _write_stream_file(dest, fh, sensitive=sensitive)
            finally:
                fh.close()

            # Remove stale SQLite WAL/SHM/journal sidecars when restoring a SQLite DB.
            if _is_sqlite_file(dest):
                for suf in SQLITE_SIDECAR_SUFFIXES:
                    dest.with_name(dest.name + suf).unlink(missing_ok=True)
            # Remove stale DuckDB WAL sidecar if not present in the backup manifest.
            if dest.suffix.lower() == ".duckdb" and f"{norm}.wal" not in expected_paths:
                dest.with_name(dest.name + ".wal").unlink(missing_ok=True)
            restored += 1

    # Prune post-backup files absent from the verified manifest (preserving DATA_DIR/tmp/).
    pruned = (
        _prune_stray_files(data_root, "data", expected_paths, exclude_top_tmp=True)
        + _prune_stray_files(auth_root, "auth", expected_paths, exclude_top_tmp=False)
    )

    # Re-enforce 0600 on all sensitive auth files that exist post-restore.
    if os.name == "posix":
        for rel in SENSITIVE_AUTH_RELPATHS:
            p = auth_root / rel
            if p.is_file() and not p.is_symlink():
                os.chmod(p, 0o600)

    return {"restored_files": restored, "pruned_files": pruned, "manifest": manifest}


def _dir_writable_by(target: Path, uid: int, gid: int) -> bool:
    """True when `target`'s nearest existing ancestor is writable+executable by `(uid, gid)`
    (including world-writable dirs like `/tmp`) and every parent down from `/` is traversable."""
    from tools._runtime import _can_traverse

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
    mode = stat.S_IMODE(st.st_mode)
    if st.st_uid == uid:
        writable = bool(mode & stat.S_IWUSR and mode & stat.S_IXUSR)
    elif st.st_gid == gid:
        writable = bool(mode & stat.S_IWGRP and mode & stat.S_IXGRP)
    else:
        writable = bool(mode & stat.S_IWOTH and mode & stat.S_IXOTH)
    if not writable:
        return False
    for anc in cur.parents:
        if not _can_traverse(anc, uid, gid):
            return False
    return True


def _drop_if_stores_appuser(data_dir: Path, auth_dir: Path, extra_write_dir: Path | None = None) -> None:
    """Drop root -> appuser when data/auth stores (and optional output dir) are writable by appuser."""
    if os.name != "posix" or not hasattr(os, "geteuid") or os.geteuid() != 0:
        return
    from tools._runtime import APP_USER, _target_owned_by_appuser

    try:
        import pwd

        pw = pwd.getpwnam(APP_USER)
    except (ImportError, KeyError):
        return
    if not (
        _target_owned_by_appuser(data_dir, pw.pw_uid, pw.pw_gid)
        and _target_owned_by_appuser(auth_dir, pw.pw_uid, pw.pw_gid)
    ):
        return
    if extra_write_dir is not None and not _dir_writable_by(extra_write_dir, pw.pw_uid, pw.pw_gid):
        return
    drop_root_to_appuser(data_dir)


def main() -> int:
    ap = argparse.ArgumentParser(description="Backup, verify, and restore DATA_DIR and AUTH_DIR.")
    sub = ap.add_subparsers(dest="cmd", required=True)

    bk = sub.add_parser("backup", help="create a verified 0600 .tar.gz snapshot of DATA_DIR and AUTH_DIR")
    bk.add_argument("--out", required=True, help="output .tar.gz path")
    bk.add_argument("--data-dir", default=config.DATA_DIR, help="DATA_DIR path (default: config.DATA_DIR)")
    bk.add_argument("--auth-dir", default=config.AUTH_DIR, help="AUTH_DIR path (default: config.AUTH_DIR)")

    vf = sub.add_parser("verify", help="verify backup_manifest.json and SHA-256 of every archived file")
    vf.add_argument("archive", help="path to .tar.gz archive")

    rs = sub.add_parser("restore", help="verify and restore an archive into DATA_DIR and AUTH_DIR")
    rs.add_argument("archive", help="path to .tar.gz archive")
    rs.add_argument("--data-dir", required=True, help="destination DATA_DIR")
    rs.add_argument("--auth-dir", required=True, help="destination AUTH_DIR")
    rs.add_argument("--force", action="store_true", help="confirm overwriting files in target directories")

    args = ap.parse_args()

    try:
        if args.cmd == "backup":
            data_dir, auth_dir = Path(args.data_dir), Path(args.auth_dir)
            out_path = Path(args.out)
            _drop_if_stores_appuser(data_dir, auth_dir, extra_write_dir=out_path.parent)
            manifest = create_backup(out_path, data_dir, auth_dir)
            print(
                f"backup ok: {out_path} "
                f"({manifest['total_files']} files: {manifest['data_files']} data, "
                f"{manifest['auth_files']} auth, {manifest['total_bytes']:,} bytes)"
            )
            return 0

        if args.cmd == "verify":
            manifest = verify_archive(Path(args.archive))
            print(
                f"verify ok: {args.archive} "
                f"({manifest['total_files']} files verified, created {manifest.get('created_at')})"
            )
            return 0

        if args.cmd == "restore":
            if not args.force:
                print(
                    "refusing to restore without --force (stop the app first, then pass --force)",
                    file=sys.stderr,
                )
                return 2
            data_dir, auth_dir = Path(args.data_dir), Path(args.auth_dir)
            # Open the archive fd BEFORE dropping root -> appuser so host-owned
            # 0600 backup files can be read cleanly while restored files are
            # written as appuser (10001:10001).
            with open(args.archive, "rb") as archive_fh:
                _drop_if_stores_appuser(data_dir, auth_dir)
                res = restore_archive(None, data_dir, auth_dir, fileobj=archive_fh)
            print(
                f"restore ok: {res['restored_files']} file(s) restored, "
                f"{res['pruned_files']} stray file(s) pruned "
                f"(DATA_DIR={data_dir} AUTH_DIR={auth_dir})"
            )
            return 0
    except (OSError, ValueError, sqlite3.Error, tarfile.TarError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
