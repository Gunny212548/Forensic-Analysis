"""Regression suite for operational CLI tools (`tools/backup_restore.py`, `tools/prune_cases.py`,
`tools/create_user.py`, and `tools/_runtime.py`).

    python tests/check_tools_ops.py [scratch_dir]
"""
from __future__ import annotations

import io
import json
import os
import shutil
import sqlite3
import stat
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
FAILED: list[str] = []


def check(ok: bool, what: str) -> None:
    print(f"  {'ok  ' if ok else 'FAIL'} {what}")
    if not ok:
        FAILED.append(what)


def main() -> int:
    tmp_owned = len(sys.argv) < 2
    scratch = Path(sys.argv[1]) if len(sys.argv) >= 2 else Path(tempfile.mkdtemp(prefix="fa-tools-ops-"))
    scratch.mkdir(parents=True, exist_ok=True)
    sys.path.insert(0, str(REPO))

    try:
        # ------------------------------------------------------------------ 1. backup_restore.py
        print("1. tools/backup_restore.py (WAL SQLite, 0600, verify, tamper, traversal, restore + prune)")
        bk_script = str(REPO / "tools" / "backup_restore.py")
        src_data = scratch / "bk_src_data"
        src_auth = scratch / "bk_src_auth"
        co_dir = src_data / "customers" / "co-111122223333"
        (co_dir / "cases").mkdir(parents=True)
        (co_dir / "db").mkdir(parents=True)
        (src_data / "tmp" / "duckdb_spill").mkdir(parents=True)
        (src_auth / "llm").mkdir(parents=True)
        (src_auth / "enrichment").mkdir(parents=True)

        (co_dir / "cases" / "case-20261208-000001-aaaaaaaa.json").write_text(
            json.dumps({"case_id": "case-20261208-000001-aaaaaaaa", "status": "ready"}), encoding="utf-8"
        )
        (co_dir / "db" / "case-20261208-000001-aaaaaaaa.duckdb").write_bytes(b"DUCKDB-SNAPSHOT-BYTES")
        (src_data / "tmp" / "duckdb_spill" / "spill.tmp").write_bytes(b"transient-spill")

        # Live WAL-mode SQLite DB with open reader preventing auto-checkpoint
        db_file = co_dir / "index.sqlite"
        con = sqlite3.connect(str(db_file))
        con.execute("PRAGMA journal_mode=WAL")
        con.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, val TEXT)")
        con.execute("INSERT INTO items VALUES (1, 'wal-row-1'), (2, 'wal-row-2')")
        con.commit()
        reader = sqlite3.connect(str(db_file))
        reader.execute("SELECT count(*) FROM items").fetchall()

        # Also test SQLite path with URI-sensitive characters ('#' and '%' and space)
        weird_dir = src_data / "weird #1 %20"
        weird_dir.mkdir(parents=True)
        weird_db = weird_dir / "meta.sqlite"
        wcon = sqlite3.connect(str(weird_db))
        wcon.execute("CREATE TABLE kv (k TEXT, v TEXT)")
        wcon.execute("INSERT INTO kv VALUES ('uri', 'ok')")
        wcon.commit()
        wcon.close()

        # Auth sensitive files
        (src_auth / "users.json").write_text(json.dumps([{"email": "admin@corp.local"}]), encoding="utf-8")
        (src_auth / "session_secret").write_text("backup-test-secret-0123456789", encoding="utf-8")
        (src_auth / "revoked_sessions.json").write_text(json.dumps({"jti": {}}), encoding="utf-8")
        (src_auth / "llm" / "profiles.json").write_text("[]", encoding="utf-8")
        (src_auth / "enrichment" / "enrichment.json").write_text("{}", encoding="utf-8")

        archive = scratch / "backup.tar.gz"
        r_bk = subprocess.run(
            [sys.executable, bk_script, "backup", "--out", str(archive),
             "--data-dir", str(src_data), "--auth-dir", str(src_auth)],
            capture_output=True, text=True,
        )
        reader.close()
        con.close()
        check(r_bk.returncode == 0 and archive.is_file(),
              f"backup succeeded ({r_bk.stdout.strip() or r_bk.stderr.strip()})")
        if os.name != "nt":
            amode = stat.S_IMODE(archive.stat().st_mode)
            check(amode == 0o600, f"backup archive mode is 0600 ({oct(amode)})")
        else:
            check(archive.stat().st_size > 0, "backup archive non-empty on Windows")

        with tarfile.open(archive, "r:gz") as tf:
            names = tf.getnames()
        check("backup_manifest.json" in names, "archive contains backup_manifest.json")
        check(not any(n.startswith("data/tmp/") or n.endswith("-wal") or n.endswith("-shm") for n in names),
              "archive excludes data/tmp/ and SQLite -wal/-shm sidecars")

        r_vf = subprocess.run([sys.executable, bk_script, "verify", str(archive)], capture_output=True, text=True)
        check(r_vf.returncode == 0, f"verify passes on intact archive ({r_vf.stdout.strip()})")

        # Tamper detection (same-length byte flip to exercise SHA-256)
        tampered = scratch / "tampered.tar.gz"
        with tarfile.open(archive, "r:gz") as stf, tarfile.open(tampered, "w:gz") as dtf:
            for m in stf.getmembers():
                raw = stf.extractfile(m).read()
                if m.name == "auth/session_secret":
                    raw = b"Z" + raw[1:]
                ti = tarfile.TarInfo(name=m.name)
                ti.size = len(raw)
                dtf.addfile(ti, io.BytesIO(raw))
        r_tamp = subprocess.run([sys.executable, bk_script, "verify", str(tampered)], capture_output=True, text=True)
        check(r_tamp.returncode != 0 and "checksum mismatch" in (r_tamp.stderr + r_tamp.stdout).lower(),
              "verify rejects tampered archive with checksum mismatch")

        # Path traversal rejection
        evil = scratch / "evil.tar.gz"
        with tarfile.open(evil, "w:gz") as etf:
            ti = tarfile.TarInfo(name="../escape.txt")
            ti.size = 4
            etf.addfile(ti, io.BytesIO(b"evil"))
        r_evil = subprocess.run([sys.executable, bk_script, "verify", str(evil)], capture_output=True, text=True)
        check(r_evil.returncode != 0 and "traversal" in (r_evil.stderr + r_evil.stdout).lower(),
              "verify rejects path traversal archive member")

        # Restore refuses without --force
        dst_data = scratch / "bk_dst_data"
        dst_auth = scratch / "bk_dst_auth"
        r_noforce = subprocess.run(
            [sys.executable, bk_script, "restore", str(archive),
             "--data-dir", str(dst_data), "--auth-dir", str(dst_auth)],
            capture_output=True, text=True,
        )
        check(r_noforce.returncode != 0, "restore refuses to run without --force")

        # Seed destination with stale .duckdb.wal, stale post-backup files, and tmp/ file to verify pruning
        stale_db_dir = dst_data / "customers" / "co-111122223333" / "db"
        stale_db_dir.mkdir(parents=True)
        stale_duck_wal = stale_db_dir / "case-20261208-000001-aaaaaaaa.duckdb.wal"
        stale_duck_wal.write_bytes(b"STALE-WAL-CORRUPTION")
        stray_data = dst_data / "customers" / "co-999999999999" / "cases" / "post-backup.json"
        stray_data.parent.mkdir(parents=True)
        stray_data.write_text("{}", encoding="utf-8")
        keep_tmp = dst_data / "tmp" / "keep.txt"
        keep_tmp.parent.mkdir(parents=True)
        keep_tmp.write_text("keep-me", encoding="utf-8")
        dst_auth.mkdir(parents=True)
        stray_auth = dst_auth / "post_backup_extra.json"
        stray_auth.write_text("{}", encoding="utf-8")

        r_rs = subprocess.run(
            [sys.executable, bk_script, "restore", str(archive),
             "--data-dir", str(dst_data), "--auth-dir", str(dst_auth), "--force"],
            capture_output=True, text=True,
        )
        check(r_rs.returncode == 0, f"restore --force succeeded ({r_rs.stdout.strip() or r_rs.stderr.strip()})")
        rcon = sqlite3.connect(str(dst_data / "customers" / "co-111122223333" / "index.sqlite"))
        rows = rcon.execute("SELECT id, val FROM items ORDER BY id").fetchall()
        rcon.close()
        check(rows == [(1, "wal-row-1"), (2, "wal-row-2")], f"restored WAL SQLite rows intact ({rows})")
        wcon2 = sqlite3.connect(str(dst_data / "weird #1 %20" / "meta.sqlite"))
        wrows = wcon2.execute("SELECT k, v FROM kv").fetchall()
        wcon2.close()
        check(wrows == [("uri", "ok")], f"URI-escaped SQLite snapshot restored cleanly ({wrows})")
        check(not stale_duck_wal.exists(), "restore removed stale .duckdb.wal sidecar")
        check(not stray_data.exists() and not stray_auth.exists(),
              "restore pruned post-backup stray files from DATA_DIR and AUTH_DIR")
        check(keep_tmp.is_file(), "restore preserved DATA_DIR/tmp/ directory")
        if os.name != "nt":
            for rel in ("users.json", "session_secret", "revoked_sessions.json",
                        "llm/profiles.json", "enrichment/enrichment.json"):
                m = stat.S_IMODE((dst_auth / rel).stat().st_mode)
                check(m == 0o600, f"restored auth/{rel} has mode 0600 ({oct(m)})")
        else:
            check((dst_auth / "revoked_sessions.json").is_file(), "restored sensitive auth files on Windows")

        # ------------------------------------------------------------------ 2. tools/prune_cases.py
        print("2. tools/prune_cases.py (dedupe, valid_company_id filter, audit log, customer_index)")
        pr_data = scratch / "pr_data"
        pr_auth = scratch / "pr_auth"
        os.environ["DATA_DIR"] = str(pr_data)
        os.environ["AUTH_DIR"] = str(pr_auth)
        from app import config
        config.DATA_DIR = str(pr_data)
        config.AUTH_DIR = str(pr_auth)

        from app.services.case import case_delete, customer_index
        from app.services.store import hashchain, storage

        storage.ensure_root()
        # Stray non-co-* dir under customers/ must be skipped cleanly
        (pr_data / "customers" / "not-a-company" / "cases").mkdir(parents=True)
        (pr_data / "customers" / "not-a-company" / "cases" / "junk.json").write_text("{}", encoding="utf-8")

        co = storage.create_company("Prune Corp")
        cid_keep = storage.create_case(
            "dup.log", "log", 12, company_id=co["company_id"], company_name=co["name"]
        )["case_id"]
        cid_drop = storage.create_case(
            "dup.log", "log", 12, company_id=co["company_id"], company_name=co["name"]
        )["case_id"]
        for cid in (cid_keep, cid_drop):
            raw = storage.case_dir(cid, "raw") / f"{cid}.log"
            raw.parent.mkdir(parents=True, exist_ok=True)
            raw.write_bytes(b"duplicate123")
            storage.update_case(cid, status="ready")
            customer_index.put(
                cid,
                stamp=("s",),
                facts={
                    "findings": 0, "unreviewed": 0, "areas": {}, "coverage": {}, "rules": {},
                    "rule_rejects": {}, "tactics": {}, "created": [], "techniques": [],
                    "entities": [{"entity": "203.0.113.9", "role": "source", "score": 1.0, "max_lvl": 1}],
                },
            )
        # Mark cid_keep as reviewed so it is kept over cid_drop
        rev = storage.case_dir(cid_keep, "review") / f"{cid_keep}.jsonl"
        rev.parent.mkdir(parents=True, exist_ok=True)
        rev.write_text('{"key":"R2000|1.2.3.4|"}\n', encoding="utf-8")

        env = {**os.environ, "DATA_DIR": str(pr_data), "AUTH_DIR": str(pr_auth)}
        r_dry = subprocess.run(
            [sys.executable, str(REPO / "tools" / "prune_cases.py")],
            env=env, capture_output=True, text=True,
        )
        check(r_dry.returncode == 0 and "duplicates:       1" in r_dry.stdout,
              f"prune_cases dry-run detects 1 duplicate and ignores non-co-* dir")
        check(storage.load_manifest(cid_drop) is not None, "prune_cases dry-run deletes nothing")

        r_app = subprocess.run(
            [sys.executable, str(REPO / "tools" / "prune_cases.py"), "--apply"],
            env=env, capture_output=True, text=True,
        )
        check(r_app.returncode == 0 and "deleted 1 cases" in r_app.stdout,
              f"prune_cases --apply deleted 1 duplicate ({r_app.stdout.strip().splitlines()[-1]})")
        check(storage.load_manifest(cid_keep) is not None and storage.load_manifest(cid_drop) is None,
              "prune_cases kept reviewed case and deleted duplicate")
        store_dir = storage.customer_dir(co["company_id"])
        check(not (store_dir / "cases" / f"{cid_drop}.json.lock").exists(),
              "prune_cases removed .json.lock sidecar")
        hits = customer_index.search_entity(co["company_id"], "203.0.113.9")
        check(all(h["case_id"] != cid_drop for h in hits) and any(h["case_id"] == cid_keep for h in hits),
              f"prune_cases purged deleted case from customer_index ({hits})")
        ver = hashchain.verify(case_delete.log_path(co["company_id"]))
        entries = hashchain.entries(case_delete.log_path(co["company_id"]))
        check(ver.get("intact") is True and len(entries) == 1 and entries[0].get("action") == "case_pruned",
              f"prune_cases wrote intact hash-chained case_pruned audit record ({ver})")

        # ------------------------------------------------------------------ 3. tools/create_user.py + _runtime.py
        print("3. tools/create_user.py password-before-mutate & tools/_runtime.py")
        cu_script = str(REPO / "tools" / "create_user.py")
        r_add = subprocess.run(
            [sys.executable, cu_script, "add", "ops@corp.local", "--name", "Ops User",
             "--role", "analyst", "--password-stdin"],
            input="ValidStrongPass!123\n", env=env, capture_output=True, text=True,
        )
        check(r_add.returncode == 0, f"create_user add created analyst ({r_add.stdout.strip()})")
        # Attempting to update role to admin with a short (<10 char) password must fail WITHOUT changing role
        r_bad = subprocess.run(
            [sys.executable, cu_script, "add", "ops@corp.local", "--name", "Mutated",
             "--role", "admin", "--password-stdin"],
            input="short\n", env=env, capture_output=True, text=True,
        )
        from app.services.access import auth
        u = auth.load_users().get("ops@corp.local")
        check(r_bad.returncode != 0 and u is not None and u.get("role") == "analyst" and u.get("name") == "Ops User",
              f"create_user rejects short password before mutating existing role/name ({u and u.get('role')})")

        from tools import _runtime
        _runtime.drop_root_to_appuser(pr_auth)
        check(True, "_runtime.drop_root_to_appuser() safe no-op on scratch dir")

        print("\nTOOLS OPS OK" if not FAILED else f"\n{len(FAILED)} FAILED")
        return 1 if FAILED else 0
    finally:
        if tmp_owned:
            shutil.rmtree(scratch, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
