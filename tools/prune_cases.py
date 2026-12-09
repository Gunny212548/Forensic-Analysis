"""Remove duplicate cases from DATA_DIR, keeping one per distinct source file.

Why this exists: while admins and managers can delete individual cases via the
UI/API (`app/services/case/case_delete.py`), bulk validation runs such as
`tests/check_parity.py` upload the whole corpus repeatedly without replacing
older copies. A few validation runs can bloat a store with hundreds of
byte-identical re-uploads.

Duplicates are identified by the **md5 of the preserved raw file**, not by
filename: the corpus contains two different exports both called
`log_30_.csv`, and collapsing those would destroy a real case (see the
matching rule in tests/check_parity.py).

Of each duplicate group one case is kept, and *which* one is the whole
decision. The order is: a case carrying **analyst decisions** first, then the
newest.

That order was learned by getting it wrong. The first version kept only the
newest, which on a store full of validation re-uploads meant keeping a
freshly uploaded duplicate and deleting the older case that held the AI
analysis - 10 cached narratives went with it (the narrative was retired on
2026-11-23, gotcha #86). Freshness is the weakest signal here: a
duplicate has identical *content* by definition, so the copy worth keeping is
the one with work attached to it.

**Duplicates are only ever looked for inside one customer's store.** Two
customers holding the same bytes (one file, uploaded for each) are two
customers' evidence, not a duplicate: pruning across stores would delete
one customer's copy because another customer has one.

A case whose raw file is missing is never touched - without it the case
cannot be rebuilt, so it is the opposite of disposable.

Dry run by default. Nothing is deleted without --apply.

    docker exec <container> python tools/prune_cases.py            # report
    docker exec <container> python tools/prune_cases.py --apply    # delete
    docker exec <container> python tools/prune_cases.py --apply --keep-reviewed
"""

import argparse
import getpass
import hashlib
import json
import os
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import config  # noqa: E402
from app.services.case import case_delete, customer_index  # noqa: E402
from app.services.store import filelock, hashchain, storage  # noqa: E402
from tools._runtime import drop_root_to_appuser  # noqa: E402


def md5(path: Path) -> str:
    h = hashlib.md5()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def case_files(data: Path, case_id: str) -> list[Path]:
    """Every file belonging to one case, in its customer's store (`data`)."""
    return storage.case_files(data, case_id)


def _is_busy(manifest: dict) -> bool:
    if manifest.get("status") in ("queued", "processing"):
        return True
    ai_status = (manifest.get("ai_review") or {}).get("status")
    return ai_status in ("queued", "running")


def main() -> int:
    drop_root_to_appuser(config.DATA_DIR)
    ap = argparse.ArgumentParser()
    ap.add_argument("--apply", action="store_true", help="actually delete (default: report only)")
    ap.add_argument(
        "--keep-reviewed",
        action="store_true",
        help="never delete a case that has analyst decisions attached",
    )
    args = ap.parse_args()

    root = Path(config.DATA_DIR) / "customers"
    groups: dict[tuple[str, str, str], list[dict]] = defaultdict(list)
    orphans = 0

    stores = (
        sorted(d for d in root.iterdir() if d.is_dir() and storage.valid_company_id(d.name))
        if root.is_dir()
        else []
    )
    for data in stores:
        for manifest_path in sorted((data / "cases").glob("*.json")):
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            case_id = manifest["case_id"]
            raws = list((data / "raw").glob(f"{case_id}.*"))
            if not raws:
                orphans += 1
                continue
            # The customer is part of the key: never a duplicate across stores.
            groups[(data.name, manifest.get("original_filename") or "?", md5(raws[0]))].append(
                {
                    "case_id": case_id,
                    "store": data,
                    "uploaded_at": manifest.get("uploaded_at") or "",
                    # A case still queued or processing is never pruned: a worker
                    # would go on to run the deleted case (services/store/jobs.py).
                    "busy": _is_busy(manifest),
                    "reviewed": (data / "review" / f"{case_id}.jsonl").exists(),
                }
            )

    doomed: list[dict] = []
    for (_customer, name, digest), members in sorted(groups.items(), key=lambda kv: kv[0]):
        if len(members) < 2:
            continue
        # Reviews first, then recency - see the module docstring for why
        # recency alone was the wrong rule.
        members.sort(
            key=lambda m: (m["reviewed"], m["uploaded_at"]),
            reverse=True,
        )
        keep, rest = members[0], members[1:]
        for m in rest:
            if m["busy"] or (args.keep_reviewed and m["reviewed"]):
                continue
            m["name"] = name
            m["kept_instead"] = keep["case_id"]
            doomed.append(m)

    freed = 0
    for m in doomed:
        freed += sum(os.path.getsize(p) for p in case_files(m["store"], m["case_id"]))

    print(f"cases:            {sum(len(v) for v in groups.values())}")
    print(f"distinct sources: {len(groups)}  (by customer + filename + md5)")
    print(f"duplicates:       {len(doomed)}")
    print(f"would free:       {freed / 1e9:.2f} GB")
    if orphans:
        print(f"no raw file:      {orphans}  (left alone - cannot be rebuilt)")
    reviewed = sum(1 for m in doomed if m["reviewed"])
    if reviewed:
        print(
            f"NOTE: {reviewed} of them carry analyst decisions. "
            "Re-run with --keep-reviewed to spare those."
        )

    if not args.apply:
        print("\ndry run - nothing deleted. Pass --apply to delete.")
        for m in doomed[:10]:
            print(f"  would delete {m['case_id']}  {m['name']}  (keeping {m['kept_instead']})")
        if len(doomed) > 10:
            print(f"  ... and {len(doomed) - 10} more")
        return 0

    actor = f"cli:prune_cases:{getpass.getuser()}"
    removed = 0
    skipped = 0
    actual_freed = 0
    for m in doomed:
        case_id = m["case_id"]
        store: Path = m["store"]
        company_id = store.name
        with storage._case_lock(case_id):
            manifest_file = store / "cases" / f"{case_id}.json"
            manifest_lock = manifest_file.with_name(manifest_file.name + ".lock")
            with filelock.lock(manifest_file):
                if not manifest_file.is_file():
                    skipped += 1
                    continue
                live_manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
                if _is_busy(live_manifest):
                    skipped += 1
                    continue
                files = case_files(store, case_id)
                rel_files = [p.relative_to(store).as_posix() for p in files]
                evidence = live_manifest.get("evidence") or {}
                log_file = case_delete.log_path(company_id)
                log_file.parent.mkdir(parents=True, exist_ok=True)
                hashchain.append(
                    log_file,
                    {
                        "action": "case_pruned",
                        "actor": actor,
                        "case_id": case_id,
                        "kept_instead": m["kept_instead"],
                        "original_filename": live_manifest.get("original_filename"),
                        "company_id": company_id,
                        "company_name": live_manifest.get("company_name"),
                        "project_id": live_manifest.get("project_id"),
                        "uploaded_at": live_manifest.get("uploaded_at"),
                        "evidence_sha256": evidence.get("sha256"),
                        "size_bytes": live_manifest.get("size_bytes"),
                        "files_removed": rel_files,
                    },
                )
                for p in files:
                    if p != manifest_lock:
                        try:
                            actual_freed += p.stat().st_size
                        except OSError:
                            pass
                        p.unlink(missing_ok=True)
            try:
                actual_freed += manifest_lock.stat().st_size
            except OSError:
                pass
            manifest_lock.unlink(missing_ok=True)
            storage.forget_case(case_id)
            customer_index.remove(company_id, case_id)
            removed += 1
    suffix = f", skipped {skipped} busy/gone" if skipped else ""
    print(f"\ndeleted {removed} cases, freed {actual_freed / 1e9:.2f} GB{suffix}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
