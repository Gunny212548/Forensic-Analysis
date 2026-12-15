"""Run every tests/check_*.py, each in a scratch directory deleted as soon as it ends.

    docker compose -p forensic-dev -f docker-compose.yml -f docker-compose.dev.yml up -d
    docker exec -w /app forensic-dev-forensic-analyzer-1 python tests/run_checks.py
    docker exec -w /app forensic-dev-forensic-analyzer-1 python tests/run_checks.py ingest projects
    docker compose -p forensic-dev -f docker-compose.yml -f docker-compose.dev.yml stop

One test container, stopped when the run is done; nothing is left on disk after it (the user,
2026-11-24: test runs filled the disk - 62 GB of old containers, stores and build cache). Each
check's output is kept in memory and printed only when it fails. --keep leaves the scratch
directories for a failure to be read.

Not run here: check_parity.py (it uploads to a running server - see the validate-changes skill;
afterwards `down -v` the test container, its store is throwaway) and check_sigma.py (needs the
pinned SigmaHQ checkout copied in, ~30 min). Some checks also take an input from outside the
repo (check_windows --evtx, check_windows_rules --winevents): run those by hand.

On the host, checks that need Linux or the image fail for that reason, not the code's:
check_mcp (flock), check_windows / check_windows_rules (evtx, /opt/sigma); the host's DuckDB
must be the pinned one.
"""
import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent

# How each check takes its scratch directory and the repo (its docstring's usage line).
SCRATCH_REPO = ["arch_scale", "auth", "case_flow", "checkpoint_le", "customer_isolation", "ingest", "prod_hardening",
                "products", "security_hardening", "supabase_rules", "windows", "windows_rules", "workflow", "mcp",
                "triage"]   # <scratch> --repo DIR
REPO_SCRATCH = ["ai_forensic_suite", "attack_path_benchmark", "authz", "google_login", "llm_settings", "projects",
                "report", "threat_enrichment", "tracking", "universal_detection_v2", "universal_ingest"]           # [repo] --scratch DIR
REPO_ONLY = ["breadth", "firewall_rules", "logic_hardening", "profiles", "signin_rules", "windows_host4"]            # --repo DIR
SCRATCH_ONLY = ["jobs", "manifest_atomic", "retention", "tools_ops"]                     # <scratch>
BARE = ["identify", "rule_meta"]
# The AI review's own check needs it on (a stand-in model, no Ollama); every other check off.
TRIAGE_ON = {"triage"}
NOT_HERE = {"parity", "sigma"}


def command(name: str, scratch: Path) -> list[str]:
    script = str(REPO / "tests" / f"check_{name}.py")
    if name in SCRATCH_REPO:
        return [sys.executable, script, str(scratch), "--repo", str(REPO)]
    if name in REPO_SCRATCH:
        return [sys.executable, script, str(REPO), "--scratch", str(scratch)]
    if name in REPO_ONLY:
        return [sys.executable, script, "--repo", str(REPO)]
    if name in SCRATCH_ONLY:
        return [sys.executable, script, str(scratch)]
    return [sys.executable, script]


def store_files() -> set[str]:
    """Every file in the store a check must never write to: the container's (or host's) DATA_DIR.
    check_products did until 2026-11-24 - it set DATA_DIR after the app had read it."""
    data = Path(os.environ.get("DATA_DIR", "/data"))
    if not data.is_dir():
        return set()
    return {str(p) for p in data.rglob("*") if p.is_file() and "tmp" not in p.relative_to(data).parts[:1]}


def main() -> int:
    known = SCRATCH_REPO + REPO_SCRATCH + REPO_ONLY + SCRATCH_ONLY + BARE
    on_disk = sorted(p.stem[len("check_"):] for p in (REPO / "tests").glob("check_*.py"))
    unlisted = [n for n in on_disk if n not in known and n not in NOT_HERE]
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("checks", nargs="*", help="check names without check_ (default: all)")
    ap.add_argument("--keep", action="store_true", help="keep each scratch directory")
    args = ap.parse_args()
    if unlisted:
        # A new check must be given its arguments here, or it would silently not run.
        print(f"run_checks.py does not know how to run: {', '.join(unlisted)}")
        return 2
    names = args.checks or known
    bad = [n for n in names if n not in known]
    if bad:
        print(f"unknown check(s): {', '.join(bad)} (known: {', '.join(known)})")
        return 2

    root = Path(tempfile.mkdtemp(prefix="fa-checks-"))
    failed, total_ok = [], 0
    try:
        for name in names:
            scratch = root / name
            env = {**os.environ, "TRIAGE_ENABLED": "1" if name in TRIAGE_ON else "0", "PYTHONIOENCODING": "utf-8"}
            t0 = time.monotonic()
            before = store_files()
            run = subprocess.run(command(name, scratch), cwd=REPO, env=env, capture_output=True,
                                 text=True, encoding="utf-8", errors="replace")
            out = run.stdout + run.stderr
            ok = len(re.findall(r"^\s+ok\s", out, re.M))
            fails = [line for line in out.splitlines() if "FAIL" in line]
            # A check writes into its scratch only - one that wrote into the store fails here.
            leaked = sorted(store_files() - before)
            if leaked:
                fails.append(f"FAIL wrote {len(leaked)} file(s) into the store, e.g. {leaked[0]}")
            passed = run.returncode == 0 and not leaked
            total_ok += ok
            # The check's own verdict line (stdout); stderr holds library warnings.
            last = (run.stdout.strip().splitlines() or [""])[-1][:70]
            print(f"{name:<20} {'PASS' if passed else 'FAIL':<5} ok {ok:>4}"
                  f"  {time.monotonic() - t0:6.1f}s  {last}", flush=True)
            if not passed:
                failed.append(name)
                print("\n".join(f"    {line}" for line in (fails or out.strip().splitlines()[-30:])))
            if not args.keep:
                shutil.rmtree(scratch, ignore_errors=True)
    finally:
        if not args.keep:
            shutil.rmtree(root, ignore_errors=True)
        else:
            print(f"scratch kept in {root}")
    print(f"\n{len(names) - len(failed)} of {len(names)} checks passed, {total_ok} ok lines"
          + (f"; FAILED: {', '.join(failed)}" if failed else ""))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
