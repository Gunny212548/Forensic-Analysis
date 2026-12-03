"""Isolated OS-process worker for running one case ingest + detection pipeline.

Invoked by `services/store/jobs.py` when `config.JOB_SUBPROCESS` is enabled:

    python -m app.services.ingest.worker <case_id> <path> <kind>

Keeping DuckDB ingest, EVTX decoding, and SigmaHQ SQL inside a dedicated child
process ensures that an out-of-memory kill (SIGKILL / exit 137) or native crash
on a malformed/huge file terminates ONLY that worker — never the FastAPI server
or other concurrent analysts. Post-ingest AI triage enqueueing stays in the
parent FastAPI process (`FORENSIC_WORKER_SUBPROCESS=1`).
"""

from __future__ import annotations

import logging
import os
import sys
from pathlib import Path


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 3:
        sys.stderr.write("usage: python -m app.services.ingest.worker <case_id> <path> <kind>\n")
        return 2
    case_id, raw_path, kind = args
    os.environ["FORENSIC_WORKER_SUBPROCESS"] = "1"
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    from . import pipeline

    pipeline.process_case(case_id, Path(raw_path), kind)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
