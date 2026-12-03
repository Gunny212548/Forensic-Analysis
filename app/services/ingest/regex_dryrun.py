"""Isolated subprocess helper for running custom regex `dry_run()` with a hard kill timeout.

Prevents any pathological user/AI-supplied regex from ever hanging a FastAPI
thread-pool worker during `/parser/draft` or `/parser/apply`.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path


def main() -> int:
    payload = json.loads(sys.stdin.read())
    from . import custom_profiles

    res = custom_profiles._dry_run_inprocess(
        Path(payload["path"]),
        payload["profile"],
        max_lines=int(payload["max_lines"]),
    )
    sys.stdout.write(json.dumps(res, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
