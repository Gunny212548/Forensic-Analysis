"""Bounded in-memory sliding-window rate limiter for expensive API routes.

Tracks per-bucket, per-key timestamps over a 60-second window. Keys are pruned
automatically when the table exceeds `MAX_KEYS` so memory stays strictly bounded
for long-running production processes.
"""
from __future__ import annotations

import threading
import time

WINDOW_SECONDS = 60.0
MAX_KEYS = 4096


class SlidingWindowLimiter:
    def __init__(self, window_seconds: float = WINDOW_SECONDS, max_keys: int = MAX_KEYS):
        self._window = float(window_seconds)
        self._max_keys = int(max_keys)
        self._lock = threading.Lock()
        self._hits: dict[tuple[str, str], list[float]] = {}

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()

    def check(self, bucket: str, key: str, limit_per_min: int) -> tuple[bool, int]:
        """Record one hit if within `limit_per_min`.
        Returns `(allowed, retry_after_seconds)`."""
        if limit_per_min <= 0:
            return True, 0
        now = time.monotonic()
        cutoff = now - self._window
        k = (bucket, key)
        with self._lock:
            hits = [t for t in self._hits.get(k, ()) if t > cutoff]
            if len(hits) >= limit_per_min:
                self._hits[k] = hits
                oldest = hits[len(hits) - limit_per_min]
                retry_after = max(1, int(oldest + self._window - now) + 1)
                return False, retry_after
            hits.append(now)
            self._hits[k] = hits
            if len(self._hits) > self._max_keys:
                self._hits = {
                    hk: [t for t in ts if t > cutoff]
                    for hk, ts in self._hits.items()
                }
                self._hits = {hk: ts for hk, ts in self._hits.items() if ts}
                if len(self._hits) > self._max_keys:
                    # Drop keys with the oldest most-recent timestamp first
                    ordered = sorted(self._hits.items(), key=lambda kv: kv[1][-1])
                    for hk, _ in ordered[: len(self._hits) - self._max_keys]:
                        self._hits.pop(hk, None)
            return True, 0


limiter = SlidingWindowLimiter()
