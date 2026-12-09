"""Process-level operational metrics (JSON and Prometheus text exposition)."""
from __future__ import annotations

import shutil
import threading
import time
from pathlib import Path

from ... import config
from ..access import auth
from ..detection import intel
from . import jobs

_STARTED = time.monotonic()
_LOCK = threading.Lock()
_HTTP = {"2xx": 0, "3xx": 0, "4xx": 0, "5xx": 0, "other": 0, "total": 0}


def record_http(status_code: int) -> None:
    if 200 <= status_code < 300:
        cls = "2xx"
    elif 300 <= status_code < 400:
        cls = "3xx"
    elif 400 <= status_code < 500:
        cls = "4xx"
    elif 500 <= status_code < 600:
        cls = "5xx"
    else:
        cls = "other"
    with _LOCK:
        _HTTP[cls] += 1
        _HTTP["total"] += 1


def _disk(path_str: str) -> dict[str, int]:
    p = Path(path_str)
    try:
        target = p if p.exists() else p.parent
        usage = shutil.disk_usage(target)
        return {"total_bytes": int(usage.total), "used_bytes": int(usage.used), "free_bytes": int(usage.free)}
    except OSError:
        return {"total_bytes": 0, "used_bytes": 0, "free_bytes": 0}


def snapshot() -> dict:
    with _LOCK:
        http_counts = dict(_HTTP)
    job_stats = jobs.stats()
    intel_info = intel.status(rebuild=False)
    return {
        "uptime_seconds": round(max(0.0, time.monotonic() - _STARTED), 2),
        "http_requests": http_counts,
        "jobs": job_stats,
        "storage": {
            "data_dir": _disk(config.DATA_DIR),
            "auth_dir": _disk(config.AUTH_DIR),
        },
        "auth": {
            "revoked_sessions": auth.revoked_count(),
        },
        "intel": {
            "stale": bool(intel_info.get("stale")),
            "file_count": int(intel_info.get("file_count") or 0),
            "indicators_total": int((intel_info.get("counts") or {}).get("total") or 0),
            "oldest_age_days": intel_info.get("oldest_age_days"),
        },
    }


def render_prometheus(snap: dict | None = None) -> str:
    s = snap if snap is not None else snapshot()
    http = s["http_requests"]
    jb = s["jobs"]
    st_data = s["storage"]["data_dir"]
    st_auth = s["storage"]["auth_dir"]
    intel_s = s["intel"]
    lines = [
        "# HELP forensic_uptime_seconds Process uptime in seconds.",
        "# TYPE forensic_uptime_seconds gauge",
        f"forensic_uptime_seconds {s['uptime_seconds']}",
        "# HELP forensic_http_requests_total Total HTTP requests by status class.",
        "# TYPE forensic_http_requests_total counter",
        f'forensic_http_requests_total{{status_class="2xx"}} {http["2xx"]}',
        f'forensic_http_requests_total{{status_class="3xx"}} {http["3xx"]}',
        f'forensic_http_requests_total{{status_class="4xx"}} {http["4xx"]}',
        f'forensic_http_requests_total{{status_class="5xx"}} {http["5xx"]}',
        "# HELP forensic_jobs_queued Currently queued pipeline jobs.",
        "# TYPE forensic_jobs_queued gauge",
        f"forensic_jobs_queued {jb['queued']}",
        "# HELP forensic_jobs_running Currently running pipeline jobs.",
        "# TYPE forensic_jobs_running gauge",
        f"forensic_jobs_running {jb['running']}",
        "# HELP forensic_jobs_failed_cases Cases currently in failed status.",
        "# TYPE forensic_jobs_failed_cases gauge",
        f"forensic_jobs_failed_cases {jb['failed_cases']}",
        "# HELP forensic_jobs_workers_alive Whether pipeline workers are alive (1=yes, 0=no).",
        "# TYPE forensic_jobs_workers_alive gauge",
        f"forensic_jobs_workers_alive {1 if jb['workers_alive'] else 0}",
        "# HELP forensic_storage_free_bytes Free disk bytes by volume.",
        "# TYPE forensic_storage_free_bytes gauge",
        f'forensic_storage_free_bytes{{volume="data"}} {st_data["free_bytes"]}',
        f'forensic_storage_free_bytes{{volume="auth"}} {st_auth["free_bytes"]}',
        "# HELP forensic_storage_total_bytes Total disk bytes by volume.",
        "# TYPE forensic_storage_total_bytes gauge",
        f'forensic_storage_total_bytes{{volume="data"}} {st_data["total_bytes"]}',
        f'forensic_storage_total_bytes{{volume="auth"}} {st_auth["total_bytes"]}',
        "# HELP forensic_auth_revoked_sessions Active (non-expired) revoked session tokens.",
        "# TYPE forensic_auth_revoked_sessions gauge",
        f"forensic_auth_revoked_sessions {s['auth']['revoked_sessions']}",
        "# HELP forensic_intel_stale Whether offline threat-intel feeds are stale (1=stale, 0=fresh).",
        "# TYPE forensic_intel_stale gauge",
        f"forensic_intel_stale {1 if intel_s['stale'] else 0}",
        "# HELP forensic_intel_indicators_total Total offline threat-intel indicators loaded.",
        "# TYPE forensic_intel_indicators_total gauge",
        f"forensic_intel_indicators_total {intel_s['indicators_total']}",
    ]
    if intel_s.get("oldest_age_days") is not None:
        lines.extend([
            "# HELP forensic_intel_oldest_age_days Age in days of oldest threat-intel feed file.",
            "# TYPE forensic_intel_oldest_age_days gauge",
            f"forensic_intel_oldest_age_days {intel_s['oldest_age_days']}",
        ])
    return "\n".join(lines) + "\n"
