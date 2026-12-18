# Production Operations Runbook

Operational guide for running **SENTRY-IR (Forensic Analyzer)** for an internal SOC / IR team behind a corporate HTTPS reverse proxy.

> See also: [README.md](../README.md) · [คู่มือการติดตั้งและใช้งานภาษาไทย (USER_GUIDE_TH.md)](USER_GUIDE_TH.md) · [CLAUDE.md](../CLAUDE.md)

## 1. Architecture & Network Placement

- `docker-compose.yml` binds `${BIND_HOST:-0.0.0.0}:8091:8000`. For production deployments behind a host reverse proxy, set `BIND_HOST=127.0.0.1` in `.env` (matching `.env.example`) so port `8091` is only reachable via loopback.
- Place an HTTPS reverse proxy (Nginx, Caddy, Envoy, or corporate load balancer) in front of `127.0.0.1:8091` to terminate TLS.
- Persistent volumes are split by security boundary:
  - `forensic-data` (`/data`): customer evidence, DuckDB case databases, per-customer SQLite WAL index (`index.sqlite`), threat-intel feeds, and custody logs.
  - `forensic-auth` (`/auth`): `users.json` (`0600`), `session_secret` (`0600`), `revoked_sessions.json` (`0600`), LLM profiles/keys (`0600`), enrichment keys (`0600`), and global retention policy/audit (`retention/policy.json`, `retention/log.jsonl`).
- **Single-process rule:** Run exactly one container instance against a given `DATA_DIR` volume (`jobs.py` uses an in-process queue + per-case advisory locks).

## 2. Reverse-Proxy TLS Configuration

Under Docker Compose's default bridge network, even when your corporate HTTPS reverse proxy runs on the Docker host and forwards to `127.0.0.1:8091`, connections arrive inside the container from the **Docker bridge gateway IP** (for example `172.18.0.1`), not `127.0.0.1`. Find the bridge gateway IP with:

```bash
docker network inspect forensic-analyzer_default \
  --format '{{(index .IPAM.Config 0).Gateway}}'
```

Then set the following in `.env` (replace `172.18.0.1` with your actual bridge gateway IP or pinned proxy subnet CIDR):

```env
BIND_HOST=127.0.0.1
TRUSTED_PROXY_IPS=127.0.0.1,::1,172.18.0.1
PUBLIC_URL=https://forensic.corp.example
```

`docker-compose.yml` passes `TRUSTED_PROXY_IPS` to both the app and uvicorn's `FORWARDED_ALLOW_IPS` (unless `FORWARDED_ALLOW_IPS` is explicitly overridden), with `--proxy-headers` enabled in `Dockerfile`. Keeping `TRUSTED_PROXY_IPS` narrowed to the exact bridge gateway IP (or reverse-proxy container IP/subnet) prevents untrusted peers from spoofing `X-Forwarded-Proto` or `X-Forwarded-For`.

Required headers forwarded by the reverse proxy:

```nginx
proxy_set_header Host              $host;
proxy_set_header X-Forwarded-Proto $scheme;
proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;

# Large log uploads (match MAX_UPLOAD_BYTES, default 10 GB)
client_max_body_size 10G;
proxy_request_buffering off;
proxy_read_timeout 600s;
```

Security guarantees when properly configured:
- `Secure` cookie flag (`fa_session`, `fa_oauth`) and `Strict-Transport-Security` (HSTS) are enabled only when uvicorn confirms `https` from a trusted proxy (`request.url.scheme == "https"`) or `PUBLIC_URL` begins with `https://`.
- Spoofed `X-Forwarded-Proto: https` headers from untrusted clients are ignored.

## 3. Health, Readiness & Metrics Endpoints

| Endpoint | Auth | Purpose |
|---|---|---|
| `GET /api/health` | Public | Fast liveness probe (`{"status": "ok"}`); used by Docker `HEALTHCHECK`. |
| `GET /api/ready` | Public | Readiness probe (`200`/`503`) verifying `DATA_DIR` & `AUTH_DIR` writability, no pending legacy migration, and active job worker threads. |
| `GET /api/metrics` | **Admin only** (`403` for analyst/manager) | Operational telemetry: uptime, HTTP status class counts (`2xx`/`4xx`/`5xx`), active/queued/failed job counts, `DATA_DIR`/`AUTH_DIR` disk usage, revoked session count, and threat-intel freshness. |

Prometheus scraping (pass an admin session cookie):

```bash
curl -s -b /tmp/admin.jar "https://forensic.corp.example/api/metrics?format=prometheus"
# or with Accept header:
curl -s -b /tmp/admin.jar -H "Accept: text/plain" "https://forensic.corp.example/api/metrics"
```

## 4. Rate Limiting

In-memory sliding-window rate limits protect expensive endpoints (per authenticated user, falling back to client IP), returning `429 Too Many Requests` with `Retry-After`:

- `RATE_LIMIT_HEAVY_PER_MIN` (default `60`, `0` disables): `/api/upload`, `/reprocess`, `/verify`, `/api/cases/merge`.
- `RATE_LIMIT_AI_PER_MIN` (default `60`, `0` disables): `/api/llm/test`, `/api/llm/models`, `/api/enrichment/lookup`, `/ai/*`, `/ai-review`.

## 5. Operator CLI Tasks

All runtime CLI tools under `tools/` automatically drop privileges from `root` to `appuser` (`10001:10001`) when invoked via `docker exec` against container `/auth` or `/data`, preventing root-owned `0600` files from locking out the server.

### User Management (`tools/create_user.py`)

```bash
docker exec -it forensic-analyzer-forensic-analyzer-1 \
  python tools/create_user.py add analyst@corp.example --name "Analyst Name" --role analyst

docker exec forensic-analyzer-forensic-analyzer-1 python tools/create_user.py list
docker exec forensic-analyzer-forensic-analyzer-1 python tools/create_user.py role analyst@corp.example manager
docker exec forensic-analyzer-forensic-analyzer-1 python tools/create_user.py remove analyst@corp.example
```

Roles: `superadmin`, `admin`, `manager`, `analyst`. `admin` manages accounts and system settings only (zero access to customer data); `manager` handles customers/tasks and shares Close/Reopen tasks only with `superadmin`; only `superadmin` may manage `superadmin` accounts. Disabling an account, changing its role, or resetting its password immediately invalidates its active sessions server-side.

### Queue Scheduling & LLM Priority Preemption (`GET /api/ai/queue`)

- **Task-ordered Ingest (`jobs.py`) and Background AI Review (`triage.py`):** Older Incident Tasks complete ingest and background AI review before newer tasks start; multiple files of the same oldest task still run concurrently up to `JOB_WORKERS`.
- **Centralized LLM Priority Queue (`llm.py`):** Single-GPU Ollama executes 1 LLM call at a time (cloud OpenAI/Anthropic allow 2) across 3 priority tiers: `P0` urgent (Copilot, Report summary, Parser draft, Explain command), `P1` interactive (Cluster triage, Peer review, Rule optimizer), and `P2` background AI review. When a `P0`/`P1` analyst request arrives, in-flight `P2` background HTTP calls are cancelled within ~50 ms (no failure recorded, no progress lost) and automatically resume once the interactive call finishes.
- Inspect live queue state via `GET /api/ai/queue` (requires `data:read`; customer-scoped accounts see only their own cases).

### Post-Close Task Data Retention Policy (`retention.py`)

Closed Incident Tasks are automatically purged (all evidence, DuckDB, AI reviews, draft/final reports, and task records — retaining only the hash-chained disposal audit record in `customers/<co>/deleted/log.jsonl`) after their configured retention period (default **30 days**):

- `RETENTION_ENABLED` (default `1`): `0` disables the background sweeper thread.
- `RETENTION_DEFAULT_DAYS` (default `30`, `1..3650`): initial default before any policy is saved on the Settings page (`GET/PUT /api/settings/retention`).
- `RETENTION_SWEEP_INTERVAL_SECONDS` (default `3600`, min `60`): sweep cadence.
- Global `enabled=false` in Settings acts as a master kill-switch pausing automatic disposal across all tasks; per-task agreed retention days and Legal Hold are managed per task (`PUT /api/companies/{co}/projects/{pj}/retention`) and never overwritten by global `default_days` changes. `superadmin` can trigger an immediate sweep via `POST /api/settings/retention/sweep`.

### Offline Threat-Intel Feed Refresh (`tools/refresh_intel.py`)

Feed refresh is the only operation that reaches out to public threat-intel URLs; case analysis always runs offline against `/data/intel/`. Set `ABUSECH_AUTH_KEY` in `.env` (optional free key from `https://auth.abuse.ch/`) to include ThreatFox, URLhaus, and MalwareBazaar.

```bash
docker exec forensic-analyzer-forensic-analyzer-1 python tools/refresh_intel.py
```

Recommended cadence: daily or weekly cron on the Docker host (alert threshold controlled by `INTEL_STALE_DAYS`, default `14`).

### Report Skeleton Templates (TH / EN) (`tools/build_report_templates.py`)

Generates standalone, upload-ready Thai (`forensic-report-template-th.docx`) and English (`forensic-report-template-en.docx`) Word report skeletons under `report-templates/` covering all 34 tags in `app/services/report/report_skeleton.py`. Upload the generated `.docx` files via **Manage → Settings** (`admin`/`superadmin`):

```bash
docker exec forensic-analyzer-forensic-analyzer-1 python tools/build_report_templates.py
```

### Duplicate Case Pruning (`tools/prune_cases.py`)

Removes byte-identical re-uploads within the same customer store (never across customers), keeping reviewed copies first, updating `index.sqlite`, and writing a hash-chained `case_pruned` disposal record to `deleted/log.jsonl`:

```bash
docker exec forensic-analyzer-forensic-analyzer-1 python tools/prune_cases.py
docker exec forensic-analyzer-forensic-analyzer-1 python tools/prune_cases.py --apply --keep-reviewed
```

## 6. Backup, Verification & Restore (`tools/backup_restore.py`)

`backup_restore.py` archives both `/data` (excluding transient `/data/tmp/`) and `/auth` into a `.tar.gz` with a `backup_manifest.json` containing SHA-256 checksums for every file. Every SQLite database (such as per-customer `index.sqlite`) is snapshotted via `sqlite3.Connection.backup()` so WAL transactions are consistent.

### Create & Verify a Backup

```bash
# 1. Create a verified backup inside the container (or on a mounted backup volume)
docker exec forensic-analyzer-forensic-analyzer-1 \
  python tools/backup_restore.py backup --out /tmp/fa-backup-$(date -u +%Y%m%dT%H%M%SZ).tar.gz

# 2. Copy archive off the container to external backup storage
docker cp forensic-analyzer-forensic-analyzer-1:/tmp/fa-backup-<stamp>.tar.gz ./backups/
docker exec forensic-analyzer-forensic-analyzer-1 rm -f /tmp/fa-backup-<stamp>.tar.gz

# 3. Independently verify an archive at any time (exits non-zero on any corruption)
python tools/backup_restore.py verify ./backups/fa-backup-<stamp>.tar.gz
```

Note: For strict point-in-time DuckDB consistency on busy servers, pause uploads or stop the container briefly before taking nightly backups.

### Restore Procedure

Always stop the application before restoring over live volumes so no DuckDB or SQLite handles are open:

```bash
# 1. Verify backup integrity before touching production volumes
python tools/backup_restore.py verify ./backups/fa-backup-<stamp>.tar.gz

# 2. Stop the running service
docker compose stop

# 3. Restore into the named volumes via a one-off container (requires --force).
#    --entrypoint "" lets backup_restore.py open host-owned 0600 archives before
#    dropping privileges to appuser (10001:10001) for writing /data and /auth.
docker compose run --rm --entrypoint "" -v "$(pwd)/backups:/backups:ro" forensic-analyzer \
  python tools/backup_restore.py restore /backups/fa-backup-<stamp>.tar.gz \
    --data-dir /data --auth-dir /auth --force

# 4. Start the service and verify health + readiness
docker compose up -d
docker exec forensic-analyzer-forensic-analyzer-1 \
  python -c "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8000/api/health').read().decode())"
```

`restore` verifies every file checksum before writing, rejects path-traversal entries, unlinks stale SQLite `-wal`/`-shm` and DuckDB `.duckdb.wal` sidecars, prunes post-backup files absent from the manifest (excluding `/data/tmp/`), and enforces `0600` permissions on all sensitive `/auth` files. Backups created by `backup` are also written with `0600` permissions.

## 7. Safe Upgrade & Rebuild Checklist

1. **Take a verified backup** (`tools/backup_restore.py backup` + copy off-container).
2. **Check `.env` against `.env.example`** for any newly introduced variables (`TRUSTED_PROXY_IPS`, `RATE_LIMIT_*`, etc.).
3. **Validate Compose config** before deploying:
   ```bash
   docker compose -f docker-compose.yml config -q
   ```
4. **Rebuild and recreate** (Stage 1 rebuilds the Vite UI bundle; Stage 2 compiles pinned SigmaHQ rules):
   ```bash
   docker compose up -d --build --force-recreate
   ```
5. **Confirm healthy startup**:
   - `docker compose ps` shows status `healthy`.
   - `docker compose logs --tail 50` shows no startup warnings or legacy-migration errors.
   - Confirm `GET /api/ready` returns `200` with all checks `true`, and verify analyst sign-in via the corporate HTTPS URL.
