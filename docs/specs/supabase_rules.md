# Supabase HTTP / Storage Access Log Support

## Scope

Supports the observed 5-column CSV export from Supabase HTTP / Storage access logs:

```
ip,method,status,timestamp,url
```

No other Supabase export format (e.g., Logflare JSON or PostgreSQL/Auth audit logs) is guessed at; any unrecognised file stays preserved as evidence and is not read (`identify.py`, IAI-92).

## Profile (`supabase-access-csv`)

- **Identification signature:** header containing `ip`, `method`, `status`, `timestamp`, `url` (case- and space-insensitive).
- **Sigma logsource taxonomy (v2.1.0):** `category: webserver`, `custom: supabase_access`.
- **Canonical field mapping (`raw_events`):**
  - `ts` / `ts_raw` <- `timestamp` (ISO 8601; zone-less timestamps are read in the tool's GMT+7 ingest zone and flagged `timezone-unconfirmed`, overridable in provenance; explicit `Z` / `±HH:MM` offsets are converted to GMT+7).
  - `srcip` <- `ip`
  - `app` <- `url` (full request path + query string)
  - `category` <- `method` (HTTP verb: `GET`, `POST`, `HEAD`, `PUT`, `DELETE`, `PATCH`, `OPTIONS`)
  - `program` <- `status` (exact HTTP status code string, e.g. `200`, `400`, `401`, `403`, `404`, `500`)
  - `verdict` <- `status` mapped to canonical outcome: `2xx` / `3xx` -> `allow`, `4xx` / `5xx` -> `deny`.
  - `hostname` <- derived in `pipeline.mark_products()` from the URL service prefix when `hostname IS NULL` (`supabase-storage`, `supabase-auth`, `supabase-rest`, `supabase-realtime`, `supabase-functions`, or `supabase-api`) so the attack graph draws `srcip -> service` edges.

## Honest Blind Spots & Detection Matrix (`products.py`)

This 5-column export carries no account identifier (`username` / JWT `sub`), no `User-Agent`, no response byte count (`bytes_sent`), and no host telemetry:

- **`account-attacks`:** Not applicable — no account identifier (`username` / JWT `sub`); per-account brute force and spraying require Auth audit logs.
- **`lateral-movement`:** Not applicable — HTTP access logs record API requests, not internal host-to-host lateral movement.
- **`host-activity`:** Not applicable — HTTP access logs record API requests, not host processes, credentials, or security-tool changes.

## Detection Rules (`rules_supabase.py`)

All rules read `product_events` (`product = 'supabase'`). Generic firewall/network rules (`R2002`, `R2003`, `R2004`, `R2007`, `R3001`, `R3002`, `R3003`, `R3004`, `R3005`) are superseded on Supabase rows so they cannot emit duplicate or misleading firewall alerts.

| Rule ID | Area | Level | ATT&CK | Strategy & Baseline |
|---|---|---|---|---|
| `SUPA-SCAN-1` | `scanning-policy` | `low` | `T1595` | TRW sequential test (Jung et al. 2004 §4) adapted from destination hosts to distinct normalized URL paths (`split_part(app, '?', 1)`): each source's first attempt at each new path is `allow` (2xx/3xx) vs `deny` (4xx/5xx). Flags denied requests from `episode_start` onward. |
| `SUPA-SCAN-2` | `scanning-policy` | `high` | *(policy / probe)* | Probe-then-access on the same resource within 1 hour: a source receives a client refusal (`400`/`401`/`403`/`404`) on a path or Storage object (normalizing Storage access modes onto `<bucket>/<path>`) followed by `2xx` (`allow`) on the same resource. Line via `lines.evidence_line()` over TRW-benign sources (minimum 1). |
| `SUPA-SCAN-3` | `scanning-policy` | `medium` | `T1530` | Storage bucket listing burst (`2xx` `/object/list/<bucket>` within 1 hour): flags a single IP above `lines.evidence_line()` (Tukey outlier guard, floor 10/hr) or `>= 3` rotating IPs in the same `/24` subnet issuing `>= max(20, 2*line)` listings on one bucket (grouped by `/24` via `entity_src`). |
| `SUPA-AUTH-1` | `authentication` | `high` | `T1110` | Repeated HTTP `401`/`403` responses from one IP within 1 hour followed by `2xx` (`allow`). Line via `lines.evidence_line()` over TRW-benign sources' max `401`/`403` before `2xx` (minimum 3; ATT&CK `T1110 DET0463`, Javed & Paxson 2013 §3.1). |
| `SUPA-MAL-1` | `malware-c2` | `high` *(capped to `medium` on `deny`)* | `T1190` | Exploit / path-traversal / sensitive-file probes in `url` (`../`, `%2e%2e`, `.env`, `.git/`, `/etc/passwd`, SQLi `union select`, `${jndi:`, `<script`, `php://`, etc.; ATT&CK `T1190 DET0080 AN0220`). |
| `SUPA-DATA-1` | `data-apps` | `medium` | `T1530` | Bulk Supabase Storage object access: distinct `2xx` Storage object paths (`/object/public\|sign\|authenticated\|info/...`, `/render/image/...`, direct `/object/<bucket>/<path>`) within 1 hour, for a single IP or `>= 3` rotating IPs in the same `/24` subnet on one bucket, above `lines.evidence_line()` (Tukey outlier guard, floor 10 distinct objects; `/24` campaigns grouped via `entity_src`). |
| `SUPA-DATA-2` | `data-apps` | `high` | `T1530` | Private Storage bucket accessed via public endpoint (`2xx` on `/object/public/<bucket>/...` or `/object/info/public/<bucket>/...`): data-driven private-bucket inference (any bucket also seen under `/sign/` or `/authenticated/`, or returning `400/401/403` on `/public/`); genuinely public buckets produce 0 alerts; `>= 3` IPs in the same `/24` roll up via `entity_src`. |
| `SUPA-INTEL-1` | `threat-intel` | `medium` | `T1595` | `FROM_GENERIC` `R3004`: HTTP request allowed (`2xx`/`3xx`) from an IP listed on a threat-intelligence feed. |

## Validation

Synthetic ground-truth suite in `tests/check_supabase_rules.py` (registered in `tests/run_checks.py`) using RFC 5737 documentation IPs and synthetic UUIDs/paths only:
- Identification as `supabase-access-csv` (`webserver`, `supabase_access`) and product `supabase`.
- Clean GMT+7 timestamp parsing, derived `hostname`, HTTP status -> `verdict` + `program`, `url` -> `app`, `method` -> `category`.
- Positive detection for all 6 rules (`SUPA-SCAN-1`, `SUPA-SCAN-2`, `SUPA-AUTH-1`, `SUPA-MAL-1`, `SUPA-DATA-1`, `SUPA-INTEL-1`) and 0 false positives on ordinary traffic and look-alikes.
- Generic `R2003` / `R2004` superseded on Supabase rows; `products.matrix` shows 5 rule areas + 3 honest `n/a` areas.
