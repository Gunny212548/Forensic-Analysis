# Universal Detection v2 — Schema, Multi-IOC, Generic Packs & Non-Windows SigmaHQ

Status: **Implemented (2026-12-02)** (approved by user; Waves 1–4 implemented, Docker `sigma` build verified, `docs/gotchas/102-universal-detection-v2.md`)
Builds on: `docs/specs/universal_ingest.md` (implemented), `docs/specs/sigma_windows.md` (S-D1..S-D14), `docs/specs/per_product_rules.md` (D11..D19), `docs/standards/siem-detection-methods.md`.

---

## 1. Objective

Today, unknown/custom logs ingested through Universal Ingest (`product IS NULL`) only run the 14 legacy generic rules (`R2000`, `R2002`–`R2009`, `R3001`–`R3005`):
- `raw_events` lacks typed columns for Web (`url`, `http_method`, `http_status`, `user_agent`), DNS (`domain`), bidirectional transfer (`bytes_recv`), Endpoint/Artifact (`file_hash`), and unmapped structured fields (`extras`).
- `intel.py` discards all non-IP indicators (domains, URLs, file hashes) because `raw_events` has no columns to match them against.
- Several generic correlation rules (`R2000`, `R2002`–`R2004`, `R2009`) aggregate across the entire file without sliding time windows, `R2006` uses fixed clock-hour buckets, and `R3001` only checks single-row bytes (`> 50 MB`).
- SigmaHQ (`tools/sigma_build.py`) only converts Windows rules (`2,842` runnable) and skips Linux, Cloud (AWS/Azure/GCP/Okta), Web, Proxy, and DNS rules that exist in the exact same pinned SigmaHQ commit (`05d1031f`).

**Goal:** Enable *any* newly uploaded Web/API/WAF, Proxy, DNS, Cloud/IAM, Linux, or custom structured log to receive high-signal, time-windowed behavioral detections, multi-type offline threat-intel matching, and non-Windows SigmaHQ rules — with **zero regression** on built-in vendor cases, existing `.duckdb` files, or `tests/baseline.json`.

---

## 2. Explicit Design Assumptions

1. **Backward compatibility (`storage_compatibility_version: v1.5.0`):** All new `raw_events` columns use standard primitive DuckDB types (`VARCHAR`, `BIGINT`, `INTEGER`) — no breaking storage format change. Existing `.duckdb` files lacking the new columns remain readable and never raise Binder errors.
2. **Zero parity drift on existing built-in products:** Built-in readers' existing 16 columns stay untouched. New generic rules that overlap with existing product rules (e.g., `supabase` `SUPA-MAL-1`, `SUPA-AUTH-1`, `SUPA-SCAN-1`) are explicitly superseded by those products via `SUPERSEDES`.
3. **Preserve `R2005` multi-day Entra behavior (Q141):** `rules_entra.py` deliberately relies on `R2005` catching rotating cloud IPs across multi-day exports (`KM23`, 4 days). `R2005` therefore uses a **7-day sliding window** (not 1-hour).
4. **Offline / air-gap safe by default:** Multi-type IOC loading (`ip`, `domain`, `url`, `hash`) and non-Windows SigmaHQ compilation happen offline / at image build using the existing pinned `SIGMA_COMMIT` (`05d1031f`) — zero runtime network calls.
5. **Admiralty & U8 gates unchanged:** Newly inferred files remain `inferred` (Admiralty `D`, all 7 report/export/close gates blocked until analyst confirms). Confirmed custom profiles run as `confirmed` (Admiralty `C`).

---

## 3. Architecture & Phased Implementation Waves

### Wave 1 — OCSF/ECS-Aligned Schema Extension & Universal Ingest Wiring

#### 1.1 New `raw_events` Columns (`app/services/store/db.py`, `app/services/ingest/pipeline.py`)

| Column | DuckDB Type | OCSF / ECS Equivalent | Purpose |
|---|---|---|---|
| `bytes_recv` | `BIGINT` | `traffic.bytes_in` / `destination.bytes` | Inbound/response bytes |
| `domain` | `VARCHAR` | `query.hostname` / `dns.question.name` / `url.domain` | DNS query, HTTP Host, TLS SNI |
| `url` | `VARCHAR` | `http_request.url` / `url.original` / `url.path` | HTTP URI path + query |
| `http_method` | `VARCHAR` | `http_request.http_method` / `http.request.method` | Uppercase HTTP verb (`GET`, `POST`, ...) |
| `http_status` | `INTEGER` | `http_response.code` / `http.response.status_code` | HTTP status (`100`–`599`) |
| `user_agent` | `VARCHAR` | `http_request.user_agent` / `user_agent.original` | HTTP client User-Agent |
| `file_hash` | `VARCHAR` | `file.hashes` / `file.hash.sha256` | Lowercase hex MD5 (32) / SHA1 (40) / SHA256 (64) |
| `extras` | `VARCHAR` | JSON object of unmapped structured keys | Preserves Cloud/Linux/Proxy/Custom fields (capped at 4 KB/row; `NULL` when empty) |

- Add helper `db.raw_columns(con) -> set[str]` so read-only queries (`event_queries.py`) and detection rules safely handle legacy `.duckdb` files created before Wave 1 without throwing `BinderException`.

#### 1.2 Universal Ingest Population (`infer.py`, `generic_schemas.py`, `custom_profiles.py`, `decode.py`)
- **`infer.py`:** Add ranked, value-validated inference rules for `domain`, `url` (including IIS `cs-uri-stem` + `cs-uri-query` composite), `http_method`, `http_status`, `user_agent`, `bytes_recv`, and `file_hash` (strict hex 32/40/64 regex guard to prevent mapping random IDs).
- **`generic_schemas.py`:** Extend ECS JSON, CEF, and LEEF mappers to populate the 7 typed columns + pack remaining structured keys (`event.*`, `cloud.*`, `process.*`, `aws.*`, `azure.*`, `gcp.*`, `okta.*`) into `extras` JSON (capped at 4 KB/row).
- **`custom_profiles.py`:** Expand `CANONICAL_FIELDS` to accept the 7 typed columns; populate `extras` JSON in Python streaming path for unmapped structured fields (structured JSON/KV/CSV) while keeping DuckDB CSV fast path fast and lossless.

---

### Wave 2 — Multi-Type Offline Threat Intelligence (`intel.py` + `R3007`–`R3009`)

#### 2.1 Indicator Ingestion (`app/services/detection/intel.py`)
Extend `load_indicators()` and `_parse_stix()` to ingest four normalized indicator types into `ioc(value, type, source, note)`:
1. **`ip`** *(existing)*: public IPv4/IPv6 host addresses (`/32`, `/128`).
2. **`domain`**: lowercase FQDN without trailing dot, strictly rejecting private/internal suffixes (`.local`, `.internal`, `.lan`, `.corp`, `.home`, `.arpa`, `.localhost`, `.localdomain`, `.intranet`, `.test`, `.example`, `.invalid`) and bare single-label names. Parsed from CSV (`domain` / `ioc_type=domain`), `.txt` (when filename/header indicates domains), and STIX 2.1 `domain-name:value = '...'`.
3. **`url`**: lowercase normalized URL (stripped scheme `http://`/`https://` + trailing slash optional, or exact URL), parsed from URLhaus-style CSV (`url` column) and STIX 2.1 `url:value = '...'`.
4. **`hash`**: lowercase hex MD5 (32) / SHA1 (40) / SHA256 (64), parsed from ThreatFox/MalwareBazaar CSV (`sha256_hash`, `md5_hash`, `sha1_hash`, `file_hash`, `ioc_type=sha256_hash|md5_hash`) and STIX 2.1 `file:hashes.'SHA-256'|'SHA-1'|'MD5' = '...'`.

- Update `tools/refresh_intel.py` with optional abuse.ch feeds (`urlhaus_recent.csv`, `threatfox_domains.csv`, `malwarebazaar_recent.csv`), maintaining failure-tolerant skip behavior.

#### 2.2 New IOC Generic Rules (`app/services/detection/rules.py`)
| Rule ID | Title | Technique | Level | Area | Logic |
|---|---|---|---|---|---|
| `R3007` | Known-bad domain indicator | `T1071` | `high` *(medium if denied)* | `threat-intel` | `lower(r.domain)` exact match or parent domain match (`suffix`) against `ioc WHERE type = 'domain'` |
| `R3008` | Known-bad file hash indicator | `T1105` | `high` | `threat-intel` | `lower(r.file_hash)` match against `ioc WHERE type = 'hash'` |
| `R3009` | Known-bad URL indicator | `T1105` | `high` *(medium if denied)* | `threat-intel` | normalized `r.url` (or `r.domain || r.url`) match against `ioc WHERE type = 'url'` |

---

### Wave 3 — Generic Time-Window Hardening & Cross-Vendor Behavioral Pack (`R4001`–`R4005`)

#### 3.1 Time-Window Upgrades on Existing Generic Rules
| Rule | Current Behavior | Upgraded Behavior |
|---|---|---|
| `R2000` | Whole-file `count(*) >= 3` | 1-hour sliding window (`ts IS NOT NULL`); whole-file fallback only if `ts IS NULL` |
| `R2002` | Whole-file `>= 10` distinct refused ports | 1-hour sliding window (`ts IS NOT NULL`) |
| `R2003` | Whole-file `>= 20` distinct refused apps | 1-hour sliding window (`ts IS NOT NULL`) |
| `R2005` | Whole-file `>= 5` distinct failing sources | **7-day sliding window** (preserves Entra KM23 multi-day rotating IPs, Q141) |
| `R2006` | Fixed clock-hour bucket (`date_trunc('hour', ts)`) | **1-hour sliding window** (fixes hour-boundary false negatives) |
| `R2008` | Follows `R2000` sources | Follows time-windowed `R2000` sources (within 24h after burst) |
| `R2009` | Whole-file `>= 3` distinct accounts | 24-hour sliding window (catches slow sprays without 1-year accumulation) |
| `R3001` | Single-row `bytes_sent > 50,000,000` | Single-row `> 50 MB` **OR** cumulative 1-hour `(srcip, dstip)` `SUM(bytes_sent) > 50 MB` |

#### 3.2 New Cross-Vendor Generic Rules (`R4001`–`R4005`)
Every rule includes UUID v4 + ADS metadata in `rule_meta.py`, `TACTICS` entry (`t1098`, `t1562`), `RULE_LEVEL`, `RULE_LABELS`, `areas.py`, Thai translation in `report_th.py`, outer `WHERE` scoping to evidence rows only, and benign guardrails:

| Rule ID | Title | ATT&CK | Level | Area | Superseded By | Core SQL Signal |
|---|---|---|---|---|---|---|
| `R4001` | Web exploit, traversal or webshell probe | `T1190` | `high` | `malware-c2` | `supabase` | `url` (or path-like `app`) matches SQLi (`union select`, `' or 1=1`, `waitfor delay`, `sleep(`), Path Traversal (`../`, `%2e%2e`, `/etc/passwd`, `win.ini`), RCE/Webshell (`jndi:ldap`, `xp_cmdshell`, `cmd=`, `eval(`), or Sensitive Config (`/.env`, `/.git/config`, `/wp-config.php`, `/actuator/env`) |
| `R4002` | HTTP auth failures followed by 2xx access | `T1110` | `high` | `authentication` | `supabase` | Same `srcip` receives `>= 3` HTTP `401`/`403` responses followed by HTTP `200`–`299` within 1 hour |
| `R4003` | Web path enumeration burst | `T1595.003` | `low` | `scanning-policy` | `supabase` | Same `srcip` hits `>= 20` distinct `url` paths returning HTTP `404`/`403` within 1 hour (flags only the `404`/`403` rows; aligned with `SUPA-SCAN-1`/`R2002`/`R2003`) |
| `R4004` | DNS tunneling or high-entropy subdomain | `T1071.004` | `high` | `malware-c2` | — | `domain IS NOT NULL` (excluding `.in-addr.arpa`, `.ip6.arpa`, `_dmarc`, `_domainkey`, major CDN/cloud infra suffixes): (a) `>= 30` distinct subdomains under one base domain from one `srcip` in 1h with avg leftmost label `>= 20` chars, OR (b) leftmost label `>= 45` chars with high char-class diversity (hex/base32/base64 tunneling) |
| `R4005` | Cloud / IAM high-risk control-plane change | `T1098`, `T1562.008` | `high` | `host-activity` | — | `action`/`app`/`extras->>'eventName'` matches high-signal cloud/IAM operations (`StopLogging`, `DeleteTrail`, `UpdateTrail`, `DeleteFlowLogs`, `CreateAccessKey`, `AttachUserPolicy`, `AttachRolePolicy`, `PutUserPolicy`, `PutRolePolicy`, `SetIamPolicy`, `DisableMfa`, `DeactivateFactor`, `CreateLoginProfile`); denied calls automatically capped to `medium` |

---

### Wave 4 — Non-Windows SigmaHQ Rules (`tools/sigma_build.py` + `rules_sigma_generic.py`)

1. **Build Stage (`tools/sigma_build.py`, `Dockerfile`):**
   - Keep `/opt/sigma/windows_rules.json` 100% unchanged.
   - Add `--scope generic` converting non-Windows rules from the **same pinned `SIGMA_COMMIT`** into `/opt/sigma/generic_rules.json`:
     - `category: webserver` (`url`, `http_method`, `http_status`, `user_agent`, `srcip`)
     - `category: proxy` (`url`, `domain`, `user_agent`, `http_method`, `http_status`, `srcip`, `dstip`, `bytes_sent`, `bytes_recv`)
     - `category: dns` (`domain`, `srcip`, `dstip`)
     - `product: aws` (`cloudtrail`), `product: azure` (`activitylogs`/`auditlogs`/`signinlogs`), `product: gcp` (`gcp.audit`), `product: okta` -> via `json_extract_string(r.extras, '$.<field>')` + canonical fallbacks
     - `product: linux` (`process_creation`, `auditd`, `sshd`, `auth`) -> via `extras` + `raw` + canonical cols
2. **Runtime Execution (`app/services/detection/sigma_generic.py` & `rules_sigma_generic.py`):**
   - **Strict `applies()` short-circuiting:** Each logsource group checks a cached `EXISTS` predicate once per case so non-matching cases (e.g., Palo Alto firewall or Windows EVTX) execute **0** non-Windows SigmaHQ queries.
   - **Same S-D4/S-D9/DRL 1.1 guarantees:** High/Critical in `rules` + `rules-emerging-threats` become findings (`SIGMA-<uuid>`) with author attribution and per-rule error isolation (`failures`); Medium/Low become `sigma_marks` only; `TWINS` prevents duplicates with in-house rules (`R4001`–`R4005`, `LNX-*`, `ENT-*`).
   - **Entity extraction:** Keyed on `(srcip, username)` (or `hostname` when `srcip` is absent) consistently with `db.entity_sql()`.

---

## 4. Verification & Acceptance Criteria

1. **Unit & Integration Tests (`tests/check_universal_detection_v2.py`, registered in `tests/run_checks.py`):**
   - Schema backward compatibility: old 16-column `.duckdb` opens cleanly and runs read-only queries + rules without error.
   - Universal Ingest field extraction: Nginx/IIS web logs, DNS JSON/CSV logs, AWS CloudTrail JSON, EDR hash JSON, ECS/CEF/LEEF populate the 7 new columns + `extras`.
   - Multi-type IOC: `R3007` (domain + subdomain), `R3008` (MD5/SHA1/SHA256), `R3009` (URL), plus rejection of internal domains (`.local`, `.corp`) and STIX 2.1 parsing.
   - Time-window tests: `R2000`/`R2002`/`R2003`/`R2006`/`R2009` fire on bursts and stay quiet on spread-out 1-year typos; `R2005` catches 4-day rotating IPs; `R3001` catches chunked 1h >50MB exfiltration.
   - Behavioral rules: positive + benign negative fixtures for `R4001`, `R4002`, `R4003`, `R4004`, `R4005`; confirm `supabase` supersedes `R4001`–`R4003` with zero duplicates.
   - Non-Windows SigmaHQ: SQL dry-run of 100% converted rules on DuckDB 2.0.0 (`0` errors) + positive/negative tests for webserver, proxy, dns, cloudtrail, and linux rules + `0` overhead on Windows/firewall cases.
2. **Full Regression Gate (Docker `forensic-dev`):**
   - `check_rule_meta` PASS (host AND Docker).
   - All existing rule/ingest/workflow/report/MCP suites PASS with **zero regression** (`universal_ingest`, `ingest`, `identify`, `firewall_rules`, `signin_rules`, `supabase_rules`, `windows_rules`, `windows`, `products`, `profiles`, `breadth`, `attack_path_benchmark`, `report`, `mcp`, `ai_forensic_suite`).
   - Stop `forensic-dev` after verification.

---

## 5. Verification & Build Record (2026-12-02)

- **SigmaHQ Build (`Dockerfile` stage `sigma`, pinned `SIGMA_COMMIT=05d1031f537e830b76da53bae2400c5814c89165`):**
  - Windows (`/opt/sigma/windows_rules.json`): `2,878` rules, `2,842` runnable, `19` not convertible, `17` not readable (unchanged).
  - Non-Windows generic (`/opt/sigma/generic_rules.json`): **`585` rules, `553` runnable, `32` not convertible, `0` not readable** (`sha256 77f923f0f935b949`).
  - **100% SQL dry-run on DuckDB 2.0.0:** `0` errors across every runnable finding and mark rule; `0` UUID overlap with `windows_rules.json`; `0` bleed on built-in Palo Alto / Linux sshd rows.
- **Automated Regression Verification (`forensic-dev`, DuckDB 2.0.0, 2026-12-03):**
  - **20 / 20 suites PASS (`946 ok` lines, 0 regressions):** `universal_detection_v2` (53), `universal_ingest` (60), `rule_meta`, `products` (42), `ingest` (55), `identify` (18), `checkpoint_le` (18), `firewall_rules` (43), `signin_rules` (18), `supabase_rules` (34), `windows_rules` (69), `windows` (55), `profiles` (29), `breadth` (8), `windows_host4` (3), `workflow` (170), `report` (136), `mcp` (70), `ai_forensic_suite` (44), `attack_path_benchmark` (21).
  - Post-review, logic-audit & rule-soundness hardening (2026-12-03): fixed mixed-case URL IOC normalization + trailing-dot host + O(D+M) domain suffix hash join (`intel.py`, `R3007`/`R3009`); `R4001` shell-payload `?cmd=` guard + `%24%7bjndi:`/`%3d` + `3xx` redirect cap; `R4002` same-path backward window + static-asset exclusion (zero causal inversion); `R4003` aligned to `low`; `R2008` per-user burst `ASOF JOIN` with same-second `greatest(end_row_id, f.row_id)` clamp; `R2003` HTTP path exclusion; `R4004` single + multi-label full-subdomain tunneling (`high`) vs isolated 45-char label (`medium`) + 2-level ccTLDs (`.co.th`/`.co.id`/`.co.uk`/etc.) + AV/SaaS/CDN/internal allowlist; `R4005` `try_cast(extras AS JSON)` + real AWS/Azure/GCP/Okta ops + dual-use `medium` tier + multi-cloud denied-call capping + `RULE_APPLIES` dot-suffix; `rules.py` & `severity.py` aligned `(verdict IN DENY OR (verdict IS NULL AND http_status >= 400))` cap; `_EXT_SKIP_BUILTINS` including `entra` & `exchange`; `load_stage_24()` pinned CSV dialect (gotcha #39); Python `_clean_text()` sentinel scrubbing + priority UTF-8 `_pack_extras` + consumed-only column exclusion + ECS `process.executable` priority; CSV SQL fast path `extras`, sentinel scrubbing, `sample_size=20` `DESCRIBE`; `envelopes.py` 24-col staging; `sigma_generic` `try_cast(extras AS JSON)` + `r.program` Linux backslash guard + `proxy`/`webserver` split + `cs-uri-stem`/`cs-uri-query`/`c-uri-extension` fixes + per-group `TEMP TABLE` materialization + idempotent `apply_marks`; and `DESCRIBE raw_events` temp-table shadowing safety.

