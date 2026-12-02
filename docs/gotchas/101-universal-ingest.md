# Gotcha #101 - Universal Ingest (dynamic sniffing, inference v2, envelopes, gates)

- **Date:** 2026-12-02
- **Spec:** `docs/specs/universal_ingest.md` (Rev 2)
- **Suite:** `tests/check_universal_ingest.py` (58 ok lines, registered in `tests/run_checks.py`)

## Key lessons verified empirically & in adversarial review

1. **Preserve `identify.identify()` unchanged (`tests/check_identify.py` parity):** Universal Ingest
   (`universal.py`) runs ONLY as a fallback in `pipeline._ingest_file()` when `identify.identify()`
   returns `no_reader` or `unrecognised`. Supported built-in profiles stay 100% byte-identical.
2. **Naive equal-weight token inference failed 9/10 real formats (`v1` -> `v2`):**
   - Whole-token matches WITHOUT negative tokens caused high-confidence false mappings (`UserAgent`
     -> `username`, `SSL_FlowStatus` -> `action`, `ProcessStartTime` -> `program`, `DeviceUUID` ->
     `hostname`, `Bytes Received` -> `bytes_sent`) and medium false mappings (`Sign-in error code` /
     HTTP `status` -> `dstport`).
   - `infer.py` v2 enforces: explicit negative tokens, ranked specificity, `dstport` ALWAYS
     requiring a port token, `CLOSED_VERDICT_MAP` (`>= 85%` membership + core verdict, never folding
     `success`/`fail` into `allow`/`deny`, gotcha #11), Unix epoch + composite `(date, time)` pairs
     (rejecting bare date-only strings like FortiGate `date=`), minimum sample support, and pairwise
     row co-occurrence (`< 5%`) **coalesce lists** for heterogeneous JSON (OTRF Windows, CrowdStrike).
3. **Quote-respecting preamble sniffing (`sniff.py`):** Always evaluate data-like rows (`headerless_csv`)
   BEFORE noisy-header rejection, and rank CSV delimiters by header cleanliness + column consistency
   (never raw delimiter count, or `;` inside quoted ManageEngine `Message` payloads beats `,`).
4. **Step 3 (ECS/CEF/LEEF) MUST run BEFORE Step 4 (Envelopes):** Real Elastic/Filebeat exports
   carry both `@timestamp` + `message` AND parsed `source.ip`/`destination.ip` ECS fields. Running
   envelopes first discards structured ECS columns. And NEVER strip RFC 5424/3164 headers in an
   envelope (already parsed by `decode.decode_line`, which requires `program`).
5. **Preserve unwrapped built-in `logsource` in `pipeline.py`:** When `envelopes.py` unwraps
   Splunk/Wazuh payloads into a dominant built-in profile (`fortigate-traffic`, `openssh-sshd`),
   pass `mapping.get("logsource") or found` to `_file_notes()` so `mark_products()` sets the real
   product and runs product rules.
6. **Multi-GB OOM & AST ReDoS traps:**
   - `custom_profiles._iter_parsed()` must stream JSON via `parsers.iter_json()` (never `json.loads(fh.read())`).
   - `parsers.iter_json(..., max_bytes=...)` must stream wrapped arrays (`Records`, `value`,
     `hits.hits` allowing nested `"total": {...}`) without reading the whole file on head sniff.
   - Regex ReDoS guards must inspect the parsed AST (`re._parser` / `sre_parse`), not a regex over
     the regex string (which `(a|aa)+`, `(a{1,5})+`, `((a+)|b)+`, `.*.*.*.*x` all bypassed).
7. **All 7 U8 gates + privacy + FD-ID hygiene:** While ANY item (or zip member) has `basis == "inferred"`:
   - suppress `finding_ids.ensure()` in BOTH `pipeline.py` AND `case_views.findings_view()` (zero
     burned IDs on Reject);
   - suppress `triage.enqueue()` (no unconfirmed customer data leaves this PC automatically, #93);
   - grade findings Admiralty **`D`** (excluded from Credibility 1 cross-source promotion) and
     `confirmed` profiles Admiralty **`C`** (never `"documented"`);
   - block all 7 server gates (`case_flow`, `report.gate`/`make_draft`, `/stix`, `/attack-layer`,
     `/veris`, `projects.close`, `projects.timeline`/`graph`, `overview.task_stage`, MCP confirmed
     tools);
   - keep `custom_profiles._flatten = parsers.flatten` alias for `parser_gen.py`.
