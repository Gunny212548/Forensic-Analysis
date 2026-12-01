# External Threat Enrichment (VirusTotal & AbuseIPDB)

## Purpose

Allow analysts and the Forensic Copilot (`#4`) to look up public indicators observed in case evidence against **VirusTotal v3** (Public IP, File Hash MD5/SHA1/SHA256, External Domain) and **AbuseIPDB v2** (Public IP) while preserving air-gap safety, privacy, reproducibility, and auditability.

## Security & Forensic Guardrails

1. **Off by default (air-gap safe):** No external HTTP request is ever made until an admin explicitly enables a provider with `confirm_remote: true` and configures an API key.
2. **Data-leak guard (`classify_indicator`):**
   - Strictly refuses RFC 1918 private IPs, loopback, link-local, multicast, reserved, unspecified, and CGNAT (`100.64.0.0/10`) addresses.
   - Strictly refuses internal/local domains (`.local`, `.internal`, `.lan`, `.corp`, `.home`, `.arpa`, `.localhost`, `.localdomain`, `.intranet`, `.test`, `.example`, `.invalid`), bare hostnames, URLs/paths, emails, and arbitrary strings.
   - Only normalized public IP addresses, hex file hashes (32/40/64 chars), and public FQDNs are permitted to leave the host.
3. **API key isolation:** Keys live in `DATA_DIR/settings/enrichment.json` (never in git), are never returned in API responses (`has_key` boolean only), and are updated only by admins (`authz.ACCOUNTS`).
4. **Local cache + Copilot cap:** Results are cached under `DATA_DIR/cache/enrichment_cache.json` (default TTL 24h, configurable 1–168h) to respect free-tier rate limits and speed up repeat lookups. Forensic Copilot caps live external lookups to 3 per investigation run.
5. **Audit trail & non-mutation:** Configuration changes and external lookups are written to a hash-chained JSONL audit log (`DATA_DIR/settings/enrichment_log.jsonl`), and Copilot logs every `enrich_ioc` call in its per-task audit trail. Enrichment never modifies DuckDB `findings`.

## Integration Points

- **Admin configuration:** `GET/PUT /api/enrichment/settings` and `POST /api/enrichment/test` (mounted on the LLM & AI Tools admin page, `frontend/src/pages/Llm.jsx`).
- **On-demand lookup (Analysts+):** `POST /api/enrichment/lookup` (`authz.ANALYZE`), surfaced via an **Enrich IP** button on Attack Events finding cards (`ReviewPanel.jsx`) for public source IPs.
- **Forensic Copilot (`#4`):** 6th read-only tool `enrich_ioc(indicator)` in `app/services/ai/copilot.py` `_Toolbox`, gated by evidence presence (indicator must appear in the case's evidence or prior tool outputs) and capped per run.
