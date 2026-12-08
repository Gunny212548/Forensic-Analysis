# Open items

What is waiting, in one place (2026-11-30). Moved here from Claude Code's per-project memory when
it was retired that day. An item that is done leaves this file. Its record goes to the gotcha or
spec it belongs to.

## Waiting on the user

- **Q143** (`docs/specs/windows_rules.md`, story 5h): a host that stops logging. No document read
  so far gives a method.
- **Sign in with Google** (gotcha #82): it has never been tried against Google. It needs the OAuth
  client, `GOOGLE_ALLOWED_DOMAINS` and `PUBLIC_URL` in `.env`.
- **Sysmon on this PC**: it was installed for SigmaHQ's noise round 2 (gotcha #84, done
  2026-11-16) and was still running on 2026-11-30. Uninstall it, as admin, with
  `D:\tools\sysmon\Sysmon64.exe -u` once no further round needs it.

*(Resolved 2026-12-08 on branch `windows-w5-csv-v2`: W5 Event Viewer CSV / TXT and PowerShell
`Export-Csv` readers, conditional inline `DateOrderControl` in `EvidencePanel.jsx`, and `NULL` host
SQL guards implemented and verified against 6 real public Event Viewer exports in
`D:/logtest/windows/eventviewer/`, gotcha #60.)*

## Built, not measured

- **AI retrieval Steps 1–2 + `triage-gaps-names`** (2026-12-08, `app/services/ai/retrieval.py`,
  `app/data/attack_techniques.json`, `app/services/ai/triage.py`, gotcha #72): `triage.facts()` now
  carries SigmaHQ rule descriptions/logsource/local filters, in-house ADS blind spots, offline
  MITRE ATT&CK STIX 2.1 (`v20.1`) technique definitions (with `revoked-by` aliases), customer-scoped
  prior analyst decisions as historical fact only (gotcha #40, #72), and the `triage-gaps-names`
  wording (absent other findings as a coverage gap, single-host destination note, weighing
  self-declared app/domain names by host count). Measure against ground truth once a cloud model is
  chosen (gotcha #93).

## Known defects, not fixed

- **A narrow screen**: the sidebar is a fixed 232 px, so a phone-width page has little room
  left. The old "top menu cuts Settings" is gone with the sidebar. Not urgent, since this is a
  desktop tool.

*(Resolved 2026-12-03: the Dashboard's cold build — gotcha #94 — is now backed by a per-customer
persistent SQLite WAL summary & entity index at `customers/<id>/index.sqlite`, `customer_index.py`,
gotcha #104.)*

## Ideas, not designed

- **Retrieval for the AI — Step 3 (semantic search)** (2026-11-04): Steps 1–2 (deterministic lookup
  of ATT&CK STIX, SigmaHQ rule documentation, ADS blind spots, and customer-scoped prior analyst
  decisions) are implemented (2026-12-08, gotcha #72). Consider semantic search over long documents
  only after Steps 1–2 are measured against ground truth.
- **Linux, Cisco and the next products** in D13's order (`docs/specs/per_product_rules.md`). The
  user develops one product at a time and finishes it before the next.

*(Resolved 2026-12-08: OTRF flat JSON reader — gotcha #78 — implemented as `windows-otrf-json`,
backed by `OTRF/Security-Datasets` `Export-WinEvents.ps1` v1/v2 and verified across all 43 public
OTRF flat datasets, 243,545 events, gotcha #60.)*
