# Open items

What is waiting, in one place (2026-11-30). Moved here from Claude Code's per-project memory when
it was retired that day. An item that is done leaves this file. Its record goes to the gotcha or
spec it belongs to.

## Waiting on the user

- **`windows-w5-csv`** (W5, 2026-10-21, pushed, not merged): the PowerShell event tables are done
  and checked. The Event Viewer CSV / TXT reader waits for a real export in
  `D:/logtest/windows/eventviewer/`. A test merge on 2026-11-04 found three conflicts from drift:
  `case_views`, `check_windows`, and `Provenance.jsx`, which `main` removed on 2026-10-27. These
  need the user's call when W5 resumes.
- **The report summary's budget** (`docs/specs/manage_llm.md`, review of 2026-11-25):
  `report_summary.COMPLETION_TOKENS` (2,400) is sent whatever the active profile's max tokens say.
  A hosted endpoint with a per-minute output cap refuses the call or cuts it off. The choice is
  between capping it at the profile's value and saying on the LLM page that the value covers the
  review only.
- **Q143** (`docs/specs/windows_rules.md`, story 5h): a host that stops logging. No document read
  so far gives a method.
- **Sign in with Google** (gotcha #82): it has never been tried against Google. It needs the OAuth
  client, `GOOGLE_ALLOWED_DOMAINS` and `PUBLIC_URL` in `.env`.
- **Sysmon on this PC**: it was installed for SigmaHQ's noise round 2 (gotcha #84, done
  2026-11-16) and was still running on 2026-11-30. Uninstall it, as admin, with
  `D:\tools\sysmon\Sysmon64.exe -u` once no further round needs it.

## Built, not measured

- **`triage-gaps-names`** (pushed, not merged): triage now names "none" as a gap, names a one-host
  destination, and weighs a name by who reaches it. Round 2 failed on 40 of 45 suggestions. Measure
  it once a cloud model is chosen (gotcha #93).

## Known defects, not fixed

- `auth.user_from_token` passes the cookie's signature as a `str` to `hmac.compare_digest`. A
  non-ASCII cookie raises `TypeError` there, which gives a 500 instead of a sign-in. Fix it by
  comparing bytes.
- From the UX walk of 2026-11-04 (round 2), not re-checked since the task page (gotcha #88)
  replaced the case and Upload pages:
  - "Modified" asks for nothing.
  - A decided card moves down the list.
  - A reject reason's code shows raw.
  - There is no reason that means "authorized / benign".
  - An analyst sees a Settings page that only says "needs Admin", and cannot change their own
    password.
  - The Findings page has duplicate filters (tiles and selects).
  - A narrow screen cuts "Settings" off the top menu.
  - The Dashboard took minutes on a 5,611-case store and blocked other requests.

## Ideas, not designed

- **Retrieval for the AI** (2026-11-04): look facts up by id before any vector search.
  1. ATT&CK technique text (offline STIX) and SigmaHQ's rule documentation, added to
     `triage.facts()`.
  2. The analyst's earlier decisions on the same rule and entity, within one customer (gotcha #40),
     given as a fact and never as advice (gotcha #72).
  3. Only then, semantic search over long documents.

  Measure each step against ground truth.
- **A reader for OTRF's flat JSON** (gotcha #78): 43 public datasets have no reader.
- **Linux, Cisco and the next products** in D13's order (`docs/specs/per_product_rules.md`). The
  user develops one product at a time and finishes it before the next.
