# Windows event logs - Security, Sysmon and every format they arrive in

Status: **W1, W2 (.evtx), W3 (Splunk text) and W4 (Winlogbeat / NXLog JSON) built 2026-10-21** (gotcha #60; W4b PowerShell JSON and W5 to come). **Approved 2026-10-21** - Q40 `win_events` + MAP, Q41 4771 / 4776 typed but not counted,
Q42 `evtx` (pyevtx-rs) for W2, Q43 GPL samples and exports from this machine kept outside the repo. The user: "ทำ Windows Security
กับ Sysmon reader ต่อ"; formats: "ต้องรับทุกรูปแบบที่เป็น Windows Log"; tested on **lab samples**
until a customer file exists. No Jira story yet (IAI-92 only *identifies* these files).

Why it matters: every log the tool reads today is network or sign-in. Nothing says what ran
on a host - and "which command, from which host, to which host" is the purpose (gotcha #54).
Windows is also where SigmaHQ has most of its rules (ADR-006 counted 44 for our current
sources; Windows has thousands), so this reader is what makes the SigmaHQ story worth doing.

## One event model, many containers

Every Windows format carries the same event: **System** (Provider, EventID, TimeCreated,
EventRecordID, Channel, Computer, Security UserID ...) and **EventData** - named `<Data
Name='...'>` items - or **UserData** (1102 uses `UserData/LogFileCleared`). So the work is one
core that turns *(System, data items)* into rows, and one small adapter per container:

| # | Container | How it arrives | Documented by | Sample (lab) | Story |
|---|---|---|---|---|---|
| 1 | **Event XML** | `wevtutil qe /f:xml`, `Get-WinEvent` `.ToXml()`, Splunk `XmlWinEventLog` (one event per line) | Microsoft Event schema (`SystemPropertiesType`, `EventDataType`) | attack_data `windows-sysmon.log` (have); attack_data Security XML (to fetch, Apache-2.0) | **W1 - this story** |
| 2 | **.evtx** | Event Viewer "Save All Events As", `wevtutil epl`, copied from `C:\Windows\System32\winevt\Logs` | libyal EVTX format doc (`ElfFile`, `ElfChnk`, records of Binary XML) - Microsoft publishes none | EVTX-ATTACK-SAMPLES (GPL-3.0, kept **outside** the repo); an export from a Windows machine | W2 |
| 3 | Splunk classic text | `WinEventLog` sourcetype: `LogName=`, `EventCode=`, `Message=` + rendered message | Splunk's docs refused automated access (403) - **observed** | attack_data `windows-security.log` (have) | W3 |
| 4 | JSON | Winlogbeat / Elastic (`winlog.event_id`, `winlog.event_data`...), `Get-WinEvent` piped to `ConvertTo-Json` | Elastic Winlogbeat exported fields (read); PowerShell's object - to read | none yet | W4 |
| 5 | Event Viewer CSV / TXT, `Export-Csv` | "Save As" CSV: Level, Date and Time, Source, Event ID, Task Category + the rendered message only | none found | none yet | W5 - message text only, so the weakest; fields come from the message templates on Microsoft's event pages |

W1 builds the core; W2-W5 each add an adapter, a sample and its checks. Every container is
identified first (gotcha #53); a Windows file in a container with no adapter yet stays
`no_reader`, named - as today.

## W1 design - the core and Event XML

### Identification
`identify.py` already recognises event XML by its Channel (Security, Sysmon/Operational).
It becomes **supported** for any `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>`
records, with the Sigma logsource from the Channel - `windows / security`, `windows / sysmon` and the
other services the Sigma taxonomy v2.1.0 (read) defines for a channel; any other channel is
`product: windows` with the channel named.

### Reading
Python, streamed with `xml.etree.ElementTree.iterparse` (stdlib, no dependency), one event at a
time - never the whole file in memory - through the existing staging-CSV path (gotcha #1). A
record that is not well-formed is counted and kept as a text row, never dropped (as for JSON).

### Two places, two jobs (ADR-006 decision 2)
1. **`win_events`** - a new table in the case DuckDB, the event *as Windows wrote it*: `row_id`,
   `channel`, `provider`, `event_id`, `record_id`, `computer`, `user_sid`, `time_created` (text),
   and `data MAP(VARCHAR, VARCHAR)` - every EventData / UserData item under its own name
   (`CommandLine`, `ParentImage`, `TargetUserName`, `LogonType`, `IpAddress` ...). These are
   the names SigmaHQ rules match on, so the SigmaHQ story reads this table directly.
2. **`raw_events`** (unchanged schema) - the timeline row every other step already reads:

   | canonical | from | why |
   |---|---|---|
   | `ts` | `System/TimeCreated/@SystemTime` | UTC (`...Z`) -> GMT+7; states its zone |
   | `hostname` | `System/Computer` | the host the event happened on |
   | `username` | `TargetUserName`, else `SubjectUserName` (Security); `User` (Sysmon) | the account the event is about |
   | `srcip` | `IpAddress` (4624/4625/4648/4768/4769/4771), Sysmon 3 `SourceIp` | `-` and empty are NULL |
   | `dstip` / `dstport` | Sysmon 3 `DestinationIp` / `DestinationPort` | |
   | `program` | process image file name (`NewProcessName`, `Image`, `ProcessName`) | |
   | `action` | layer A event type (below) | |
   | `app` | `LogonType` name for logons (e.g. `RemoteInteractive (10)`), else the provider | |
   | `raw` | `"<EventID> · Field=Value · ..."` of the event's data, command line first | what the events table shows |

### Layer A - what each event is (from each event's Microsoft page)
Security: 4624 `auth_success` · 4625 `auth_failed` · 4648 `explicit_credentials` · 4672
`special_privileges` · 4688 `process_created` · 4697 `service_installed` · 4698
`scheduled_task_created` · 4720 `account_created` · 4740 `account_locked_out` · 4768
`kerberos_tgt` · 4769 `kerberos_service_ticket` · 4771 `kerberos_preauth_failed` · 4776
`ntlm_validation` · 1102 `audit_log_cleared`. Sysmon: one type per event ID 1-29 by its
heading on the Sysmon page (1 `process_created`, 3 `network_connection`, 10 `process_access`,
11 `file_created`, 13 `registry_value_set`, 22 `dns_query` ...). Any other event: no type,
shown as "Windows event <id> (<provider>)" - never guessed.

**4625 and 4624 feed the existing sign-in rules** (R2000 brute force, R2005 / R2009 spray,
R2006 multi-source, R2008 login after brute force) through `auth_failed` / `auth_success` +
`IpAddress`, exactly as sshd and Entra do. 4771 / 4776 failures are typed but not counted as
sign-ins in W1 (a Kerberos pre-auth failure and an NTLM validation are not the same act as a
logon failure - Q41).

### Tests
`tests/check_windows.py`: identification per channel; System and EventData read to the
letter on the Sysmon sample and a Security XML sample; UTC -> GMT+7; `win_events.data` keeps
every item; layer A types; a 4625 burst in a synthetic file fires R2000; a broken record counted
not dropped; `.gz` / `.zip`. Parity unchanged on the corpus. `check_identify` moves the two
samples from `no_reader` to `supported`.

## W2 - .evtx (built)

The `evtx` library (Q42) renders each record; `parse_event()` and the two tables are W1's. Two
things the library does not do, both measured and handled (gotcha #60): it drops damaged records
without an error - every record is counted against its chunk header and the shortfall kept as a
row - and it renders GUID / FILETIME / SYSTEMTIME values, null items and control characters
differently from Windows - the value types are read from the record's Binary XML (libyal) and
put in Windows' form. Checked: 278 EVTX-ATTACK-SAMPLES files and this PC's System export, every
event identical to `Get-WinEvent .ToXml()` of the same file; a cut file and an overwritten
chunk; `.gz` and `.zip`. The UI now states events per channel and anything unreadable
(`Mapping.jsx`, for event XML too).

## W3 - Splunk classic text (`WinEventLog`) - approved 2026-10-21 (Q44-Q47 as proposed), built

What it is (observed - Splunk's docs refuse automated access): a record starts with a time line
`MM/DD/YYYY hh:mm:ss AM|PM`, then `LogName=`, `SourceName=`, `EventCode=`, `EventType=`, `Type=`,
`ComputerName=`, `TaskCategory=`, `OpCode=`, `RecordNumber=`, `Keywords=` lines, then `Message=`
and the **rendered** message, which runs to the next record. The items are not named in it: the
message says `Account For Which Logon Failed: / Account Name: KERRI_RIVERS`, not `TargetUserName`.

**Item names from Windows' own message templates.** Every provider publishes, per event ID and
version, its message with `%n` insertions and the template naming each data item in order
(`ProviderMetadata.Events`; read on this PC: Microsoft-Windows-Security-Auditing, 502 events).
4625's message has `Account Name:\t\t%6` under `Account For Which Logon Failed:`, and its
template's 6th item is `TargetUserName` - so a rendered message is matched against the event's
templates (every version - 4624 has 4) and each value gets its Data name. Nothing guessed: an
event whose message matches no template keeps its whole message as one item `Message` and is
said so.

- Identification: the time line + `LogName=` record header (any channel; today only
  `LogName=Security` is recognised, as no_reader).
- System values: `EventCode` -> event_id, `ComputerName` -> computer, `RecordNumber` ->
  record_id, `LogName` -> channel; `SourceName` is the provider's display name ("Microsoft
  Windows security auditing.") and is turned into its name by the same provider metadata.
- **Time (Q44):** the time line has no zone. Proposed: as gotcha #21 - taken as GMT+7 and
  flagged `timezone-unconfirmed`; the analyst declares the source's zone at Ingest (story 3)
  and re-processes.
- **Templates in the repo (Q45):** exported once from this PC (Windows 11) by a small tool into
  `app/data/windows/` as JSON - Microsoft's message text and item names. Proposed: commit it
  (the same text is on Microsoft's event pages); the container (Linux) cannot read it from
  Windows at run time.
- **Values as rendered (Q46, to know rather than decide):** Splunk's text carries what the
  message shows - a SID as an account name (`ATTACKRANGE\Administrator`), `%%1842` as `Yes`.
  `win_events` gets the right names with those values, and the case page says so; a SigmaHQ
  rule matching a raw SID would not match this container.
- Not in W3: Sysmon (its provider metadata is not on this PC) and other providers - message
  kept whole as above.
- **Samples (Q47):** commit attack_data `T1110.003/purplesharp_remote_spray/windows-security.log`
  (Apache-2.0, 211 KB: 4625 x20, 4624, 4776, 4672, 4688...); keep
  `T1078.002/account_lockout` (10 MB, 46 event IDs incl. 4740 / 4768 / 4769) in
  `D:/logtest/windows/splunk-text/`. Fidelity check: the Security events of the lab .evtx files
  rendered by Windows (`Get-WinEvent .Message`) written in this layout, read back, and their items
  compared with the same events' XML.

As built (gotcha #60): Eventlog's templates too (1100 / 1102 are its events, in the Security
log); hex items lower-cased as the event stores them (the template's `outType` says which);
a leftover `Label:` line rejects a template - the same version differs between builds (5156
v1); matched line by line, not by one regex. All 9,245 lockout events and both committed
captures named; Windows-rendered lab messages read back equal to their XML but for SIDs / `%%`.

## W4 design - JSON - approved 2026-10-21 (Q48-Q51 as proposed: Winlogbeat + NXLog; PowerShell later as W4b)

Three JSON shapes of the same event are in circulation; each is identified by its own keys
(after `parsers.iter_rows` flattens a record to dotted keys - gotcha #39), all read into W1's
`parse_event` dict:

| shape | documented by | keys that identify it | event items | time |
|---|---|---|---|---|
| **Winlogbeat / Elastic Agent** (and an Elasticsearch export, `_source.` stripped) | Elastic, Winlogbeat exported fields (read) | `winlog.event_id`, `winlog.channel` / `winlog.provider_name` | `winlog.event_data.*`, `winlog.user_data.*` - under their own names | `@timestamp` - the event's TimeCreated, UTC |
| **NXLog `im_msvistalog`** (`to_json`; the OTRF / Mordor datasets) | NXLog Agent reference, im_msvistalog "Fields" (read 2026-10-21) | `EventID`, `SourceName`, `Channel`, `Hostname`, `EventTime` | every key that is not one of NXLog's documented fields (nor Logstash's `@timestamp`, `@version`, `tags`, `host`, `port`); the `EventData` XML string instead when the record carries it | `EventTime` (TimeCreated; older NXLog writes it without a zone) |
| PowerShell `Get-WinEvent \| ConvertTo-Json` | Microsoft, `EventLogRecord` | `Id`, `ProviderName`, `Properties`, `RecordId` | `Properties` is a list of values with **no names**: positional, named only through the message templates of W3 (Security, Eventlog); typed values (logon ids as decimal, status codes as negative integers, PS 5.1 dates as `/Date(ms)/`) | `TimeCreated` |

- **Q48 - scope.** Proposed: Winlogbeat and NXLog in W4; PowerShell JSON later as its own story
  (W4b) - its items have no names, and converting its typed values back needs the templates'
  types, for two providers only.
- **Q49 - NXLog time without a zone** (`2020-08-07 10:32:22` in OTRF, the agent's local time).
  Proposed: as Q44 / gotcha #21 - GMT+7, flagged unconfirmed, the zone declared at Ingest. Not
  Logstash's `@timestamp`, which is when the record was received (3 s later in OTRF), not when the
  event happened.
- **Q50 - NXLog's own fields vs the event's items.** Proposed: NXLog's documented field list
  (plus its core fields `EventReceivedTime`, `SourceModuleName`, `SourceModuleType` and
  Logstash's) is set aside; every other key is an item under its own name. An item that happens
  to share a name with an NXLog field would be lost to the items - stated on the case page; the
  `EventData` XML, when present, is exact.
- **Q51 - samples.** OTRF Security-Datasets is MIT: commit one trimmed dataset (Sysmon +
  Security, a few hundred records) and keep whole ones in `D:/logtest/windows/nxlog/`. Elastic's
  Winlogbeat test files (105 `.evtx` with the JSON Winlogbeat wrote from each - `x-pack`, Elastic
  License 2.0) stay outside the repo in `D:/logtest/windows/winlogbeat/`; they let the check
  compare, event by event, Winlogbeat's JSON with our own `.evtx` reading of the same file. The
  committed Winlogbeat sample is synthetic, written from Elastic's field list.

As built (gotcha #60): an item Windows' template names stays an item even when NXLog has a
field of that name (4778 `AccountName`); keys no template names are kept and counted; channel
names compared case-insensitively; OTRF's later flat records (no shipper field) are now read in W4c below.
Measured: Winlogbeat's JSON of 97 test `.evtx` = our reading but for what Winlogbeat itself
changes (empty items out, `%%` rendered, GUID case, trimming); 42,362 OTRF NXLog events with no
NXLog field taken for an item.

## W4c - OTRF Export-WinEvents flat JSON (`windows-otrf-json`) - built 2026-12-08

Producer read verbatim (`docs/standards/SOURCES.md`): `OTRF/Security-Datasets`
`scripts/data-collectors/Export-WinEvents.ps1` (v1 commit `be0e8220`, 2021-08-02, and v2 master
`2c2ac935`, 2022-09-25). Unpacks `$eventXml.Event.System` into a small fixed metadata set
(`_OTRF_FLAT_FIELDS`) and unpacks `$eventXml.Event.EventData.Data` directly onto the top level.

- **Metadata vs EventData:** `_OTRF_FLAT_FIELDS` excludes only `Export-WinEvents.ps1`'s own keys
  (`SourceName`, `ProviderGuid`, `Level`, `Keywords`, `Channel`, `Hostname`, `TimeCreated`,
  `@timestamp`, `EventID`, `Message`, `Task`, plus v2's `EventSourceName`, `Provider`, `Computer`,
  `TimeGenerated`, `EventRecordID`, `EventData`). Deliberately keeps `EventType` (a real Sysmon
  12/13/14/19–21 item, 49,004 rows across the 43 datasets).
- **`UserData` recovery (Event 1102):** `Export-WinEvents.ps1` iterates `EventData.Data` only,
  leaving `UserData` events (like 1102 `LogFileCleared`) with no top-level items; when `data` is
  empty and `Message` is present, W3's `items_from_message()` recovers the named items.
- **Missing `SourceName` (1 of 43 datasets, `wmic_remote_xsl_jscript.zip`):** provider is derived
  only where the channel uniquely settles it (`Microsoft-Windows-Sysmon/Operational` -> Sysmon;
  `Security` with Security-Auditing template IDs or 1100/1102 -> Eventlog); never guessed otherwise.
- **Time caveat:** `Export-WinEvents.ps1` v1 formats `TimeCreated` with 12-hour `hh` and appends
  `Z` to local time; Oct-2020 exports omit the zone (`YYYY-MM-DD HH:MM:SS.mmm`, taken as GMT+7
  unconfirmed); v2 `TimeGenerated` is preferred over `TimeCreated`.
- **Measured:** all 43 OTRF flat JSON datasets in `D:/logtest/internet/otrf/` (243,545 events):
  100% recognised as `windows-otrf-json`, 0 unparsed records, 0 stray keys outside Windows templates.

## W5 design - CSV / TXT - approved 2026-10-21 (Q52-Q55 as proposed), built 2026-12-08

Three tables of the same event; none carries the items, only the **rendered message** - so the
items are named by W3's template matcher (Security-Auditing, Eventlog), and any other provider's
message is kept whole as `Message`:

| table | how it is made | columns | missing |
|---|---|---|---|
| **Event Viewer** "Save All Events As" CSV / "Text (Tab delimited)" (`windows-eventviewer-csv`, basis `observed`) | Event Viewer GUI (single log or Custom View) | `Level` (or `Keywords` for Security), `Date and Time`, `Source`, `Event ID`, `Task Category`, optional `Log` (Custom View) or `Message`, else rendered message in the unnamed trailing column | computer, record id, version (and channel outside Security / Custom View) |
| PowerShell `Get-WinEvent \| Export-Csv` (`windows-getwinevent-csv`, basis `documented`) | PS 7 and 5.1 (5.1 adds a `#TYPE` line) | `Message`, `Id`, `Version`, `RecordId`, `ProviderName`, `LogName`, `MachineName`, `TimeCreated` ... `Properties` | the items (`Properties` is written as the type name `System.Collections.Generic.List...`) |
| PowerShell `Get-EventLog \| Export-Csv` (`windows-geteventlog-csv`, basis `documented`) | Windows PowerShell 5.1 | `EventID`, `MachineName`, `Index`, `Source`, `Message`, `ReplacementStrings`, `TimeGenerated` | channel, version |

- **Q52 - scope.** All three share `winevent.py`'s CSV reader (`csv_table`, `_csv_reader`,
  `csv_date_order`, `parse_csv_time`, `iter_csv_records`, `parse_csv_record`). All three map to
  product `windows` (`products.py`, `meta_windows.py`) so `WIN-*` and Windows SigmaHQ rules run.
- **Q53 - culture-formatted dates with no zone.** Read from the file: a year past 2400 is Thai
  Buddhist era (`- 543`), named English short months (`09-Jul-25`) are unambiguous, and a first or
  second number above 12 settles day/month order for the whole file. A file whose dates are all
  `<= 12` (e.g. `02.04.2017`) gets `ts = NULL` and an Ingest warning until the analyst declares
  `date_order` (`PUT /api/cases/{id}/provenance`, surfaced as a minimal inline selector in
  `EvidencePanel.jsx` only when needed) and re-processes. Zone as Q44 (GMT+7, unconfirmed).
- **Q54 - no computer in Event Viewer's export.** `raw_events.hostname` and `win_events.computer`
  stay `NULL` (never guessed); `sigma.py` and `rules_windows.py` guard `|| host` concatenations
  with `coalesce(..., '?')` so finding descriptions never turn `NULL`.
- **Q55 - samples.** Verified on 6 real public Event Viewer exports kept outside the repo in
  `D:/logtest/windows/eventviewer/` (`medusa-system-tab.txt` with UTF-8 BOM + leading blank line,
  `nickolasnikolic-system-tab.txt`, `ducke-hyperv-vmms.csv` / `ducke-hyperv-worker.csv` with
  ambiguous `02.04.2017`, `multipass-customview.csv` with `Log` column, and
  `windows-exporter-system.csv`) plus synthetic Security/PowerShell tests in `tests/check_windows.py`.

## Questions

- **Q40 - native fields.** As proposed: a `win_events` table with a `MAP` of the event's own
  items, beside `raw_events` (ADR-006 decision 2) - or wide columns per known field?
- **Q41 - Kerberos / NTLM failures.** 4771 and 4776 failures typed but not counted as sign-in
  failures in W1 (as proposed), or counted with 4625 now?
- **Q42 - EVTX library (W2).** `evtx` (pyevtx-rs 0.13.1, MIT, compiled wheel for Linux x86_64 /
  Python 3.12, released 2026-09-22) or `python-evtx` (0.8.1, Apache-2.0, pure Python, last
  release 2025-05-02)? Proposed: `evtx`, after a speed measurement on a large file in W2.
- **Q43 - samples outside the repo.** EVTX-ATTACK-SAMPLES is GPL-3.0: kept in `D:/logtest/windows/`
  like customer files, not committed; Apache-2.0 attack_data files are committed as today.
  And may W2 export a sample `.evtx` / XML / CSV from this Windows machine (System and
  Application channels; Security needs an administrator), kept outside the repo?
