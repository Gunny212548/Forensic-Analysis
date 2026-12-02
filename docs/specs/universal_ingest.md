# Universal ingest - read any uploaded log, say how far it can be trusted

Status: **implemented** (2026-12-02, Revision 2).
Decisions UI-D1 – UI-D3 approved by the user on 2026-12-02; verified by
`tests/check_universal_ingest.py` (58/58 ok), core regression sweep, and frontend `npm run build`.
Revision 2 incorporates the empirical benchmark (10 real/synthetic workspace log formats + 100k-row
DuckDB/Python/Drain throughput runs) and fresh-context adversarial review against the codebase
(13 findings reconciled).

## สรุป (ภาษาไทย)

ผู้ใช้ต้องการ "Upload log ได้ทุกแบบ แล้วระบบแยกแยะและวิเคราะห์ได้แบบ dynamic" เพราะแต่ละบริษัทใช้
เครื่องมือดึง log ต่างกัน Spec ฉบับปรับปรุง (Rev 2) แก้ช่องโหว่จากการทดสอบจริงและโค้ดเบสทั้งหมด:

- **ทุกไฟล์ที่มีโครงสร้างถูกวิเคราะห์อัตโนมัติ** แต่ติดป้ายที่มา (`documented` / `observed` /
  `confirmed` / `inferred` / `unreadable`) และสะท้อนลง Admiralty Code (`inferred` = เกรด **D**,
  `confirmed` = เกรด **C**, ห้ามเรียก `inferred` ว่า `documented`)
- **ล็อกความปลอดภัยครบทุกช่องทาง:** ไฟล์ `inferred` ห้ามส่งเข้า AI triage อัตโนมัติ (gotcha #93),
  ห้ามออกเลข `FD-YYYY-nnnn` ถาวรก่อนยืนยัน, และล็อกไม่ให้หลุดออกทั้ง 7 จุด (`case_flow`, `report.gate`,
  `/stix`, `/attack-layer`, `/veris`, `projects.close`, MCP/timeline) จนกว่า analyst จะกดยืนยัน
- **ความแม่นยำ (`infer v2`):** ใช้ลำดับความเฉพาะเจาะจง + negative tokens + coalesce list สำหรับ
  JSON หลาย event type + รองรับ Unix epoch และ IP ในวงเล็บ + ห้าม map `dstport` ถ้าไม่มี port token
  (ผลทดสอบจริงพุ่งจาก 1/10 เป็น 7/10 ไฟล์ โดย wrong high = 0)
- **ประสิทธิภาพระดับ GB:** รูท CSV/JSON ที่อนุมานแล้วเข้า DuckDB SQL fast path (**141–172 MB/s**,
  ~6–7 วินาที/GB), แก้จุด OOM ใน `custom_profiles.py` และ `parsers.py`, และ unwrap envelope แบบ
  streaming/SQL โดยไม่เขียนไฟล์ 5–10 GB ลงดิสก์ซ้ำ
- **ขอบเขตที่ชัดเจนตามจริง:** `confirmed` profile รันได้เฉพาะ generic rules เท่านั้น (product rules
  ทำงานเฉพาะเมื่อตรง built-in profile หรือผ่าน envelope unwrap กลับเข้า built-in profile จริง) และ
  free-text syslog หลาย template จะแยกเฉพาะ envelope + รูปแบบที่รู้จักชัดเจน ไม่ฝืนเดา prose อิสระ

## Why

Every customer exports logs with a different tool: the same FortiGate, Check Point, or Windows log
arrives as native CSV, syslog, Splunk `_raw`, Elastic/ECS JSON, Wazuh `archives.json`, or a
ManageEngine search export. Today `identify.py` answers `supported` / `no_reader` / `unrecognised`,
and only `supported` is analysed. Hand-writing profiles scales as *source x exporter x customer
settings*. The existing Wave 3 parser generator (`custom_profiles.py`) helps, but:

- approved custom profiles are bound to a single `case_id` (`for_case()`), not reused per customer
  or per zip member;
- `custom_profiles.ingest()` runs row-by-row in Python (2x–5x slower than DuckDB SQL), loads JSON
  arrays whole via `json.loads(fh.read())` (OOM on multi-GB files), and has a conflicting verdict/auth
  normaliser (`_norm_verdict` folds `success`/`fail` into `allow`/`deny`, violating gotcha #11);
- exporter wrappers are handled ad-hoc rather than via a shared streaming unwrap layer.

## Decisions taken (the user, 2026-12-02)

| # | Decision |
|---|---|
| UI-D1 | Any uploaded file with usable structure that no built-in profile reads **is analysed automatically** as `inferred` (generic rules only). All reports, exports, task closure, FD-ID minting, and automatic AI triage are blocked for that item until an analyst confirms (or corrects) its mapping. Replaces gotcha #53's refusal for structured logs; files with no usable structure stay `unreadable` (kept as evidence, not analysed). |
| UI-D2 | Inference is **deterministic first**. No customer data leaves this PC automatically for `inferred` items (automatic `triage.enqueue()` is suppressed until confirmed). AI disambiguation runs only on explicit per-item analyst action and confirmation (gotcha #93 / M-D3). |
| UI-D3 | Spec validated and approved before implementation (this Revision 2). |

## Honesty levels (`basis`) & Admiralty reliability

Every evidence item (single file or each member of a `.zip`) carries a `basis` recorded on its
mapping, manifest, custody log, and report limitations:

| Basis | Meaning | Rules that run | Admiralty reliability (`confidence.py`) | Report / Export / Close gate | Auto AI triage & FD-IDs |
|---|---|---|---|---|---|
| `documented` | Built-in profile from published vendor spec (unchanged) | product + generic | `B` (digest verified) / `C` | as today | as today |
| `observed` | Built-in profile from real file, no published spec (unchanged, #42) | product + generic | as today (built-in) | as today | as today |
| `confirmed` | Customer profile confirmed by an analyst, matched by fingerprint | **generic only** (see UI-D4 below) | **`C`** ("analyst-confirmed customer profile", never "documented") | as today | enabled upon confirmation |
| `inferred` | Mapped by deterministic inference (with or without optional AI), not yet confirmed | **generic only** | **`D`** ("inferred, unconfirmed"); **excluded from Credibility 1 cross-source promotion** | **BLOCKED** at all 7 server gates | **SUPPRESSED** until confirmed |
| `unreadable` | Binary, encrypted, empty, or zero usable canonical fields | none | `F` | no findings; listed as limitation | none |

**UI-D4 (resolving Rev 1 UI-Q3 from codebase audit):** A `confirmed` custom profile **never runs
product rules directly**. Codebase audit verified that product rules depend on raw-line syntax
(`rules_fortigate.py` regexes `sessionid=`/`duration=` from `raw`; `rules_checkpoint.py` regexes
`loguid:`/`protection_name:`; `rules_auth.py` regexes `sshd[pid]`/`message repeated`), separate
tables (`rules_windows.py` and `rules_sigma.py` read `win_events`), or profile error-code filters
(`rules_entra.py` reads `Profile.failure_codes`). Product rules run ONLY when Step 1 matches a
built-in profile directly OR Step 4 envelope unwrap extracts an inner payload that matches a
built-in profile.

## Pipeline flow & ordering (U1)

`identify.identify(path, kind)` **remains unchanged** in its return contract (`supported` /
`no_reader` / `unrecognised` with `sigma`, `custom`, `name`, `evidence`) so existing identification
semantics and `tests/check_identify.py` stay intact. Universal ingest (`universal.py`) runs in
`pipeline._ingest_file()` **only when `identify.identify()` does not return `supported`** (preserving
any `no_reader` metadata such as `cisco_asa`, `cisco_ftd`, `crowdstrike_falcon`, `manageengine`).

```
upload -> identify.identify(path, kind)  [UNCHANGED]
  1. status == "supported"               -> documented / observed  (today's exact path; parity unchanged)
  else -> universal.resolve(path, kind, company_id, found):
  2. customer fingerprint matches        -> confirmed              (fingerprint.py; same customer only)
  3. documented generic schema matches   -> documented (generic)   (ECS JSON, CEF line, LEEF line)
  4. exporter envelope recognised        -> stream/SQL unwrap, dispatch payload back to 1 / 2 / 3 / 5
                                            (envelopes.py, depth <= 2; NEVER strips RFC syslog before Step 1)
  5. structure sniff + hardened infer v2 -> inferred               (sniff.py, infer.py, templates.py)
  6. optional analyst-triggered AI       -> still inferred         (explicit per-item confirmation only)
  7. no usable structure / 0 key fields  -> unreadable             (kept as evidence, 0 rows)
then -> DuckDB SQL fast path (CSV / homogeneous JSON) OR streaming staging CSV -> raw_events -> generic rules
```

### Why Step 3 (ECS/CEF/LEEF) runs BEFORE Step 4 (Envelopes)

Real Elastic/Filebeat/Logstash/Kibana exports carry `@timestamp` and `message` *alongside* already-
parsed ECS columns (`source.ip`, `destination.ip`, `user.name`, `event.action`). Running Step 4
first would unwrap raw `message` text and discard the structured ECS fields. Step 3 matches ECS
first; Step 4 only unwraps `@timestamp` + `event.original`/`message` when the record is a raw
wrapper without structured ECS fields.

### Step 3 - documented generic schemas (`generic_schemas.py`)

- **ECS (Elastic Common Schema, JSON):** flattened dotted keys (`@timestamp`, `source.ip`,
  `destination.ip`, `destination.port`, `user.name`, `host.name`, `event.action`, `event.outcome`,
  `network.bytes`, `url.path`). Implemented as a structured JSON profile.
- **CEF (ArcSight Common Event Format):** dedicated line decoder (NOT a flat `logsources.Profile`)
  handling optional syslog prefix + `CEF:ver|vendor|product|devVer|sigId|name|sev|ext` and escaped
  `key=value` extensions (`src`, `dst`, `dpt`, `suser`, `duser`, `act`, `outcome`, `out`, `dvchost`,
  `app`, `cat`, `rt`).
- **LEEF (IBM QRadar Log Event Extended Format):** dedicated line decoder handling `LEEF:1.0|` and
  `LEEF:2.0|` (including custom delimiter field in v2.0) and `src`, `dst`, `dstPort`, `usrName`,
  `action`, `sev`, `cat`, `devTime`.
- All three run generic rules only (`product = None`). Before Slice 3 merges, primary specification
  documents for ECS, CEF, and LEEF are read and recorded in `docs/standards/SOURCES.md` (gotcha #55).

### Step 4 - streaming exporter envelopes (`envelopes.py`, depth <= 2)

An envelope wraps the original log record inside a collector/SIEM export. Unwrapping **never writes
a second multi-GB copy to disk** (respecting `UPLOAD_DISK_FACTOR = 2.5`, `config.py:77`):

| Envelope | Recognised by (head-only) | Payload source | Unwrap execution | Basis |
|---|---|---|---|---|
| Splunk search export (CSV / JSON) | `_raw` + `_time` | `_raw` column/key | Head lines identify inner decoder; stream `_raw` per row (or DuckDB SQL on `_raw` for KV) | observed (Splunk docs block automated fetch, `SOURCES.md:121`) |
| Elastic raw-only export (JSON) | `@timestamp` + (`event.original` or `message`), when Step 3 ECS did not match | `event.original` else `message` | Stream payload per record | Elastic ECS docs (`SOURCES.md`) |
| Graylog / GELF (JSON / CSV) | GELF `version`+`short_message`, or CSV `timestamp`+`source`+`message` | `full_message` else `message` | Stream payload per record | GELF spec (`SOURCES.md`) |
| Wazuh `archives.json` | `full_log` + `agent.name` (or `agent`) | `full_log` | Stream payload per record | Wazuh docs (`SOURCES.md`) |
| ManageEngine EventLog Analyzer (non-Check Point) | `Search Results` preamble + ELA header with `Message` column (already flagged `no_reader` by `checkpoint_le.identify_ela`) | `Message` | Stream `Message` per row through Step 1 line decoders / Step 3 CEF-LEEF / Step 5 KV-infer | observed |

- **No RFC 5424/3164 stripping envelope:** `decode.decode_line()` already parses RFC 5424/3164
  envelopes and requires `program` from that header (`sshd`, `passwd`, `shell`, `ESXShell`).
- **Mixed-source envelopes:** when unwrapped payload lines match multiple line decoders (e.g. a
  Splunk export mixing OpenSSH + FortiGate), dispatch line-by-line through `decode.decode_line()`
  plus CEF/LEEF decoders and report per-decoder row counts in coverage.
- **Timestamp & host fallback:** inner payload timestamp/host win; envelope `_time`/`@timestamp` and
  `host`/`agent.name`/`source` are used only when the inner payload carries none (flagged in notes).

### Step 5 - structural sniffing & hardened inference v2 (`sniff.py`, `infer.py`, `templates.py`)

#### 5a. Format sniffing (`sniff.py`, head-only, extension-independent)

Runs regardless of upload extension (`.log`, `.txt`, `.csv`, `.tsv`, `.json`, `.cef`, `.leef`,
`.syslog`; also add `.tsv`, `.cef`, `.leef`, `.syslog` to `archive._LOG_EXTS`).

1. **Binary / NUL guard:** read first 8 KB; if NUL-byte ratio > 1% (and not UTF-16 BOM, #46), stop
   immediately -> `unreadable`.
2. **Bounded JSON sniff (fixes `parsers.py:244-247` OOM):** never call `fh.read()` on a file during
   identification! Read only `SAMPLE_BYTES` (256 KB) to detect NDJSON, JSON array, or wrapped JSON
   object (add Elastic `"hits"` / `"hits.hits"` support alongside `parsers.WRAPPER_KEYS`). For
   pretty-printed objects exceeding 64 MB, stream elements via incremental chunked `raw_decode` or
   fail safely with a size note instead of loading GB into RAM.
3. **Quote-respecting, preamble-aware table sniff:** inspect the first 15 non-empty lines for
   delimiters `(, \t ; |)`. Skip comment/banner preambles (`#Fields:`, `sep=,`, `"Search Results"`).
   A candidate `(skip_rows, delim)` is valid ONLY if `csv.reader` (respecting quotes) produces:
   - `>= 3` columns on the header row,
   - consistent column count across at least 3 of the next 5 rows,
   - clean header names (rejecting pseudo-headers containing `=""` / `key:value` payload fragments,
     preventing the ManageEngine `;`-inside-quoted-`Message` bug).
   Score valid candidates by header cleanliness first, then column consistency (never raw delimiter
   count).
4. **Structured line formats:** `key=value` lines (`>= 60%` of head lines match `>= 4` `k=v` pairs
   via `decode._KV_RE`).
5. **XML records (Slice 4):** streaming `lxml.etree.iterparse` ONLY with
   `XMLParser(resolve_entities=False, no_network=True, load_dtd=False, huge_tree=False)` (XXE /
   entity-expansion safe, flat memory).
6. **Free-text lines:** syslog + prose fallback (`templates.py`).

#### 5b. Value typing & hardened inference v2 (`infer.py`)

Tested empirically against 10 real/synthetic workspace formats (`tests/samples/`, `gen_usecase.py`,
`logtest/lotus-checkpoint-2026-07.csv`). Fixes every failure mode measured in Rev 1:

- **Minimum sample support:** a candidate column must have `non_empty >= min(5, max(1, head_rows))`
  (no 1-cell coincidence in 2,000 rows promoting to high/medium).
- **Value tests:**
  - `ts`: `decode.parse_ts()` **with time component required** (bare dates `YYYY-MM-DD` or 8-digit
    numbers are rejected as standalone `ts`!) PLUS Unix epoch seconds / ms / float within
    `2000-01-01..2040-01-01`. Split `(date, time)` pairs (e.g. FortiGate `date=` + `time=`) are
    detected as a **composite timestamp** (`composite_ts: ("date", "time")`)!
  - `srcip` / `dstip`: bare IPv4/IPv6 OR wrapped `"name (1.2.3.4)"` (`>= 95%`).
  - `dstport`: integer `0..65535` (`>= 95%`) **AND** port name token required (never medium without a
    port token — eliminates `Sign-in error code`, HTTP `status`, and record IDs!).
  - `verdict`: explicit `CLOSED_VERDICT_VOCAB` (`allow`, `deny`, `drop`, `reject`, `block`, `pass`,
    `accept`, `permit`, `allowed`, `denied`, `dropped`, `rejected`, `reset-both`, `reset-client`,
    `reset-server`, `reset both`, `reset client`, `reset server`, `drop icmp`, `prevent`, `detect`,
    `close`, `timeout`, `client-rst`, `server-rst`, `start`, `key install`, `log out`) with
    **`>= 85%` membership** and at least one canonical allow/deny/drop/reject value present.
    Also accepts HTTP `100..599` status codes at **medium** ONLY when HTTP companion columns
    (`url`/`uri`/`method`/`path`) exist in the same table (folded 2xx/3xx -> `allow`, 4xx/5xx -> `deny`).
  - `action` (auth outcome): `decode.AUTH_STATUS` with **`>= 80%` membership** (tolerates
    `"Interrupted"` / `"Pending"`), requires `username` mapped (#11), AND excludes non-auth domain
    tokens (`ssl`, `tls`, `flow`, `http`, `mail`, `delivery`, `link`, `tcp`, `dns`, `vpn`, `connection`).
  - `username`, `app`, `category`, `program`: text test rejects IPs, bare numbers, timestamps, float
    epochs, UUIDs, and Windows SIDs (`S-1-*`).
  - `hostname`: RFC-1123 hostname shape (`>= 95%`), explicitly rejecting UUIDs (`11bc8e94-...`) and IPs.
  - `bytes_sent`: non-negative integer (`>= 95%`), requires BOTH a byte token AND an outbound
    direction token (`sent`, `out`, `tx`, `egress`, `initiator`, `client`, `upload`) or compound
    (`sentbyte`, `bytesout`, `outbytes`), and explicitly excludes `received`/`recv`/`in`/`rx`/
    `responder`/`download`.

- **Whole-token matching + Negative tokens + Specificity ranking:**
  Names are split on `_`, `-`, `.`, `/`, spaces, and camelCase boundaries (evaluating leaf token +
  parent path context, e.g. `application.name` -> `app`). Never substring-matched (#2, #12).

  | Canonical | Supporting tokens (ranked high -> lower) | Explicit negative (exclusion) tokens |
  |---|---|---|
  | `ts` | `high+res` (50) > exact `@timestamp`/`timestamp`/`eventtime`/`createddatetime`/`utctime` (45) > `datetime` (40) > `generate`/`created` (35) > `time`/`date` (30) > `receive`/`received` (25) > `first+second` (20) | `start`, `end`, `last`, `expire`, `expiry`, `modified`, `birth` (unless no other ts exists and paired) |
  | `srcip` | `src`/`source`/`srcip`/`client`/`from`/`caller`/`initiator` (30; `-10` if `nat`/`translated`/`xlate`); single-IP-column table with `ip`/`address`/`addr`/`aip` -> medium (15) | `dst`, `dest`, `destination`, `responder`, `server`, `target` |
  | `dstip` | `dst`/`dest`/`destination`/`dstip`/`server`/`to`/`target`/`responder` (30; `-10` if `nat`/`translated`/`xlate`) | `src`, `source`, `client`, `initiator`, `caller` |
  | `dstport` | `dport`/`dstport`/`dpt`/`destport` or `port` + dst token (30; `-10` if `nat`) | `src`, `source`, `client`, `initiator` |
  | `username` | exact `userprincipalname`/`upn`/`username`/`suser`/`targetusername`/`accountname` (40) > `source+user` (38) > `account`/`login`/`principal` (35) > `user` (20) | `agent`, `id`, `userid`, `sid`, `guid`, `type`, `domain`, `count`, `flag`, `group`, `role`, `outbound`, `display` |
  | `verdict` | `action`/`verdict`/`disposition`/`decision` (30); HTTP `status`/`statuscode` w/ URL companion (25, medium) | `log` (when non-verdict values fail vocab) |
  | `action` | `status`/`result`/`outcome`/`auth` (30) | `ssl`, `tls`, `flow`, `http`, `mail`, `delivery`, `link`, `tcp`, `dns`, `vpn`, `connection` |
  | `bytes_sent` | `sentbyte`/`bytesout`/`outbytes`, or `bytes`+outbound token (30) | `received`, `recv`, `in`, `rx`, `responder`, `download`, `server`, `packet`, `packets` |
  | `app` | exact `application`/`app`/`service`/`appdisplayname`/`servicename` (40) > `url` (25, medium) | `id`, `appid`, `version`, `detector`, `category`, `risk`, `sid`, `guid`, `used` |
  | `category` | exact `category`/`urlcategory`/`appcat` (40) > `cat` (30) | `app` (when competing with exact `category`) |
  | `program` | exact `program`/`processname`/`newprocessname`/`image`/`process` (40) | `id`, `pid`, `guid`, `time`, `start`, `flags`, `type`, `parent`, `hash`, `logon`, `command` |
  | `hostname` | exact `hostname`/`host`/`devname`/`computer`/`computername` (40) > `origin` (25) | `uuid`, `id`, `referenced`, `remote`, `target`, `dest`, `dst` |

- **Coalesce lists for heterogeneous logs (OTRF Windows JSON, CloudTrail, CrowdStrike):**
  When 2+ candidates tie at the top rank for one canonical field:
  - measure pairwise **row co-occurrence** (fraction of rows where both columns are non-null);
  - if co-occurrence `< 5%` (mutually exclusive across event types, e.g. Sysmon `SourceIp` vs Security
    `SourceAddress` vs Kerberos `ClientAddress`), map them as an **ordered coalesce list**
    `["SourceIp", "SourceAddress", "ClientAddress"]` (identical to `logsources.Profile.fields`!);
  - if co-occurrence `>= 5%` (genuinely competing columns on the same rows), drop all tied candidates
    to `low` and list them with sample values.

- **Minimum usability guard:** if inference maps neither `ts` nor (`srcip` or `dstip` or `username`),
  treat the file as `unreadable` (prevents ingesting random CSVs or READMEs as empty rows).

#### 5c. Free-text lines (`templates.py` — honest bounded scope)

In-house Drain-style depth-3 token tree (~150 lines, zero new dependency; benchmarked at
~344,000 lines/s = ~6 ms for 2,000 head lines). Because free-text prose (e.g. Cisco ASA with
hundreds of message IDs) lacks column names and swaps token positions per message type:

- Extract syslog envelope (`ts`, `hostname`, `program`) via existing `decode.py` helpers;
- Mine top templates on the head and report template coverage to the analyst;
- Extract fields deterministically ONLY from:
  1. embedded `key=value` tokens if present in `MSG`,
  2. fixed, tested labeled-phrase patterns (e.g. `from IP <ip>`, `user '<u'>`, tested auth phrases
     kept in `templates.py` with one unit test per phrase);
- Never fabricate `srcip`/`dstip` from bare positional `<*>` slots without a label; surface top
  unparsed templates on the Evidence panel so the analyst can optionally draft a regex/custom
  profile (manually or via Step 6 AI with explicit confirmation).

### Step 6 - optional AI on ambiguous fields (U13 – U15)

- **Never automatic.** Triggered only when an analyst clicks "Ask the AI" on an `inferred` item and
  confirms that customer sample values leave this PC (gotcha #93 / M-D3).
- Sends ONLY header/keys plus at most **20 sample values per ambiguous (`low`) candidate** (never
  30 raw lines). `POST /api/cases/{case_id}/parser/draft` (`ai_forensic.py`) is updated to default
  `use_llm=False` and require explicit `confirm_external_llm: true`.
- AI output is validated by the exact same value tests + negative token guards, capped at **medium**
  confidence, and keeps the item `inferred` (`ai_assisted: true`, model recorded in method record).
- No active LLM profile = deterministic inference runs unchanged; "Ask the AI" says AI is off (#93).

## Confirm / Correct / Reject & Fingerprints (U9 – U12)

Storage & APIs are **per evidence item** (supporting single files AND individual members of a
`.zip`, replacing scalar `manifest["custom_profile_id"]` with per-item mapping metadata + backward-
compatible lookup).

- **Confirm (`POST /api/cases/{case_id}/mapping/confirm`, optional `member`):**
  - Requires `authz.REPROCESS` (manager/admin option for customer-wide fingerprint publishing — see
    UI-Q2). Refuses Closed projects (`409`).
  - Under a customer-scoped lock (`storage` lock), saves/deduplicates the declarative profile +
    fingerprint in `customers/<company_id>/custom_profiles/` with hash-chained audit entry.
  - Appends a `mapping_confirmed` entry to the case's **custody log** (keeping custody accurate AND
    invalidating `overview._case_facts()` and `findings_index._stamp()` caches automatically!).
  - Updates item basis to `confirmed`, mints `FD-YYYY-nnnn` via `finding_ids.ensure(case_id)`, and
    if an LLM profile is active, triggers `triage.enqueue(case_id)` now (first time customer data
    may enter AI triage).
  - No re-processing needed when the mapping was unchanged.
- **Correct (`POST /api/cases/{case_id}/mapping/correct`, optional `member`):**
  - Validates edited mapping (declarative fields/coalesce lists or AST-checked regex), saves
    confirmed profile, records `mapping_corrected` in custody, and re-processes from preserved
    `raw/`. Review decisions survive whenever finding key `rid|srcip|username` is unchanged (#19).
- **Reject (`POST /api/cases/{case_id}/mapping/reject`, optional `member`):**
  - Refuses Closed projects (`409`). Because no `FD-YYYY-nnnn` was minted while `inferred`, zero
    IDs are burned in `findings/ids.jsonl`.
  - Single-file case: drops `db/{case_id}.duckdb`, removes `triage` file, sets item basis to
    `unreadable` (`total_rows=0, flagged_count=0`), appends `mapping_rejected` to custody.
  - Zip case: marks member `rejected` on manifest and re-processes zip skipping that member so
    other members' rows/findings/escalations stay clean.
- **Revoke / Delete customer profile (`DELETE /api/companies/{company_id}/custom-profiles/{pid}`):**
  - Manager/admin (`authz.CUSTOMERS`) can disable or delete a customer profile (hash-chained audit),
    preventing a mistakenly confirmed profile from poisoning future uploads.

### Fingerprints (`fingerprint.py`)

SHA-256 over normalized **structure** (never content), scoped strictly to one `company_id` (#40):

- **Table with header:** `("table", delimiter, [h.strip().lower() for h in header])`
- **Headerless table:** **NOT auto-fingerprinted** (two same-width headerless CSVs cannot be told
  apart safely -> stays `inferred` per upload).
- **JSON:** `("json", discriminator_key_or_none, sorted(keys present in >= 20% of head records))`
  (captures stable structure on heterogeneous logs like CrowdStrike/OTRF without collapsing to empty
  as `>= 90%` did).
- **KV lines:** `("kv", sorted(keys present in >= 50% of head lines))`.
- **Free text:** **NOT auto-fingerprinted by Drain template IDs** (order/mix-dependent). Only
  explicit analyst-authored regex/prefix profiles carry a prefix/regex signature.
- **Exact match** (same customer, active profile) -> reads as `confirmed` (Step 2).
- **Near match** (Jaccard `>= 0.8` on header/key sets) -> surfaced on Evidence panel as suggestion
  only, never auto-applied.

## Performance & Safety architecture

1. **DuckDB SQL fast path for inferred & confirmed tables/JSON:**
   - Generalise `pipeline._ingest_csv_sql` to accept a declarative `field_map` (including coalesce
     lists and `skip_rows` preamble offset) -> benchmarked at **~172 MB/s** (~6s / 1 GB CSV).
   - Use DuckDB `read_json` fast path for homogeneous NDJSON -> benchmarked at **~141 MB/s** (~7s /
     1 GB JSONL), falling back to streaming `parsers.iter_json()` (~28 MB/s, flat RAM) for
     heterogeneous / broken-line JSON.
   - Replace `custom_profiles.py:204-207`'s `json.loads(fh.read())` with streaming `parsers.iter_json()`,
     and fix `_norm_verdict` / `action` normalisation to use `decode.py`'s exact canonical vocabularies
     and `#11` username guard.
   - Fix `pipeline._coverage()` `_FIELD_COLUMN` to include `"action"`, `"hostname"`, and `"program"`.
2. **AST-based ReDoS guard (replaces bypassable regex check in `custom_profiles.py:38-39`):**
   - Parse regexes via Python stdlib `re._parser` (`sre_parse`) and reject:
     - ANY nested quantifier (including `(a{1,5})+` and `((a+)|b)+`),
     - ANY alternation branch overlap inside a repeated group (e.g. `(a|aa)+`),
     - backreferences (`GROUPREF`), lookarounds inside loops,
     - `> 1` unbounded wildcard (`.*` / `.+`) in one pattern (prevents $O(n^k)$ polynomial stalls),
     - pattern length `> 400`.
   - Enforce per-batch wall-clock watchdog on regex dry-run & ingest so a pathological pattern can
     never wedge the 2-worker `jobs.py` pool.
3. **Merge safety (`merge.py`):** refuse merging `.log` files whose sniffed structure is table,
   JSON, or XML (or whose basis is `inferred`).

## Requirements (EARS)

Identification & Order
- U1. `identify.identify()` shall keep its existing return contract unchanged; when it returns
  `no_reader` or `unrecognised`, `universal.resolve()` shall try in order: customer fingerprint,
  documented generic schema (ECS, CEF, LEEF), streaming exporter envelope (depth <= 2), hardened
  inference v2; the first match decides `basis`.
- U2. When `identify.identify()` returns `supported`, the file shall be read identically to today
  (baseline and parity unchanged for every previously supported file).
- U3. When an envelope unwraps a payload, the manifest and custody method record shall record both
  the envelope and the inner reading, without writing an uncompressed multi-GB duplicate to disk.

Inference & Normalisation
- U4. Inference shall map a canonical field only at `high` or `medium` confidence under the v2
  value tests, minimum sample support, negative-token exclusions, and specificity ranking;
  `dstport` shall never be mapped without a port token; `srcip`/`dstip` shall never be guessed when
  multiple unnamed IP columns exist; `action` shall never be mapped without `username` (#11).
- U5. Mutually exclusive equally-ranked candidates (`< 5%` row co-occurrence) shall be mapped as an
  ordered coalesce list; genuinely competing candidates (`>= 5%`) shall drop to `low`.
- U6. Every inferred read shall record in the manifest and custody `processed` line: `basis`,
  sniffed structure, per-field mapping (including coalesce lists & composite timestamps) with
  confidence and evidence, coverage (including `action`, `hostname`, `program`), and `ai_assisted`.

Gates, Admiralty Grading, Privacy & Lifecycle
- U7. Rows read with basis `inferred` or `confirmed` shall run generic rules only, never product
  rules (UI-D4).
- U8. While ANY item in a case or task has basis `inferred`, the server shall:
  (a) grade its findings Admiralty **`D`** and exclude it from Credibility 1 cross-source promotion
      (`confidence.py`);
  (b) suppress automatic `triage.enqueue()` and `finding_ids.ensure()` (`pipeline.py`);
  (c) block report drafting (`report.gate()`, `make_draft()`), case exports (`/stix`,
      `/attack-layer`, `/veris`, `ready_for_report`), task closure (`projects.close()`), project
      confirmed timeline/graph & MCP confirmed queries, and mark the Report step `BLOCKED` in
      `case_flow.py` and `overview.task_stage()`.
- U9. Confirming an `inferred` item shall save its deduplicated customer profile (under lock, with
  fingerprint where eligible), append `mapping_confirmed` to custody, set basis to `confirmed`
  (Admiralty `C`, never "documented"), mint `FD-YYYY-nnnn`, and enqueue AI triage if an LLM profile
  is active — without re-processing when the mapping is unchanged.
- U10. Correcting an item shall save the confirmed profile and re-process from preserved `raw/`.
  Rejecting an item shall leave zero burned IDs in `findings/ids.jsonl`, discard its rows/findings,
  and mark it `unreadable`. Both refuse Closed projects (`409`).
- U11. Exact fingerprint match within the same customer shall read future uploads as `confirmed`;
  near matches (`Jaccard >= 0.8`) shall be suggested only; fingerprints shall never cross customers
  (#40); managers/admins can revoke/delete customer profiles.
- U12. `_ingest()` in `case_flow.py` shall NOT mark an `inferred` or `confirmed` item as `BLOCKED`
  "not analysed"; `overview.attention_reason()` and `Mapping.jsx` shall show `confirmed` as clean
  and `inferred` as awaiting confirmation.

AI & Safety
- U13. No customer log data shall leave this PC for an `inferred` item without explicit per-item
  analyst confirmation; "Ask the AI" sends only header/keys and `<= 20` sampled values per
  ambiguous candidate (`parser/draft` defaults `use_llm=False`).
- U14. AI suggestions are validated by the same v2 value tests + negative tokens, capped at
  `medium`, and keep basis `inferred`.
- U15. With no LLM profile active, deterministic inference works unchanged (#93).
- U16. All profiles are declarative only; regex profiles pass the AST-based ReDoS guard and
  per-batch time budget; XML uses entity-disabled `lxml.iterparse`.

## Project structure

```
app/services/ingest/
  sniff.py            encoding, NUL guard, quote-aware preamble CSV/JSON/KV/XML sniffer (new)
  generic_schemas.py  ECS JSON profile + CEF & LEEF dedicated line decoders (new)
  envelopes.py        streaming / SQL exporter envelope unwrap, depth <= 2 (new)
  infer.py            hardened v2 value typing, negative tokens, ranking, coalesce lists (new)
  templates.py        in-house Drain template miner + tested labeled-phrase extractor (new)
  fingerprint.py      structure fingerprint + near-match Jaccard + revocation (new)
  universal.py        orchestrator for Steps 2-7 + has_inferred() helper (new)
  custom_profiles.py  streaming JSON (fix OOM), AST ReDoS guard, canonical vocab, per-item & lock
  parsers.py          bounded head read for pretty-printed JSON + Elastic hits wrapper
  archive.py          + .tsv, .cef, .leef, .syslog in _LOG_EXTS
  pipeline.py         universal fallback, generalized SQL fast path, suppress triage/FD-ID on inferred, fix _coverage
  merge.py            block merging inferred / non-line files
app/services/detection/confidence.py   basis -> Admiralty D (inferred) / C (confirmed); no Credibility 1 for inferred
app/services/case/case_flow.py         U8 Report block + U12 Ingest non-block for inferred/confirmed
app/services/case/projects.py          U8 close blocker + timeline/graph guard for inferred
app/services/case/overview.py          task_stage() + attention_reason() for inferred/confirmed
app/services/report/report.py          U8 report.gate() + make_draft() + limitations basis text (no skeleton tag break)
app/services/report/report_th.py       Thai labels for basis & generic coverage reasons
app/routers/cases.py, ai_forensic.py   U8 export gates (/stix, /attack-layer, /veris) + confirm/correct/reject/revoke + safe parser/draft
app/mcp_server.py                      U8 guard on confirmed queries
frontend/src/components/               EvidencePanel / Mapping inferred review + confirm/correct/reject + ask-AI modal
tests/check_universal_ingest.py        unit + 10-format accuracy + OOM/ReDoS/gate/zip suite (in run_checks.py)
docs/gotchas/101-universal-ingest.md, docs/standards/SOURCES.md, CLAUDE.md
```

## Testing strategy & existing-test transition

- **Unit & Security (`tests/check_universal_ingest.py`, registered in `tests/run_checks.py`):**
  - Sniffing (preambles, `;`-inside-quotes, NUL binary rejection, 100 MB+ JSON head bound, XML XXE
    entity rejection);
  - Inference v2 (all 10 workspace formats, composite `date`+`time`, Unix epochs, wrapped IPs,
    negative tokens `UserAgent`/`SSL_FlowStatus`/`ProcessStartTime`/`DeviceUUID`/`Bytes Received`,
    coalesce lists on heterogeneous JSON, minimum sample support);
  - AST ReDoS guard rejecting `(a|aa)+`, `(a{1,5})+`, `((a+)|b)+`, `.*.*.*.*x`;
  - All 7 U8 server gates (`case_flow`, `report.gate`, `make_draft`, `/stix`, `/attack-layer`,
    `/veris`, `projects.close`, MCP) + no FD-ID burn on Reject + no `triage.enqueue` while `inferred`;
  - Admiralty `D` for `inferred`, `C` for `confirmed`, no Credibility 1 promotion from `inferred`
    zip member;
  - Mixed zip (`documented` + `inferred`) confirm/reject, per-customer fingerprint isolation (#40),
    profile revocation, concurrent confirm locking.
- **Accuracy corpus:** all committed samples + built-in formats re-read through `universal.resolve()`
  with built-in matching bypassed and `RULE_SUPERSEDED` disabled so generic rule recall is measured
  honestly (non-vacuously!).
- **Existing test transition (explicitly planned, never silent):**
  - `tests/check_identify.py`: **passes unchanged** (`identify.identify()` contract preserved).
  - `tests/check_parity.py` & `tests/baseline.json`: every previously non-zero file must match
    **byte-for-byte**. Previously zero-row structured files (`nightfall-firewall-nested.jsonl.gz`,
    `ftd_connection_events.log`, etc.) intentionally transition from 0 rows to `inferred` under
    UI-D1; their baseline entries are updated explicitly in Slice 1 and reviewed in the diff.
  - `tests/check_ai_forensic_suite.py:440-457`: updated to test `unreadable` on unstructured text
    and verify explicit `confirm_external_llm` on `parser/draft`.
  - `tests/check_report.py:510-511`: passes with Thai strings in `report_th.py` and zero new
    required `.docx` skeleton tags (existing customer skeletons keep working).

## Success criteria

1. **Zero wrong high-confidence mappings** across the accuracy corpus; wrong medium mappings `< 5%`.
2. **Generic-rule recall `>= 80%`** on structured firewall/auth corpus files re-read via `infer v2`
   (compared against built-in profiles with `RULE_SUPERSEDED` disabled), with zero false generic
   findings not produced by the built-in path for the same rule.
3. **100% parity** on every previously supported (non-zero) file in `tests/baseline.json`.
4. **All 7 U8 gates + privacy invariant verified:** zero `inferred` findings in reports/exports,
   zero automatic remote-LLM calls before confirmation, zero burned FD-IDs on Reject.
5. **Performance & memory:** head-only identification `< 500 ms` (O(1) regardless of file size up
   to 10 GB); inferred/confirmed CSV & homogeneous JSON ingest `>= 100 MB/s` via DuckDB SQL; flat
   memory (`< 512 MB` RSS) on 1 GB+ CSV/JSON/XML uploads.
6. **Learning loop:** second upload of a confirmed format (same customer) auto-reads as `confirmed`
   with zero analyst steps; cross-customer match rate = 0%.

## Commands

```
python tests/run_checks.py                         # in forensic-dev container (validate-changes skill)
python tests/check_universal_ingest.py             # new suite alone
python tests/gen_usecase.py <dir>  then  python tests/check_parity.py <dir> --url http://127.0.0.1:8092
cd frontend && npm run build
```

## Boundaries

- **Always:** keep `ts_raw` / `raw` verbatim; head-only bounded sniffing; DuckDB SQL fast path or
  streaming staging CSV (#1); whole-token + negative-token matching; Thai labels in `report_th.py`;
  all 7 server gates enforced; custody & cache stamps kept in sync.
- **Ask first:** adding any Python dependency; changing any built-in profile's output; modifying
  existing `.docx` report skeleton tags.
- **Never:** map a `low` field; call `inferred` or `confirmed` "documented"; enqueue AI triage or
  mint FD-IDs on `inferred`; let `inferred` into any report/export/closed task; match fingerprints
  across customers; load multi-GB JSON/XML whole into RAM; run product rules on `confirmed` profiles.

## Build order (after approval)

- **Slice 1 (End-to-end core + all gates):** `sniff.py` (CSV/JSON + OOM fix in `parsers.py` &
  `custom_profiles.py`) + `infer.py` (v2 + coalesce lists + composite ts) + `universal.py` +
  DuckDB SQL fast path + ALL 7 U8 gates + `confidence.py` (D/C) + FD-ID/triage suppression +
  read-only Evidence mapping panel + `check_universal_ingest.py` + baseline/test updates.
- **Slice 2 (Learning loop + Zip):** Confirm / Correct / Reject (single & zip member) +
  `fingerprint.py` + customer profile lock/revocation + AST ReDoS guard + Evidence action UI.
- **Slice 3 (Generic schemas & Envelopes):** `SOURCES.md` updates + `generic_schemas.py` (ECS, CEF,
  LEEF) + `envelopes.py` (Splunk, Elastic raw, Graylog/GELF, Wazuh, ManageEngine streaming unwrap).
- **Slice 4 (KV, Free text & XML):** `infer.py` KV lines + `templates.py` (in-house Drain + tested
  labeled-phrase extractor) + streaming entity-safe XML.
- **Slice 5 (Ask the AI):** explicit per-item confirmation modal + bounded `<= 20`-value schema call
  + harden `parser/draft` default `use_llm=False`.

Each slice ships with full tests (`check_universal_ingest.py` + `run_checks.py`), parity check,
frontend build, and gotcha documentation before starting the next.

## Open questions (only 2 remaining — others resolved by audit)

- **UI-Q1 (Customer samples):** Which export tools are failing most often for your customers
  (Splunk, QRadar, Elastic, Graylog, Wazuh, ManageEngine, FortiAnalyzer)? Sharing 1 sanitised sample
  of each (or copying `D:\logtest\palo-elastic-samples` into the workspace) lets us validate Slice 1
  & Slice 3 directly against your real pain points.
- **UI-Q2 (Who may publish a customer-wide confirmed profile):** Should any `analyst` confirming an
  `inferred` mapping automatically publish that fingerprint for all future uploads of that customer,
  or should `analyst` confirm for the current case only while `manager`/`admin` approves customer-
  wide reuse? Proposed: `analyst` can confirm & publish (matching existing `authz.REPROCESS` on
  `parser/apply`), while `manager`/`admin` can revoke/delete any customer profile from Settings.

*(Resolved from Rev 1: UI-Q2 display = shown in Attack events with `inferred` badge, blocked at all
7 report/export/close gates; UI-Q3 product rules = NO, generic only [UI-D4]; UI-Q4 Drain = in-house
[~150 lines, 344k lines/s, zero dependency]; UI-Q5 gotcha #53 = updated to "unreadable files are
kept as evidence and not analysed".)*
