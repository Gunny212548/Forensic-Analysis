"""What log a file is, decided before anything is read from it (IAI-92).

Every upload is identified automatically and nothing is guessed: a file is
either a documented format this tool reads, a format it recognises but has no
reader for yet, or unrecognised. Only the first is analysed; the other two
are kept as evidence (digest, custody) and the case says which - the user's
call (docs/specs/case_flow_design.md, revision 2, Q8).

The answer is given in the Sigma logsource taxonomy (v2.1.0): category /
product / service where the taxonomy defines them, and a `custom` product
where it does not - it has no firewall vendors, no ESXi and no CrowdStrike
(verified). How each file is recognised:

- a table (CSV, or a .log/.txt whose first line is a documented header) by
  its header, against the documented profiles (logsources.PROFILES);
- JSON by the keys of its first records, the same way;
- a line log by running the documented line decoders over its first lines and
  counting which format each line matched - the same code that later reads it;
- formats with no reader yet by the marker their vendor documents (Cisco's
  "%ASA-<sev>-<id>:" header, the Windows event XML channel) or, where no
  public document exists, the marker observed in a real file (CrowdStrike).

The decision is made on the head of the file only (SAMPLE_BYTES / SAMPLE_LINES),
so identifying a 10 GB file costs the same as a small one.
"""

import csv
import gzip
import re
from collections import Counter
from itertools import islice
from pathlib import Path

from . import checkpoint_le, decode, logsources, parsers, winevent

SAMPLE_LINES = 2000
SAMPLE_BYTES = 256 * 1024
JSON_RECORDS = 200

SUPPORTED, NO_READER, UNRECOGNISED = "supported", "no_reader", "unrecognised"

# Recognised, not read yet. (marker, logsource, name, basis of the marker)
_LINE_MARKERS = [
    (re.compile(r"%ASA-[0-7]-\d{6}:"), {"sigma": {"category": "firewall"}, "custom": "cisco_asa"},
     "Cisco Secure Firewall ASA syslog",
     "message header %ASA-<severity>-<id>: (Cisco Secure Firewall ASA Series Syslog Messages)"),
    (re.compile(r"%FTD-[0-7]-\d{6}:"), {"sigma": {"category": "firewall"}, "custom": "cisco_ftd"},
     "Cisco Secure Firewall Threat Defense syslog",
     "message header %FTD-<severity>-<id>: (Cisco Secure Firewall Threat Defense Syslog Messages)"),
]


def _result(status: str, source: dict | None, name: str | None, evidence: str,
            profile: str | None = None) -> dict:
    source = source or {}
    return {
        "status": status,
        "sigma": dict(source.get("sigma") or {}),
        "custom": source.get("custom"),
        "name": name,
        "profile": profile,
        "evidence": evidence,
        "taxonomy": "Sigma logsource taxonomy v2.1.0",
    }


def identify(path: Path, kind: str) -> dict:
    """`kind` is the file kind the upload decided (csv / json / log)."""
    if kind == "log":
        # Windows event logs first (winevent.py): an .evtx by its file
        # signature (libyal's EVTX format document: "ElfFile\0"), event XML by
        # the Event element in Microsoft's event namespace.
        windows = _windows(path) or _windows_csv(path)
        if windows:
            return windows
        # The name says nothing reliable: a PAN-OS table saved as .txt
        # (IAI-30), JSON-lines exported as .log (CrowdStrike, eStreamer).
        table = _table(path)
        if table:
            return {**table, "read_as": "csv"}
        if _head_text(path).lstrip()[:1] in ("{", "["):
            js = _json(path)
            if js["status"] != UNRECOGNISED:
                return {**js, "read_as": "json"}
        return _lines(path)
    if kind == "csv":
        return _windows_csv(path) or _table(path) or \
            _result(UNRECOGNISED, None, None, "the header matches no documented log source")
    if kind == "json":
        return _json(path)
    return _result(UNRECOGNISED, None, None, f"file kind '{kind}' is not read")


def _windows(path: Path) -> dict | None:
    try:
        opener = gzip.open if str(path).lower().endswith(".gz") else open
        with opener(path, "rb") as fh:
            magic = fh.read(8)
    except OSError:
        return None
    if magic == winevent.EVTX_MAGIC:
        # The signature decides; a damaged file is still read, and what of it
        # could not be is counted (winevent.iter_evtx).
        try:
            records, found = winevent.evtx_head_channels(path)
            seen = f"channels of the {records} records in its first chunks - {_seen(Counter(found))}"
        except Exception as exc:  # noqa: BLE001 - the reader's own error types
            found, seen = [], f"its first chunks could not be read ({str(exc)[:200]})"
        return {**_result(SUPPORTED, _channel_source(Counter(found)), winevent.EVTX_NAME,
                          f"file signature ElfFile (EVTX); {seen}", winevent.EVTX_PROFILE_ID),
                "read_as": "evtx"}
    head = _head_text(path)
    if winevent.is_splunk_text(head):
        # Splunk's classic WinEventLog text (W3): items named from Windows' own
        # message templates; the layout itself is observed, not documented.
        channels = Counter(winevent.splunk_channels(head))
        return {**_result(SUPPORTED, _channel_source(channels), winevent.SPLUNK_NAME,
                          f"Splunk WinEventLog record header (time line, LogName=...; observed - "
                          f"Splunk's documentation refuses automated access); channels in the first "
                          f"{SAMPLE_BYTES // 1024} KB - {_seen(channels)}", winevent.SPLUNK_PROFILE_ID),
                "read_as": "winsplunk"}
    if not winevent.is_event_xml(head):
        return None
    channels = Counter(c.strip() for c in winevent.channels_in(head) if c.strip())
    return {**_result(SUPPORTED, _channel_source(channels), winevent.NAME,
                      f"Windows event XML (Microsoft Event schema); channels in the first "
                      f"{SAMPLE_BYTES // 1024} KB - {_seen(channels)}", winevent.PROFILE_ID),
            "read_as": "winxml"}


def _windows_csv(path: Path) -> dict | None:
    """A Windows event table (W5) by its header: Event Viewer's export (CSV or
    tab-delimited text - observed), or PowerShell's Export-Csv of Get-WinEvent /
    Get-EventLog (their objects' properties)."""
    table, header, head = winevent.csv_head(path)
    if table is None:
        return None
    profile, name = winevent.CSV_TABLES[table]
    channels: Counter = Counter()
    names = winevent._clean_header(header)
    if table == winevent.GETWINEVENT:
        channels = Counter(dict(zip(names, r)).get("LogName") for r in head)
        channels.pop(None, None)
    elif table == winevent.EVENTVIEWER:
        if "Log" in names:
            channels = Counter(dict(zip(names, r)).get("Log") for r in head)
            channels.pop(None, None)
            channels.pop("", None)
        elif names and names[0] == "Keywords":
            channels = Counter({"Security": len(head)})
    basis = {winevent.EVENTVIEWER: "header Level/Keywords, Date and Time, Source, Event ID, Task Category "
                                   "and the rendered message (Event Viewer's export - observed)",
             winevent.GETWINEVENT: "header of EventLogRecord's properties (Message, Id, ProviderName, "
                                   "TimeCreated, RecordId ...)",
             winevent.GETEVENTLOG: "header of EventLogEntry's properties (EventID, MachineName, Index, "
                                   "Source, Message, TimeGenerated ...)"}[table]
    return {**_result(SUPPORTED, _channel_source(channels), name,
                      basis + (f"; channels in the first rows - {_seen(channels)}" if channels else ""),
                      profile),
            "read_as": "wincsv"}


def _channel_source(channels: Counter) -> dict:
    """One channel names the Sigma service; several, or none, are product windows."""
    merged: Counter = Counter()
    for c, n in channels.items():
        merged[winevent.channel_name(c)] += n  # `security` and `Security` are one channel
    top = merged.most_common(1)[0][0] if merged else None
    channels = merged
    return (winevent.CHANNELS.get(top) if len(channels) == 1 else None) or {"sigma": {"product": "windows"}}


def _seen(channels: Counter) -> str:
    return ", ".join(f"{c}: {n}" for c, n in channels.most_common()) or "no channel named"


def _table(path: Path) -> dict | None:
    # ManageEngine EventLog Analyzer's search export (IAI-85): a "Search
    # Results" line before its header, the record in its Message column. Read
    # only when that column holds Check Point Log Exporter records; any other
    # export of it is named and kept, never guessed at.
    ela = checkpoint_le.identify_ela(path)
    if ela is not None:
        kind, evidence = ela
        if kind == "record":
            return _result(SUPPORTED, checkpoint_le.LOGSOURCE, checkpoint_le.NAME, evidence,
                           checkpoint_le.PROFILE_ID)
        return _result(NO_READER, {"sigma": {}, "custom": "manageengine_eventlog_analyzer"},
                       "ManageEngine EventLog Analyzer search export", evidence)
    try:
        delim = parsers.sniff_delimiter(path)
        with parsers.open_text(path, newline="") as fh:
            header = next(csv.reader(fh, delimiter=delim), [])
    except (OSError, UnicodeError, csv.Error):
        return None
    profile = logsources.match_profile([h.strip() for h in header])
    if profile is None:
        return None
    return _result(SUPPORTED, logsources.LOGSOURCE.get(profile.id), profile.name,
                   "header matches the documented columns", profile.id)


def _windows_json(path: Path) -> dict | None:
    """Windows events shipped as JSON (W4), by the shape of the first records:
    Winlogbeat / Elastic Agent (`winlog.*`), NXLog im_msvistalog
    (`SourceModuleType`), or OTRF's later flat records, which name no shipper -
    recognised and kept, not read."""
    head = list(islice(winevent.iter_json_records(path), JSON_RECORDS))
    shapes = Counter(winevent.json_shape(r) for r in head)
    shape = shapes.most_common(1)[0][0] if shapes else None
    if shape is None:
        return None
    records = [winevent._unwrap(r) for r in head if winevent.json_shape(r) == shape]
    if shape == "flat":
        return _result(NO_READER, {"sigma": {"product": "windows"}},
                       "Windows events, flat JSON (no shipper named)",
                       "records carry EventID, Channel, Hostname, SourceName and TimeCreated at the top "
                       "level, with no field that names the tool that wrote them - observed in the "
                       "OTRF Security-Datasets; not read until its producer is known")
    if shape == "winlogbeat":
        channels = Counter(r["winlog"].get("channel") for r in records if r["winlog"].get("channel"))
        name, profile, basis = winevent.WINLOGBEAT_NAME, winevent.WINLOGBEAT_PROFILE_ID, \
            "records carry winlog.event_id and winlog.channel / provider_name (Elastic's winlog fields)"
    else:
        channels = Counter(r.get("Channel") for r in records if r.get("Channel"))
        name, profile, basis = winevent.NXLOG_NAME, winevent.NXLOG_PROFILE_ID, \
            "records carry SourceModuleType im_msvistalog (NXLog's im_msvistalog fields)"
    return {**_result(SUPPORTED, _channel_source(channels), name,
                      f"{basis}; channels in the first {len(head)} records - {_seen(channels)}", profile),
            "read_as": "json"}


def _json(path: Path) -> dict:
    windows = _windows_json(path)
    if windows:
        return windows
    head = [r for r in islice(parsers.iter_json(path, max_bytes=SAMPLE_BYTES), JSON_RECORDS)
            if "_raw" not in r]
    if not head:
        return _result(UNRECOGNISED, None, None, "no JSON record could be read")
    keys = list(dict.fromkeys(k for r in head for k in r))
    profile = logsources.match_profile(keys)
    if profile:
        return _result(SUPPORTED, logsources.LOGSOURCE.get(profile.id), profile.name,
                       "record keys match the documented fields", profile.id)
    first = head[0]
    if {"event_simpleName", "aid", "cid"} <= set(first):
        return _result(NO_READER, {"sigma": {}, "custom": "crowdstrike_falcon"},
                       "CrowdStrike Falcon sensor events (Falcon Data Replicator)",
                       "records carry event_simpleName, aid and cid - observed in real exports; "
                       "CrowdStrike's own event dictionary needs a Falcon login")
    if first.get("EventType") in ("ConnectionEvent", "IntrusionEvent", "FileEvent", "FileMalwareEvent") \
            and "DeviceUUID" in first:
        return _result(NO_READER, {"sigma": {"category": "firewall"}, "custom": "cisco_ftd"},
                       "Cisco Secure Firewall Threat Defense events (eStreamer JSON)",
                       f"records carry EventType={first['EventType']} and DeviceUUID")
    return _result(UNRECOGNISED, None, None, "record keys match no documented log source")


def _head_text(path: Path) -> str:
    with parsers.open_text(path) as fh:
        return fh.read(SAMPLE_BYTES)


def _lines(path: Path) -> dict:
    """Which documented line format the first lines are, by the decoders that
    will read them. ESXi writes OpenSSH's lines into its auth.log too, so a
    file with any ESXi line is ESXi; otherwise the format most lines matched."""
    counts: Counter = Counter()
    for row in islice(parsers.iter_rows(path, "log"), SAMPLE_LINES):
        counts[decode.decode_line(row["line"]).get("profile")] += 1
    read = {k: v for k, v in counts.items() if k}
    if read:
        esxi = [k for k in read if k.startswith("vmware-esxi")]
        top = "vmware-esxi" if esxi else max(read, key=lambda k: (read[k], k))
        name = (logsources.LINE_PROFILES[top]["name"] if not esxi else "VMware ESXi auth.log")
        evidence = ", ".join(f"{logsources.LINE_PROFILES[k]['name']}: {n}"
                             for k, n in sorted(read.items(), key=lambda kv: -kv[1]))
        return _result(SUPPORTED, logsources.LOGSOURCE.get(top), name,
                       f"{sum(read.values())} of the first {sum(counts.values())} lines read by a "
                       f"documented format ({evidence})", top)
    text = _head_text(path)
    for marker, source, name, basis in _LINE_MARKERS:
        if marker.search(text):
            return _result(NO_READER, source, name, basis)
    return _result(UNRECOGNISED, None, None,
                   f"none of the first {sum(counts.values())} lines matches a documented format")
