"""Windows event logs, W1-W5: the core, event XML, .evtx, Splunk's WinEventLog text, JSON and CSV/TXT tables
(app/services/ingest/winevent.py, docs/specs/windows_event_logs.md).

    python tests/check_windows.py <scratch dir> [--repo DIR] [--evtx D:/logtest/windows]

Throwaway store, the real pipeline, no server. Checks:

- identification: event XML and Splunk text are supported with the Sigma logsource of their
  channel; an .evtx is read (W2);
- the committed Splunk attack_data captures read to the letter: the Sysmon
  sample and PurpleSharp's NTLM spray (Security XML) - counts per event ID,
  event types, every item kept in win_events under its own name, UTC -> GMT+7;
- the spray fires the Windows sign-in rules (WIN-BRUTE-2, rules_windows.py): the DC's 4625 and
  4776 of each attempt count once (Q84, which reopened Q41) - tests/check_windows_rules.py has the rest;
- a synthetic file: an XML declaration and an <Events> wrapper, an event that
  spans lines, a 1102 with UserData, unnamed Data items (param<n>), a damaged
  event counted and kept as text - never dropped;
- the same counts through .gz and inside a .zip;
- Splunk's classic text (W3): attack_data's PurpleSharp spray capture named item by item
  from Windows' message templates (WIN-BRUTE-2 as for XML), hex values in the stored
  form, multi-line values whole, damage and unmatched messages kept, .gz / .zip.
- JSON (W4): synthetic Winlogbeat records (event_data, user_data, an Elasticsearch `_source`,
  a broken line) and OTRF's NXLog records (tests/samples/otrf, MIT): identification, items under
  their own names and none of NXLog's fields among them, channel case, EventTime as written.

With --evtx, on the lab folder kept outside the repo (Q43): it holds a clone of
EVTX-ATTACK-SAMPLES (GPL-3.0) and this machine's System log exported twice -
`wevtutil epl System this-pc-System.evtx`, then Windows' own rendering of that
file as UTF-8 event XML (PowerShell; `wevtutil qe /f:xml` writes through the
console code page and loses what it cannot show):

    $w = [IO.StreamWriter]::new("this-pc-System.toxml.xml", $false, [Text.UTF8Encoding]::new($false))
    Get-WinEvent -Path this-pc-System.evtx -Oldest | ForEach-Object { $w.WriteLine($_.ToXml()) }
    $w.Close()

(and the same for every sample, as toxml/<sample path>.xml):

- all 278 samples identified by their channel, every record each chunk header
  names returned and parsed, and equal to Windows' XML of it;
- the .evtx read through the pipeline equals Windows' XML of it, event by event
  and item by item (GUIDs, FILETIME / SYSTEMTIME to 100 ns, from the record's types);
- a cut file and an overwritten chunk: the missing records counted from the
  chunk headers and kept as a row, never dropped;
- a Sysmon sample through .gz and inside a .zip;
- W3: attack_data account_lockout (splunk-text/), and the lab's Security events rendered by
  Windows in Splunk's layout (tests/make_splunk_text.ps1) read back equal to their XML, but
  for SIDs and %% parameters, which the message shows rendered (Q46).
- W4: winlogbeat/ (Elastic's test .evtx with the JSON Winlogbeat wrote from each, Elastic License
  2.0 - from github.com/elastic/beats x-pack/winlogbeat/module/*/test/testdata/collection) read
  both ways and compared; nxlog/ (whole OTRF datasets) - no NXLog field taken for an item.

stdlib + the app's own modules (+ the `evtx` wheel for .evtx).
"""

import argparse
import gzip
import os
import re
import shutil
import sys
import time
import zipfile
from pathlib import Path
os.environ.setdefault("TRIAGE_ENABLED", "0")  # rules are measured here, not the AI review (triage.py)

REPO = Path(__file__).resolve().parent.parent
SAMPLES = REPO / "tests" / "samples" / "attack-data"
FAILED: list[str] = []

SYNTHETIC = """<?xml version="1.0" encoding="utf-8"?>
<Events>
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>4672</EventID><TimeCreated SystemTime='2026-02-14T02:00:00.1234567Z'/><EventRecordID>1</EventRecordID><Channel>Security</Channel><Computer>dc01.example.test</Computer><Security/></System><EventData><Data Name='SubjectUserName'>alice</Data><Data Name='PrivilegeList'>SeDebugPrivilege
			SeBackupPrivilege</Data></EventData></Event>
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Eventlog'/><EventID>1102</EventID><TimeCreated SystemTime='2026-02-14T02:00:01Z'/><EventRecordID>2</EventRecordID><Channel>Security</Channel><Computer>dc01.example.test</Computer><Security UserID='S-1-5-21-1'/></System><UserData><LogFileCleared xmlns='http://manifests.microsoft.com/win/2004/08/windows/eventlog'><SubjectUserSid>S-1-5-21-1</SubjectUserSid><SubjectUserName>mallory</SubjectUserName></LogFileCleared></UserData></Event>
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Legacy Source'/><EventID>9</EventID><TimeCreated SystemTime='2026-02-14T02:00:02Z'/><EventRecordID>3</EventRecordID><Channel>Application</Channel><Computer>ws01.example.test</Computer></System><EventData><Data>first</Data><Data>second</Data></EventData></Event>
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>4625</EventID><TimeCreated SystemTime='2026-02-14T02:00:03Z'/><Channel>Security</Channel><Computer>dc01.example.test</Computer></System><EventData><Data Name='TargetUserName'>bob</Data><Data Name='IpAddress'>198.51.100.4
<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Sysmon'/><EventID>3</EventID><TimeCreated SystemTime='2026-02-14T02:00:04Z'/><Channel>Microsoft-Windows-Sysmon/Operational</Channel><Computer>ws01.example.test</Computer></System><EventData><Data Name='Image'>C:\\Windows\\System32\\cmd.exe</Data><Data Name='User'>EXAMPLE\\alice</Data><Data Name='SourceIp'>10.0.0.8</Data><Data Name='DestinationIp'>203.0.113.9</Data><Data Name='DestinationPort'>443</Data></EventData></Event>
</Events>
"""


def check(ok: bool, what: str) -> None:
    print(f"  {'ok  ' if ok else 'FAIL'} {what}")
    if not ok:
        FAILED.append(what)



def _event(channel: str, provider: str, event_id: int, when: str, host: str, data: dict, version: int = 2) -> str:
    items = "".join(f"<Data Name='{k}'>{v}</Data>" for k, v in data.items())
    return (f"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='{provider}'/>"
            f"<EventID>{event_id}</EventID><Version>{version}</Version><TimeCreated SystemTime='{when}'/>"
            f"<Channel>{channel}</Channel><Computer>{host}</Computer></System><EventData>{items}</EventData></Event>")


def check_sigma_4688(scratch: Path, run, query) -> None:
    """Story 6d (docs/specs/sigma_windows.md S-D10..S-D13): SigmaHQ's process creation rules on Security 4688
    where the host's Sysmon 1 is not - the map, the unknown fields, Sysmon first, the case's record."""
    from app.services.detection import sigma
    print("SigmaHQ process creation on Security 4688 (story 6d)")
    comsvcs = "SIGMA-646ea171-dded-4578-8a4d-65e9822892e3"   # Process Memory Dump Via Comsvcs.DLL (high)
    svchost = "SIGMA-01d2e2a1-5f09-44f7-9fc1-24faa7479b6d"   # Uncommon Svchost Parent Process (medium)
    dump = r"rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump 624 C:\Temp\l.dmp full"
    sec, sysmon = ("Security", "Microsoft-Windows-Security-Auditing"), ("Microsoft-Windows-Sysmon/Operational",
                                                                          "Microsoft-Windows-Sysmon")

    def p4688(when, host, image, cmd, parent=r"C:\Windows\System32\cmd.exe", version=2):
        data = {"SubjectUserName": "alice", "SubjectDomainName": "EXAMPLE", "NewProcessName": image,
                "CommandLine": cmd}
        if version >= 2:
            data["ParentProcessName"] = parent
        return _event(*sec, 4688, when, host, data, version)

    def s1(when, host, image, cmd):
        return _event(*sysmon, 1, when, host, {"Image": image, "CommandLine": cmd, "User": r"EXAMPLE\alice",
                                               "ParentImage": r"C:\Windows\System32\cmd.exe"})

    rundll = r"C:\Windows\System32\rundll32.exe"
    events = [
        # ws10: no Sysmon - its 4688 is read.
        p4688("2026-03-02T01:00:00Z", "ws10.example.test", rundll, dump),
        # ...an svchost under svchost with no command line (the policy off): the rule's filter on the
        # command line is unknown, so the rule does not judge it.
        p4688("2026-03-02T01:00:05Z", "ws10.example.test", r"C:\Windows\System32\svchost.exe", "",
              parent=r"C:\Windows\System32\svchost.exe"),
        # ws11: Sysmon 1 from 01:00 to 02:00 - the same dump at 01:30 is Sysmon's, its 4688 not read;
        # at 03:00, after Sysmon's last event, the 4688 is read.
        s1("2026-03-02T01:00:00Z", "ws11.example.test", r"C:\Windows\System32\whoami.exe", "whoami"),
        s1("2026-03-02T01:30:00Z", "ws11.example.test", rundll, dump),
        p4688("2026-03-02T01:30:00Z", "ws11.example.test", rundll, dump),
        s1("2026-03-02T02:00:00Z", "ws11.example.test", r"C:\Windows\System32\whoami.exe", "whoami"),
        p4688("2026-03-02T03:00:00Z", "ws11.example.test", rundll, dump),
    ]
    src = scratch / "sigma-4688.xml"
    src.write_text("<Events>\n" + "\n".join(events) + "\n</Events>\n", encoding="utf-8")
    m = run(src)
    rows = query(m["case_id"], "SELECT upper(split_part(w.computer, '.', 1)), w.channel, w.event_id, "
                 "w.time_created FROM findings f JOIN win_events w USING (row_id) WHERE f.rid = ? "
                 "ORDER BY 1, 4, 2", [comsvcs])
    want = [("WS10", "Security", 4688, "2026-03-02T01:00:00Z"),
            ("WS11", "Microsoft-Windows-Sysmon/Operational", 1, "2026-03-02T01:30:00Z"),
            ("WS11", "Security", 4688, "2026-03-02T03:00:00Z")]
    check(rows == want, "the comsvcs dump from 4688 on a host without Sysmon and after its Sysmon ends; "
          f"inside Sysmon's span only Sysmon's event ({rows})")
    marks = query(m["case_id"], "SELECT count(*) FROM sigma_marks WHERE rid = ?", [svchost])[0][0]
    check(marks == 0, f"no command line is unknown: a rule filtering on it does not judge the 4688 ({marks})")
    r = sigma.by_rid()[svchost]
    naive = query(m["case_id"], "WITH logs AS (SELECT 'C:\\Windows\\System32\\svchost.exe' AS \"Image\", "
                  "'C:\\Windows\\System32\\svchost.exe' AS \"ParentImage\", CAST(NULL AS VARCHAR) AS \"CommandLine\") "
                  f"SELECT count(*) FROM logs WHERE {sigma.condition(r)}")[0][0]
    check(naive == 1, "...which it would match were the unknown command line let through (NOT COALESCE)")
    rec = (m.get("sigma") or {}).get("security_4688") or {}
    check({k: rec.get(k) for k in ("events", "read", "covered_by_sysmon", "no_command_line", "rules")}
          == {"events": 4, "read": 3, "covered_by_sysmon": 1, "no_command_line": 1, "rules": 1220},
          f"the case's record: 4 4688s, 3 read, 1 left to Sysmon, 1 without a command line, 1,220 rules ({rec})")
    check(len(rec.get("not_run") or []) == 205 and all(x["fields"] for x in rec["not_run"]),
          f"205 rules not run on 4688, each with the field it needs ({len(rec.get('not_run') or [])})")
    m = run(SAMPLES / "windows-security.log")
    got = {r for r in (m.get("rules_matched") or {}) if r.startswith("SIGMA-")}
    check(comsvcs in got, f"attack_data's lsass dump (4688 only) raises Process Memory Dump Via Comsvcs.DLL ({sorted(got)})")


def check_evtx(lab: Path, run, win, query) -> None:
    """W2 on the lab folder (Q43 - kept outside the repo): EVTX-ATTACK-SAMPLES
    (GPL-3.0) and this machine's System log exported twice, as .evtx (`wevtutil
    epl`) and as Windows' own event XML of that file (`Get-WinEvent ... .ToXml()`)."""
    from app.services.ingest import identify, winevent

    print(".evtx - every EVTX-ATTACK-SAMPLES file")
    samples = sorted((lab / "EVTX-ATTACK-SAMPLES").rglob("*.evtx"))
    wrong, damaged, records, compared, unlike = [], [], 0, 0, []

    def key(e):
        return (e["record_id"] or "", e["provider"] or "", e["event_id"] or 0, e["channel"] or "",
                e["computer"] or "", e["user_sid"] or "", e["time_created"] or "", sorted(e["data"].items()))
    for f in samples:
        r = identify.identify(f, "log")
        chunks, bad = winevent.evtx_chunks(f)
        named = sum(last - first + 1 for _, first, last, _ in chunks)
        events = [winevent.parse_event(t.xml, t.fixes, t.empty_in_array) for t in winevent.iter_evtx(f)
                  if isinstance(t, winevent.EvtxRecord)]
        records += len(events)
        if bad or len(events) != named or any(e is None for e in events):
            damaged.append(f.name)
        channels = {e["channel"] for e in events if e and e["channel"]}
        want = (winevent.CHANNELS.get(next(iter(channels))) if len(channels) == 1 else None) or \
            {"sigma": {"product": "windows"}}
        if (r["status"], r.get("read_as"), r["sigma"]) != ("supported", "evtx", want["sigma"]):
            wrong.append((f.name, r["status"], r["sigma"]))
        # Windows' own rendering of the same file (toxml/<path>.xml, made like the System one).
        ref = lab / "toxml" / (str(f.relative_to(lab / "EVTX-ATTACK-SAMPLES")) + ".xml")
        if ref.is_file():
            theirs = [winevent.parse_event(t) for t in winevent.iter_event_texts(ref)]
            compared += len(theirs)
            if sorted(map(key, filter(None, events))) != sorted(map(key, filter(None, theirs))):
                unlike.append(f.name)
    check(len(samples) == 278 and not wrong,
          f"{len(samples)} files identified as .evtx with their channel's Sigma service {wrong[:3]}")
    check(not damaged and records == 37364,
          f"{records} records, each chunk's header count returned and parsed {damaged[:3]}")
    check(compared == records and not unlike,
          f"{compared} of them exactly as Windows renders them (Get-WinEvent .ToXml()) {unlike[:3]}")

    print(".evtx vs Windows' own rendering of the same file")
    sys_evtx, sys_xml = lab / "this-pc-System.evtx", lab / "this-pc-System.toxml.xml"
    t0 = time.monotonic()
    me = run(sys_evtx, "log", "evtx")
    took = time.monotonic() - t0
    w = win(me)
    check(me["status"] == "ready" and w.get("events") == 43413 and w.get("unreadable") == 0,
          f"System export: 43,413 events, none unreadable ({me['status']}, {w.get('events')}, "
          f"{w.get('unreadable')}) - {took:.1f} s, {43413 / took:,.0f} events/s through the whole pipeline")
    mx = run(sys_xml)
    sql = ("SELECT record_id, provider, event_id, channel, computer, user_sid, time_created, data "
           "FROM win_events ORDER BY record_id::BIGINT")
    a, b = query(me["case_id"], sql), query(mx["case_id"], sql)

    diff = [x[0] for x, y in zip(a, b) if x != y]
    check(len(a) == len(b) == 43413 and not diff,
          f"every event and item exactly as Windows renders it - GUID values braced, FILETIME to "
          f"100 ns, empty values empty, a string holding a GUID left as written ({diff[:3]})")
    port = query(me["case_id"], "SELECT data['PortName'] FROM win_events WHERE data['PortName'] "
                 "SIMILAR TO '[0-9A-F-]{36}' LIMIT 1")
    check(bool(port), f"Hyper-V's PortName, a string, keeps its bare upper-case GUID ({port[:1]})")

    print(".evtx damaged - counted from the chunk headers, never dropped")
    whole = sys_evtx.read_bytes()
    scratch = Path(os.environ["DATA_DIR"]).parent
    cut_file = scratch / "cut.evtx"
    cut_file.write_bytes(whole[:len(whole) // 2 + 12345])
    corrupt = bytearray(whole)
    at = winevent.EVTX_HEADER + 3 * winevent.EVTX_CHUNK + 9000
    corrupt[at:at + 400] = b"\xff" * 400
    corrupt_file = scratch / "corrupt.evtx"
    corrupt_file.write_bytes(bytes(corrupt))
    for f, events, lost, why in ((cut_file, 21491, 165, "the file ends inside chunk 160"),
                                 (corrupt_file, 43275, 138, "chunk 3 overwritten")):
        m = run(f, "log", "evtx")
        w = win(m)
        rows = [r[0] for r in query(m["case_id"], "SELECT raw FROM raw_events WHERE raw LIKE '[unreadable EVTX%'")]
        check(m["status"] == "ready" and (w.get("events"), w.get("unreadable")) == (events, lost) and len(rows) == 1,
              f"{why}: {events} events + {lost} unreadable, kept as a row ({w.get('events')}, "
              f"{w.get('unreadable')}: {rows[:1]})")
    # The reader stops at a slot with no chunk signature; every good chunk after it is still read.
    first_bad = scratch / "first-chunk-gone.evtx"
    first_bad.write_bytes(whole[:winevent.EVTX_HEADER] + b"\x5a" * winevent.EVTX_CHUNK
                          + whole[winevent.EVTX_HEADER + winevent.EVTX_CHUNK:])
    m = run(first_bad, "log", "evtx")
    w = win(m)
    check(m["status"] == "ready" and (w.get("events"), w.get("unreadable_chunks")) == (43413 - 125, 1)
          and m["mapping"]["logsource"]["sigma"].get("service") == "system",
          f"chunk 0 overwritten: the other 43,288 events read, one damaged chunk named "
          f"({w.get('events')}, {w.get('unreadable_chunks')})")

    print(".evtx compressed")
    sysmon = lab / "EVTX-ATTACK-SAMPLES" / "Execution" / "sysmon_1_11_rundll32_cpl_ostap.evtx"
    m = run(sysmon, "log", "evtx")
    base = sorted(query(m["case_id"], "SELECT event_id, count(*) FROM win_events GROUP BY 1"))
    gz = scratch / "sysmon.evtx.gz"
    with gzip.open(gz, "wb") as fh:
        fh.write(sysmon.read_bytes())
    mg = run(gz, "log", "evtx.gz")
    zp = scratch / "sysmon.zip"
    with zipfile.ZipFile(zp, "w") as z:
        z.write(sysmon, "Microsoft-Windows-Sysmon%4Operational.evtx")
    mz = run(zp, "zip", "zip")
    check(base and all(sorted(query(x["case_id"], "SELECT event_id, count(*) FROM win_events GROUP BY 1")) == base
                       for x in (mg, mz)),
          f"the same Sysmon file through .gz and inside a .zip ({base})")
    p1 = query(m["case_id"], "SELECT e.action, w.data['ProcessGuid'] FROM raw_events e JOIN win_events w "
               "USING (row_id) WHERE w.event_id = 1 ORDER BY row_id LIMIT 1")
    check(p1 and p1[0][0] == "process_created" and re.match(r"^\{[0-9a-f-]{36}\}$", p1[0][1] or ""),
          f"Sysmon 1 typed, ProcessGuid as Windows renders it ({p1[:1]})")


SPLUNK_SYNTHETIC = """junk before the first record
04/20/2021 09:11:18 PM
LogName=Security
SourceName=Microsoft Windows security auditing.
EventCode=4625
ComputerName=dc01.example.test
RecordNumber=7
Message=This is not the message Windows writes for 4625.
04/20/2021 09:11:19 PM
LogName=Security
SourceName=Microsoft Windows security auditing.
EventCode=not-a-number
Message=An account failed to log on.
"""


def _winlogbeat(n: int, event_id: int, data: dict, when: str, **extra) -> dict:
    """A record in Winlogbeat's shape (Elastic's winlog fields) - synthetic."""
    return {"@timestamp": when, "event": {"code": str(event_id)}, "host": {"name": "dc01"},
            "winlog": {"channel": "Security", "computer_name": "dc01.example.test", "event_id": str(event_id),
                       "provider_name": "Microsoft-Windows-Security-Auditing", "record_id": n,
                       "event_data": data, **extra}}


def _rendered(event_id: int, values: dict, version: int = 0) -> str:
    """The message Windows renders for a Security event: its exported template
    with the values put in - synthetic events for the CSV checks."""
    import json
    meta = json.loads((REPO / "app" / "data" / "windows" / "Microsoft-Windows-Security-Auditing.json")
                      .read_text(encoding="utf-8"))
    t = next(e for e in meta["events"] if e["id"] == event_id and e["version"] == version)
    text = t["message"]
    for n in sorted(range(1, len(t["names"]) + 1), reverse=True):  # %12 before %1
        text = re.sub(rf"%{n}(?:![^!]*!)?", values.get(t["names"][n - 1], "-").replace("\\", "\\\\"), text)
    return text.replace("\n", "\r\n") + "\r\n\r\nThis event is generated when a logon request fails."


def _getwinevent_csv(path: Path, rows: list[tuple[str, int, int, dict]]) -> None:
    """A Get-WinEvent | Export-Csv table as Windows PowerShell 5.1 writes it."""
    import csv
    header = ["Message", "Id", "Version", "RecordId", "ProviderName", "LogName", "MachineName", "UserId",
              "TimeCreated", "Properties"]
    with open(path, "w", encoding="utf-8-sig", newline="") as fh:
        fh.write("#TYPE System.Diagnostics.Eventing.Reader.EventLogRecord\r\n")
        w = csv.writer(fh, quoting=csv.QUOTE_ALL)
        w.writerow(header)
        for n, (when, event_id, version, values) in enumerate(rows):
            w.writerow([_rendered(event_id, values, version), event_id, version, 1000 + n,
                        "Microsoft-Windows-Security-Auditing", "Security", "dc01.example.test", "", when,
                        "System.Collections.Generic.List`1[System.Diagnostics.Eventing.Reader.EventProperty]"])


def check_csv(lab: Path | None, scratch: Path, run, win, query, ev_dir: Path | None = None) -> None:
    """W5: Windows event tables - Event Viewer CSV/TXT exports & PowerShell Export-Csv."""
    import csv
    from app.services.case import case_views
    from app.services.ingest import identify, pipeline, provenance, universal, winevent
    from app.services.store import storage

    print("CSV - Get-WinEvent | Export-Csv (synthetic, th-TH Buddhist dates, spray -> WIN-BRUTE-2)")
    base_fail = {"TargetDomainName": "EXAMPLE", "IpAddress": "203.0.113.7",
                 "LogonType": "3", "Status": "0xC000006D", "SubStatus": "0xC000006A", "SubjectUserSid": "S-1-0-0"}
    rows = [(f"14/2/2569 20:18:{i:02d}", 4625, 0, {**base_fail, "TargetUserName": f"user{i}"}) for i in range(6)]
    rows.append(("14/2/2569 20:19:00", 4624, 2, {"TargetUserName": "user5", "IpAddress": "203.0.113.7",
                                                  "LogonType": "10", "TargetDomainName": "EXAMPLE"}))
    table = scratch / "getwinevent-th.csv"
    _getwinevent_csv(table, rows)
    r = identify.identify(table, "csv")
    check((r["status"], r["profile"], r["sigma"]) == ("supported", "windows-getwinevent-csv",
                                                       {"product": "windows", "service": "security"}),
          f"Get-WinEvent identified past #TYPE, windows/security ({r['status']} {r['profile']})")
    m = run(table, "csv", "csv")
    w = win(m)
    check(m["status"] == "ready" and (w.get("events"), w.get("unmatched_messages")) == (7, 0)
          and (w.get("date_order") or {}).get("order") == "day-first",
          f"7 events named from templates; day-first read from file ({w.get('date_order')})")
    check(universal.item_basis(m.get("mapping")) == universal.BASIS_DOCUMENTED,
          f"Get-WinEvent basis is documented ({universal.item_basis(m.get('mapping'))})")
    prods = dict(query(m["case_id"], "SELECT coalesce(product, '-'), count(*) FROM raw_events GROUP BY 1"))
    check(prods == {"windows": 7}, f"product marked windows ({prods})")
    ours = {k: v for k, v in (m.get("rules_matched") or {}).items() if not k.startswith("SIGMA-")}
    check(ours == {"WIN-BRUTE-2": 6, "WIN-AUTH-1": 1},
          f"spray + follow-on logon fire WIN-BRUTE-2 & WIN-AUTH-1 ({ours})")
    row = query(m["case_id"], "SELECT e.ts, e.hostname, w.data FROM raw_events e JOIN win_events w USING (row_id) "
                "WHERE w.event_id = 4625 ORDER BY row_id LIMIT 1")[0]
    check(str(row[0]) == "2026-02-14 20:18:00" and row[1] == "dc01.example.test"
          and (row[2]["IpAddress"], row[2]["Status"]) == ("203.0.113.7", "0xc000006d"),
          f"Buddhist year 2569 -> 2026, host from MachineName, items named ({row[0]}, {row[1]})")

    print("CSV - Get-EventLog | Export-Csv")
    gel = scratch / "geteventlog.csv"
    with open(gel, "w", encoding="utf-8-sig", newline="") as fh:
        wr = csv.writer(fh, quoting=csv.QUOTE_ALL)
        wr.writerow(["EventID", "MachineName", "Index", "Source", "Message", "TimeGenerated"])
        wr.writerow(["7036", "ws01.example.test", "501", "Service Control Manager",
                     "The WinRM service entered the running state.", "28/11/2026 14:05:00"])
    r = identify.identify(gel, "csv")
    check((r["status"], r["profile"]) == ("supported", "windows-geteventlog-csv"),
          f"Get-EventLog identified ({r['status']} {r['profile']})")
    mgel = run(gel, "csv", "csv")
    wgel = win(mgel)
    check(mgel["status"] == "ready" and wgel.get("events") == 1 and wgel.get("unmatched_messages") == 1,
          f"Get-EventLog 1 event, message kept whole ({wgel})")

    print("CSV - Event Viewer exports (Security Keywords, BOM+blank tab, Custom View, named month, NULL host)")
    ev_sec = scratch / "eventviewer-security.csv"
    with open(ev_sec, "w", encoding="utf-8-sig", newline="") as fh:
        wr = csv.writer(fh)
        wr.writerow(["Keywords", "Date and Time", "Source", "Event ID", "Task Category"])
        for i in range(6):
            wr.writerow(["Audit Failure", f"11/28/2026 2:10:0{i} PM",
                         "Microsoft-Windows-Security-Auditing", "4625", "Logon",
                         _rendered(4625, {**base_fail, "TargetUserName": f"evuser{i}"}, 0)])
        wr.writerow(["Audit Success", "11/28/2026 2:11:00 PM",
                     "Microsoft-Windows-Security-Auditing", "4688", "Process Creation",
                     _rendered(4688, {"SubjectUserName": "alice", "SubjectDomainName": "EXAMPLE",
                                      "NewProcessName": r"C:\Windows\System32\rundll32.exe",
                                      "CommandLine": r"rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump 624 C:\Temp\l.dmp full",
                                      "ParentProcessName": r"C:\Windows\System32\cmd.exe"}, 2)])
    r = identify.identify(ev_sec, "csv")
    check((r["status"], r["profile"], r["sigma"]) == ("supported", "windows-eventviewer-csv",
                                                       {"product": "windows", "service": "security"}),
          f"Event Viewer Security Keywords CSV identified as windows/security ({r['status']} {r['profile']} {r['sigma']})")
    mev = run(ev_sec, "csv", "csv")
    wev = win(mev)
    check(mev["status"] == "ready" and (wev.get("events"), wev.get("unmatched_messages")) == (7, 0)
          and (wev.get("date_order") or {}).get("order") == "month-first",
          f"Event Viewer Security CSV: 7 events, month-first ({wev})")
    check(universal.item_basis(mev.get("mapping")) == universal.BASIS_OBSERVED,
          f"Event Viewer basis is observed ({universal.item_basis(mev.get('mapping'))})")
    ev_meta = query(mev["case_id"], "SELECT count(*) FILTER (WHERE computer IS NULL), "
                    "count(*) FILTER (WHERE channel = 'Security') FROM win_events")[0]
    check(ev_meta == (7, 7), f"Q54 computer stays NULL, Security channel inferred honestly ({ev_meta})")
    ev_ours = {k: v for k, v in (mev.get("rules_matched") or {}).items() if not k.startswith("SIGMA-")}
    check(ev_ours == {"WIN-BRUTE-2": 6}, f"Event Viewer Security spray fires WIN-BRUTE-2 ({ev_ours})")
    null_descr = query(mev["case_id"], "SELECT count(*) FROM findings WHERE descr IS NULL")[0][0]
    check(null_descr == 0, f"no finding has NULL descr even with w.computer IS NULL ({null_descr})")

    # Tab-delimited with UTF-8 BOM + leading blank line + named month (observed in real exports).
    ev_tab = scratch / "eventviewer-bom-tab.txt"
    ev_tab.write_text(
        "\ufeff\r\n"
        "Level\tDate and Time\tSource\tEvent ID\tTask Category\r\n"
        "Error\t09-Jul-25 19:11:39\tApplication Error\t1000\t(100)\t\"Faulting application name: app.exe\r\n"
        "Faulting module name: ntdll.dll\"\r\n",
        encoding="utf-8",
    )
    r = identify.identify(ev_tab, "log")
    check((r["status"], r["profile"], r.get("read_as")) == ("supported", "windows-eventviewer-csv", "wincsv"),
          f"BOM + leading blank line + tab .txt identified ({r['status']} {r['profile']} {r.get('read_as')})")
    mtab = run(ev_tab, "log", "log")
    row_tab = query(mtab["case_id"], "SELECT e.ts, w.data['Message'] FROM raw_events e "
                    "JOIN win_events w USING (row_id)")[0]
    check(str(row_tab[0]) == "2025-07-09 19:11:39" and "ntdll.dll" in (row_tab[1] or ""),
          f"named-month date 09-Jul-25 parsed & multiline tab message intact ({row_tab[0]})")

    # Custom View with `Log` column -> channel populated, message in column 7.
    ev_cv = scratch / "eventviewer-customview.csv"
    ev_cv.write_text(
        "Level,Date and Time,Source,Event ID,Task Category,Log\r\n"
        "Information,10/15/2020 4:58:15 PM,Multipass,1,None,Application,Daemon started\r\n",
        encoding="utf-8",
    )
    mcv = run(ev_cv, "csv", "csv")
    row_cv = query(mcv["case_id"], "SELECT e.ts, w.channel, w.data['Message'] FROM raw_events e "
                   "JOIN win_events w USING (row_id)")[0]
    check(str(row_cv[0]) == "2020-10-15 16:58:15" and row_cv[1] == "Application" and row_cv[2] == "Daemon started",
          f"Custom View Log -> channel & unnamed 7th col -> Message ({row_cv})")

    print("CSV - a date order the file does not settle (Q53 provenance + re-process)")
    amb = scratch / "getwinevent-ambiguous.csv"
    _getwinevent_csv(amb, [(f"3/4/2026 9:00:{s:02d} AM", 4625, 0, {**base_fail, "TargetUserName": "alice"}) for s in range(3)])
    m = run(amb, "csv", "csv")
    times = query(m["case_id"], "SELECT count(*) FILTER (WHERE ts IS NULL), count(*) FROM raw_events")[0]
    warned = [x for x in case_views.ingest_warnings(m) if "day / month order" in x]
    check(times == (3, 3) and warned and not (win(m).get("date_order") or {}).get("order"),
          f"3/4/2026 is not guessed: no time, warning emitted ({times}, {len(warned)} warning)")
    provenance.save(m["case_id"], None, {"date_order": "day-first"}, "check")
    check(provenance.reprocess_needed(storage.load_manifest(m["case_id"])), "a declared order asks for a re-process")
    pipeline.process_case(m["case_id"], storage.raw_path(m["case_id"], "csv"), "csv")
    m = storage.load_manifest(m["case_id"])
    ts = query(m["case_id"], "SELECT min(ts) FROM raw_events")[0][0]
    check(str(ts) == "2026-04-03 09:00:00" and not provenance.reprocess_needed(m)
          and not [x for x in case_views.ingest_warnings(m) if "day / month order" in x],
          f"declared day-first and re-processed: 3 April ({ts})")

    ev_dir = ev_dir or (lab / "eventviewer" if lab is not None else None)
    if ev_dir is not None and ev_dir.exists():
        print(f"CSV - real public Event Viewer exports ({ev_dir})")
        # Expected: (filename, kind, expected_order, min_events)
        real_ev = [
            ("medusa-system-tab.txt", "log", "month-first", 100),
            ("nickolasnikolic-system-tab.txt", "log", "month-first", 50),
            ("ducke-hyperv-vmms.csv", "csv", None, 20),       # 02.04.2017 -> ambiguous (<= 12)
            ("ducke-hyperv-worker.csv", "csv", None, 20),     # 02.04.2017 -> ambiguous (<= 12)
            ("multipass-customview.csv", "csv", "month-first", 50),
            ("windows-exporter-system.csv", "csv", "day-first", 2),
        ]
        for fname, fkind, exp_order, min_ev in real_ev:
            fp = ev_dir / fname
            if not fp.exists():
                continue
            ext = "csv" if fkind == "csv" else "log"
            mf = run(fp, fkind, ext)
            wf = win(mf)
            got_order = (wf.get("date_order") or {}).get("order")
            check(mf["status"] == "ready" and wf.get("events", 0) >= min_ev and got_order == exp_order,
                  f"{fname}: ready, {wf.get('events')} events, date_order={got_order} (want {exp_order})")
            if fname == "ducke-hyperv-vmms.csv":
                provenance.save(mf["case_id"], None, {"date_order": "day-first"}, "check")
                pipeline.process_case(mf["case_id"], storage.raw_path(mf["case_id"], "csv"), "csv")
                ts_min = query(mf["case_id"], "SELECT min(ts) FROM raw_events")[0][0]
                check(str(ts_min).startswith("2017-04-02 "),
                      f"{fname}: declared day-first -> 2017-04-02 ({ts_min})")

    if lab is None:
        return
    ps = lab / "powershell-csv"
    if ps.exists():
        print(f"CSV - lab PowerShell exports ({ps})")
        times_map = {}
        for name in ("getwinevent-en-US.csv", "getwinevent-th-TH.csv", "getwinevent-ps51.csv"):
            if not (ps / name).exists():
                continue
            m = run(ps / name, "csv", "csv")
            w = win(m)
            check(m["status"] == "ready" and w.get("events", 0) > 0 and w.get("unmatched_messages") == 0,
                  f"{name}: {w.get('events')} Security events, every message named ({w.get('date_order')})")
            times_map[name] = query(m["case_id"], "SELECT list(ts ORDER BY ts) FROM raw_events")[0][0]
        if len(times_map) == 3:
            check(times_map["getwinevent-en-US.csv"] == times_map["getwinevent-th-TH.csv"]
                  == times_map["getwinevent-ps51.csv"],
                  "en-US, th-TH (Buddhist era) and PowerShell 5.1 give identical times")


def check_json(lab: Path | None, scratch: Path, run, win, query, otrf_dir: Path | None = None) -> None:
    """W4 / W4c: Windows events as Winlogbeat / Elastic JSON, NXLog JSON, and OTRF Export-WinEvents flat JSON."""
    import json
    from app.services.ingest import identify, universal, winevent

    print("JSON - Winlogbeat (synthetic, Elastic's winlog fields)")
    recs = [_winlogbeat(i, 4625, {"TargetUserName": "alice", "IpAddress": "203.0.113.7", "LogonType": "3",
                                  "Status": "0xc000006d", "SubStatus": "0xc000006a"},
                        f"2026-03-01T01:00:{i:02d}.1234567Z") for i in range(12)]
    recs.append(_winlogbeat(12, 1102, {}, "2026-03-01T01:01:00Z",
                            user_data={"xml_name": "LogFileCleared", "SubjectUserName": "mallory",
                                       "SubjectUserSid": "S-1-5-21-1"}))
    recs[-1]["winlog"].pop("event_data")
    recs[-1]["winlog"]["provider_name"] = "Microsoft-Windows-Eventlog"
    lines = [json.dumps(r) for r in recs]
    # An Elasticsearch export wraps a document in _source; one line is not JSON at all.
    lines.append(json.dumps({"_index": "winlogbeat-8", "_source": _winlogbeat(
        13, 4624, {"TargetUserName": "alice", "IpAddress": "203.0.113.7", "LogonType": "10"},
        "2026-03-01T01:02:00Z")}))
    lines.append("{not json")
    wlb = scratch / "winlogbeat.ndjson"
    wlb.write_text("\n".join(lines) + "\n", encoding="utf-8")
    r = identify.identify(wlb, "json")
    check((r["status"], r["profile"], r["sigma"]) == ("supported", winevent.WINLOGBEAT_PROFILE_ID,
                                                       {"product": "windows", "service": "security"}),
          f"identified as Winlogbeat JSON, windows/security ({r['status']} {r['profile']})")
    m = run(wlb, "json", "json")
    w = win(m)
    check(m["status"] == "ready" and (w.get("events"), w.get("unreadable")) == (14, 1)
          and m["mapping"]["json"]["unparseable"] == 1,
          f"14 events, the broken line kept as a row and counted ({w.get('events')}, {w.get('unreadable')})")
    ours = {r: n for r, n in (m.get("rules_matched") or {}).items() if not r.startswith("SIGMA-")}
    check(ours == {"WIN-BRUTE-1": 12, "WIN-AUTH-1": 1},
          f"12 failures then a sign-in from one address: WIN-BRUTE-1, WIN-AUTH-1 ({ours})")
    # The sample's 1102 (mallory clears the Security log) is SigmaHQ's "Security Eventlog Cleared"
    # (docs/specs/sigma_windows.md) - a single event, not an in-house rule's (W-D1).
    sigma = {r: n for r, n in (m.get("rules_matched") or {}).items() if r.startswith("SIGMA-")}
    check(sigma == {"SIGMA-d99b79d2-0a6f-4f46-ad8b-260b6e17f982": 1},
          f"...and the cleared Security log is SigmaHQ's Security Eventlog Cleared ({sigma})")
    row = query(m["case_id"], "SELECT e.ts, e.srcip, w.data['Status'] FROM raw_events e JOIN win_events w "
                "USING (row_id) WHERE w.event_id = 4625 ORDER BY row_id LIMIT 1")[0]
    check(str(row[0]) == "2026-03-01 08:00:00.123456" and row[1:] == ("203.0.113.7", "0xc000006d"),
          f"@timestamp UTC -> GMT+7, event_data under its own names ({row})")
    cleared = query(m["case_id"], "SELECT data FROM win_events WHERE event_id = 1102")[0][0]
    check(cleared == {"SubjectUserName": "mallory", "SubjectUserSid": "S-1-5-21-1"},
          f"1102's user_data items, not Winlogbeat's xml_name ({cleared})")
    check(query(m["case_id"], "SELECT count(*) FROM win_events WHERE event_id = 4624 AND data['LogonType'] = '10'")[0][0] == 1,
          "an Elasticsearch export's _source document is read")

    print("JSON - NXLog im_msvistalog (OTRF, MIT)")
    otrf = REPO / "tests" / "samples" / "otrf" / "rdp_interactive_taskmanager_lsass_dump.json"
    r = identify.identify(otrf, "json")
    check((r["status"], r["profile"]) == ("supported", winevent.NXLOG_PROFILE_ID),
          f"identified as NXLog JSON ({r['status']} {r['profile']})")
    m = run(otrf, "json", "json")
    w = win(m)
    check(m["status"] == "ready" and (w.get("events"), w.get("unreadable")) == (283, 0)
          and w.get("channels", {}).get("Security") == 164 and "security" not in w.get("channels", {}),
          f"283 events; `security` and `Security` are one channel ({w.get('events')}, {w.get('channels')})")
    row = query(m["case_id"], "SELECT e.ts, e.ts_raw, e.srcip, e.username, e.app, w.data FROM raw_events e "
                "JOIN win_events w USING (row_id) WHERE w.event_id = 4624 ORDER BY row_id LIMIT 1")[0]
    check(str(row[0]) == "2020-09-22 04:37:54" and row[1] == "2020-09-22 04:37:54",
          f"EventTime as written, no zone - GMT+7 by gotcha #21, unconfirmed (Q49) ({row[0]})")
    names = set(row[5])
    check(row[2:5] == ("::1", "MORDORDC$", "Network (3)") and "TargetUserSid" in names
          and not names & {"EventTime", "Hostname", "SourceModuleType", "Severity", "@timestamp", "host", "Task"},
          f"4624's items under their own names, none of NXLog's or Logstash's fields among them ({row[2:5]})")
    check(w.get("keys_outside_template") == {"ProcessId": 10},
          f"keys no Windows template names are kept and counted ({w.get('keys_outside_template')})")

    print("JSON - OTRF Export-WinEvents.ps1 flat JSON (v1, v2, Sysmon EventType, 1102 UserData, missing SourceName)")
    flat_recs = [
        # v1 (be0e8220) Security spray (6 accounts) -> WIN-BRUTE-2
        *[{"SourceName": "Microsoft-Windows-Security-Auditing", "ProviderGuid": "{54849625-5478-4994-A5BA-3E3B0328C30D}",
           "Level": "0", "Keywords": "0x8010000000000000", "Channel": "Security", "Hostname": "DC01.pandalab.com",
           "TimeCreated": f"2023-07-19T09:03:0{i}.100Z", "@timestamp": f"2023-07-19T09:03:0{i}.100Z",
           "EventID": 4625, "Message": "An account failed to log on.", "Task": "12544",
           "TargetUserName": f"fuser{i}", "TargetDomainName": "PANDALAB", "IpAddress": "198.51.100.77",
           "LogonType": "3", "Status": "0xc000006d", "SubStatus": "0xc000006a"} for i in range(6)],
        # v1 Sysmon 13: EventType is a real Sysmon EventData item and MUST NOT be stripped!
        {"SourceName": "Microsoft-Windows-Sysmon", "Level": "4", "Keywords": "0x8000000000000000",
         "Channel": "Microsoft-Windows-Sysmon/Operational", "Hostname": "WS01.pandalab.com",
         "TimeCreated": "2023-07-19T09:04:00.000Z", "@timestamp": "2023-07-19T09:04:00.000Z",
         "EventID": 13, "Message": "Registry value set", "Task": "13",
         "EventType": "SetValue", "Image": r"C:\Windows\System32\reg.exe",
         "TargetObject": r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Persist", "Details": "cmd.exe"},
        # v1 Oct-2020 Event 1102: UserData (no top-level items) + space-ms no-zone TimeCreated -> recovered from Message!
        {"SourceName": "Microsoft-Windows-Eventlog", "Channel": "Security", "Hostname": "WORKSTATION5",
         "TimeCreated": "2020-10-18 10:56:05.751", "Task": "104", "EventID": 1102,
         "Message": ("The audit log was cleared.\r\nSubject:\r\n"
                     "\tSecurity ID:\tS-1-5-21-1-500\r\n"
                     "\tAccount Name:\twardog\r\n"
                     "\tDomain Name:\tWORKSTATION5\r\n"
                     "\tLogon ID:\t0xC61D9")},
        # v1 missing SourceName (observed in wmic_remote_xsl_jscript.zip) -> provider inferred on Sysmon channel
        {"Channel": "Microsoft-Windows-Sysmon/Operational", "Hostname": "WS01.pandalab.com",
         "TimeCreated": "2020-10-18 10:57:00.000", "Task": "1", "EventID": 1, "Message": "Process Create",
         "Image": r"C:\Windows\System32\wmic.exe", "CommandLine": "wmic os get /format:evil.xsl",
         "User": r"PANDALAB\wardog"},
        # v2 (2c2ac935): Computer / EventSourceName / TimeGenerated / EventRecordID / EventData XML
        {"EventSourceName": "Microsoft-Windows-Security-Auditing", "Provider": "Microsoft-Windows-Security-Auditing",
         "Level": "0", "Keywords": "0x8020000000000000", "Channel": "Security", "Computer": "DC02.pandalab.com",
         "TimeCreated": "2023-07-19T09:05:00.000Z", "TimeGenerated": "2023-07-19T09:05:01.000Z",
         "EventRecordID": "9001", "EventID": 4624, "Message": "An account was successfully logged on.",
         "Task": 12544,
         "EventData": "<EventData><Data Name='TargetUserName'>bob</Data><Data Name='LogonType'>3</Data>"
                      "<Data Name='IpAddress'>10.0.0.5</Data></EventData>"},
    ]
    flat_f = scratch / "otrf-flat.json"
    flat_f.write_text("\n".join(json.dumps(r) for r in flat_recs) + "\n", encoding="utf-8")
    r = identify.identify(flat_f, "json")
    check((r["status"], r["profile"]) == ("supported", winevent.OTRF_FLAT_PROFILE_ID),
          f"OTRF flat JSON identified as {winevent.OTRF_FLAT_PROFILE_ID} ({r['status']} {r['profile']})")
    mf = run(flat_f, "json", "json")
    wf = win(mf)
    check(mf["status"] == "ready" and (wf.get("events"), wf.get("unreadable")) == (10, 0),
          f"10 flat JSON events read, 0 unreadable ({mf['status']}, {wf})")
    check(universal.item_basis(mf.get("mapping")) == universal.BASIS_DOCUMENTED,
          f"OTRF flat JSON basis is documented ({universal.item_basis(mf.get('mapping'))})")
    prods = dict(query(mf["case_id"], "SELECT coalesce(product, '-'), count(*) FROM raw_events GROUP BY 1"))
    check(prods == {"windows": 10}, f"product marked windows ({prods})")
    ours = {k: v for k, v in (mf.get("rules_matched") or {}).items() if not k.startswith("SIGMA-")}
    check(ours == {"WIN-BRUTE-2": 6}, f"OTRF flat JSON spray fires WIN-BRUTE-2 ({ours})")
    et = query(mf["case_id"], "SELECT data['EventType'], data FROM win_events WHERE event_id = 13")[0]
    check(et[0] == "SetValue" and not (set(et[1]) & {"SourceName", "Hostname", "TimeCreated", "Message", "Task"}),
          f"Sysmon 13 EventType kept and metadata keys stripped ({et[0]})")
    e1102 = query(mf["case_id"], "SELECT e.ts, w.data['SubjectUserName'], w.data['SubjectLogonId'] "
                  "FROM raw_events e JOIN win_events w USING (row_id) WHERE w.event_id = 1102")[0]
    check(str(e1102[0]) == "2020-10-18 10:56:05.751000" and e1102[1] == "wardog" and e1102[2] == "0xc61d9",
          f"1102 UserData recovered from Message & space-ms time kept as GMT+7 ({e1102})")
    e1 = query(mf["case_id"], "SELECT provider, data['CommandLine'] FROM win_events WHERE event_id = 1")[0]
    check(e1 == ("Microsoft-Windows-Sysmon", "wmic os get /format:evil.xsl"),
          f"missing SourceName on Sysmon channel inferred as Microsoft-Windows-Sysmon ({e1})")
    e4624 = query(mf["case_id"], "SELECT e.ts, w.computer, w.record_id, w.data['TargetUserName'] "
                  "FROM raw_events e JOIN win_events w USING (row_id) WHERE w.event_id = 4624")[0]
    check(str(e4624[0]) == "2023-07-19 16:05:01" and e4624[1:] == ("DC02.pandalab.com", "9001", "bob"),
          f"v2 Export-WinEvents uses TimeGenerated->GMT+7, Computer, EventRecordID, EventData XML ({e4624})")

    if otrf_dir is not None and otrf_dir.exists():
        print(f"JSON - real OTRF flat datasets ({otrf_dir})")
        flat_zips = 0
        flat_events = 0
        stray_flat: set[str] = set()
        bad_zips = []
        for zpath in sorted(otrf_dir.rglob("*.zip")):
            with zipfile.ZipFile(zpath) as zf:
                jnames = [n for n in zf.namelist() if n.lower().endswith(".json")]
                if not jnames:
                    continue
                with zf.open(jnames[0]) as fh:
                    sample_recs = []
                    for raw_line in fh:
                        txt = raw_line.decode("utf-8-sig", "replace").strip()
                        if not txt or txt in ("[", "]", ","):
                            continue
                        if txt.endswith(","):
                            txt = txt[:-1]
                        try:
                            obj = json.loads(txt)
                        except json.JSONDecodeError:
                            continue
                        if isinstance(obj, dict):
                            sample_recs.append(obj)
                            if len(sample_recs) >= 5:
                                break
                if not sample_recs:
                    continue
                if winevent.json_shape(sample_recs[0]) == "nxlog":
                    continue
                flat_zips += 1
                if winevent.json_shape(sample_recs[0]) != "flat":
                    bad_zips.append((zpath.name, winevent.json_shape(sample_recs[0])))
                    continue
                for jn in jnames:
                    with zf.open(jn) as fh:
                        for raw_line in fh:
                            txt = raw_line.decode("utf-8-sig", "replace").strip()
                            if not txt or txt in ("[", "]", ","):
                                continue
                            if txt.endswith(","):
                                txt = txt[:-1]
                            try:
                                obj = json.loads(txt)
                            except json.JSONDecodeError:
                                continue
                            if not isinstance(obj, dict):
                                continue
                            ev = winevent.parse_json_event(obj)
                            if ev is None:
                                bad_zips.append((zpath.name, "unparsed_record"))
                                break
                            flat_events += 1
                            stray_flat |= set(ev.get("outside_template") or ())
        check(flat_zips == 43 and not bad_zips and flat_events > 200000 and not stray_flat,
              f"all {flat_zips} OTRF flat JSON zips ({flat_events:,} events): 100% flat shape, "
              f"0 unparsed, 0 stray template keys (bad={bad_zips[:3]}, stray={sorted(stray_flat)[:5]})")

    if lab is None:
        return
    print("JSON - lab (outside the repo)")
    # Winlogbeat's own JSON of Elastic's test .evtx files vs our reading of the same files.
    same = explained = 0
    bad = []
    for g in sorted((lab / "winlogbeat").rglob("*.evtx.golden.json")):
        evtx = g.with_name(g.name[:-len(".golden.json")])
        if not evtx.is_file():
            continue
        ours = {}
        for t in winevent.iter_evtx(evtx):
            if isinstance(t, winevent.EvtxRecord):
                e = winevent.parse_event(t.xml, t.fixes, t.empty_in_array)
                ours[(e["record_id"], e["provider"])] = e
        for rec in winevent.iter_json_records(g):
            j = winevent.parse_json_event(rec)
            o = ours.get((j["record_id"], j["provider"]))
            if o is None or (o["event_id"], o["channel"], o["computer"]) != (j["event_id"], j["channel"], j["computer"]) \
                    or winevent._when(o["time_created"]) != winevent._when(j["time_created"]):
                bad.append((g.name, j["record_id"], "event"))
                continue
            for k in set(o["data"]) | set(j["data"]):
                a, b = o["data"].get(k), j["data"].get(k)
                if a == b:
                    same += 1
                elif (b is None and not (a or "").strip()) or ("%%" in (a or "") and "%%" not in (b or "")) \
                        or (a or "").lower() == (b or "").lower() or " ".join((a or "").split()) == " ".join((b or "").split()):
                    explained += 1  # Winlogbeat leaves out empty items, renders %%, upper-cases GUIDs, trims
                else:
                    bad.append((g.name, k, (a or "")[:30], (b or "")[:30]))
    check(not bad and same > 2500,
          f"Winlogbeat's JSON of Elastic's 97 test .evtx = our reading of them: {same} items equal, {explained} "
          f"as Winlogbeat writes them (empty left out, %% rendered, GUID case, trimmed) {bad[:3]}")
    stray = set()
    events = 0
    for f in sorted((lab / "nxlog").glob("*.json")):
        for rec in winevent.iter_json_records(f):
            if winevent.json_shape(rec) == "nxlog":
                events += 1
                stray |= set(winevent.parse_json_event(rec).get("outside_template") or ())
    check(events > 40000 and stray <= {"ProcessId"},
          f"{events:,} NXLog events of 5 OTRF datasets: no NXLog field taken for an item (outside the "
          f"templates only {sorted(stray)})")


def check_splunk(lab: Path | None, scratch: Path, run, win, query) -> None:
    """W3: Splunk's classic WinEventLog text, items named from Windows' message
    templates (app/data/windows, tools/export_win_templates.ps1)."""
    from app.services.ingest import identify, winevent

    print("Splunk WinEventLog text - PurpleSharp spray (attack_data)")
    spray = SAMPLES / "windows-security-text-spray.log"
    r = identify.identify(spray, "log")
    check((r["status"], r["sigma"], r.get("read_as")) == ("supported", {"product": "windows", "service": "security"},
                                                          "winsplunk"),
          f"identified as Splunk text, windows/security ({r['status']} {r['sigma']})")
    m = run(spray)
    w = win(m)
    check(m["status"] == "ready" and (w.get("events"), w.get("unreadable"), w.get("unmatched_messages")) == (162, 0, 0),
          f"162 events, every message named from its template ({w.get('events')}, {w.get('unmatched_messages')})")
    check(m.get("rules_matched") == {"WIN-BRUTE-2": 40},
          f"the spray fires WIN-BRUTE-2 as the XML capture does - 20 attempts, a 4625 and a 4776 each "
          f"({m.get('rules_matched')})")
    row = query(m["case_id"], "SELECT e.ts, e.ts_raw, e.srcip, e.username, e.app, w.data FROM raw_events e "
                "JOIN win_events w USING (row_id) WHERE w.event_id = 4625 ORDER BY row_id LIMIT 1")[0]
    d = row[5]
    check(str(row[0]) == "2021-04-20 21:11:18" and row[1] == "04/20/2021 09:11:18 PM",
          f"time as written, no zone - GMT+7 by gotcha #21, unconfirmed (Q44) ({row[0]} from {row[1]})")
    check((row[2], row[3], row[4]) == ("10.0.1.15", "KERRI_RIVERS", "Network (3)")
          and (d["IpAddress"], d["TargetUserName"], d["LogonType"], d["WorkstationName"])
          == ("10.0.1.15", "KERRI_RIVERS", "3", "WIN-HOST-816"),
          "4625's values under their Data names (Account For Which Logon Failed / Account Name -> TargetUserName)")
    check((d["Status"], d["SubStatus"], d["LogonProcessName"]) == ("0xc000006d", "0xc000006a", "NtLmSsp "),
          f"hex values as the event stores them, a trailing space kept ({d['Status']}, {d['LogonProcessName']!r})")
    priv = query(m["case_id"], "SELECT data['PrivilegeList'] FROM win_events WHERE event_id = 4672 LIMIT 1")[0][0]
    check(priv.startswith("SeSecurityPrivilege\n") and priv.rstrip().endswith("Privilege"),
          "4672's PrivilegeList is whole across its lines")
    m4688 = run(SAMPLES / "windows-security.log")
    cmd = query(m4688["case_id"], "SELECT count(*) FROM win_events WHERE data['CommandLine'] ILIKE '%comsvcs.dll%MiniDump%'")[0][0]
    check(cmd == 4, f"4688's Process Command Line is CommandLine - a Sigma-style query finds the lsass dump ({cmd})")

    print("Splunk text - damage and messages no template fits")
    syn = scratch / "splunk-synthetic.log"
    syn.write_text(SPLUNK_SYNTHETIC, encoding="utf-8")
    m = run(syn)
    w = win(m)
    raw = [e["raw"] for e in __import__("app.services.case.event_queries", fromlist=["event_queries"]).list_raw(m["case_id"], 10, 0)]
    check((w.get("rows"), w.get("events"), w.get("unreadable"), w.get("unmatched_messages")) == (3, 1, 2, 1)
          and any(x.startswith("[not a Splunk WinEventLog record] junk") for x in raw)
          and any(x.startswith("[unreadable Splunk WinEventLog record]") for x in raw),
          f"text before the first record and a record with no EventCode kept as rows; a message no "
          f"template fits counted ({w})")
    msg = query(m["case_id"], "SELECT data FROM win_events")[0][0]
    check(list(msg) == ["Message"], f"...and kept whole as Message, nothing guessed ({list(msg)})")

    gz = scratch / "spray.log.gz"
    with gzip.open(gz, "wb") as fh:
        fh.write(spray.read_bytes())
    zp = scratch / "spray-text.zip"
    with zipfile.ZipFile(zp, "w") as z:
        z.write(spray, "WinEventLog-Security.txt")
    base = sorted(query(run(spray)["case_id"], "SELECT event_id, count(*) FROM win_events GROUP BY 1"))
    check(all(sorted(query(x["case_id"], "SELECT event_id, count(*) FROM win_events GROUP BY 1")) == base
              for x in (run(gz, "log", "log.gz"), run(zp, "zip", "zip"))),
          "the same through .gz and inside a .zip")

    if lab is None:
        return
    print("Splunk text - lab (outside the repo)")
    lockout = lab / "splunk-text" / "account_lockout-windows-security.log"
    m = run(lockout)
    w = win(m)
    ids = query(m["case_id"], "SELECT count(DISTINCT event_id) FROM win_events")[0][0]
    check(m["status"] == "ready" and (w.get("events"), w.get("unmatched_messages"), ids) == (9245, 0, 46),
          f"attack_data account_lockout: 9,245 events of 46 event IDs, every message named "
          f"({w.get('events')}, {w.get('unmatched_messages')}, {ids} IDs)")
    check(m.get("rules_matched", {}).get("WIN-BRUTE-1") and m.get("rules_matched", {}).get("WIN-AUTH-1"),
          f"the account brute-forced, then signed in to (WIN-BRUTE-1, WIN-AUTH-1) ({m.get('rules_matched')})")

    # Windows' own rendering of the lab's Security events (tests/make_splunk_text.ps1),
    # read back and compared item by item with the same events' XML.
    same = rendered = other = 0
    bad = []
    for f in sorted((lab / "splunk-text" / "from-evtx").rglob("*.log")):
        rel = str(f.relative_to(lab / "splunk-text" / "from-evtx"))[:-4]
        xml = {e["record_id"]: e for e in map(winevent.parse_event,
                                              winevent.iter_event_texts(lab / "toxml" / (rel + ".xml"))) if e}
        for rec in winevent.iter_splunk_records(f):
            s = winevent.parse_splunk(rec.text)
            if s["event_id"] == 5156:  # rendered here with this build's template - see the script
                continue
            if not s["template_matched"]:
                bad.append((rel, s["event_id"], "unmatched"))
                continue
            x = xml[s["record_id"]]["data"]
            for k, v in s["data"].items():
                if x.get(k) == v:
                    same += 1
                elif (x.get(k) or "").startswith("S-1-") or "%%" in (x.get(k) or ""):
                    rendered += 1  # a SID shown as its account, a %% parameter as its text (Q46)
                else:
                    other += 1
                    bad.append((rel, s["event_id"], k, v[:40], (x.get(k) or "")[:40]))
    check(not bad and same > 18000,
          f"Windows-rendered messages read back: {same} items equal to the XML, {rendered} SIDs / %% "
          f"parameters as rendered, {other} other {bad[:3]}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("scratch")
    ap.add_argument("--repo", default=str(REPO))
    ap.add_argument("--evtx", help="lab .evtx folder kept outside the repo (W2, see the docstring)")
    ap.add_argument("--eventviewer", help="folder with real Event Viewer CSV/TXT exports (W5)")
    ap.add_argument("--otrf", help="folder with OTRF Security-Datasets zips (W4c)")
    args = ap.parse_args()
    scratch = Path(args.scratch)
    shutil.rmtree(scratch, ignore_errors=True)
    (scratch / "store").mkdir(parents=True)
    os.environ["DATA_DIR"] = str(scratch / "store")
    sys.path.insert(0, args.repo)
    from app.services.ingest import identify, pipeline
    from app.services.store import db, storage
    from app.services.case import event_queries

    print("identification")
    for name, service in (("windows-sysmon.log", "sysmon"), ("windows-security-xml-spray.log", "security")):
        r = identify.identify(SAMPLES / name, "log")
        check((r["status"], r["sigma"], r.get("read_as")) == ("supported", {"product": "windows", "service": service},
                                                              "winxml"),
              f"{name}: supported, windows/{service} ({r['status']} {r['sigma']})")
    empty = scratch / "empty.evtx"
    empty.write_bytes(b"ElfFile\x00" + b"\x00" * 4088)
    r = identify.identify(empty, "log")
    check((r["status"], r["name"], r.get("read_as")) == ("supported", "Windows event log (.evtx)", "evtx"),
          f"an .evtx by its signature, even one with no records: supported (W2) ({r['status']})")

    co = storage.create_company("Windows lab")

    def run(src: Path, kind: str = "log", ext: str = "log") -> dict:
        m = storage.create_case(src.name, kind, src.stat().st_size, company_id=co["company_id"],
                                company_name=co["name"])
        raw = storage.raw_path(m["case_id"], ext)
        shutil.copyfile(src, raw)
        pipeline.process_case(m["case_id"], raw, kind)
        return storage.load_manifest(m["case_id"])

    def win(m: dict) -> dict:
        mp = m["members"][0]["mapping"] if m.get("members") else m.get("mapping")
        return (mp or {}).get("windows") or {}

    def query(cid: str, sql: str, params=()):
        con = db.connect(cid, read_only=True)
        try:
            return con.execute(sql, list(params)).fetchall()
        finally:
            con.close()

    print("Security XML - PurpleSharp NTLM spray")
    m = run(SAMPLES / "windows-security-xml-spray.log")
    w = win(m)
    check(m["status"] == "ready" and w.get("events") == 232 and w.get("unreadable") == 0,
          f"232 events, none unreadable ({m['status']}, {w})")
    ids = dict(query(m["case_id"], "SELECT event_id, count(*) FROM win_events GROUP BY 1"))
    check(ids == {4625: 50, 4776: 50, 4648: 50, 4688: 36, 4624: 21, 4634: 21, 4672: 3, 4719: 1},
          f"every event ID counted as in the capture ({ids})")
    ours = {r: n for r, n in (m.get("rules_matched") or {}).items() if not r.startswith("SIGMA-")}
    check(ours == {"WIN-BRUTE-2": 100},
          f"the spray fires WIN-BRUTE-2 - 50 attempts, a 4625 and a 4776 each ({ours})")
    # Story 6d: the capture's own 4688 of PurpleSharp.exe is SigmaHQ's "HackTool - PurpleSharp Execution".
    sigma = {r: n for r, n in (m.get("rules_matched") or {}).items() if r.startswith("SIGMA-")}
    check(sigma == {"SIGMA-ff23ffbc-3378-435e-992f-0624dcf93ab4": 1},
          f"...and the tool's own 4688 is SigmaHQ's HackTool - PurpleSharp Execution ({sigma})")
    acts = dict(query(m["case_id"], "SELECT coalesce(action, '-'), count(*) FROM raw_events GROUP BY 1"))
    check(acts.get("auth_failed") == 50 and acts.get("ntlm_validation") == 50,
          "4625 is a sign-in failure; 4776 typed, not counted as one (Q41)")
    row = query(m["case_id"], "SELECT e.ts, e.ts_raw, e.srcip, e.username, e.hostname, e.app, "
                "w.data['SubStatus'], w.data['LogonType'] FROM raw_events e JOIN win_events w USING (row_id) "
                "WHERE w.event_id = 4625 ORDER BY row_id LIMIT 1")[0]
    check(str(row[0]).startswith("2022-09-09 04:5") and row[1].endswith("Z"), f"UTC -> GMT+7 ({row[0]} from {row[1]})")
    check(row[2] == "10.0.1.15" and row[4].startswith("win-dc-") and row[5] == "Network (3)",
          f"source address, host, logon type named ({row[2]}, {row[4]}, {row[5]})")
    check(row[6] == "0xc000006a" and row[7] == "3", "the event's own items kept under their own names")
    cmd = query(m["case_id"], "SELECT count(*) FROM win_events WHERE event_id = 4688 "
                "AND data['CommandLine'] ILIKE '%powershell%'")[0][0]
    check(cmd > 0, f"a Sigma-style query on CommandLine runs on win_events ({cmd} rows)")
    untyped = [e["event"] for e in event_queries.list_raw(m["case_id"], 300, 0) if e["action"] is None]
    check(untyped and untyped[0] == "Windows event 4634 (Microsoft-Windows-Security-Auditing)",
          f"an event with no type is named, not blank ({untyped[:1]})")

    print("Sysmon XML")
    m = run(SAMPLES / "windows-sysmon.log")
    ids = dict(query(m["case_id"], "SELECT event_id, count(*) FROM win_events GROUP BY 1"))
    check(ids == {10: 36, 1: 2, 4: 1, 16: 1}, f"40 Sysmon events by ID ({ids})")
    p1 = query(m["case_id"], "SELECT e.action, e.program, e.username, w.data['ParentImage'] FROM raw_events e "
               "JOIN win_events w USING (row_id) WHERE w.event_id = 1 ORDER BY row_id LIMIT 1")[0]
    check(p1[0] == "process_created" and p1[1] == "unsecapp.exe" and p1[3].endswith("svchost.exe"),
          f"Sysmon 1: process created, image, parent kept ({p1})")

    print("synthetic: wrapper, multi-line, UserData, unnamed items, damage")
    syn = scratch / "synthetic.xml"
    syn.write_text(SYNTHETIC, encoding="utf-8")
    r = identify.identify(syn, "log")
    check(r["status"] == "supported" and r["sigma"] == {"product": "windows"},
          f"several channels: product windows, no single service ({r['sigma']})")
    m = run(syn)
    w = win(m)
    check(w.get("rows") == 5 and w.get("events") == 4 and w.get("unreadable") == 1,
          f"5 rows: 4 events, 1 damaged kept ({w})")
    native = {r[0]: r[1] for r in query(m["case_id"], "SELECT event_id, data FROM win_events")}
    check("SeBackupPrivilege" in native[4672]["PrivilegeList"], "an item that spans lines is whole")
    check(native[1102].get("SubjectUserName") == "mallory", "1102's UserData items are read")
    check(native[9] == {"param1": "first", "param2": "second"}, "unnamed items get param<n>")
    raw = [e for e in event_queries.list_raw(m["case_id"], 10, 0)]
    check(any(e["raw"].startswith("[unreadable event XML]") and e["ts"] is None for e in raw),
          "the damaged event is a text row, never dropped")
    s3 = next(e for e in raw if e["action"] == "network_connection")
    check((s3["srcip"], s3["dstip"], s3["dstport"], s3["username"]) == ("10.0.0.8", "203.0.113.9", "443", "EXAMPLE\\alice"),
          f"Sysmon 3: source, destination, port, user ({s3['srcip']} -> {s3['dstip']}:{s3['dstport']})")
    check(next(e for e in raw if e["action"] == "special_privileges")["ts"].startswith("2026-02-14 09:00:00.123"),
          "100 ns SystemTime read to the microsecond")

    print("compressed")
    base = sorted(query(m["case_id"], "SELECT event_id, count(*) FROM win_events GROUP BY 1"))
    gz = scratch / "synthetic.xml.gz"
    with gzip.open(gz, "wb") as fh:
        fh.write(syn.read_bytes())
    mg = run(gz, "log", "log.gz")
    check(sorted(query(mg["case_id"], "SELECT event_id, count(*) FROM win_events GROUP BY 1")) == base,
          "the same file through .gz")
    zp = scratch / "events.zip"
    with zipfile.ZipFile(zp, "w") as z:
        z.write(syn, "Security-export.xml")
    mz = run(zp, "zip", "zip")
    check(sorted(query(mz["case_id"], "SELECT event_id, count(*) FROM win_events GROUP BY 1")) == base
          and win(mz).get("unreadable") == 1, "the same file inside a .zip")

    me = run(empty)
    check(me["status"] == "ready" and win(me).get("events") == 0 and win(me).get("unreadable") == 0,
          f".evtx with no records: ready, 0 events ({me['status']}, {win(me)})")

    if args.evtx:
        check_evtx(Path(args.evtx), run, win, query)
    check_splunk(Path(args.evtx) if args.evtx else None, scratch, run, win, query)
    check_json(Path(args.evtx) if args.evtx else None, scratch, run, win, query,
               otrf_dir=Path(args.otrf) if args.otrf else None)
    check_csv(Path(args.evtx) if args.evtx else None, scratch, run, win, query,
              ev_dir=Path(args.eventviewer) if args.eventviewer else None)
    check_sigma_4688(scratch, run, query)

    print()
    print(f"{len(FAILED)} FAILED" if FAILED else "WINDOWS OK")
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
