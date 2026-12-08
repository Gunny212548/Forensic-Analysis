"""Sigma + Palantir ADS metadata for Windows & Defender rules (`WIN-*`)."""

META: dict[str, dict] = {}

# Windows (docs/specs/windows_rules.md, story 5a): sign-ins from the Security log, one attempt however
# many events record it (rules_windows.py).
WINDOWS_SOURCES = ["windows-event-xml", "windows-evtx", "windows-splunk-text", "windows-winlogbeat-json",
                   "windows-nxlog-json", "windows-otrf-json", "windows-eventviewer-csv",
                   "windows-getwinevent-csv", "windows-geteventlog-csv"]
_WIN_ATTEMPT = ("Failures: 4625 SubStatus / Status 0xC000006A or 0xC0000064, 4771 Failure Code 0x18 or "
                "0x6, 4776 Error Code 0xC000006A or 0xC0000064, 4768 Result Code 0x6 (Microsoft's event "
                "pages; 4768 0x12 / 0x17 are refusals, not counted); a DC's 4771 / "
                "4776 within a second of a host's 4625 for the same account is the same attempt and counts "
                "once. The source is the address (::ffff: read as IPv4), else a 4776's Source Workstation "
                "name, else the host's console.")
_WIN_VALIDATION = ("Synthetic Windows quarter (tests/gen_windows_domain.py, ground truth): {found}; no "
                   "plain or look-alike event flagged. Real: attack_data purplesharp spray (XML and Splunk "
                   "text) - 50 attempts logged as 4625 + 4776 on the DC, merged. tests/check_windows_rules.py.")
META.update({
    "WIN-BRUTE-1": {
        "id": "5fdc5aef-7088-4d76-8353-3d0a7d41e4d8",
        "title": "Windows: password guessing",
        "status": "experimental",
        "techniques": ["T1110.001"],
        "category": "authentication", "log_sources": WINDOWS_SOURCES,
        "falsepositives": ["A service or scheduled task still using an old password",
                           "A user retrying a forgotten password many times within an hour"],
        "ads": {
            "goal": "Detect a series of failed sign-ins against one account from one source (behaviour B1; "
                    "T1110.001 DET0551 AN1521-AN1523).",
            "strategy": "Failed attempts of one (account, source) within any hour. The line is measured on "
                        "the evidence (lines.py, D16, Q66): above 2 x the 99th percentile of the sign-in "
                        "episodes that ended in a success (failures in the hour before it), and at least 2; "
                        "under 20 such episodes, no line.",
            "technical_context": _WIN_ATTEMPT,
            "blind_spots": "Guessing slower than the line per hour (B5, low-and-slow - WIN-BRUTE-4); guessing "
                           "spread over sources (WIN-BRUTE-3); failures with other codes (locked, disabled).",
            "validation": _WIN_VALIDATION.format(found="W2 RDP brute force (800) and W6 NTLM guessing "
                                                       "(280 attempts, 560 events)"),
            "response": "Read whether it ended in a success (WIN-AUTH-1) and what the source did next.",
        },
    },
    "WIN-BRUTE-2": {
        "id": "5149dab3-38c0-4676-9d78-feda3b013e3c",
        "title": "Windows: password spray",
        "status": "experimental",
        "techniques": ["T1110.003"],
        "category": "authentication", "log_sources": WINDOWS_SOURCES,
        "falsepositives": ["A shared terminal or jump host where many users mistype on their first sign-in"],
        "ads": {
            "goal": "Detect one source failing across many accounts (behaviour B2; T1110.003 DET0487 AN1336 / "
                    "AN1339).",
            "strategy": "TRW over accounts (Jung et al. 2004 §4, adapted from hosts to accounts): each "
                        "source's first attempt at each account is a success or a failure; the paper's "
                        "parameters decide sprayer / benign / pending, with no time window.",
            "technical_context": _WIN_ATTEMPT,
            "blind_spots": "A spray from many sources, a few accounts each; a source that also signs in "
                           "successfully to most accounts it tries.",
            "validation": _WIN_VALIDATION.format(found="W1 Kerberos spray (4771 on the DC, 71 accounts)"),
            "response": "Read whether any sprayed account then signed in from the source (WIN-AUTH-1).",
        },
    },
    "WIN-BRUTE-3": {
        "id": "a892a19e-0134-45a4-9bf6-66f78c06b8af",
        "title": "Windows: one account failing from many sources",
        "status": "experimental",
        "techniques": ["T1110.001"],
        "category": "authentication", "log_sources": WINDOWS_SOURCES,
        "falsepositives": ["A user moving between machines while the password is wrong",
                           "Several devices of one user holding an old password"],
        "ads": {
            "goal": "Detect guessing of one account spread over several sources (behaviour B3; AN1521 "
                    "\"from one or more remote IPs\").",
            "strategy": "Distinct failing sources of one account within any hour; computer accounts (names "
                        "ending in $, Microsoft 4769) left out. Line on the accounts' own failures that were "
                        "followed by a success from the same source within the hour, at least 2 sources.",
            "technical_context": _WIN_ATTEMPT,
            "blind_spots": "Distributed guessing slower than one source an hour per account.",
            "validation": _WIN_VALIDATION.format(found="W9 distributed guessing (30 internet addresses)"),
            "response": "Read where the sources come from and whether the account then signed in.",
        },
    },
    "WIN-BRUTE-4": {
        "id": "12c8c0fc-93d8-4b8c-94f2-aa81c28d80bd",
        "title": "Windows: low-and-slow guessing during a site-wide rise in failures",
        "status": "experimental",
        "techniques": ["T1110.001"],
        "category": "authentication", "log_sources": WINDOWS_SOURCES,
        "falsepositives": ["A source that never signs in in the evidence but is someone's (a home router "
                           "mistyping during an outage) caught in an epoch",
                           "Evidence too short to model the normal failure rate"],
        "ads": {
            "goal": "Detect guessing spread so thin over sources and days that no source, account or hour "
                    "shows it (behaviour B5; Javed & Paxson 2013).",
            "strategy": "The case's attempts left after WIN-BRUTE-1..3 (the paper filters pointwise "
                        "brute-forcers first) in time order, cut into events of 100; Y = failures per event. "
                        "Normal from the evidence (§5): sources that never succeed, sources failing >= 95% "
                        "of >= 20 attempts and automations (Zhang's chi-squared test, 3-day windows of >= 50 "
                        "attempts, two-sided at 0.001) left out, a beta-binomial fitted by moments. CUSUM "
                        "(§4.1) with k = delta / 2 (delta = 1 failure per 100 attempts, Q88) on a 1/4-failure "
                        "lattice; H the smallest whose in-control ARL is the paper's 3,720 events; epochs "
                        "stepped back by the out-of-control ARL; an epoch that no longer alarms without its "
                        "top-failing source is a singleton and dropped. Flagged: the epoch's failures whose "
                        "(source, account) had no success before or within 5 minutes after the failure, nor "
                        "the source as an account one letter away (§4.2).",
            "technical_context": _WIN_ATTEMPT + " The case keeps the fit, k, H and both ARLs (manifest lines).",
            "blind_spots": "Guessing between alarms: an epoch ends at the first event at or below the normal "
                           "mean, and a late run with no coordination left (singleton) is dropped - measured, "
                           "W3's last month; under 20 events of ordinary attempts (2,000) the rule does not "
                           "run; a guesser whose pair also signs in (stolen password).",
            "validation": _WIN_VALIDATION.format(found="W3, 3 a day from rotating internet addresses for three "
                                                       "months: 156 of 246 failures, Jul 2 - Aug 27"),
            "response": "The paper decides participation by hand: read the sources and accounts the finding "
                        "lists - shared targets, similar counts, timing.",
        },
    },
    "WIN-AUTH-1": {
        "id": "c92b388f-b4d1-4542-93e8-1bfb906bcd9e",
        "title": "Windows: sign-in after flagged failures",
        "status": "experimental",
        "techniques": ["T1078"],
        "category": "authentication", "log_sources": WINDOWS_SOURCES,
        "falsepositives": ["The owner signing in after mistyping (said so when the pair signed in before "
                           "the failures began)"],
        "ads": {
            "goal": "Detect the success that follows guessing or spraying (behaviour B4; T1110 DET0463 "
                    "AN1275 / AN1276, AN1522, AN1524).",
            "strategy": "A success (4624 interactive / network / unlock / RDP / cached, 4768 or 4776 status "
                        "0x0) from a source WIN-BRUTE-1..3 flagged, after its first flagged failure and within "
                        "24 hours of its last flagged failure: for the same account, or for any account but a "
                        "computer account (...$) when the source was a sprayer - its own machine account signs "
                        "in from it all day (W-D10). A pair that signed in before the failures began is named "
                        "likely the owner and capped to medium (Javed & Paxson §4.2).",
            "technical_context": _WIN_ATTEMPT,
            "blind_spots": "A success from another source than the failures; failures the BRUTE rules did "
                           "not flag; a sprayed computer account that then signs in (left out on purpose).",
            "validation": _WIN_VALIDATION.format(found="W1 (the sprayed account's TGT), W6 (adm.backup), W7 "
                                                       "(adm.backup reused on RDP)"),
            "response": "High: the account is likely in the attacker's hands - read what it did next.",
        },
    },
})

META["WIN-HOST-4"] = {
    "id": "3fb9a1bf-de47-467e-be0b-ca3d117fad1d",
    "title": "Windows: Security log cleared by the session that set something up",
    "status": "experimental",
    "techniques": ["T1070.001"],
    "category": None, "log_sources": WINDOWS_SOURCES,
    "falsepositives": ["An administrator who installs a service, then clears the log in the same session (a "
                       "build or imaging script)"],
    "ads": {
        "goal": "Detect indicator removal after setup: the session that installed a service, created a task or an "
                "account then cleared the Security log (T1070 DET0184 AN0520).",
        "strategy": "A 1102 (The audit log was cleared) and an earlier 4697 / 4698 / 4720 on the same host with the "
                    "same SubjectLogonId - one logon session, no window (W-D2; AN0520's TimeWindow has no value). "
                    "SYSTEM's and the other shared sessions left out. A lone 1102 is SigmaHQ's rule (W-D1).",
        "technical_context": "Needs the Security log's 1102 and 4697 / 4698 / 4720 with their SubjectLogonId "
                             "(Microsoft's event templates, app/data/windows). 104 (another log cleared) names no session.",
        "blind_spots": "A clear from another session (a second logon of the same account); a log cleared by "
                       "wevtutil under SYSTEM; persistence set by registry or WMI (no Security event).",
        "validation": "Synthetic: tests/check_windows_host4.py (one session set up, then cleared; five look-alikes not).",
        "response": "High: the session's other actions are the evidence left - read them on the timeline.",
    },
}


# Story 5b: sequences on one host, joined by the logon session (TargetLogonId -> SubjectLogonId /
# Sysmon LogonId) or the Sysmon process GUID - no window, no number (W-D2).
_WIN_SESSION = ("Joined by the session: a 4624's TargetLogonId is the SubjectLogonId of the 4688 / 4697 / "
                "4698 it causes on that host and Sysmon 1's LogonId; an event belongs to the latest 4624 "
                "of that id on that host before it.")
_WIN_5B = ("Synthetic Windows quarter (tests/gen_windows_domain.py, ground truth): {found}; no plain or "
           "look-alike event flagged. tests/check_windows_rules.py.")
META.update({
    "WIN-LAT-1": {
        "id": "319f4e3a-3548-4f75-900f-f4cf01631855",
        "title": "Windows: uncommon RDP, then commands",
        "status": "experimental",
        "techniques": ["T1021.001"],
        "category": "process_creation", "log_sources": WINDOWS_SOURCES,
        "falsepositives": ["An administrator connecting to a server for the first and only time in the "
                           "evidence", "Evidence of one day: every pair is seen on one day"],
        "ads": {
            "goal": "Detect an RDP logon followed by process execution, from a source / account / host "
                    "combination that is not a habit (T1021.001 DET0327 AN0931, its HostAccessPatterns: "
                    "\"first-time source/destination pairs\").",
            "strategy": "4624 LogonType 10 with a source address, or a reconnect to an existing session "
                        "(4778, SessionName RDP-Tcp#N, its ClientAddress; story 5d), then 4688 / Sysmon 1 in "
                        "that session after it; flagged when the (source, account, host) shows RDP on one day "
                        "of the evidence only (the user's choice, 2026-10-26). The finding lists what ran.",
            "technical_context": _WIN_SESSION + " A 4778's LogonID is the session's own; the reconnect's "
                                                "4624 type 7 have new ids that run nothing.",
            "blind_spots": "An attacker returning on several days; a session whose start (4624 or 4778) is "
                           "outside the evidence; reconnects without Other Logon/Logoff auditing (no 4778).",
            "validation": _WIN_5B.format(found="W7, RDP from a user workstation as adm.backup, then "
                                               "discovery and procdump; W10, an admin's session taken over by "
                                               "a reconnect from outside; admins' recurring RDP and "
                                               "reconnects not flagged") +
                          " Real: OTRF RDP capture - the reconnect from 1.2.3.4 and Task Manager in it.",
            "response": "Read the commands; ask whether the account's owner made the connection.",
        },
    },
    "WIN-LAT-2": {
        "id": "71f1f03c-2637-4231-b293-d8272558835f",
        "title": "Windows: remote service or task in a network logon",
        "status": "experimental",
        "techniques": ["T1021.002", "T1569.002"],
        "category": "process_creation", "log_sources": WINDOWS_SOURCES,
        "falsepositives": ["Software deployment tools (SCCM, monitoring agents) installing a service remotely",
                           "Administrators using PsExec"],
        "ads": {
            "goal": "Detect a service or scheduled task created through a network logon - PsExec's shape "
                    "(T1021.002 DET0530 AN1468; T1569.002 DET0421 AN1185).",
            "strategy": "4624 LogonType 3, then 4697 (service installed) or 4698 (task created) in that "
                        "session on that host; ADMIN$ / C$ opened in the session before it (5140) is named "
                        "and kept on the finding. A service carries T1569.002 too. Only a (source, account, "
                        "service or task name) created on one day of the evidence - one seen on two days or "
                        "more is expected (AN1468 UserContext, AN1185 allowlists, read off the evidence).",
            "technical_context": _WIN_SESSION + " System 7045 is not typed - no Microsoft page for it was "
                                                "found; a host that logs a service only there is not read.",
            "blind_spots": "Services created over WMI or with no 4697 audit; tasks on another host than the "
                           "logon's; the same service name installed from the same source as the same account "
                           "on two days or more.",
            "validation": _WIN_5B.format(found="W8 PSEXESVC in the pass-the-hash session; the Zabbix rollout "
                                               "found and labelled a benign true positive"),
            "response": "Read the service's file and what it ran; a deployment tool is closed as benign.",
        },
    },
    "WIN-LAT-4": {
        "id": "ff261617-38f6-45f8-ae24-c2f8b380e0bc",
        "title": "Windows: file copied to an admin share, then run",
        "status": "experimental",
        "techniques": ["T1021.002", "T1569.002"],
        "category": "file_event", "log_sources": WINDOWS_SOURCES,
        "falsepositives": ["Software deployment that copies an installer through ADMIN$ / C$ and runs it",
                           "Administrators using PsExec"],
        "ads": {
            "goal": "Detect a file written into ADMIN$ or C$ over the network and then run on that host - "
                    "PsExec copies PSEXESVC.exe to ADMIN$ and installs it (T1021.002 DET0530 AN1468).",
            "strategy": "5145 on ADMIN$ / C$ with WriteData (AccessMask 0x2), the file = ShareLocalPath + "
                        "RelativeTargetName; then on the same host a 4697 whose ServiceFileName names it "
                        "(%SystemRoot% read as C:\\Windows) or a 4688 / Sysmon 1 of that image. Joined by the "
                        "path, no window. A service carries T1569.002 too. Only a (source, account, file) "
                        "written on one day of the evidence, as WIN-LAT-2.",
            "technical_context": "Needs Detailed File Share auditing (5145), which many sites leave off; a "
                                 "host without it shows nothing here (Microsoft 5145).",
            "blind_spots": "A copy through another share or protocol; the source host's side (which session "
                           "started it - a time window, left out); a file renamed after the copy; the same file "
                           "written from the same source as the same account on two days or more.",
            "validation": _WIN_5B.format(found="W8, PSEXESVC.exe copied to SQL01's ADMIN$ and run; the "
                                               "patch copied through C$ found and labelled a benign true "
                                               "positive"),
            "response": "Read the file and its service; a deployment tool is closed as benign.",
        },
    },
    "WIN-LAT-3": {
        "id": "7499c1dc-23c3-42f3-b982-05ef8e188ba8",
        "title": "Windows: NTLM network logon without Kerberos",
        "status": "experimental",
        "techniques": ["T1550.002"],
        "category": "authentication", "log_sources": WINDOWS_SOURCES,
        "falsepositives": ["A user reaching a host from a computer outside the domain (NLA from home)",
                           "Access by address instead of name, which falls back to NTLM"],
        "ads": {
            "goal": "Detect NTLM network logons \"with no accompanying domain logon events\" (T1550.002 "
                    "DET0409 AN1144) - a sign of pass-the-hash.",
            "strategy": "4624 LogonType 3, AuthenticationPackageName NTLM, from an address, for an account "
                        "that has Kerberos tickets (4768 / 4769 status 0x0) in the evidence but never from "
                        "that address. Computer accounts and ANONYMOUS LOGON left out.",
            "technical_context": "Needs the domain controller's 4768 / 4769 in the same case; an account with "
                                 "no Kerberos at all (a scanner on a share) is not anomalous by this test.",
            "blind_spots": "Pass-the-hash from a host the victim also used legitimately; a case without the "
                           "DC's log.",
            "validation": _WIN_5B.format(found="W8, adm.it from WS023 to FS01 / SQL01 / DC01; the scanner's "
                                               "NTLM-only account not flagged") +
                          " Real: OTRF RDP capture - the NLA logon from the outside client (1.2.3.4).",
            "response": "Medium: read where the account's hash could have been taken (WIN-HOST-2).",
        },
    },
    "WIN-HOST-1": {
        "id": "f4335dd9-1620-4ed5-8697-104a179688be",
        "title": "Windows: Kerberoasting",
        "status": "experimental",
        "techniques": ["T1558.003"],
        "category": "authentication", "log_sources": WINDOWS_SOURCES,
        "falsepositives": ["A legacy application whose service accounts only support RC4, used by one "
                           "account for many services"],
        "ads": {
            "goal": "Detect one account asking for weak-encryption service tickets for several services in "
                    "a short time (T1558.003 DET0157 AN0444).",
            "strategy": "4769 status 0x0 with a Ticket Encryption Type other than 0x11 / 0x12 (Microsoft "
                        "4769), services of people only (no ...$, no krbtgt); distinct services per account "
                        "within any hour. Line on the accounts' AES-only requests (lines.py), at least 2.",
            "technical_context": "Needs the domain controller's 4769.",
            "blind_spots": "Roasting slowly (one service an hour); AES roasting; AS-REP roasting (4768).",
            "validation": _WIN_5B.format(found="W5, 14 RC4 tickets in 90 s; the finance users' daily RC4 "
                                               "ticket to one legacy service not flagged"),
            "response": "High: the service accounts' passwords should be changed.",
        },
    },
    "WIN-HOST-2": {
        "id": "61e80a22-14db-42cd-b13a-8602b8ea190b",
        "title": "Windows: LSASS read, then a file written",
        "status": "experimental",
        "techniques": ["T1003.001"],
        "category": "process_access", "log_sources": WINDOWS_SOURCES,
        "falsepositives": ["Security products that read lsass and write their own files"],
        "ads": {
            "goal": "Detect a process that opens lsass.exe and then writes a file - a memory dump "
                    "(T1003.001 DET0363 AN1030).",
            "strategy": "Sysmon 10 with TargetImage lsass.exe, then Sysmon 11 by the same process "
                        "(SourceProcessGUID = ProcessGuid) on the same host within 5 minutes. Registry writes "
                        "and known AV/EDR engines (MsMpEng.exe, CSFalconService.exe, SentinelAgent.exe, etc.) "
                        "are left out. Only a GrantedAccess carrying PROCESS_VM_READ (0x10) - the right "
                        "MiniDumpWriteDump and ReadProcessMemory need (Microsoft); AN1030's 0x1F0FFF scoped "
                        "down as its AccessMask field allows.",
            "technical_context": "Needs Sysmon with process access (10) and file creation (11) logged.",
            "blind_spots": "A Sysmon configuration that does not log the access (measured: the OTRF Task "
                           "Manager dump has the lsass.DMP file but no Sysmon 10 for it); dumps written by "
                           "another process.",
            "validation": _WIN_5B.format(found="W7, procdump on RDS01; Defender's daily lsass read with no "
                                               "file not flagged"),
            "response": "High: every account signed in on that host should be treated as exposed.",
        },
    },
})

# Story 5c: Sysmon's network connections (event 3) and the sign-in attempts against the feeds.
META.update({
    "WIN-MAL-1": {
        "id": "590df77b-1287-4a00-949e-2bbc4b457af0",
        "title": "Windows: beaconing from a process",
        "status": "experimental",
        "techniques": ["T1071"],
        "category": "network_connection", "log_sources": WINDOWS_SOURCES,
        "falsepositives": ["Update checks, telemetry and keep-alives on a timer under an hour"],
        "ads": {
            "goal": "Detect one process connecting to one public address at regular intervals (behaviour "
                    "M1; T1071 DET0444).",
            "strategy": "R2007's measured method on Sysmon 3, keyed on (host, process, destination): at least "
                        "30 intervals, mean 30 s - 1 h, jitter (CV) under 0.6. A silence longer than an hour is "
                        "not an interval (the host off, the channel asleep) and is left out of the statistics. "
                        "A (process, destination) beaconing on more than half of the hosts with Sysmon network "
                        "events is the fleet's timer, not a rare destination (AN0076, AN0761), and is left out, "
                        "named on the line record (W-D11) - only from 20 such hosts up: under that there is no "
                        "fleet to call a destination common in, and every beacon is flagged (Q105).",
            "technical_context": "Needs Sysmon network connection logging (event 3); public IPv4 destinations "
                                 "only, as R2007.",
            "blind_spots": "Beacons slower than an hour; jitter above 0.6; destinations by name only (Sysmon "
                           "22) or behind a proxy; Sysmon configurations that leave the process out; one implant "
                           "on more than half of the machines calling one address (on the line record, not "
                           "flagged).",
            "validation": "Synthetic Windows quarter (tests/gen_windows_domain.py): W4's 5-minute beacon, "
                          "working hours only, Aug 3 - Sep 20 (R2007 missed it: nights and weekends lifted the "
                          "jitter); OneDrive's two-hourly sync not flagged. The user's blind quarter: K7 and K15 "
                          "found, ESET's timer on 40 of 43 hosts left out (after its answer key was read - a "
                          "measurement of the fix). tests/check_windows_rules.py.",
            "response": "High: read what the process is, where it came from (Sysmon 1, 11) and the destination.",
        },
    },
    "WIN-INTEL-1": {
        "id": "5fb6c871-2e45-4f6b-a109-e5fb12931073",
        "title": "Windows: connection to a known-bad address",
        "status": "test",
        "techniques": ["T1071"],
        "category": "network_connection", "log_sources": WINDOWS_SOURCES,
        "falsepositives": ["A feed listing shared hosting or a CDN address"],
        "ads": {
            "goal": "Report a process's connection to an address a threat-intel feed lists (behaviour T1; "
                    "R3003's feed match on Sysmon 3).",
            "strategy": "Sysmon 3 destination equal to an IP indicator of the case's feeds (intel.py).",
            "technical_context": "Offline feeds (gotcha #17); Windows logs no refused connection, so there is "
                                 "no blocked twin (R3005).",
            "blind_spots": "Indicators that are names, URLs or hashes; feeds not loaded.",
            "validation": "tests/check_windows_rules.py (a listed public address).",
            "response": "High: the feed's note says what the address is; read the process.",
        },
    },
    "WIN-INTEL-2": {
        "id": "c04e2250-f6b4-433a-b897-4e2bb583523d",
        "title": "Windows: sign-in from a known-bad address",
        "status": "test",
        "techniques": ["T1078", "T1110"],
        "category": "authentication", "log_sources": WINDOWS_SOURCES,
        "falsepositives": ["A feed listing a shared VPN or proxy exit the staff also use"],
        "ads": {
            "goal": "Report a sign-in attempt from an address a threat-intel feed lists (behaviour T2; "
                    "R3004's feed match on the sign-in attempts).",
            "strategy": "A sign-in attempt (rules_windows.py: one attempt per 4625 / 4771 / 4776 / 4624 / "
                        "4768) whose source address is an IP indicator. A success is T1078, a failure T1110.",
            "technical_context": _WIN_ATTEMPT,
            "blind_spots": "Attempts sourced by a workstation name (a lone 4776); feeds not loaded.",
            "validation": "Synthetic Windows quarter with a test feed: W2's internet brute force. "
                          "tests/check_windows_rules.py.",
            "response": "Medium; high if the attempt succeeded - read what the account did next.",
        },
    },
})

# Story 5f (docs/specs/windows_defender_rules.md): Microsoft Defender Antivirus's own events.
_DEFENDER_SOURCES = ["windows-event-xml", "windows-evtx", "windows-nxlog-json"]
_DEFENDER_FORMS = ("Read from Defender's EventData item names, which differ by event (the provider's "
                   "templates): 1006 / 1015 Path Found and Domain + User, 1007 / 1008 Cleaning Action, "
                   "1116-1119 Path, Action Name and Detection User. Checked on event XML and .evtx "
                   "exported from a Windows 11 PC and on NXLog JSON; Winlogbeat JSON and Splunk text not "
                   "checked on a Defender event.")
META.update({
    "WIN-MAL-2": {
        "id": "13b945bd-7574-4c4b-9df7-df0739e50e38",
        "title": "Windows: Microsoft Defender detection",
        "status": "experimental",
        "techniques": [],
        "category": "antivirus", "log_sources": _DEFENDER_SOURCES,
        "falsepositives": ["A tool the organisation uses that Defender classes as HackTool or PUA",
                           "A test file (EICAR)"],
        "ads": {
            "goal": "Report what Microsoft Defender Antivirus itself detected on a host, and whether it "
                    "remediated it (W-D12: the product's own verdict, as CP-MAL-2 reads Check Point's).",
            "strategy": "Defender 1006 / 1015 / 1116 (detected), 1007 / 1117 (action taken) and 1008 / 1118 / "
                        "1119 (action failed) grouped into one detection by host and Detection ID, else host, "
                        "threat ID and path. A 1011 (deleted from quarantine) whose threat has no detection event "
                        "on that host in the evidence is reported too - it had been quarantined (Q116).",
            "technical_context": _DEFENDER_FORMS + " Detection ID is observed in the events, not named in "
                                 "Microsoft's field lists. No technique: a detection names what Defender found, "
                                 "not what the attacker did (SigmaHQ 57b649ef's T1059 would put adware in "
                                 "Execution).",
            "blind_spots": "Defender turned off, excluded paths, other antivirus products; ASR (1121 / 1122) and "
                           "network protection (1125 / 1126) - not on Microsoft's page as read; Defender for "
                           "Endpoint alerts (not a local event log).",
            "validation": "WinEvents.log (Meterpreter via AMSI, quarantined; Glupteba deleted from quarantine); "
                          "Defender events exported from a PC; tests/check_windows_rules.py.",
            "response": "High when not remediated - no action event, Allow / No action / None (\"don't remediate "
                        "detected threats\"), or the action failed (1118 / 1119: \"The endpoint might not be "
                        "protected\"). Medium when quarantined, removed, cleaned or blocked: read how it got "
                        "there and what the account did around it.",
        },
    },
    "WIN-HOST-3": {
        "id": "2a336334-15fc-4d19-948b-ebec0d10dbc1",
        "title": "Windows: Microsoft Defender turned off or tampered with",
        "status": "experimental",
        "techniques": ["T1685"],
        "category": "antivirus", "log_sources": _DEFENDER_SOURCES,
        "falsepositives": ["Administrator actions (should be investigated) - SigmaHQ b28e58e4",
                           "Seen being triggered occasionally during Defender updates - SigmaHQ b28e58e4",
                           "A software deployment adding its own exclusion"],
        "ads": {
            "goal": "Detect Microsoft Defender Antivirus being turned off or its exclusions changed "
                    "(T1685 Disable or Modify Tools, DET0497 AN1369: \"tampering with exclusion lists\").",
            "strategy": "Defender 5001 (real-time protection disabled), 5010 / 5012 (scanning disabled), 5013 "
                        "(tamper protection blocked a change) and 5007 whose New Value is under "
                        "Windows Defender\\Exclusions\\ (Q117 - the key path is observed). Shown with it, no "
                        "window (Q118): when it was turned back on (5000 / 5009 / 5011) and the nearest Defender "
                        "update event (2000 / 2001 / 2002) on either side.",
            "technical_context": _DEFENDER_FORMS + " AN1369's own log sources (7045, Sysmon 5, 13 / 14) are "
                                 "not read here; 5004's Configuration has no documented values - Timeline only.",
            "blind_spots": "Defender's service stopped or its process killed (a sequence, not read); changes "
                           "made while the log was off; Group Policy settings applied with no 5007.",
            "validation": "WinEvents.log (5001 on ACC01, turned back on two minutes later); "
                          "tests/check_windows_rules.py.",
            "response": "High: find who did it - the sign-ins on that host just before - and what ran while "
                        "it was off. Medium when tamper protection blocked the change.",
        },
    },
})



