"""Sigma + Palantir ADS metadata for firewall product rules (`PAN-*`, `CP-*`, `FGT-*`)."""

PALOALTO_SOURCES = ["paloalto-traffic"]
CHECKPOINT_SOURCES = ["checkpoint-log-exporter", "checkpoint-smartconsole"]

META: dict[str, dict] = {
    # ---- Palo Alto (rules_paloalto.py, docs/specs/per_product_rules.md story 2) ----
    "PAN-SCAN-2": {
        "id": "6016da59-0b4f-45e0-89bd-f4242047308d",
        "title": "Palo Alto: horizontal scan (TRW)",
        "status": "experimental",
        "techniques": ["T1046", "T1595.001"],
        "category": "firewall", "log_sources": PALOALTO_SOURCES,
        "falsepositives": ["Vulnerability scanners and monitoring run by the customer",
                           "Web crawlers and proxies reaching many hosts"],
        "ads": {
            "goal": "Detect one source probing many hosts, most of which refuse it (behaviour S2, "
                    "detection-behaviours.md; ATT&CK DET0817 AN1949, DET0376 AN1057).",
            "strategy": "Threshold Random Walk (Jung, Paxson, Berger & Balakrishnan 2004, §4): the "
                        "first attempt to each new destination host is a success (allow) or a failure "
                        "(refused); Wald's sequential test with success 0.8 benign / 0.2 scanner, "
                        "alpha 0.01, beta 0.99 decides scanner after 4 failures in a row. The source's "
                        "refused rows are flagged. T1046 from an internal source, T1595.001 from outside.",
            "technical_context": "A firewall refusal is read as the paper's failure (an attempt to an "
                                 "inactive host or service) - an adaptation. Needs source, destination, "
                                 "Action and time (PAN-OS Traffic Log Fields).",
            "blind_spots": "Vertical scans of one host (PAN-SCAN-1); distributed scans from many "
                           "sources; a scanner mixing in connections to known servers (paper §6).",
            "validation": "Customer Traffic exports (424,948 rows): 0 scanners, 167 benign, 1,106 "
                          "pending; benign first contacts succeeded 99.6%. Synthetic: tests/check_firewall_rules.py.",
            "response": "Low: reconnaissance. Look for an allow from the same source afterwards.",
        },
    },
    "PAN-SCAN-1": {
        "id": "49e5995a-97d8-47c5-8c30-a36928cb5cb9",
        "title": "Palo Alto: vertical scan",
        "status": "experimental",
        "techniques": ["T1046", "T1595"],
        "category": "firewall", "log_sources": PALOALTO_SOURCES,
        "falsepositives": ["Customer-run scanners", "Clients retrying several services of one server"],
        "ads": {
            "goal": "Detect one source probing many ports of one host (behaviour S1; ATT&CK DET0376 "
                    "AN1057 / AN1058, DET0830).",
            "strategy": "Distinct refused destination ports per source -> host within any hour. The line "
                        "is measured on the evidence (lines.py, D16): above 2 x the 99th percentile of "
                        "the (source, host) pairs of TRW-benign sources, and at least 2 ports; under 20 "
                        "such pairs, no line - every pair with 2 or more goes to the analyst (Q67, Q70).",
            "technical_context": "Needs Destination Port and Action (PAN-OS Traffic Log Fields).",
            "blind_spots": "Scans the firewall allowed; scans slower than 2 ports an hour; scans spread "
                           "over many sources.",
            "validation": "Customer Traffic exports: refused rows are 24 sources x 9 hosts x 5 ports, at "
                          "most 2 ports to a host in an hour - no scan. Synthetic: tests/check_firewall_rules.py.",
            "response": "Low unless the same source is later allowed (PAN-SCAN-3).",
        },
    },
    "PAN-SCAN-3": {
        "id": "7d2b75fa-f551-4c35-8d13-bb1087cf9154",
        "title": "Palo Alto: allowed after refusals",
        "status": "experimental",
        "techniques": [],
        "category": "firewall", "log_sources": PALOALTO_SOURCES,
        "falsepositives": ["A client refused on several services of a host and allowed on another"],
        "ads": {
            "goal": "Detect a source let through to a host it probed shortly before - a gap in the "
                    "policy found by probing (behaviour S5).",
            "strategy": "An allowed connection after refusals of the same source -> host on several "
                        "distinct services in the hour before. Line as PAN-SCAN-1 on the distinct "
                        "services refused before an allow, at least 2 (Q71: one refusal was a retry).",
            "technical_context": "No ATT&CK analytic names it: an internal method (the SOC benchmark's "
                                 "implied-rule bypass), stated as one.",
            "blind_spots": "A probe and its success more than an hour apart; a different target host.",
            "validation": "Customer Traffic exports: 1 pair (one refused service before: 2 more pairs, "
                          "dropped by Q71). Synthetic: tests/check_firewall_rules.py.",
            "response": "High: something got through. Read the allowed session and the rule it matched.",
        },
    },
    "PAN-MAL-1": {
        "id": "8158add6-94a0-4849-891f-33d752466053",
        "title": "Palo Alto: beaconing to a public address",
        "status": "test",
        "techniques": ["T1071"],
        "category": "firewall", "log_sources": PALOALTO_SOURCES,
        "falsepositives": ["Update checks, telemetry and monitoring agents with fixed timers"],
        "ads": {
            "goal": "Detect an implant checking in at regular intervals (behaviour M1; ATT&CK DET0444 "
                    "AN1226 'beacon-like intervals').",
            "strategy": "R2007's measured method on Palo Alto rows only: >=30 intervals, mean 30-3600 s, "
                        "jitter < 0.6, public destination.",
            "technical_context": "The SQL is R2007's own until story 4 retires the generic rule.",
            "blind_spots": "As R2007.",
            "validation": "As R2007 (calibrated on the customer's compromised host).",
            "response": "High: find the process on the host.",
        },
    },
    "PAN-MAL-2": {
        "id": "a1538b29-09f8-43e1-a1b1-f667c8bf0165",
        "title": "Palo Alto: malicious PAN-DB category",
        "status": "experimental",
        "techniques": ["T1071.001"],
        "category": "firewall", "log_sources": PALOALTO_SOURCES,
        "falsepositives": ["A category assigned wrongly by PAN-DB"],
        "ads": {
            "goal": "Report traffic to destinations Palo Alto's own URL database classifies as "
                    "malicious (behaviour M5).",
            "strategy": "Category is malware, command-and-control, ransomware, compromised-website or "
                        "phishing - the categories PAN-DB's 'URL Categories' page defines as malicious "
                        "content or C2. Grayware ('does not pose a direct security threat') is not.",
            "technical_context": "The Traffic log's Category is the URL category of the session; the "
                                 "customer's exports carry 'any' / 'not-resolved' almost everywhere.",
            "blind_spots": "Uncategorised destinations; Threat logs are not read.",
            "validation": "Customer exports: 31 rows with a real category, none of these. Synthetic: "
                          "nightfall-firewall.csv (1).",
            "response": "High when allowed; a refused one is capped at medium.",
        },
    },
    "PAN-INTEL-1": {
        "id": "981933e7-d750-437e-9257-3cfc2d4b4813",
        "title": "Palo Alto: known-bad destination (allowed)",
        "status": "test",
        "techniques": ["T1071"],
        "category": "firewall", "log_sources": PALOALTO_SOURCES,
        "falsepositives": ["Feed entries for shared or reassigned addresses"],
        "ads": {
            "goal": "Traffic allowed to an address a feed lists (behaviour T1; NIST SP 800-150 §2.1).",
            "strategy": "R3003's feed match on Palo Alto rows only.",
            "technical_context": "Offline feeds (gotcha #17); the match is evidence, not a verdict (SP "
                                 "800-150 §4.3).",
            "blind_spots": "The indicator's validity at the event's time is not checked yet (T4).",
            "validation": "As R3003.",
            "response": "High: confirm the indicator was valid when the event happened.",
        },
    },
    "PAN-INTEL-2": {
        "id": "0a129f2e-4aeb-4502-97c7-f625d27e3439",
        "title": "Palo Alto: known-bad source (allowed)",
        "status": "test",
        "techniques": ["T1595"],
        "category": "firewall", "log_sources": PALOALTO_SOURCES,
        "falsepositives": ["Feed entries for shared or reassigned addresses"],
        "ads": {
            "goal": "Traffic allowed from an address a feed lists (behaviour T2).",
            "strategy": "R3004's feed match on Palo Alto rows only.",
            "technical_context": "As PAN-INTEL-1.",
            "blind_spots": "As PAN-INTEL-1.",
            "validation": "As R3004.",
            "response": "Medium: what did the source reach?",
        },
    },
    "PAN-INTEL-3": {
        "id": "fe4a315c-080e-4aaa-8348-e644db1ace52",
        "title": "Palo Alto: known-bad destination (blocked)",
        "status": "test",
        "techniques": ["T1071"],
        "category": "firewall", "log_sources": PALOALTO_SOURCES,
        "falsepositives": ["Feed entries for shared or reassigned addresses"],
        "ads": {
            "goal": "An attempt to reach a listed address that the firewall refused (behaviour T3).",
            "strategy": "R3005's feed match on Palo Alto rows only.",
            "technical_context": "As PAN-INTEL-1.",
            "blind_spots": "As PAN-INTEL-1.",
            "validation": "As R3005.",
            "response": "Medium: the defence worked; which host tried, and why?",
        },
    },
}


# Check Point (rules_checkpoint.py, story 3): the shared firewall rules
# (rules_firewall.py) - the same method as their Palo Alto twins, on Check Point
# rows, with a destination service being the port or, in a SmartConsole export,
# the service name. Measured on the customer's Log Exporter export (20,000
# records, 2026-10-21 10:18-10:23).
_CHECKPOINT = {
    "SCAN-2": ("3ac9f3f5-0f66-46ad-8818-504a66982bb0",
               "Customer export: TRW decided 7 scanners, 41 benign, 315 pending; benign first contacts "
               "succeeded 99.4%. All 7 external, each dropped on one service across 4-5 public "
               "addresses (ICMP echo, 3389, 9443, 264, 1114)."),
    "SCAN-1": ("b80451f9-72ba-4552-9ff9-efa5ddd6a1f3",
               "Customer export: line above 2 services (p99 1 over 1,138 benign pairs); 3 external "
               "pairs, e.g. 8 consecutive ports 25376-25383 of one public address."),
    "SCAN-3": ("6308d47b-aaf6-429e-a9d2-60593187a9fc",
               "Customer export: none. One refusal before an accept was 9 internal clients' HTTPS to a "
               "CDN - why two distinct services are required (Q71)."),
    "MAL-1": ("6b43eb82-43c2-4173-98ed-712f67ba8be9", "Customer export: none (5 minutes of records)."),
    "INTEL-1": ("d228ddcc-c5cd-4fa4-bcd0-a60decba39b5", "As R3003."),
    "INTEL-2": ("fbd2238e-db87-4a0b-8bf7-1fbffcfc9833", "As R3004."),
    "INTEL-3": ("720132b7-34f8-4d41-8386-a59b2ad50999", "As R3005."),
}
for _suffix, (_uuid, _validation) in _CHECKPOINT.items():
    _pan = META[f"PAN-{_suffix}"]
    META[f"CP-{_suffix}"] = {
        **_pan, "id": _uuid, "title": _pan["title"].replace("Palo Alto", "Check Point"),
        "status": "experimental" if _suffix.startswith("SCAN") else _pan["status"],
        "log_sources": CHECKPOINT_SOURCES,
        "ads": {**_pan["ads"], "validation": _validation,
                "technical_context": _pan["ads"]["technical_context"] + " Check Point: a service is the "
                "Log Exporter `service` port, or the SmartConsole Service name (gotcha #8); Detect is "
                "neither a refusal nor an accept."},
    }

META["CP-MAL-2"] = {
    "id": "c8f26b0c-c3df-42c0-8ddc-bc63bd0f37cb",
    "title": "Check Point: Threat Prevention verdict",
    "status": "experimental",
    "techniques": ["T1071", "T1190"],
    "category": "firewall", "log_sources": ["checkpoint-log-exporter"],
    "falsepositives": ["A protection matching benign traffic (ThreatCloud confidence below High)"],
    "ads": {
        "goal": "Report what Check Point's own Threat Prevention blades decided: IPS, Anti-Bot, "
                "Anti-Virus or Threat Emulation prevented or detected a connection (behaviour M5).",
        "strategy": "Log Exporter record whose product (Blade) is one of those four and whose action is "
                    "Prevent or Detect (sk144192). Anti-Bot verdicts are T1071 (C&C, DET0444); IPS verdicts on "
                    "traffic from outside are T1190 (Initial Access, DET0080); Anti-Virus / Threat Emulation "
                    "carry no technique until T1105 is read.",
        "technical_context": "The blade, protection name, malware action and ThreatCloud severity are read "
                             "from the record kept in raw - no canonical column holds them. A Detect of the "
                             "URL Filtering / HTTPS inspection blade (certificate notes) is not a threat blade "
                             "and is not read.",
        "blind_spots": "SmartConsole exports (their Blade column is not read yet); blades in Bypass.",
        "validation": "Customer export: no Threat Prevention record. Synthetic Check Point quarter "
                      "(tests/gen_checkpoint_quarter.py): IPS Log4Shell / CVE-2024-24919, Anti-Bot QakBot "
                      "and the I2 beacon. tests/check_firewall_rules.py.",
        "response": "High when Detect (it passed); a Prevent is capped at medium - read what else the "
                    "source did.",
    },
}

# D1 data transfer (P6, Q70; rules_firewall.py): per firewall product.
for _prefix, _name, _sources in (("PAN", "Palo Alto", PALOALTO_SOURCES), ("CP", "Check Point", CHECKPOINT_SOURCES)):
    META[f"{_prefix}-DATA-1"] = {
        "id": {"PAN": "4bee9d1d-f221-4247-b9c8-f05a26513d17", "CP": "ad8a9b70-5dbe-4004-b9e0-9042e25c50b2"}[_prefix],
        "title": f"{_name}: data sent to a rare destination",
        "status": "experimental",
        "techniques": ["T1041"],
        "category": "firewall", "log_sources": _sources,
        "falsepositives": ["A backup or sync to a service few hosts use (a new vendor, a personal cloud account the "
                           "policy allows)", "A software update mirror reached by one server"],
        "ads": {
            "goal": "Detect an internal host sending an uncommon volume to a destination few internal hosts reach "
                    "(behaviour D1; T1041 DET0348 AN0988, T1048 DET0131 AN0367).",
            "strategy": "Bytes sent per (internal source, public destination) within any hour (a sliding window). "
                        "The line is twice the 99th percentile of the most any pair to a destination more than 2% "
                        "of the internal hosts reach sent in an hour (D16; Q70's legitimate members); flagged when a "
                        "pair to a destination no more than 2% of them reach (RITA's rare prevalence, Q70) passes it "
                        "and 1 MB (AN0988's example).",
            "technical_context": "Needs source, destination, bytes sent and time. One row per connection "
                                 "(rules.PRODUCT_CONNECTIONS); Check Point's bytes are on its update logs.",
            "blind_spots": "Exfiltration to a service many hosts use (T1567 to OneDrive / Google Drive) - by design "
                           "the popular destinations are the line; a transfer slower than the line per hour.",
            "validation": "Lotus Check Point quarter (tests/gen_checkpoint_quarter.py): the I2 exfiltration to MEGA "
                          "(4,989 MB in an hour, one host) flagged, none of the 14 large uploads to common services "
                          "(57-66 hosts) - R3001 flagged all 15. tests/check_firewall_rules.py.",
            "response": "Medium: read what else the source did; the destination's own name is no proof either way.",
        },
    }

# FortiGate (rules_fortigate.py, story 7; gotcha #90): the shared firewall rules on FortiGate
# traffic-log rows counted one row per session - FortiOS repeats a long session in statistics logs
# (message 20). Measured on a customer's FortiGate-200F traffic log (480,298 rows, 2026-03-02
# 23:13 - 03-03 01:12).
FORTIGATE_SOURCES = ["fortigate-traffic"]
_FORTIGATE_SESSIONS = (" FortiGate: one row per session (rules_fortigate.CONNECTIONS) - the end log, or the "
                       "last statistics log (message 20) of a session the evidence cuts off; a destination "
                       "service is `dstport`; `deny` is a refusal, `ip-conn` / `dns` neither (FortiOS 7.2.4 "
                       "Log Reference, messages 13-16).")
_FORTIGATE = {
    "SCAN-2": "639294d1-acb1-4ee3-8f43-3843b5c43dc2",
    "SCAN-1": "3b12a5eb-e804-4c78-b54d-5a5b5c54d5f2",
    "SCAN-3": "719cb0a6-2d93-43a3-a734-ca0e30ca32b7",
    "MAL-1": "62c1eecc-4f8d-4b55-a924-a38cec4283ae",
    "INTEL-1": "cc07a078-7f52-4944-bbe1-0866e68721b5",
    "INTEL-2": "9a10cb6d-a287-4a12-9554-d83ea11d9dd2",
    "INTEL-3": "129c9d7e-9bd3-48a5-9e93-d16a993aed89",
    "DATA-1": "9459b532-6917-431e-b454-9866988246c9",
}
# What the customer's file gave each rule (gotcha #90); synthetic cases in tests/check_firewall_rules.py.
FORTIGATE_VALIDATION: dict[str, str] = {
    "SCAN-2": "Customer file: TRW decided 460 scanners, 60 benign, 4,251 pending; benign first contacts "
              "succeeded 98.75%. All 460 external, refused at the customer's 15 public addresses (median 11 "
              "each; ports 22, 8080, 3389, 6379 the most tried) - the internet's background scanning; 18 of "
              "them later had an allowed session to a host they had probed. The generic R2002 (10 refused "
              "ports over the whole file) had 93 sources. Second file (09:18-10:22, 1,000,173 rows): 286 scanners.",
    "SCAN-1": "Customer file: line above 6 ports (2 x the 99th percentile of 6,363 benign pairs), 58 "
              "pairs; the generic R2002 / R2003 had 93 / 47 sources. Second file: 75 sources (102 before Q139 left "
              "out 30 internal clients refused at public hosts on 443 / 80 / AnyDesk / TeamViewer ports).",
    "SCAN-3": "Customer file: line 0 (the 6,363 benign pairs' 99th percentile), minimum 2 refused ports in "
              "the hour before: 11 pairs; the generic R2004 (allowed despite 20 blocks over the file) had 173. "
              "Second file: 7 (R2004 153); no internal -> public pair since Q139.",
    "MAL-1": "Customer file: 177 (source, destination) pairs over the sessions; the generic R2007 over the "
             "rows had 243 - 66 more, from long sessions' statistics logs about every 135 s. Second file "
             "(working hours): 52 against R2007's 432. A destination more than half the internal hosts reach is "
             "left out (Q142) - none on either file.",
}
for _suffix, _uuid in _FORTIGATE.items():
    _pan = META[f"PAN-{_suffix}"]
    META[f"FGT-{_suffix}"] = {
        **_pan, "id": _uuid, "title": _pan["title"].replace("Palo Alto", "FortiGate"),
        "status": "experimental",
        "log_sources": FORTIGATE_SOURCES,
        "ads": {**_pan["ads"],
                "validation": FORTIGATE_VALIDATION.get(_suffix, "Synthetic: tests/check_firewall_rules.py."),
                "technical_context": _pan["ads"]["technical_context"] + _FORTIGATE_SESSIONS},
    }

