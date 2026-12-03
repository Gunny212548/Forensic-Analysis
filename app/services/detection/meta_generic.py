"""Sigma + Palantir ADS metadata for generic rules (`R1000`–`R4005`)."""

AUTH_SOURCES = ["openssh-sshd", "entra-signin"]
FIREWALL_SOURCES = ["paloalto-traffic", "checkpoint-smartconsole", "fortigate-traffic"]

META: dict[str, dict] = {
    "R1000": {
        "id": "d8e0240f-a400-4d41-a280-0216641e2277",
        "title": "Authentication failure",
        "status": "deprecated",
        "techniques": ["T1110.001"],
        "category": "authentication", "log_sources": AUTH_SOURCES,
        "falsepositives": ["A user mistyping their own password"],
        "ads": {
            "goal": "Record every failed authentication so the correlation rules can count them.",
            "strategy": "One finding per row whose decoded action is auth_failed.",
            "technical_context": "sshd 'Failed password' / PAM failure lines; Entra ID Status=Failure. "
                                 "Needs an account on the row (gotcha #11).",
            "blind_spots": "Log sources with no auth outcome (firewall traffic) can never produce it.",
            "validation": "ESXi auth.log and the Entra ID export in the corpus; nightfall-auth.log "
                          "expects 8 (tests/README.md).",
            "response": "Deprecated 2026-10-20 - no longer a finding; now an event type (layer A): every failed sign-in is shown on the event; R2000, R2005 and R2009 count them "
                        "(docs/specs/rules_review.md).",
        },
    },
    "R1001": {
        "id": "f22d1320-bb96-40e9-840b-d8877663c116",
        "title": "Successful authentication",
        "status": "deprecated",
        "techniques": [],
        "category": "authentication", "log_sources": AUTH_SOURCES,
        "falsepositives": ["Ordinary logins - this rule exists for context, not as an alert"],
        "ads": {
            "goal": "Give the attack-path patterns the successes to pair with failures.",
            "strategy": "One finding per auth_success row. Untagged: one login is not a technique.",
            "technical_context": "sshd 'Accepted password/publickey'; Entra ID Status=Success.",
            "blind_spots": "Cannot tell an owner from an attacker holding the password - that is "
                           "what credential-compromise (severity.py) and R2006 are for.",
            "validation": "ESXi and Entra ID corpus files; nightfall-auth.log expects 3.",
            "response": "Deprecated 2026-10-20 - no longer a finding; now an event type (layer A); the login after an attack is R2008 "
                        "(docs/specs/rules_review.md).",
        },
    },
    "R1002": {
        "id": "5015bccb-5e4d-47ae-a4db-08d914d52ec9",
        "title": "Login attempt for a non-existent account",
        "status": "deprecated",
        "techniques": ["T1110.003", "T1087"],
        "category": "authentication", "log_sources": ["openssh-sshd"],
        "falsepositives": ["Misconfigured automation using a removed account name"],
        "ads": {
            "goal": "Spot account-name guessing.",
            "strategy": "One finding per sshd 'Invalid user' line.",
            "technical_context": "OpenSSH only; Entra ID reports unknown users as an error code, "
                                 "which no profile maps yet.",
            "blind_spots": "Every log source except sshd.",
            "validation": "Synthetic only (nightfall-auth.log expects 3); no hit in the real corpus.",
            "response": "Deprecated 2026-10-20 - no longer a finding; now an event type (layer A); R2009 counts non-existent accounts as part of a spray "
                        "(docs/specs/rules_review.md).",
        },
    },
    "R1003": {
        "id": "b3166831-2475-49c7-9ec8-330cb9478027",
        "title": "SSH connection opened",
        "status": "deprecated",
        "techniques": [],
        "category": "authentication", "log_sources": ["openssh-sshd"],
        "falsepositives": ["Every legitimate SSH session"],
        "ads": {
            "goal": "Context: who reached the SSH service at all.",
            "strategy": "One finding per sshd 'Connection from' line.",
            "technical_context": "The captured port is the client's source port and is deliberately "
                                 "not stored as a destination port (gotcha #4).",
            "blind_spots": "sshd only.",
            "validation": "ESXi auth.log; nightfall-auth.log expects 4.",
            "response": "Deprecated 2026-10-20 - no longer a finding; now an event type (layer A) "
                        "(docs/specs/rules_review.md).",
        },
    },
    "R1004": {
        "id": "0c639136-db9e-48ff-8ecc-7e49c88b2465",
        "title": "Account password changed",
        "status": "deprecated",
        "techniques": [],
        "category": "authentication", "log_sources": ["linux-pam"],
        "falsepositives": ["Scheduled or self-service password rotation",
                           "Service accounts rotated by tooling (vpxuser on ESXi)"],
        "ads": {
            "goal": "Surface password changes, which can be persistence after a compromise.",
            "strategy": "One finding per pam_unix 'password changed for' line.",
            "technical_context": "Untagged on purpose: T1098 only applies when the change was "
                                 "not the owner's, which one line cannot show.",
            "blind_spots": "No log source other than PAM; changes made in a directory service.",
            "validation": "ESXi auth.log: 138 rows, every one the vpxuser service account's "
                          "rotation; nightfall-auth.log expects 1.",
            "response": "Deprecated 2026-10-20 - no longer a finding; now an event type (layer A) "
                        "(docs/specs/rules_review.md).",
        },
    },
    "R2000": {
        "id": "55d6987b-8b32-4286-8212-eb1b34261917",
        "title": "Brute force from one source",
        "status": "test",
        "techniques": ["T1110.001"],
        "category": "authentication", "log_sources": AUTH_SOURCES,
        "falsepositives": ["A user or script retrying a wrong password three or more times"],
        "ads": {
            "goal": "Detect password guessing from a single source.",
            "strategy": "Sources with >=3 auth failures within a 1-hour sliding window (untimed fallback when ts is NULL); every failure row in the burst is flagged.",
            "technical_context": "Counts per source across all accounts.",
            "blind_spots": "Low-and-slow guessing spread across sources (R2005 covers that axis, gotcha #14) or spaced more than 1 hour apart.",
            "validation": "ESXi auth.log; nightfall-auth.log expects 8.",
            "response": "Look for a later success from the same source - R2008 flags it and "
                        "severity.py raises the path to high (credential-compromise).",
        },
    },
    "R2001": {
        "id": "0fba7271-1c22-4e20-9779-d1c5c60a081f",
        "title": "Repeated blocked connections from one source",
        "status": "deprecated",
        "techniques": ["T1595"],
        "category": "firewall", "log_sources": FIREWALL_SOURCES,
        "falsepositives": ["Internet background scanning of any public address",
                           "A misconfigured internal client retrying a blocked service"],
        "ads": {
            "goal": "Show sources the perimeter keeps refusing.",
            "strategy": "Sources with >=5 denied rows; only the denied rows are flagged.",
            "technical_context": "Needs a verdict column. Tagged T1595, not T1110 - the original "
                                 "brute-force tag made the narrative misread port-scan denies.",
            "blind_spots": "Sources the firewall allowed.",
            "validation": "Palo Alto corpus; nightfall-firewall.csv expects 15.",
            "response": "Deprecated 2026-10-20 - no longer a finding; now a context fact (layer C): the events table shows how often a source was refused "
                        "(docs/specs/rules_review.md).",
        },
    },
    "R2002": {
        "id": "20ff3d92-b26c-4c06-a8d3-6fd137e35f74",
        "title": "Port scan (refused)",
        "status": "test",
        "techniques": ["T1046"],
        "category": "firewall", "log_sources": FIREWALL_SOURCES,
        "falsepositives": ["Vulnerability scanners run by the customer",
                           "Monitoring systems probing many ports"],
        "ads": {
            "goal": "Detect a source probing many destination ports.",
            "strategy": ">=10 distinct destination ports among a source's denied rows within a 1-hour sliding window; only the "
                        "denied rows are flagged (gotcha #23).",
            "technical_context": "Needs a destination-port column - Check Point has none, see R2003.",
            "blind_spots": "Scans the firewall allowed; slow scans under 10 ports; log sources "
                           "without a port column (gotcha #8).",
            "validation": "Tuned over 13,666 corpus sources: deny-dominated sources top out at 1 "
                          "port (gotcha #23). nightfall-firewall.csv expects 15.",
            "response": "Low unless the same source was later allowed in (R2004).",
        },
    },
    "R2003": {
        "id": "88be6974-1f75-4174-8711-8077a3186b47",
        "title": "Service sweep (refused)",
        "status": "test",
        "techniques": ["T1046"],
        "category": "firewall", "log_sources": FIREWALL_SOURCES,
        "falsepositives": ["Customer-run scanners"],
        "ads": {
            "goal": "R2002's signal for log sources that name services instead of ports.",
            "strategy": ">=20 distinct services among a source's denied rows within a 1-hour sliding window.",
            "technical_context": "Reads the app/service column (Check Point 'Service').",
            "blind_spots": "Same as R2002; double-counts with it where both columns exist, which "
                           "is why confidence counts rule families, not ids (gotcha #20).",
            "validation": "Check Point export: 900 distinct services among denied rows "
                          "(gotcha #23). That file is no longer in the store.",
            "response": "As R2002.",
        },
    },
    "R2004": {
        "id": "328ae7d5-8acd-46f2-a0d6-57e83dca8ae4",
        "title": "Traffic allowed from a mostly-blocked source",
        "status": "test",
        "techniques": [],
        "category": "firewall", "log_sources": FIREWALL_SOURCES,
        "falsepositives": ["A user who hits a few blocked sites among normal browsing "
                           "(excluded by the >=20 denies and 3x guard)"],
        "ads": {
            "goal": "Find a policy gap: a source the firewall overwhelmingly refuses that still "
                    "got some traffic through.",
            "strategy": ">=20 denies, >=1 allow, denies >= 3x allows; only the allowed rows are flagged.",
            "technical_context": "Needs both allowed and denied rows of the same source in one file "
                                 "- an action-filtered export silences it (gotcha #9).",
            "blind_spots": "Exports filtered to one verdict.",
            "validation": "Check Point benchmark: flagged exactly the 2,978 accepted rows the human "
                          "SOC report identified as the Implied Rule bypass.",
            "response": "High: find the firewall rule that allowed those sessions.",
        },
    },
    "R2005": {
        "id": "ac38c2b7-cdc7-4edb-9890-f7ad338a2bba",
        "title": "Distributed password guessing against one account",
        "status": "test",
        "techniques": ["T1110.001"],
        "category": "authentication", "log_sources": AUTH_SOURCES,
        "falsepositives": ["A roaming user failing once from each of several networks"],
        "ads": {
            "goal": "Catch guessing spread across sources, which per-source counting misses.",
            "strategy": "Accounts with failures from >=5 distinct sources within a 7-day sliding window.",
            "technical_context": "Pairs with R2000 on the other axis (gotcha #14). Named a password "
                                 "spray until 2026-10-20; ATT&CK's spraying (T1110.003) is many "
                                 "accounts, which is R2009 - one account is guessing (T1110.001).",
            "blind_spots": "Sprays under 5 sources or spread over more than 7 days.",
            "validation": "Entra ID export (14 sources, one account) and ESXi root (6 sources).",
            "response": "Check every source that later succeeded on the account.",
        },
    },
    "R2006": {
        "id": "f4277f02-e5d2-4add-88ab-e837cbb4db30",
        "title": "Successful logins from many sources within an hour",
        "status": "test",
        "techniques": ["T1078"],
        "category": "authentication", "log_sources": AUTH_SOURCES,
        "falsepositives": ["Corporate proxies or VPN pools presenting many egress addresses"],
        "ads": {
            "goal": "Detect one account being used from many places at once.",
            "strategy": ">=4 distinct sources succeeding for one account within any 1-hour sliding window.",
            "technical_context": "Uses an exact ASOF JOIN sliding window so bursts straddling a clock-hour boundary are caught.",
            "blind_spots": "Slower credential sharing spaced more than 1 hour apart.",
            "validation": "Entra ID export: 16 sources in 89.251.0.0/24 within minutes - the case's "
                          "real finding (gotcha #14).",
            "response": "High: confirm with the account owner; check the sources' ownership.",
        },
    },
    "R2007": {
        "id": "cd794bee-8701-4d13-a1c3-d1d81826fd87",
        "title": "Beaconing to a public address",
        "status": "test",
        "techniques": ["T1071"],
        "category": "firewall", "log_sources": FIREWALL_SOURCES,
        "falsepositives": ["Update checks, telemetry and keep-alives to public services"],
        "ads": {
            "goal": "Find command-and-control by its regularity, which no threshold can express.",
            "strategy": ">=30 intervals, mean 30-3600 s, jitter (stddev/mean) < 0.6, public IPv4 "
                        "destination only. Silences longer than 1 hour (> 3600 s) are excluded from "
                        "interval statistics so overnight/weekend gaps do not hide business-hours beacons.",
            "technical_context": "Needs parsed timestamps; non-public and broadcast destinations are "
                                 "excluded (gotcha #15).",
            "blind_spots": "Internal C2 and lateral beaconing (excluded on purpose); jittered "
                           "beacons above 0.6.",
            "validation": "Calibrated on the customer's compromised host: beacons 0.43-0.55, "
                          "browsing 0.89-0.94; the egress filter removed 16,599 false positives.",
            "response": "High: identify the destination - the rule localises, the analyst decides.",
        },
    },
    "R2008": {
        "id": "8dbc6e85-be17-4f98-a13b-63d93edf1342",
        "title": "Login succeeded after brute force",
        "status": "test",
        "techniques": ["T1078"],
        "category": "authentication", "log_sources": AUTH_SOURCES,
        "falsepositives": ["The owner mistyping a password three times and then getting it right "
                           "from the same address"],
        "ads": {
            "goal": "Flag the login that followed an attack - the moment the attacker got in.",
            "strategy": "A success for an account within 24 hours after the source completed an R2000 1-hour brute-force burst (>=3 failures) that included a failure on that account; only the success rows are flagged.",
            "technical_context": "Aligned with R2000's 1-hour sliding burst condition via ASOF JOIN. Was "
                                 "severity.py raising an R1001 login finding until R1001 became an "
                                 "event type (2026-10-20).",
            "blind_spots": "A login from a different address than the attack, or more than 24 hours after the burst.",
            "validation": "Same condition credential-compromise used on the ESXi auth.log and the "
                          "Entra ID export; nightfall-auth.log expects 1.",
            "response": "High: treat the account as compromised until the owner confirms the login.",
        },
    },
    "R2009": {
        "id": "0fad7436-42f6-4dd8-bae2-fd5bf1a35815",
        "title": "Password spray from one source",
        "status": "experimental",
        "techniques": ["T1110.003"],
        "category": "authentication", "log_sources": AUTH_SOURCES,
        "falsepositives": ["A shared jump host or NAT address where several users mistype passwords"],
        "ads": {
            "goal": "Detect one source trying many accounts - ATT&CK's password spraying.",
            "strategy": "Sources whose failed sign-ins and non-existent-account attempts name >=3 "
                        "distinct accounts (case-insensitive) within a 24-hour sliding window; those rows are flagged.",
            "technical_context": "Threshold measured 2026-10-20: 71 sources in the customers' own "
                                 "logs each failed on exactly 1 account; recorded attacks reached "
                                 "4 and 31 (rules.SPRAY_MIN_ACCOUNTS).",
            "blind_spots": "A spray spread across many sources, each trying few accounts, or spaced over more than 24 hours.",
            "validation": "Splunk attack_data Entra spray capture (31 accounts from one source); "
                          "nightfall-auth.log expects 11. Small real sample - experimental.",
            "response": "Medium: list the accounts tried and check each for a later success (R2008).",
        },
    },
    "R3000": {
        "id": "6b3736f8-3d98-420e-9c6d-ec5d076724c1",
        "title": "High-risk application allowed",
        "status": "deprecated",
        "techniques": ["T1071"],
        "category": "firewall", "log_sources": ["paloalto-traffic"],
        "falsepositives": ["Sanctioned use of applications App-ID rates risk 4-5"],
        "ads": {
            "goal": "Show allowed sessions of applications the firewall itself rates risky.",
            "strategy": "Allowed rows with an application risk >= 4.",
            "technical_context": "Needs PAN-OS 'Risk of app' (1-5).",
            "blind_spots": "Log sources without an application risk rating.",
            "validation": "Palo Alto corpus; fires alone on ordinary hosts, which is why it is "
                          "medium (gotcha #24). nightfall-firewall.csv expects 6.",
            "response": "Deprecated 2026-10-20 - no longer a finding; now a context fact (layer C): the events table shows the vendor's application risk "
                        "(docs/specs/rules_review.md).",
        },
    },
    "R3001": {
        "id": "c76ce65f-59dd-466a-8bf1-98f296d7a13e",
        "title": "Large outbound transfer",
        "status": "test",
        "techniques": ["T1041"],
        "category": "firewall", "log_sources": ["paloalto-traffic", "fortigate-traffic"],
        "falsepositives": ["Backups and cloud sync uploads"],
        "ads": {
            "goal": "Spot single sessions or 1-hour cumulative flows that sent more than 50 MB.",
            "strategy": "Single rows with bytes_sent > 50,000,000 OR cumulative (srcip, dstip) bytes_sent > 50,000,000 within a 1-hour sliding window.",
            "technical_context": "Needs a client-to-server byte count.",
            "blind_spots": "Low-and-slow exfiltration spread across more than 1 hour or multiple destinations.",
            "validation": "Palo Alto corpus (8 on the beaconing host); nightfall-firewall.csv expects 2.",
            "response": "Medium alone; critical when the same host also shows another "
                        "post-intrusion behaviour (compromised-host).",
        },
    },
    "R3002": {
        "id": "e23154d0-0ee7-4604-8d9f-5666122f184a",
        "title": "Traffic in a malware or C2 category",
        "status": "experimental",
        "techniques": ["T1105"],
        "category": "firewall", "log_sources": ["paloalto-traffic", "fortigate-traffic"],
        "falsepositives": ["Category databases misclassifying a site"],
        "ads": {
            "goal": "Trust the firewall's own malware/C2 categorisation.",
            "strategy": "Rows whose category matches malware, virus, spyware, botnet, "
                        "command-and-control or c2.",
            "technical_context": "PAN-OS documents 'Category' as the URL category (gotcha #27).",
            "blind_spots": "Uncategorised infrastructure.",
            "validation": "Synthetic only (nightfall-firewall.csv expects 1). Its real-corpus hits "
                          "were a decoding bug (gotcha #22).",
            "response": "High: isolate the host pending review.",
        },
    },
    "R3003": {
        "id": "09a166b6-d43c-4b67-9d58-8ba943414561",
        "title": "Traffic allowed to a known-bad address",
        "status": "experimental",
        "techniques": ["T1071"],
        "category": "firewall", "log_sources": FIREWALL_SOURCES,
        "falsepositives": ["Shared hosting or CDN addresses listed in a feed",
                           "Stale indicators"],
        "ads": {
            "goal": "Match traffic against offline threat-intel feeds (gotcha #17).",
            "strategy": "Destination in the ioc table and not denied.",
            "technical_context": "Only as good as the feed snapshot in DATA_DIR/intel.",
            "blind_spots": "Infrastructure no feed lists yet.",
            "validation": "Every real hit so far was on denied traffic - now R3005 - so the allowed "
                          "case has not been seen on real data.",
            "response": "High: check the feed entry quoted in the finding, then the host.",
        },
    },
    "R3004": {
        "id": "3c80687a-2296-442e-b2db-3fe1926bba44",
        "title": "Traffic allowed from a known-bad address",
        "status": "test",
        "techniques": ["T1595"],
        "category": "firewall", "log_sources": FIREWALL_SOURCES,
        "falsepositives": ["Scanner lists (blocklist.de) name any host that ever probed anyone"],
        "ads": {
            "goal": "Show inbound sessions the firewall let in from listed addresses.",
            "strategy": "Source in the ioc table and not denied.",
            "technical_context": "Needs the intel feeds loaded.",
            "blind_spots": "Unlisted attackers.",
            "validation": "2,480 hits on log_22_.csv, all inbound scanners (gotcha #17).",
            "response": "Medium: check what the allowed sessions reached.",
        },
    },
    "R3005": {
        "id": "79b9201a-3d55-440b-bde7-36608b684ebb",
        "title": "Blocked attempt to reach a known-bad address",
        "status": "test",
        "techniques": ["T1071"],
        "category": "firewall", "log_sources": FIREWALL_SOURCES,
        "falsepositives": ["DNS/NetBIOS leakage to listed addresses", "Stale configuration"],
        "ads": {
            "goal": "Find hosts trying to reach malware infrastructure even when it was stopped.",
            "strategy": "Destination in the ioc table and denied.",
            "technical_context": "Split from R3003 by verdict.",
            "blind_spots": "As R3003.",
            "validation": "FortiGate corpus: 24 hits, all denied (e.g. NetBIOS to 207.90.244.13).",
            "response": "Medium: the attempt is the lead - find what on the host made it.",
        },
    },
    "R3006": {
        "id": "5f0c3b68-50c0-4e51-9d35-0e55dcc1e7a0",
        "title": "Blocked inbound traffic from a known-bad address",
        "status": "deprecated",
        "techniques": ["T1595"],
        "category": "firewall", "log_sources": FIREWALL_SOURCES,
        "falsepositives": ["All of it, usually - the perimeter doing its job"],
        "ads": {
            "goal": "Keep the perimeter's refusal rate of listed sources visible.",
            "strategy": "Source in the ioc table and denied.",
            "technical_context": "Informational by design.",
            "blind_spots": "None that matter for an alert.",
            "validation": "Not separately measured on the current corpus.",
            "response": "Deprecated 2026-10-20 - no longer a finding; now a context fact (layer C): the events table shows the threat-intel listing "
                        "(docs/specs/rules_review.md).",
        },
    },
    # ---- Universal Detection v2: multi-type offline IOC & cross-vendor packs ----
    "R3007": {
        "id": "9f2a8c31-6b4e-4d72-9c10-4e8f3b21a607",
        "title": "Traffic or DNS query matching a known-bad domain",
        "status": "experimental",
        "techniques": ["T1071"],
        "category": "dns", "log_sources": ["universal-ingest"],
        "falsepositives": ["Sinkholed domains or stale indicators in offline feeds",
                           "Security scanners or analysts resolving listed domains"],
        "ads": {
            "goal": "Match queried or requested external domains against offline domain threat-intel feeds.",
            "strategy": "Exact or parent-domain suffix match of raw_events.domain against ioc(type='domain').",
            "technical_context": "Reads domain populated by Universal Ingest (DNS, HTTP Host, TLS SNI, ECS/CEF/LEEF).",
            "blind_spots": "Newly registered or unlisted C2 domains; internal TLDs are excluded from ioc.",
            "validation": "Synthetic DNS and proxy corpora with ThreatFox/STIX 2.1 domain feeds (check_universal_detection_v2.py).",
            "response": "High when allowed (capped medium if refused): inspect the host resolving the domain and related connections.",
        },
    },
    "R3008": {
        "id": "b4c1d7e2-3a58-49f1-8b23-7a6e91c40208",
        "title": "Event referencing a known-bad file hash",
        "status": "experimental",
        "techniques": ["T1105"],
        "category": "endpoint", "log_sources": ["universal-ingest"],
        "falsepositives": ["Quarantined samples scanned by AV/EDR or forensic collection tools"],
        "ads": {
            "goal": "Match MD5/SHA1/SHA256 hashes observed in logs against offline malware-hash feeds.",
            "strategy": "Case-insensitive exact match of raw_events.file_hash against ioc(type='hash').",
            "technical_context": "Reads file_hash populated by EDR, AV, proxy, ECS/CEF/LEEF, or custom profiles.",
            "blind_spots": "Repacked or newly compiled malware not yet in MalwareBazaar/ThreatFox/STIX feeds.",
            "validation": "Synthetic EDR and STIX 2.1 hash bundle tests (check_universal_detection_v2.py).",
            "response": "High: verify whether the binary executed on the host and whether it was quarantined.",
        },
    },
    "R3009": {
        "id": "c8e3a104-9d27-46c5-a412-5f3b80d71909",
        "title": "HTTP request matching a known-bad URL",
        "status": "experimental",
        "techniques": ["T1105"],
        "category": "proxy", "log_sources": ["universal-ingest"],
        "falsepositives": ["Automated URL reputation checks or security crawlers"],
        "ads": {
            "goal": "Match observed HTTP URLs against offline malicious URL feeds (URLhaus, STIX 2.1).",
            "strategy": "Normalized scheme-less match of raw_events.url (or domain + url) against ioc(type='url').",
            "technical_context": "Reads url and domain populated by web, proxy, WAF, or ECS/CEF/LEEF logs.",
            "blind_spots": "HTTPS paths invisible to un-decrypted network monitors; unlisted payload URLs.",
            "validation": "Synthetic proxy and URLhaus CSV tests (check_universal_detection_v2.py).",
            "response": "High when allowed (capped medium if refused): check if the payload downloaded and ran.",
        },
    },
    "R4001": {
        "id": "d1a4b9c6-5e23-48a7-9f31-2c8d64e10401",
        "title": "Web exploit, path traversal, or webshell probe",
        "status": "experimental",
        "techniques": ["T1190"],
        "category": "webserver", "log_sources": ["universal-ingest"],
        "falsepositives": ["Vulnerability scanners and authorized penetration tests",
                           "Applications passing SQL-like terms in query parameters"],
        "ads": {
            "goal": "Spot SQL injection, path traversal, JNDI/RCE, webshell, and sensitive config probes across any web/WAF/proxy log.",
            "strategy": "Case-insensitive regex over url (or path-like app) for documented ATT&CK DET0080 AN0220 payload patterns.",
            "technical_context": "Runs on Universal Ingest web/WAF/proxy logs; Supabase uses SUPA-MAL-1 instead.",
            "blind_spots": "Exploit payloads sent strictly in POST bodies not captured in access logs.",
            "validation": "Synthetic Nginx/IIS/WAF positive and benign URL fixtures (check_universal_detection_v2.py).",
            "response": "High when 2xx/allowed (capped medium when 3xx redirect or 4xx/5xx blocked): inspect response status and host activity.",
        },
    },
    "R4002": {
        "id": "e2b5c8d7-6f34-49b8-8e42-3d9e75f20402",
        "title": "HTTP authentication failures followed by 2xx access",
        "status": "experimental",
        "techniques": ["T1110"],
        "category": "webserver", "log_sources": ["universal-ingest"],
        "falsepositives": ["Users re-authenticating after expired browser sessions or OAuth token refresh"],
        "ads": {
            "goal": "Detect a client failing HTTP authentication (401/403) repeatedly and then succeeding (2xx) within one hour.",
            "strategy": "Same srcip receives >= 3 HTTP 401/403 responses in a backward 1h window on the same normalized path followed by HTTP 200-299 on that path (excluding static assets).",
            "technical_context": "Requires srcip, http_status, and ts; Supabase uses SUPA-AUTH-1 instead.",
            "blind_spots": "Login endpoints returning HTTP 200 with an error body instead of 401/403.",
            "validation": "Synthetic Nginx/IIS 401->200 burst and benign negative fixtures (check_universal_detection_v2.py).",
            "response": "High: verify what resource was accessed after the failures and whether credentials were compromised.",
        },
    },
    "R4003": {
        "id": "f3c6d9e8-7a45-4ac9-9f53-4e0f86a30403",
        "title": "Web path enumeration burst (403/404)",
        "status": "experimental",
        "techniques": ["T1595.003"],
        "category": "webserver", "log_sources": ["universal-ingest"],
        "falsepositives": ["Broken frontend asset bundles or authorized web vulnerability scanners"],
        "ads": {
            "goal": "Identify directory and endpoint brute-forcing (dirb/ffuf/nuclei) against web applications.",
            "strategy": "Same srcip hits >= 20 distinct normalized URL paths returning HTTP 403 or 404 within a 1-hour sliding window.",
            "technical_context": "Outer WHERE flags only the 403/404 rows; Supabase uses SUPA-SCAN-1 instead.",
            "blind_spots": "Slow enumeration under 20 distinct paths per hour or servers returning 200 soft-404 pages.",
            "validation": "Synthetic directory-scan and benign browsing fixtures (check_universal_detection_v2.py).",
            "response": "Low: check whether any probed path returned 200 (follow-on R4001/R4002).",
        },
    },
    "R4004": {
        "id": "a4d7e0f9-8b56-4bd0-af64-5f1a97b40404",
        "title": "DNS tunneling or high-entropy subdomain pattern",
        "status": "experimental",
        "techniques": ["T1071.004"],
        "category": "dns", "log_sources": ["universal-ingest"],
        "falsepositives": ["Telemetry, anti-spam DNSBL/SPF lookups, or proprietary SaaS encoding subdomains"],
        "ads": {
            "goal": "Detect DNS C2 tunneling (iodine, dnscat2, Cobalt Strike) and long encoded exfiltration labels.",
            "strategy": "Either >= 30 distinct subdomains under one base domain in 1h with avg dot-stripped subdomain >= 20 chars (high), or an isolated leftmost label >= 45 chars with mixed alphanumeric high character diversity (medium); handles 2-level ccTLDs and excludes reverse DNS, DKIM/DMARC, internal TLDs, and major AV/CDN/SaaS suffixes.",
            "technical_context": "Requires domain (and srcip/ts for the windowed cardinality branch).",
            "blind_spots": "Low-rate DNS beacons under 30 unique labels/hour with short labels (<45 chars).",
            "validation": "Synthetic single-label & multi-label DNS tunneling + long label + CDN/AV/DKIM/ccTLD benign fixtures (check_universal_detection_v2.py).",
            "response": "High for tunneling bursts (medium for isolated long label): inspect the querying host and base domain ownership.",
        },
    },
    "R4005": {
        "id": "b5e8f1a0-9c67-4ce1-b075-6a2b08c50405",
        "title": "High-risk cloud or IAM control-plane change",
        "status": "experimental",
        "techniques": ["T1098", "T1562.008"],
        "category": "cloud", "log_sources": ["universal-ingest"],
        "falsepositives": ["Authorized infrastructure-as-code (Terraform) or planned IAM/audit administration"],
        "ads": {
            "goal": "Surface high-signal cloud audit-log tampering and IAM privilege persistence across AWS, Azure, GCP, and Okta.",
            "strategy": "Matches eventName / operationName / eventType / protoPayload.methodName (in extras) or action/app against documented impairment and IAM-manipulation operations.",
            "technical_context": "Reads extras JSON populated by Universal Ingest (CloudTrail, Azure Activity, GCP Audit, Okta, ECS); destructive impairment and high-risk IAM/MFA ops are high, dual-use config writes and denied AWS/Azure/GCP/Okta calls are capped to medium.",
            "blind_spots": "Provider-specific custom API names outside the curated high-signal list.",
            "validation": "Synthetic AWS CloudTrail, Azure Activity, and Okta fixtures (check_universal_detection_v2.py).",
            "response": "High: confirm with cloud admins whether the IAM or audit-trail change was authorized.",
        },
    },
}
