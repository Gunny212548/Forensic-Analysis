"""Sigma + Palantir ADS metadata for OpenSSH, Entra ID, ESXi, and Supabase rules."""

from .meta_windows import META as win_meta

META: dict[str, dict] = {}

# OpenSSH sign-ins (rules_linux.py, rules_esxi.py; D19): the Windows sign-in rules' method on sshd's
# attempts (rules_auth.sshd_attempts). Measured 2026-11-27 on tests/gen_usecase.py's nightfall-auth.log
# and the real ESXi auth.log (776 lines).
_SSHD_ATTEMPT = ("Attempts from sshd's own messages (OpenSSH auth.c / auth-pam.c, decode._SSHD_PATTERNS): "
                 "\"Failed password\" / \"error: PAM: Authentication failure\" a failure, \"Accepted\" a success; "
                 "\"Invalid user X\" joins the first \"Failed password for invalid user X\" of the same sshd process "
                 "within 60 s (one attempt, two lines), else is a failure of its own; rsyslog's \"message repeated N "
                 "times\" is N attempts; pam_unix's report of the same check is not an attempt (gotcha #57).")
_SSHD_VALIDATION = {
    "BRUTE-1": "nightfall-auth.log: root guessed 8 times in 30 s - 8 rows, as R2000. Real ESXi auth.log: line "
               "above 6 failures an hour (21 episodes that ended in a success); two internal sources at 12 and 10 "
               "failures within the hour on 2025-12-28 flagged (26 rows). R2000 had also flagged 3 failures two "
               "years apart (2014-2016) and 3 spread over a day - not guessing (D15).",
    "BRUTE-2": "nightfall-auth.log: 10.20.30.40 tried root and three unknown names - TRW decided a sprayer, its "
               "11 failures (R2009 had 11 rows in 4 suggestions, one per account). Real ESXi auth.log: none.",
    "BRUTE-3": "Real ESXi auth.log: root failing from both internal sources within one hour (24 rows); no line "
               "(1 legitimate account), the 2-source minimum decides.",
    "BRUTE-4": "Too few attempts in either file to model the normal failure rate (under 20 events of 100).",
    "AUTH-1": "nightfall-auth.log: the root login after the guessing (1, as R2008). Real ESXi auth.log: 15 "
              "successes after the flagged failures (R2008: 24).",
}
_ENTRA_ATTEMPT = ("One row per attempt (rules_auth.row_attempts; Microsoft: the MFA events of one sign-in appear as "
                  "one line item). A failure only with a credential-check error code - 50126, 50034, 50053, 50056, "
                  "50064 (AADSTS error codes); 50057 (disabled), 53003 (Conditional Access) and the interrupts "
                  "(50140, 50074, 50072) are not attempts. Accounts lower-cased.")
_ENTRA_VALIDATION = {k: "Measured on the customer's Entra export (KM23) and Splunk's Azure Monitor captures - see "
                        "docs/specs/per_product_rules.md story 6." for k in ("BRUTE-1", "BRUTE-2", "BRUTE-3",
                                                                               "BRUTE-4", "AUTH-1")}
for _prefix, _name, _sources, _uuids in (
        ("LNX", "Linux", ["openssh-sshd", "linux-pam"],
         ("88761906-c928-41eb-b03f-645de827a5ba", "1b598f09-d2ee-4d85-a2ef-ad9c3a956cb7",
          "c08b6eca-9d9d-4336-97ca-b15392681122", "10a6cb7c-8c67-41b7-b9ed-5157c7646ccc",
          "ab547085-bbe2-4fb9-b3ad-d4386e55e35e")),
        ("ENT", "Microsoft Entra ID", ["entra-signin", "entra-signin-azure-monitor"],
         ("7909a258-4c36-431d-8a8f-38be2f2fed6a", "fbb21dc2-f52c-43a5-88bf-fc90a502f3c4",
          "4fdb84a9-3074-46d8-9c4d-b88a45e65ae8", "8c2ac2d0-857c-4092-9fe1-e4fbbec1139f",
          "df387d8d-aad0-4c1b-b714-82a75f9f5b71")),
        ("ESX", "VMware ESXi", ["vmware-esxi", "vmware-esxi-observed"],
         ("36186f22-fa48-4fb5-9e70-6efa098f0fa7", "f98a76f9-aa09-4cba-8c83-66dd904911fd",
          "da115efb-5196-4ab3-9042-25bcef18ef43", "50e0d0f6-346f-4f4b-b810-80d9da0fcfe5",
          "4659ff3e-6df0-46e1-a654-99ad44a6915a"))):
    for _suffix, _uuid in zip(("BRUTE-1", "BRUTE-2", "BRUTE-3", "BRUTE-4", "AUTH-1"), _uuids):
        _win = win_meta[f"WIN-{_suffix}"]
        META[f"{_prefix}-{_suffix}"] = {
            **_win, "id": _uuid, "title": _win["title"].replace("Windows", _name),
            "status": "experimental", "log_sources": _sources,
            "ads": {**_win["ads"],
                    "technical_context": _ENTRA_ATTEMPT if _prefix == "ENT" else _SSHD_ATTEMPT,
                    "validation": (_ENTRA_VALIDATION if _prefix == "ENT" else _SSHD_VALIDATION)[_suffix]},
        }


# Supabase HTTP / Storage access log rules (docs/specs/supabase_rules.md).
SUPABASE_SOURCES = ["supabase-access-csv"]
_SUPA_CTX = ("Observed 5-column Supabase CSV export (ip, method, status, timestamp, url): "
             "url -> app, method -> category, exact HTTP status -> program, 2xx/3xx -> verdict 'allow', "
             "4xx/5xx -> verdict 'deny'; service prefix derived as hostname.")
META.update({
    "SUPA-SCAN-1": {
        "id": "b2f4e1a0-7c3d-4b8e-9a12-5d6f7e8a9b01",
        "title": "Supabase: path / object enumeration",
        "status": "experimental",
        "techniques": ["T1595"],
        "category": "webserver", "log_sources": SUPABASE_SOURCES,
        "falsepositives": ["A misconfigured client requesting removed assets or broken signed URLs"],
        "ads": {
            "goal": "Detect an IP enumerating non-existent or unauthorized API endpoints or Storage object paths (T1595).",
            "strategy": "TRW sequential likelihood-ratio test (Jung et al. 2004 §4) adapted from destination hosts to "
                        "distinct normalized URL paths (query stripped): each source's first attempt at each new path "
                        "is allow (2xx/3xx) or deny (4xx/5xx). Flags denied requests from episode_start onward.",
            "technical_context": _SUPA_CTX,
            "blind_spots": "Enumeration distributed across rotating IPs; slow probing mixed with many 2xx requests.",
            "validation": "Synthetic: tests/check_supabase_rules.py (4xx path scanner flagged; ordinary 2xx traffic not).",
            "response": "Inspect the enumerated paths and check whether the same IP triggered SUPA-SCAN-2 or SUPA-DATA-1.",
        },
    },
    "SUPA-SCAN-2": {
        "id": "c3e5f2b1-8d4e-4c9f-8b23-6e7a8f9b0c12",
        "title": "Supabase: probe then 2xx access on same resource",
        "status": "experimental",
        "techniques": [],
        "category": "webserver", "log_sources": SUPABASE_SOURCES,
        "falsepositives": ["A frontend checking public object availability before falling back to a signed URL"],
        "ads": {
            "goal": "Detect an IP that received a 400/401/403/404 refusal on a path or Storage object and then "
                    "succeeded (2xx) on the same resource within 1 hour.",
            "strategy": "Normalizes Supabase Storage paths (/object/public|sign|authenticated|info/<bucket>/<path>) "
                        "onto <bucket>/<path> so probing /object/public/... (400) before /object/sign/... (200) "
                        "correlates on the same object. Line via lines.evidence_line() over TRW-benign sources "
                        "(minimum 1 probed resource).",
            "technical_context": _SUPA_CTX,
            "blind_spots": "Probes from one IP followed by 2xx access from a different IP; probes older than 1 hour.",
            "validation": "Synthetic: tests/check_supabase_rules.py (HEAD 400 on public path then POST 200 on sign path).",
            "response": "High: verify whether the 2xx response exposed private Storage objects or bypassed access checks.",
        },
    },
    "SUPA-SCAN-3": {
        "id": "18e0f7a6-3c9d-4b4e-8a78-1d2f3e4a5b67",
        "title": "Supabase: Storage bucket listing burst",
        "status": "experimental",
        "techniques": ["T1530"],
        "category": "webserver", "log_sources": SUPABASE_SOURCES,
        "falsepositives": ["Admin dashboards or batch synchronization jobs paginating a large Storage bucket"],
        "ads": {
            "goal": "Detect rapid or distributed enumeration of Storage bucket contents via /object/list/<bucket> (T1530).",
            "strategy": "Counts 2xx /object/list/<bucket> requests within any 1-hour sliding window: flags a single IP "
                        "above lines.evidence_line() (excluding Tukey extreme outliers, floor 10/hour) or >= 3 IPs in "
                        "the same /24 subnet issuing >= max(20, 2*line) listings on the same bucket within 1 hour "
                        "(grouped by /24 via entity_src).",
            "technical_context": _SUPA_CTX,
            "blind_spots": "Pagination prefixes live in POST request bodies, which HTTP access CSVs do not record; "
                           "listing distributed across unrelated /24 subnets stays below per-subnet thresholds.",
            "validation": "Synthetic: tests/check_supabase_rules.py (single-IP burst and /24 distributed burst flagged; "
                          "ordinary listing traffic not).",
            "response": "Verify whether the source IP or /24 subnet is an authorized backend/admin tool; check whether "
                        "listing was followed by object downloads (SUPA-DATA-1 / SUPA-DATA-2).",
        },
    },
    "SUPA-AUTH-1": {
        "id": "d4f6a3c2-9e5f-4d0a-9c34-7f8b9a0c1d23",
        "title": "Supabase: repeated 401/403 failures followed by 2xx access",
        "status": "experimental",
        "techniques": ["T1110"],
        "category": "webserver", "log_sources": SUPABASE_SOURCES,
        "falsepositives": ["A client retrying with an expired JWT before refreshing its token"],
        "ads": {
            "goal": "Detect an IP obtaining 2xx access after repeated HTTP 401/403 authorization failures (T1110 DET0463).",
            "strategy": "Counts HTTP 401/403 responses from the same IP in the 1 hour preceding a 2xx response. Line via "
                        "lines.evidence_line() over TRW-benign sources (minimum 3 failures; Javed & Paxson 2013 §3.1).",
            "technical_context": _SUPA_CTX,
            "blind_spots": "No username or JWT sub is present in the 5-column CSV; distributed guessing across IPs is unseen.",
            "validation": "Synthetic: tests/check_supabase_rules.py (401/403 burst then 200 flagged; single 401 retry not).",
            "response": "High: review the endpoints reached after 2xx and correlate with Supabase Auth audit logs.",
        },
    },
    "SUPA-MAL-1": {
        "id": "e5a7b4d3-0f6a-4e1b-8d45-8a9c0b1d2e34",
        "title": "Supabase: web exploit or sensitive path probe in URL",
        "status": "experimental",
        "techniques": ["T1190"],
        "category": "webserver", "log_sources": SUPABASE_SOURCES,
        "falsepositives": ["Authorized vulnerability scanners testing the API gateway"],
        "ads": {
            "goal": "Detect HTTP exploit payloads, path traversal, or sensitive-file probes in request URLs "
                    "(T1190 DET0080 AN0220).",
            "strategy": "Matches path traversal (../, %2e%2e), sensitive config/system files (.env, .git/, /etc/passwd), "
                        "and SQLi/LFI/JNDI/XSS indicators in the lower-cased URL. High when HTTP returned 2xx/3xx; "
                        "automatically capped to medium by apply_rules() when refused (4xx/5xx).",
            "technical_context": _SUPA_CTX,
            "blind_spots": "Exploit payloads carried in HTTP POST request bodies or headers are absent from access CSVs.",
            "validation": "Synthetic: tests/check_supabase_rules.py (200 traversal high, 404 .env probe medium).",
            "response": "Prioritize any 2xx/3xx hit immediately; check whether the target bucket or API returned data.",
        },
    },
    "SUPA-DATA-1": {
        "id": "f6b8c5e4-1a7b-4f2c-9e56-9b0d1c2e3f45",
        "title": "Supabase: bulk Storage object access",
        "status": "experimental",
        "techniques": ["T1530"],
        "category": "webserver", "log_sources": SUPABASE_SOURCES,
        "falsepositives": ["Batch export jobs, migration scripts, or backend workers signing many user files from one IP"],
        "ads": {
            "goal": "Detect bulk scraping or harvesting of Supabase Storage objects from a single IP (T1530).",
            "strategy": "Counts distinct 2xx Storage object paths (/object/public|sign|authenticated|info/..., "
                        "/render/image/..., and direct /object/<bucket>/<path>) within any 1-hour window. Flags a single IP "
                        "or >= 3 rotating IPs in the same /24 subnet targeting the same bucket above lines.evidence_line() "
                        "(excluding Tukey extreme outliers, floor 10 distinct objects). Uses object count because the CSV "
                        "has no bytes_sent; /24 campaigns roll up via entity_src.",
            "technical_context": _SUPA_CTX,
            "blind_spots": "No response byte counts; slow harvesting under the hourly floor or distributed across unrelated /24 subnets.",
            "validation": "Synthetic: tests/check_supabase_rules.py (single-IP and /24 distributed harvesters flagged; normal users not).",
            "response": "Inspect the accessed buckets and object paths to determine whether sensitive documents were read.",
        },
    },
    "SUPA-DATA-2": {
        "id": "29f1a8b7-4d0e-4c5f-9b89-2e3a4f5b6c78",
        "title": "Supabase: private Storage bucket accessed via public endpoint",
        "status": "experimental",
        "techniques": ["T1530"],
        "category": "webserver", "log_sources": SUPABASE_SOURCES,
        "falsepositives": ["A bucket intentionally transitioned from private to public during the log window"],
        "ads": {
            "goal": "Detect misconfigured or exposed private Storage buckets serving 2xx responses on /object/public/ "
                    "or /object/info/public/ endpoints (T1530).",
            "strategy": "Data-driven bucket classification with no hardcoded bucket names: infers a bucket is private if "
                        "the case contains /sign/ or /authenticated/ access to it, or 401/403 refusals on its /public/ "
                        "endpoint (excluding HTTP 400 Object not found on public buckets). Flags every 2xx response on /object/public/<bucket>/... or /object/info/public/<bucket>/... "
                        "for those buckets; >= 3 IPs from the same /24 roll up via entity_src.",
            "technical_context": _SUPA_CTX,
            "blind_spots": "A misconfigured bucket that was NEVER accessed via /sign/ or /authenticated/ and NEVER returned "
                           "400/401/403 on /public/ during the log window looks indistinguishable from a genuinely public bucket.",
            "validation": "Synthetic: tests/check_supabase_rules.py (private bucket 200 via /object/public/ flagged high; "
                          "genuinely public bucket like public-assets produces 0 false positives).",
            "response": "High: immediately verify Supabase Storage bucket public flag and RLS policies, and scope every "
                        "object path served with 200 OK.",
        },
    },
    "SUPA-INTEL-1": {
        "id": "a7c9d6f5-2b8c-4a3d-8f67-0c1e2d3f4a56",
        "title": "Supabase: request allowed from known-bad source IP",
        "status": "experimental",
        "techniques": ["T1595"],
        "category": "webserver", "log_sources": SUPABASE_SOURCES,
        "falsepositives": ["Shared NAT, VPN, or cloud egress IPs listed on broad reputation feeds"],
        "ads": {
            "goal": "Surface HTTP requests that succeeded (2xx/3xx) from an IP listed on a threat-intelligence feed.",
            "strategy": "Same method as generic R3004 restricted to Supabase rows: srcip matches an active IP indicator "
                        "in the case's IOC table and verdict is not a deny status.",
            "technical_context": _SUPA_CTX,
            "blind_spots": "Depends on the threat-intelligence feeds loaded; denied (4xx/5xx) hits stay context-only.",
            "validation": "Synthetic: tests/check_supabase_rules.py (200 from listed IP flagged; 403 not).",
            "response": "Review the URLs accessed by the listed IP and check the feed's source and freshness.",
        },
    },
})

