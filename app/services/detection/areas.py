"""Detection areas: the six cards of the Overview.

An area groups rules by the behaviour they detect, so "where is the trouble"
can be read at a glance. It is an internal grouping - the nearest framework is
the ATT&CK tactic, but a tactic list is dominated by two entries on real data
(C2, Reconnaissance; CLAUDE.md, *Decisions*) and cannot say "authentication".

Every rule belongs to exactly one area. `tests/check_workflow.py` fails when a
rule is added to rules.py without being placed here, because an unplaced rule
would be counted nowhere on the Overview.
"""

AREAS: list[dict] = [
    {"id": "authentication", "name": "Authentication",
     "about": "Logins that succeeded after an attack, one account logging in from many sources",
     "rids": ("R2008", "R2006", "R4002", "WIN-AUTH-1", "LNX-AUTH-1", "ESX-AUTH-1", "ENT-AUTH-1",
              "SUPA-AUTH-1")},
    {"id": "account-attacks", "name": "Brute force & spraying",
     "about": "Repeated failures from one source, one source failing against many accounts, "
              "one account failing from many sources",
     "rids": ("R2000", "R2009", "R2005", "WIN-BRUTE-1", "WIN-BRUTE-2", "WIN-BRUTE-3", "WIN-BRUTE-4",
              "LNX-BRUTE-1", "LNX-BRUTE-2", "LNX-BRUTE-3", "LNX-BRUTE-4",
              "ESX-BRUTE-1", "ESX-BRUTE-2", "ESX-BRUTE-3", "ESX-BRUTE-4",
              "ENT-BRUTE-1", "ENT-BRUTE-2", "ENT-BRUTE-3", "ENT-BRUTE-4")},
    {"id": "scanning-policy", "name": "Scanning & policy",
     "about": "Port scans, service sweeps, traffic allowed despite many blocks",
     "rids": ("R2002", "R2003", "R2004", "R4003", "PAN-SCAN-1", "PAN-SCAN-2", "PAN-SCAN-3",
              "CP-SCAN-1", "CP-SCAN-2", "CP-SCAN-3", "FGT-SCAN-1", "FGT-SCAN-2", "FGT-SCAN-3",
              "SUPA-SCAN-1", "SUPA-SCAN-2", "SUPA-SCAN-3")},
    {"id": "malware-c2", "name": "Malware & C2",
     "about": "Malware-category traffic, regular beaconing to external addresses, Defender detections",
     "rids": ("R2007", "R3002", "R4001", "R4004", "PAN-MAL-1", "PAN-MAL-2", "CP-MAL-1", "CP-MAL-2", "FGT-MAL-1",
              "WIN-MAL-1", "WIN-MAL-2", "SUPA-MAL-1")},
    {"id": "data-apps", "name": "Data transfer",
     "about": "Large outbound transfers; data sent to a destination few internal hosts reach",
     "rids": ("R3001", "PAN-DATA-1", "CP-DATA-1", "FGT-DATA-1", "SUPA-DATA-1", "SUPA-DATA-2")},
    # Host areas (docs/specs/windows_rules.md W-D3, Q83): what a host's own log shows.
    {"id": "lateral-movement", "name": "Lateral movement",
     "about": "Uncommon RDP followed by commands, remote services and tasks, files copied to admin shares "
              "and run, NTLM logons without Kerberos",
     "rids": ("WIN-LAT-1", "WIN-LAT-2", "WIN-LAT-3", "WIN-LAT-4")},
    {"id": "host-activity", "name": "Host activity",
     "about": "Credential theft on a host: Kerberoasting, LSASS dumped; Defender turned off or tampered with; "
              "the Security log cleared by the session that set something up",
     "rids": ("R4005", "WIN-HOST-1", "WIN-HOST-2", "WIN-HOST-3", "WIN-HOST-4")},
    {"id": "threat-intel", "name": "Threat intelligence",
     "about": "Traffic to or from addresses on the threat-intel feeds",
     "rids": ("R3003", "R3004", "R3005", "R3007", "R3008", "R3009", "PAN-INTEL-1", "PAN-INTEL-2", "PAN-INTEL-3",
              "CP-INTEL-1", "CP-INTEL-2", "CP-INTEL-3", "FGT-INTEL-1", "FGT-INTEL-2", "FGT-INTEL-3",
              "WIN-INTEL-1", "WIN-INTEL-2", "SUPA-INTEL-1")},
]

AREA_OF: dict[str, str] = {rid: a["id"] for a in AREAS for rid in a["rids"]}
# SigmaHQ's rules by their first tactic (docs/specs/sigma_windows.md S-D6) - in AREA_OF only, not in
# the cards' rule lists: those are copied onto every case's detection matrix, and 1,498 ids
# would say nothing a reader can use there.
from .rules_sigma import AREAS as _SIGMA_AREAS  # noqa: E402
from .rules_sigma_generic import AREAS as _SIGMA_GENERIC_AREAS  # noqa: E402

AREA_OF.update(_SIGMA_AREAS)
AREA_OF.update(_SIGMA_GENERIC_AREAS)
AREA_IDS: tuple[str, ...] = tuple(a["id"] for a in AREAS)

# The four chips on a card. A Sigma level has five; informational folds into low.
CHIPS = ("critical", "high", "medium", "low")


def chip(level: str | None) -> str:
    return level if level in ("critical", "high", "medium") else "low"
