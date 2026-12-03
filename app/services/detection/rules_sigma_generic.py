"""SigmaHQ non-Windows high / critical rules as generic detection rules (Wave 4).

Same module interface as rules_sigma.py, registered with `PRODUCT = None` so
rules.apply_rules() executes them only when `applies()` confirms the case holds
rows of that rule's non-Windows log domain (Webserver, Proxy, DNS, AWS CloudTrail,
Azure, GCP, Okta, or structured Linux telemetry).
"""
from . import sigma, sigma_generic

PRODUCT = None
_WIN_RIDS = {r["rid"] for r in sigma.bundle()["rules"]}
_SUGGEST = [r for r in sigma_generic.bundle()["rules"] if sigma_generic.suggests(r) and r["rid"] not in _WIN_RIDS]

RULES: list[tuple[str, str]] = [(r["rid"], sigma_generic.finding_sql(r, prepared=True)) for r in _SUGGEST]
FROM_GENERIC: list = []
# `applies()` materializes `_sg_grp_<group>` once per group per apply_rules() call via applies_cache.
PREPARE: dict = {}
_BY_RID = {r["rid"]: r for r in _SUGGEST}


def applies(con, rid: str, cache: dict) -> bool:
    r = _BY_RID.get(rid)
    if r is None:
        return False
    return sigma_generic.group_present(con, r["group"], cache)


APPLIES = {r["rid"]: applies for r in _SUGGEST}
ENTITY = tuple(r["rid"] for r in _SUGGEST)
LEVEL = {r["rid"]: r["level"] for r in _SUGGEST}
LABELS = {r["rid"]: r["title"] for r in _SUGGEST}
FAMILY = {r["rid"]: "SG" for r in _SUGGEST}
EQUIVALENT: dict = {}
SUPERSEDES: tuple = ()

TACTIC_AREA = {
    "initial-access": "malware-c2", "initial_access": "malware-c2",
    "credential-access": "account-attacks", "credential_access": "account-attacks",
    "lateral-movement": "lateral-movement", "lateral_movement": "lateral-movement",
    "command-and-control": "malware-c2", "command_and_control": "malware-c2",
    "exfiltration": "data-apps",
    "reconnaissance": "scanning-policy",
}


def area_of(r: dict) -> str:
    for t in r.get("tactics") or []:
        return TACTIC_AREA.get(t, "host-activity")
    if r.get("group") in ("webserver", "proxy", "dns"):
        return "malware-c2"
    return "host-activity"


AREAS = {r["rid"]: area_of(r) for r in _SUGGEST}
