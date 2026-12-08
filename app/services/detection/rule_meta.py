"""Rule metadata: every detection rule described by two published standards.

**Sigma rules specification v2.1.0** gives the metadata fields - `id`
(UUID v4), `title`, `status`, `description`, `author`, `date`, `modified`,
`references`, `logsource`, `falsepositives`, `level`, `tags`. The detection
logic itself stays SQL in rules.py: it runs on this tool's canonical schema,
which no Sigma backend targets, so a `detection:` block written from it
would look portable and not be. That is why this is metadata, not an export.

**Palantir's Alerting and Detection Strategy (ADS) framework** gives the
documentation each rule must carry: Goal, Categorization, Strategy Abstract,
Technical Context, Blind Spots and Assumptions, False Positives, Validation,
Priority, Response. Categorization is the ATT&CK `tags`, Priority is the
Sigma `level`, False Positives is Sigma's `falsepositives`; the rest is
written per rule below.

`status` follows the Sigma definitions, and the criterion is evidence:

  stable        "may be used in production" - not given to any rule yet.
                Every rule here has been validated on one customer's data
                plus synthetic ground truth; Sigma's bar is proven use, and
                one environment does not meet it.
  test          "mostly stable ... could require slight adjustments depending
                on the environment" - fired correctly on real data, with its
                false positives examined (the gotcha cited in `validation` -
                a pointer kept in the source, stripped from what the UI shows).
  experimental  "could lead to false positives results or be noisy" - never
                validated on real data: synthetic hits only, or none.

`date` is 2026-09-15 for every rule: the repository's first commit, the
earliest date the history can show (the rules predate it). `modified` is
the last change to a rule's logic or level.
"""

import re

from . import rules_sigma, rules_sigma_generic, sigma, sigma_generic
from .rules import RULE_LABELS, RULE_LEVEL

AUTHOR = "forensic-analyzer"
CREATED = "2026-09-15"
LEVELS_MODIFIED = "2026-10-12"  # Sigma levels replaced the 0-15 scale (gotcha #26)

_ATTACK = "https://attack.mitre.org/techniques/"

# ATT&CK technique -> tactic tag(s), as Sigma's tag namespace spells them.
TACTICS = {
    "t1110": ["credential_access"],
    "t1087": ["discovery"],
    "t1595": ["reconnaissance"],
    "t1046": ["discovery"],
    "t1133": ["initial_access", "persistence"],
    "t1078": ["defense_evasion", "persistence", "privilege_escalation", "initial_access"],
    "t1071": ["command_and_control"],
    "t1041": ["exfiltration"],
    "t1105": ["command_and_control"],
    "t1190": ["initial_access"],
    # Windows story 5b - each technique page's Tactic field (content v20.0, read 2026-10-26).
    "t1021": ["lateral_movement"],
    "t1569": ["execution"],
    "t1550": ["lateral_movement"],
    "t1558": ["credential_access"],
    "t1003": ["credential_access"],
    # Story 5f - T1685's Tactic field (content v20.0, read 2026-10-28).
    "t1685": ["defense_impairment"],
    # P2 WIN-HOST-4 - T1070.001 Clear Windows Event Logs (Stealth / Defense Evasion, TA0005).
    "t1070": ["defense_evasion"],
    # Universal Detection v2 R4005 - Cloud/IAM manipulation & audit log tampering.
    "t1098": ["persistence", "privilege_escalation"],
    "t1562": ["defense_impairment", "defense_evasion"],
    # Supabase Storage bulk access - T1530 Data from Cloud Storage (Collection, TA0009).
    "t1530": ["collection"],
}

# The Enterprise tactics in the order ATT&CK lists them (attack.mitre.org/tactics/enterprise,
# content v20.0, read 2026-10-22): the stages of the Attack timeline. v20 has 15 - Defense Evasion
# became Stealth (TA0005) and Defense Impairment (TA0112); TACTICS above still says
# defense_evasion for T1078, which is shown at TA0005's place.
TACTIC_ORDER: list[tuple[str, str, str]] = [
    ("reconnaissance", "TA0043", "Reconnaissance"),
    ("resource_development", "TA0042", "Resource Development"),
    ("initial_access", "TA0001", "Initial Access"),
    ("execution", "TA0002", "Execution"),
    ("persistence", "TA0003", "Persistence"),
    ("privilege_escalation", "TA0004", "Privilege Escalation"),
    ("defense_evasion", "TA0005", "Stealth (Defense Evasion)"),
    ("defense_impairment", "TA0112", "Defense Impairment"),
    ("credential_access", "TA0006", "Credential Access"),
    ("discovery", "TA0007", "Discovery"),
    ("lateral_movement", "TA0008", "Lateral Movement"),
    ("collection", "TA0009", "Collection"),
    ("command_and_control", "TA0011", "Command and Control"),
    ("exfiltration", "TA0010", "Exfiltration"),
    ("impact", "TA0040", "Impact"),
]
_TACTIC_RANK = {t: i for i, (t, _, _) in enumerate(TACTIC_ORDER)}


def tactics_of(techniques: list[str] | None) -> list[str]:
    """The ATT&CK tactics of a finding's techniques, in ATT&CK's order."""
    found = {t for tech in techniques or [] for t in TACTICS.get(tech.lower().split(".")[0], [])}
    return sorted(found, key=lambda t: _TACTIC_RANK.get(t, len(TACTIC_ORDER)))


def finding_tactics(rid: str | None, techniques: list[str] | None) -> list[str]:
    """The ATT&CK tactics of one finding, in ATT&CK's order. A SigmaHQ rule's finding takes the
    tactics its rule declares (its author's own tags); any other finding its techniques' tactics.
    A technique-wide map would hand a SigmaHQ finding every tactic some other rule paired with
    the technique (T1059 reached 11 tactics on the bruteforce-pivot chain - 2026-11-03)."""
    own = _SIGMA_RULE_TACTICS.get(rid or "")
    return list(own) if own else tactics_of(techniques)

from . import meta_auth_supa, meta_firewall, meta_generic, meta_windows
from .meta_auth_supa import SUPABASE_SOURCES  # noqa: F401 - re-exported
from .meta_firewall import (  # noqa: F401 - re-exported
    CHECKPOINT_SOURCES,
    FORTIGATE_SOURCES,
    PALOALTO_SOURCES,
)
from .meta_generic import AUTH_SOURCES, FIREWALL_SOURCES  # noqa: F401 - re-exported
from .meta_windows import WINDOWS_SOURCES  # noqa: F401 - re-exported

RULE_META: dict[str, dict] = {
    **meta_generic.META,
    **meta_firewall.META,
    **meta_windows.META,
    **meta_auth_supa.META,
}


def tags(rid: str) -> list[str]:
    """Sigma tags: tactic(s) first, then the techniques, lower-case."""
    out: list[str] = []
    for t in RULE_META[rid]["techniques"]:
        for tactic in TACTICS.get(t.lower().split(".")[0], []):
            tag = f"attack.{tactic}"
            if tag not in out:
                out.append(tag)
    out += [f"attack.{t.lower()}" for t in RULE_META[rid]["techniques"]]
    return out


_DEV_REF = re.compile(r"\s*\(gotcha #\d+\)")


def _plain(text: str) -> str:
    """Analyst-facing text: drop the "(gotcha #N)" pointers into CLAUDE.md.
    They stay in the source so a developer can trace each claim; to an
    analyst reading a rule card they are noise."""
    return _DEV_REF.sub("", text)


def _describe_sigma(rid: str) -> dict:
    """A SigmaHQ rule as SigmaHQ wrote it: its author, link and licence (DRL 1.1), no ADS of ours;
    a filter of ours on it is named apart (S-D14)."""
    r = sigma.by_rid()[rid]
    prov = sigma.bundle()["provenance"] or sigma_generic.bundle()["provenance"] or {}
    return {
        "rid": rid, "label": RULE_LABELS.get(rid, r["title"]), "id": r["id"], "title": r["title"],
        "status": r["status"], "description": r.get("description") or "", "author": r.get("author"),
        "date": r.get("date"), "modified": r.get("modified"), "references": r.get("references") or [],
        "logsource": r["logsource"], "log_sources": RULE_META[rid]["log_sources"], "level": r["level"],
        "tags": r.get("tags") or [], "falsepositives": r.get("falsepositives") or [],
        "origin": "SigmaHQ", "url": r["url"], "commit": prov.get("commit"),
        "license": prov.get("license"), "license_url": prov.get("license_url"),
        "ads": None, "local_filter": sigma.local_filter(r) or sigma_generic.local_filter(r),
    }


def describe(rid: str) -> dict:
    """One rule in Sigma field names, plus its ADS documentation."""
    if RULE_META[rid].get("origin") == "SigmaHQ":
        return _describe_sigma(rid)
    m = RULE_META[rid]
    m = {**m, "falsepositives": [_plain(f) for f in m["falsepositives"]],
         "ads": {k: _plain(v) for k, v in m["ads"].items()}}
    techniques = m["techniques"]
    return {
        "rid": rid,
        "label": RULE_LABELS.get(rid, rid),
        "id": m["id"],
        "title": m["title"],
        "status": m["status"],
        "description": m["ads"]["goal"],
        "author": AUTHOR,
        "date": CREATED,
        "modified": LEVELS_MODIFIED,
        "references": [f"{_ATTACK}{t.replace('.', '/')}/" for t in techniques],
        "logsource": {"category": m["category"]},
        "log_sources": m["log_sources"],
        "level": RULE_LEVEL.get(rid),
        "tags": tags(rid),
        "falsepositives": m["falsepositives"],
        "ads": {
            "goal": m["ads"]["goal"],
            "categorization": tags(rid) or ["(no ATT&CK technique - context only)"],
            "strategy_abstract": m["ads"]["strategy"],
            "technical_context": m["ads"]["technical_context"],
            "blind_spots_and_assumptions": m["ads"]["blind_spots"],
            "false_positives": m["falsepositives"],
            "validation": m["ads"]["validation"],
            "priority": RULE_LEVEL.get(rid),
            "response": m["ads"]["response"],
        },
    }


def problems() -> list[str]:
    """Consistency of the metadata with the rules themselves - run by
    tests/check_rule_meta.py. A rule without metadata, or whose documented
    techniques differ from the ATT&CK ids its SQL writes into findings, is a
    documentation bug the UI would otherwise show as fact."""
    from .rules import RULES

    out = []
    ids = set()
    for rid, sql in RULES:
        if rid not in RULE_META:
            out.append(f"{rid}: no metadata")
            continue
        m = RULE_META[rid]
        if m.get("origin") == "SigmaHQ":
            continue  # SigmaHQ's own metadata, checked against its samples by tests/check_sigma.py
        sql_mitre = re.findall(r"'(T\d{4}(?:\.\d{3})?)'", sql)
        if sorted(sql_mitre) != sorted(m["techniques"]):
            out.append(f"{rid}: techniques {m['techniques']} but its SQL writes {sql_mitre}")
        if m["status"] not in ("stable", "test", "experimental", "deprecated", "unsupported"):
            out.append(f"{rid}: status {m['status']!r} is not a Sigma status")
        if m["id"] in ids:
            out.append(f"{rid}: duplicate id")
        ids.add(m["id"])
        for t in m["techniques"]:
            if t.lower().split(".")[0] not in TACTICS:
                out.append(f"{rid}: no tactic mapping for {t}")
        if rid not in RULE_LEVEL:
            out.append(f"{rid}: no Sigma level in RULE_LEVEL")
    # A rule taken out of rules.py keeps its metadata as `deprecated`, so a
    # case processed before still explains its findings; anything else left
    # behind is a stale entry.
    running = {rid for rid, _ in RULES}
    extra = {rid for rid in set(RULE_META) - running
             if RULE_META[rid]["status"] != "deprecated"}
    out += [f"{rid}: metadata for a rule that does not exist" for rid in sorted(extra)]
    out += [f"{rid}: deprecated but still in rules.py" for rid in sorted(running)
            if RULE_META.get(rid, {}).get("status") == "deprecated"]
    return out


# SigmaHQ's suggesting rules (docs/specs/sigma_windows.md S-D6): metadata from the rule itself. Their
# finding's tactics are its rule's own tags (attack.credential-access -> credential_access,
# finding_tactics). For the technique-wide table (the Navigator layer, the narrative's stage check)
# a technique takes the tactic of the SigmaHQ rules that tag it and one tactic only - a pair no
# reading can get wrong (75 of the 122 techniques; none of them paired with two tactics, measured
# 2026-11-03) - else the union over the rules tagging that technique alone; only for a technique
# the table above does not already map. A rule tagging several techniques does not say which
# tactic goes with which: taking its tags gave T1059 eleven tactics (ATT&CK files it under
# Execution). ATT&CK v20 renamed Defense Evasion to Stealth; SigmaHQ's tag is read at its place.
_TAG_ALIAS = {"stealth": "defense_evasion"}
_SIGMA_PAIRS: dict[str, set] = {}
_SIGMA_TACTICS: dict[str, set] = {}
_SIGMA_RULE_TACTICS: dict[str, list[str]] = {}
_SIGMA_SHARED: dict[str, set] = {}
for _rid in (*rules_sigma.ENTITY, *rules_sigma_generic.ENTITY):
    _r = sigma.by_rid()[_rid]
    _sources = WINDOWS_SOURCES if "group" not in _r else [f"sigma-{_r['group']}"]
    RULE_META[_rid] = {"id": _r["id"], "title": _r["title"], "status": _r["status"],
                       "description": _r.get("description") or "",
                       "techniques": _r["techniques"], "category": _r["logsource"].get("category")
                       or _r["logsource"].get("service"), "log_sources": _sources,
                       "falsepositives": _r.get("falsepositives") or [], "origin": "SigmaHQ"}
    _tac = {_TAG_ALIAS.get(x, x) for x in (y.replace("-", "_") for y in _r.get("tactics") or [])}
    _tac &= set(_TACTIC_RANK)
    _SIGMA_RULE_TACTICS[_rid] = sorted(_tac, key=_TACTIC_RANK.get)
    _families = {_t.lower().split(".")[0] for _t in _r["techniques"]}
    if len(_families) == 1:
        _fam = _families.pop()
        _SIGMA_TACTICS.setdefault(_fam, set()).update(_tac)
        if len(_tac) == 1:
            _SIGMA_PAIRS.setdefault(_fam, set()).update(_tac)
    elif _tac:
        for _fam in _families:   # what every multi-technique rule tagging it agrees on
            _SIGMA_SHARED[_fam] = _SIGMA_SHARED[_fam] & _tac if _fam in _SIGMA_SHARED else set(_tac)
for _key, _tac in _SIGMA_TACTICS.items():
    _tac = _SIGMA_PAIRS.get(_key) or _tac
    if _key not in TACTICS and _tac:
        TACTICS[_key] = sorted(_tac, key=_TACTIC_RANK.get)
# Last, a technique only multi-technique rules tag (code review, 2026-11-03: it had lost every
# tactic, so the Navigator layer dropped it and a narrative stage on it read as unsupported):
# the tactics all those rules share, none if they share none - never their union.
for _key, _tac in _SIGMA_SHARED.items():
    if _key not in TACTICS and _tac:
        TACTICS[_key] = sorted(_tac, key=_TACTIC_RANK.get)
