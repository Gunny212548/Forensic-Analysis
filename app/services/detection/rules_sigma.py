"""SigmaHQ's high / critical Windows rules as product rules (docs/specs/sigma_windows.md S-D4).

The same interface as rules_windows.py, so rules.apply_rules runs them and everything that
follows a finding - review, the AI's explanation, FD ids, the attack timeline and graph -
needs nothing new. The rules themselves are SigmaHQ's, converted at image build (sigma.py);
their level is the rule's own, their family one for all of them (confidence counts a
SigmaHQ match as one kind of evidence, however many of its rules agree), and every one names
its entity: the host and account of the event (S-D5).
"""
from . import sigma

PRODUCT = "windows"
_SUGGEST = [r for r in sigma.bundle()["rules"] if sigma.suggests(r)]

RULES: list[tuple[str, str]] = [(r["rid"], sigma.finding_sql(r)) for r in _SUGGEST]
FROM_GENERIC: list = []


def _prepare_4688(con):
    """A process creation rule also reads Security 4688 (story 6d): the rows, once per case."""
    sigma.prepare_4688(con)
    return None, None


PREPARE = {r["rid"]: _prepare_4688 for r in _SUGGEST if sigma.scope_4688(r) is not None}
_BY_RID = {r["rid"]: r for r in _SUGGEST}


def applies(con, rid: str, cache: dict) -> bool:
    """False when the case has no event of the rule's logsource (and no 4688 it reads): it would
    match nothing, so it is not run - the test sigma.apply_marks makes for a mark. Each of the 1,492
    rules was one statement and two counts: 9 of a 7-row .evtx's 9.7 s (2026-11-27)."""
    r = _BY_RID.get(rid)
    if r is None:
        return True
    if "__4688" not in cache:
        sigma.prepare_4688(con)
        cache["__4688"] = con.execute("SELECT count(*) FROM sigma_4688").fetchone()[0]
    w = r["where"]
    if w not in cache:
        try:
            cache[w] = con.execute(f"SELECT EXISTS (SELECT 1 FROM win_events w WHERE {w})").fetchone()[0]
        except Exception:  # the rule runs, and its own failure is listed (S-D9)
            cache[w] = True
    return bool(cache[w]) or (cache["__4688"] > 0 and sigma.scope_4688(r) is not None)


APPLIES = {r["rid"]: applies for r in _SUGGEST}
ENTITY = tuple(r["rid"] for r in _SUGGEST)
LEVEL = {r["rid"]: r["level"] for r in _SUGGEST}
LABELS = {r["rid"]: r["title"] for r in _SUGGEST}
FAMILY = {r["rid"]: "SG" for r in _SUGGEST}
EQUIVALENT: dict = {}
SUPERSEDES: tuple = ()

# S-D6 (Q129): the area of a SigmaHQ rule is its first ATT&CK tactic's.
TACTIC_AREA = {
    "lateral-movement": "lateral-movement", "lateral_movement": "lateral-movement",
    "command-and-control": "malware-c2", "command_and_control": "malware-c2",
}


def area_of(r: dict) -> str:
    for t in r.get("tactics") or []:
        return TACTIC_AREA.get(t, "host-activity")
    return "host-activity"


AREAS = {r["rid"]: area_of(r) for r in _SUGGEST}
