"""Analyst review state, stored as an append-only log.

Four requirements land on the same structure, so they share one: review
status per finding, the history of who changed what (FR-2.5), a structured
reason for every rejection (FR-4.6), and an audit trail of case status
changes (FR-7.6). Each is one line appended to `review/{case_id}.jsonl`;
the current state is the replay of that file.

Kept OUTSIDE the case's DuckDB on purpose: re-processing a case drops and
rebuilds that file (`db.drop`), which would silently erase every review
decision an analyst had made.

The unit of review is the *collapsed* finding - one entry per
(rule, source, account) - not the raw row. A single firewall case produced
25,579 finding rows that collapse to 6 groups; asking an analyst to review
rows one at a time is a requirement that cannot be met in practice, while
six decisions take a couple of minutes.
"""

from pathlib import Path

from ..store import hashchain, storage

# Review Status values from the requirements (FR-3 definitions table).
UNREVIEWED = "Unreviewed"
ACCEPTED = "Accepted"
MODIFIED = "Modified"
REJECTED = "Rejected"

# action -> resulting review status
ACTIONS = {
    "accept": ACCEPTED,
    "modify": MODIFIED,
    "reject": REJECTED,
    "unreview": UNREVIEWED,  # undo, so a mis-click is not permanent
}

# FR-4.6: a rejection must carry a structured reason, not free text alone.
# The first is the common case: the activity happened as detected and was authorised or
# harmless - a benign true positive (docs/STANDARDS.md step 14; the UX walk of 2026-11-04
# found no reason that said so, 2026-11-30).
REASON_CODES = {
    "benign_true_positive": "Authorised or harmless (benign true positive)",
    "insufficient_evidence": "Insufficient evidence",
    "misinterpretation": "Misinterpretation",
    "better_technique": "A better-matching technique exists",
    "other": "Other",
}


def review_path(case_id: str) -> Path:
    # In the case's customer store (storage.case_dir).
    return storage.case_dir(case_id, "review") / f"{case_id}.jsonl"


def append(case_id: str, entry: dict) -> dict:
    """Append one immutable record to the hash-chained log (hashchain.py),
    so an edited or deleted decision is detectable (ISO/IEC 27001 A.8.15).
    Decisions written before chaining are sealed by the first chained one.
    Never rewrites earlier lines."""
    storage.require_owner(case_id)
    return hashchain.append(review_path(case_id), entry)


def log(case_id: str) -> list[dict]:
    return hashchain.entries(review_path(case_id))


def verify(case_id: str) -> dict:
    """Whether the decision history is intact - see hashchain.verify()."""
    return hashchain.verify(review_path(case_id))


def current(case_id: str) -> dict[str, dict]:
    """Replay the log into the current review state per finding."""
    state: dict[str, dict] = {}
    for entry in log(case_id):
        key = entry.get("finding_key")
        action = entry.get("action")
        if not key or action not in ACTIONS:
            continue  # case-status records and anything unknown are not findings
        state[key] = {
            "status": ACTIONS[action],
            "actor": entry.get("actor") or "",
            "reason_code": entry.get("reason_code") or "",
            "note": entry.get("note") or "",
            "ts": entry.get("ts"),
        }
    return state


def record_review(case_id: str, finding_key: str, action: str, actor: str,
                  reason_code: str = "", note: str = "", ai: dict | None = None) -> dict:
    """`ai`: that the AI's explanation of this suggestion was shown when the
    analyst decided - the model and when (triage.explanation_of, Q109). Lines
    written before 2026-10-27 also carry the verdict the AI then gave (Q80);
    they are never rewritten."""
    if action not in ACTIONS:
        raise ValueError(f"unknown action '{action}' (expected one of {sorted(ACTIONS)})")
    if action == "reject" and reason_code not in REASON_CODES:
        raise ValueError(
            "rejecting a finding requires a reason_code, one of "
            f"{sorted(REASON_CODES)}"
        )
    return append(case_id, {
        "kind": "review",
        "finding_key": finding_key,
        "action": action,
        "status": ACTIONS[action],
        "actor": actor or "unknown",
        "reason_code": reason_code,
        "note": note[:1000],
        **({"ai": ai} if ai else {}),
    })


def accept_many(case_id: str, keys: list[str], actor: str, ai: dict[str, dict | None]) -> list[dict]:
    """Accept several suggestions at once: one hash-chained line per key, the same line
    record_review(action="accept") writes, appended in one go (hashchain.append_many)."""
    storage.require_owner(case_id)
    return hashchain.append_many(review_path(case_id), [{
        "kind": "review",
        "finding_key": k,
        "action": "accept",
        "status": ACTIONS["accept"],
        "actor": actor or "unknown",
        "reason_code": "",
        "note": "",
        **({"ai": ai[k]} if ai.get(k) else {}),
    } for k in keys])


def reject_many(case_id: str, keys: list[str], actor: str, reason_code: str,
                note: str = "", ai: dict[str, dict | None] | None = None) -> list[dict]:
    """Reject several suggestions at once with one shared structured reason (FR-4.6):
    one hash-chained line per key, identical to record_review(action="reject")."""
    if reason_code not in REASON_CODES:
        raise ValueError(
            "rejecting a finding requires a reason_code, one of "
            f"{sorted(REASON_CODES)}"
        )
    storage.require_owner(case_id)
    ai = ai or {}
    trimmed_note = (note or "")[:1000]
    return hashchain.append_many(review_path(case_id), [{
        "kind": "review",
        "finding_key": k,
        "action": "reject",
        "status": ACTIONS["reject"],
        "actor": actor or "unknown",
        "reason_code": reason_code,
        "note": trimmed_note,
        **({"ai": ai[k]} if ai.get(k) else {}),
    } for k in keys])


def summary(case_id: str, keys: list[str]) -> dict[str, int]:
    """Counts per review status over the findings that currently exist.

    Driven by `keys` rather than by the log, so a decision left over from a
    previous run of the rules doesn't count towards a finding that no longer
    exists - which matters because the export gate (FR-5.6) reads this.
    """
    state = current(case_id)
    counts = {UNREVIEWED: 0, ACCEPTED: 0, MODIFIED: 0, REJECTED: 0}
    for key in keys:
        status = state.get(key, {}).get("status", UNREVIEWED)
        counts[status] = counts.get(status, 0) + 1
    return counts


# Events the analyst chose while following a lead (docs/specs/attack_tracking.md AT-D6). A lead is
# not a suggestion (AT-D8): its decisions are their own kind of line in the same hash-chained log,
# keyed by the case's row ids, and current() - the suggestions' state - never reads them.
ATTACK_EVENT = "Attack event"
NOT_RELATED = "Not related"
EVENT_ACTIONS = {"attack": ATTACK_EVENT, "unrelated": NOT_RELATED, "unreview": UNREVIEWED}
EVENT_ROWS_MAX = 2000


def record_events(case_id: str, row_ids: list[int], action: str, actor: str, origin: dict | None = None) -> dict:
    """One decision on several events of one case (a lead's events, or one of them), in one line:
    the rows, the action, the signed-in actor, and where the walk came from (`origin`: the starting
    point and the link kind - what the analyst followed)."""
    if action not in EVENT_ACTIONS:
        raise ValueError(f"unknown action '{action}' (expected one of {sorted(EVENT_ACTIONS)})")
    rows = sorted({int(r) for r in row_ids})
    if not rows or len(rows) > EVENT_ROWS_MAX:
        raise ValueError(f"between 1 and {EVENT_ROWS_MAX} events at once")
    return append(case_id, {
        "kind": "event_review",
        "event_rows": rows,
        "action": action,
        "status": EVENT_ACTIONS[action],
        "actor": actor or "unknown",
        **({"origin": origin} if origin else {}),
    })


def events_current(case_id: str) -> dict[int, dict]:
    """Replay the event decisions: row id -> {status, actor, ts, origin}. A row set back to
    Unreviewed is left out."""
    state: dict[int, dict] = {}
    if not review_path(case_id).exists():
        return state
    for entry in log(case_id):
        if entry.get("kind") != "event_review" or entry.get("action") not in EVENT_ACTIONS:
            continue
        for r in entry.get("event_rows") or []:
            if entry["action"] == "unreview":
                state.pop(int(r), None)
            else:
                state[int(r)] = {"status": EVENT_ACTIONS[entry["action"]], "actor": entry.get("actor") or "",
                                 "ts": entry.get("ts"), "origin": entry.get("origin")}
    return state


def attack_events(case_id: str) -> list[int]:
    """The case's rows the analyst marked "Attack event", in row order."""
    return sorted(r for r, s in events_current(case_id).items() if s["status"] == ATTACK_EVENT)
