"""The analyst's event-time window: `since` / `until` as typed, GMT+7 like every stored time.

The one parser of it, for a case's /events and a task's Timeline. It lived in routers/cases.py, and
routers/companies.py imported it from there - a router importing a router (the architecture check
of 2026-11-30). A malformed value is a ValueError naming the parameter; the route answers 422.
"""

import re
from datetime import datetime, timedelta

_WHEN = re.compile(r"^(\d{4}-\d{2}-\d{2})(?:[T ](\d{2}:\d{2})(:\d{2})?(\.\d{1,6})?)?$")


def parse(text: str | None, name: str, upper: bool = False) -> datetime | None:
    """A naive GMT+7 datetime from YYYY-MM-DD[THH:MM[:SS[.ffffff]]], or None. With
    `upper`, the first instant after it at the precision written, so the end of the
    window can be exclusive (db.time_window) and still keep the whole minute or day
    the analyst named. An offset is refused rather than guessed (gotcha #21)."""
    if text is None or not text.strip():
        return None
    m = _WHEN.match(text.strip())
    if not m:
        raise ValueError(f"{name} must be YYYY-MM-DD, or YYYY-MM-DDTHH:MM[:SS], in GMT+7")
    try:
        when = datetime.fromisoformat(text.strip().replace(" ", "T"))
    except ValueError:
        raise ValueError(f"{name} is not a real date or time") from None
    if not upper:
        return when
    step = (timedelta(microseconds=1) if m.group(4) else timedelta(seconds=1) if m.group(3)
            else timedelta(minutes=1) if m.group(2) else timedelta(days=1))
    return when + step


def window(since: str | None, until: str | None) -> tuple[datetime | None, datetime | None]:
    """(lo, hi): `since` inclusive, `until` inclusive to the precision written (exclusive `hi`)."""
    return parse(since, "since"), parse(until, "until", upper=True)
