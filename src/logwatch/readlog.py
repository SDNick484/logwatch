"""Log-reading helpers for the investigator's tools: file names and time ranges."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

import os

from .config import LogFile, Source

MAX_RANGE = timedelta(hours=24)
MAX_AGE = timedelta(days=7)


class ToolError(Exception):
    """A refused or failed tool call. The message goes back to the model as is_error."""


def file_names(src: Source) -> dict[str, LogFile]:
    """The names a source's log files are known by: the basename, then `basename#2`, `#3` for repeats."""
    out: dict[str, LogFile] = {}
    seen: dict[str, int] = {}
    for lf in src.logs:
        base = os.path.basename(lf.path)
        seen[base] = seen.get(base, 0) + 1
        out[base if seen[base] == 1 else f"{base}#{seen[base]}"] = lf
    return out


def _parse(value: Any, label: str) -> datetime | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ToolError(f"{label} must be an ISO-8601 time string")
    try:
        dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        raise ToolError(f"{label} must be an ISO-8601 time string") from None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def parse_range(since: Any, until: Any, now: datetime) -> tuple[datetime | None, datetime | None]:
    """Validate and clamp a time range. Naive times are UTC.

    Both None means no range. Otherwise a missing bound is filled in (until: since + 24 h, at most now;
    since: until - 24 h), until is capped at now, the span is capped at 24 hours (keeping until), and
    since is raised to the last 7 days. until before since, or a range wholly older than 7 days, is a ToolError.
    """
    lo, hi = _parse(since, "since"), _parse(until, "until")
    if lo is None and hi is None:
        return None, None
    try:
        if hi is None:
            if lo > now:
                raise ToolError("since is in the future")
            hi = min(lo + MAX_RANGE, now)
        if lo is None:
            lo = hi - MAX_RANGE
        if hi < lo:
            raise ToolError("until is before since")
        hi = min(hi, now)
        floor = now - MAX_AGE
        if hi < floor:
            raise ToolError("the range is older than 7 days")
        lo = max(lo, hi - MAX_RANGE, floor)
    except OverflowError:
        raise ToolError("the range is out of bounds") from None
    if hi < lo:
        raise ToolError("since is in the future")
    return lo, hi
