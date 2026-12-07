"""Log-reading helpers for the investigator's tools: declared file names, time ranges, numbered windows
across a rotation, and bounded grep (literal, or a checked regex under a signal deadline)."""
from __future__ import annotations

import errno
import os
import re
import signal
import stat
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Iterator, NamedTuple

try:  # Python 3.11+ keeps the parser private; older versions expose sre_parse
    from re import _parser as sre_parse
except ImportError:  # pragma: no cover
    import sre_parse  # type: ignore[no-redef]

from .config import LogFile, Source
from .parse import parse_line

MAX_REGEX = 64
REGEX_SECONDS = 1.0
MAX_RANGE = timedelta(hours=24)
MAX_AGE = timedelta(days=7)
MAX_LINES = 200
_CHUNK = 1 << 20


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


# -- reading a window of a file, with absolute line numbers ----------------------------

class Window(NamedTuple):
    """What read_window found: the `.1` rotation's lines, the file's lines, and whether `.1` exists but was refused."""
    rotated: list[tuple[int, str]]
    main: list[tuple[int, str]]
    rotated_unreadable: bool = False


def _count_newlines(f, end: int) -> int:
    """Newlines in the first `end` bytes of an open file, in chunks so memory stays bounded."""
    f.seek(0)
    n, left = 0, end
    while left > 0:
        chunk = f.read(min(_CHUNK, left))
        if not chunk:
            break
        n += chunk.count(b"\n")
        left -= len(chunk)
    return n


def _open_regular(path: str, nofollow: bool):
    """Open a regular file read-only without blocking. A FIFO, device, or directory is refused; so is a
    symlink when nofollow is set (the derived `.1` path is not a declared path, so it must not be one)."""
    flags = os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0) | (os.O_NOFOLLOW if nofollow else 0)
    fd = os.open(path, flags)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(errno.EINVAL, "not a regular file")
        return os.fdopen(fd, "rb")
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


def _read_numbered(path: str, max_bytes: int, nofollow: bool) -> tuple[list[tuple[int, str]], int]:
    """The complete lines in the last max_bytes of a file with their absolute 1-based line numbers, and the size."""
    with _open_regular(path, nofollow) as f:
        size = os.fstat(f.fileno()).st_size
        start = max(0, size - max_bytes)
        before = 0
        cut = False
        if start > 0:
            f.seek(start - 1)
            cut = f.read(1) != b"\n"  # the window begins inside a line
            before = _count_newlines(f, start)
        f.seek(start)
        data = f.read(size - start)
    lines = data.split(b"\n")
    first = before + 1
    if cut:
        lines, first = lines[1:], first + 1
    if lines and lines[-1] == b"":
        lines = lines[:-1]
    return [(first + i, ln.decode("utf-8", errors="replace").rstrip("\r")) for i, ln in enumerate(lines)], size


def windows(path: str, max_bytes: int, rotated: bool = True) -> Window:
    """The window of `path`, and of `path + ".1"` when it exists and is a regular file (not a symlink).

    max_bytes covers both files, from the end. An unreadable main file raises OSError.
    """
    main, size = _read_numbered(path, max_bytes, False)
    rot: list[tuple[int, str]] = []
    unreadable = False
    room = max_bytes - size
    if rotated and room > 0:
        try:
            rot, _ = _read_numbered(path + ".1", room, True)
        except FileNotFoundError:
            pass
        except OSError:
            unreadable = True
    return Window(rot, main, unreadable)


def read_window(path: str, max_bytes: int) -> list[tuple[int, str]]:
    """(absolute line number, text) for the `.1` rotation (when present) and then the file."""
    w = windows(path, max_bytes)
    return w.rotated + w.main


# -- grep ------------------------------------------------------------------------------

_REPEATS = tuple(getattr(sre_parse, n) for n in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT") if hasattr(sre_parse, n))
_BANNED = tuple(getattr(sre_parse, n) for n in ("GROUPREF", "GROUPREF_EXISTS", "ASSERT", "ASSERT_NOT") if hasattr(sre_parse, n))


def _subpatterns(av: Any) -> Iterator[Any]:
    if isinstance(av, sre_parse.SubPattern):
        yield av
    elif isinstance(av, (tuple, list)):
        for x in av:
            yield from _subpatterns(x)


def _check(tree: Any, in_repeat: bool) -> None:
    for op, av in tree:
        if op in _BANNED:
            raise ToolError("grep patterns may not use backreferences or lookarounds")
        is_repeat = op in _REPEATS
        if is_repeat and in_repeat:
            raise ToolError("grep patterns may not nest one repeat inside another")
        for sub in _subpatterns(av):
            _check(sub, in_repeat or is_repeat)


def compile_grep(grep: Any, regex: Any) -> Callable[[str], bool]:
    """A line predicate. grep is a literal substring unless regex is true."""
    if not isinstance(grep, str):
        raise ToolError("grep must be a string")
    if regex is not None and not isinstance(regex, bool):
        raise ToolError("regex must be true or false")
    if not regex:
        return lambda line: grep in line
    if len(grep) > MAX_REGEX:
        raise ToolError(f"a grep pattern is at most {MAX_REGEX} characters")
    try:
        _check(sre_parse.parse(grep), False)
        pat = re.compile(grep)
    except ToolError:
        raise
    except (re.error, RecursionError, OverflowError, ValueError):
        raise ToolError("grep is not a valid pattern") from None
    return lambda line: pat.search(line) is not None


@contextmanager
def regex_deadline(seconds: float) -> Iterator[None]:
    """Raise ToolError("grep timed out") if the body runs longer than `seconds`. A no-op off the main thread."""
    if threading.current_thread() is not threading.main_thread() or not hasattr(signal, "setitimer"):
        yield
        return

    def fire(signum, frame):  # noqa: ARG001
        raise ToolError("grep timed out")

    prev_handler = signal.signal(signal.SIGALRM, fire)
    prev_delay, prev_interval = signal.setitimer(signal.ITIMER_REAL, seconds)
    t0 = time.monotonic()
    try:
        yield
    finally:
        try:
            signal.setitimer(signal.ITIMER_REAL, 0)
        except ToolError:  # the alarm fired in the instant between the body and here
            signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, prev_handler)
        if prev_delay > 0:
            signal.setitimer(signal.ITIMER_REAL, max(prev_delay - (time.monotonic() - t0), 0.001), prev_interval)


# -- timestamps and the read_log core ---------------------------------------------------

_LEADING_TS = re.compile(r"^\W{0,2}(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d:\d\d)(\.\d+)?\s?(Z|[+-]\d\d:?\d\d)?")
_JSON_TS = ("time", "timestamp", "ts", "@timestamp")


def _as_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def line_time(source: str, lf: LogFile, line: str) -> datetime | None:
    """The line's own timestamp (naive means UTC), or None."""
    ev = parse_line(source, lf.path, lf.format, line)
    if ev.ts is not None:
        return _as_utc(ev.ts)
    for key in _JSON_TS:
        v = ev.fields.get(key)
        if v:
            try:
                return _as_utc(datetime.fromisoformat(v.replace("Z", "+00:00")))
            except ValueError:
                pass
    m = _LEADING_TS.match(line)
    if m:
        tz = m[4]
        if tz and tz != "Z" and ":" not in tz:
            tz = tz[:3] + ":" + tz[3:]
        try:
            return _as_utc(datetime.fromisoformat(f"{m[1]}T{m[2]}{m[3] or ''}{'+00:00' if tz == 'Z' else tz or ''}"))
        except ValueError:
            return None
    return None


def candidates(
    src: Source, lf: LogFile, name: str, w: Window, lo: datetime | None, hi: datetime | None,
    clean: Callable[[str], str],
) -> list[dict]:
    """Every line of the window in the range, as {line, text[, file]}.

    text is what the model will see (`clean` is the investigation's own Outbound.clean: redaction and address
    stand-ins), so grep cannot match anything the model cannot read.
    """
    out: list[dict] = []
    last: datetime | None = None
    for rotated, lines in ((True, w.rotated), (False, w.main)):
        for n, text in lines:
            if lo is not None or hi is not None:
                ts = line_time(src.name, lf, text)
                if ts is not None:
                    last = ts
                if last is None or (lo is not None and last < lo) or (hi is not None and last > hi):
                    continue
            row: dict = {"line": n, "text": clean(text)}
            if rotated:
                row["file"] = name + ".1"
            out.append(row)
    return out


def pick(rows: list[dict], match: Callable[[str], bool] | None) -> list[dict]:
    """The last MAX_LINES rows whose text matches."""
    out: list[dict] = []
    for row in rows:
        if match is None or match(row["text"]):
            out.append(row)
            if len(out) > MAX_LINES * 2:
                del out[:MAX_LINES]
    return out[-MAX_LINES:]
