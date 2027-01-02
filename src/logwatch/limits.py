"""Put back what logwatch-root inherits from its caller through doas and exec: timers and resource limits.

They belong to the process, not to its user, so they come along when it becomes root, and one that runs out
ends it wherever it is. The launcher calls reset() before it imports anything else, so this module keeps to
two modules of the standard library.
"""
from __future__ import annotations

import resource
import signal

ENDING = (signal.SIGPROF, signal.SIGVTALRM, signal.SIGXCPU)  # what a timer or the CPU limit sends

_ALL = resource.RLIM_INFINITY
_MB = 1024 * 1024
# (limit, soft, hard, the least hard limit to work with). Raising a hard limit takes a capability that root
# in an unprivileged container does not have. There a hard limit stays as it is, if it is high enough.
_LIMITS = (
    ("CPU", _ALL, _ALL, _ALL),
    ("FSIZE", _ALL, _ALL, _ALL),
    ("DATA", _ALL, _ALL, _ALL),
    ("AS", _ALL, _ALL, _ALL),
    ("RTTIME", _ALL, _ALL, _ALL),
    ("STACK", 8 * _MB, _ALL, 8 * _MB),
    ("NOFILE", 1024, 4096, 1024),
    ("NPROC", _ALL, _ALL, 1024),
    ("SIGPENDING", _ALL, _ALL, 1024),
    ("CORE", 0, 0, 0),
)


def _covers(limit: int, needed: int) -> bool:
    return limit == _ALL or (needed != _ALL and limit >= needed)


def reset() -> str | None:
    """Stop the timers and set the limits. Returns the name of a limit that is too low and cannot be raised."""
    for sig in ENDING:
        signal.signal(sig, signal.SIG_IGN)
    for timer in (signal.ITIMER_REAL, signal.ITIMER_VIRTUAL, signal.ITIMER_PROF):
        signal.setitimer(timer, 0)
    left = None
    for name, soft, hard, least in _LIMITS:
        which = getattr(resource, f"RLIMIT_{name}")
        now = resource.getrlimit(which)[1]
        try:
            resource.setrlimit(which, (soft, now if _covers(now, hard) else hard))
        except (ValueError, OSError):  # not allowed to raise it
            resource.setrlimit(which, (soft if _covers(now, soft) else now, now))
            if not _covers(now, least):
                left = left or name
    try:
        with open("/proc/self/oom_score_adj", "r+", encoding="ascii") as f:  # first in line when memory runs out
            if int(f.read()) > 0:
                f.seek(0)
                f.write("0")
    except (OSError, ValueError):
        pass
    return left
