"""What logwatch-root and the logwatch that it restarts run with: timers, resource limits, CPUs, and nice value.

These belong to a process, not to its user, and doas and exec keep them. The launcher calls reset() before it
imports anything else, so this module keeps to three modules of the standard library. That leaves two as they
are: the I/O priority, which has no call there, and the scheduling policy, whose call musl does not implement.
"""
from __future__ import annotations

import os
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
    # It can work with any value of these.
    ("CORE", 0, 0, 0),
    ("MEMLOCK", 8 * _MB, 8 * _MB, 0),
    ("MSGQUEUE", 819200, 819200, 0),
    ("RTPRIO", 0, 0, 0),
    ("NICE", 0, 0, 0),
)


def _covers(limit: int, needed: int) -> bool:
    return limit == _ALL or (needed != _ALL and limit >= needed)


def reset() -> str | None:
    """Set them. Returns the name of a limit that is too low to work with and cannot be raised."""
    for sig in ENDING:
        signal.signal(sig, signal.SIG_IGN)
    for timer in (signal.ITIMER_REAL, signal.ITIMER_VIRTUAL, signal.ITIMER_PROF):
        signal.setitimer(timer, 0)
    try:
        os.sched_setaffinity(0, range(1024))  # all there are: the kernel drops the rest, and those outside its cpuset
    except OSError:
        pass
    try:
        os.setpriority(os.PRIO_PROCESS, 0, 0)  # not allowed in an unprivileged container, if it is higher now
    except OSError:
        pass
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
