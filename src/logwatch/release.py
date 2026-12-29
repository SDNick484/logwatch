"""Where the running code is installed, and the commit it was built from.

Both layouts put a COMMIT file beside the venv: deploy/install.sh writes /opt/logwatch/COMMIT, and
ha-deploy's release mode writes /opt/logwatch/releases/<sha>/COMMIT. Line 1 is the full SHA. The
place is found from the running interpreter (sys.prefix is the venv), never from a fixed path.
"""
from __future__ import annotations

import os
import re
import stat
import sys
from pathlib import Path

PREFIX = "/opt/logwatch"
COMMIT_MAX = 512  # bytes: a SHA and a repo name are well under; anything bigger is the wrong file
_SHA = re.compile(rb"[0-9a-f]{40}")


def home() -> Path:
    """The directory that holds the venv. Resolved, so a process started through `current` keeps naming
    the release it started from after `current` moves on."""
    return Path(sys.prefix).resolve().parent


def read_commit(path: Path) -> str | None:
    """The 40 lowercase hex digits on line 1 of `path`, or None when it is absent or malformed. Never raises."""
    try:
        with open(path, "rb", opener=lambda p, flags: os.open(p, flags | os.O_NONBLOCK)) as f:
            if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                return None
            raw = f.read(COMMIT_MAX + 1)
    except OSError:
        return None
    first = raw.split(b"\n", 1)[0]
    return first.decode("ascii") if len(raw) <= COMMIT_MAX and _SHA.fullmatch(first) else None


def _in_release(where: Path) -> bool:
    return where.parent == Path(PREFIX) / "releases"


def command(where: Path | None = None) -> str:
    """The `logwatch` command to name in a hint: under a release the installer's venv may be gone."""
    return f"{PREFIX}/current/venv/bin/logwatch" if _in_release(where or home()) else f"{PREFIX}/venv/bin/logwatch"


def script_dir(where: Path | None = None) -> str:
    """Where the root-run helper scripts are, for the same hints."""
    return f"{PREFIX}/current/deploy" if _in_release(where or home()) else f"{PREFIX}/src/deploy"
