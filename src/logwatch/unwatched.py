"""Find running services and log files that the config does not cover yet.

Read-only, and runs as the unprivileged logwatch user: it reads the same OpenRC records
as `suggest-config` and lists the directories of logs that are already declared.
"""
from __future__ import annotations

import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from .config import Config, LogFile
from .release import script_dir
from .suggest import suggest_sources

RUN_DIR = Path("/run/openrc")
INITD_DIR = Path("/etc/init.d")
OWN_LOG_DIR = "/var/log/logwatch"
UPDATE_HINT = f"sh {script_dir()}/update-sources.sh"


@dataclass(frozen=True)
class NewService:
    name: str
    logs: tuple[LogFile, ...]


@dataclass(frozen=True)
class NewLog:
    source: str  # the declared source it belongs to
    path: str
    format: str


@dataclass(frozen=True)
class Unwatched:
    services: tuple[NewService, ...] = ()
    logs: tuple[NewLog, ...] = ()

    def __bool__(self) -> bool:
        return bool(self.services or self.logs)

    def keys(self) -> list[str]:
        return [f"service:{s.name}" for s in self.services] + [f"log:{l.path}" for l in self.logs]

    def labels(self) -> list[str]:
        return [s.name for s in self.services] + [l.path for l in self.logs]


def guess_format(path: str) -> str:
    return "combined" if "access" in os.path.basename(path) else "plain"


def _open_list(directory: str) -> int:
    return os.open(directory, os.O_RDONLY | os.O_DIRECTORY)


def _sibling_logs(directory: str, open_list: Callable[[str], int]) -> list[str]:
    """Other *.log files next to a declared log. Only app directories, never /var/log itself, and no links."""
    if directory in ("/", "/var/log") or directory.rstrip("/") == OWN_LOG_DIR:
        return []
    try:
        fd = open_list(directory)
    except OSError:
        return []
    try:
        names = sorted(n for n in os.listdir(fd) if n.endswith(".log"))
        return [os.path.join(directory, n) for n in names if _is_file(fd, n)]
    except OSError:
        return []
    finally:
        os.close(fd)


def _is_file(dir_fd: int, name: str) -> bool:
    try:
        return stat.S_ISREG(os.stat(name, dir_fd=dir_fd, follow_symlinks=False).st_mode)
    except OSError:
        return False


def find_unwatched(
    config: Config, run_dir: Path = RUN_DIR, initd_dir: Path = INITD_DIR, open_list: Callable[[str], int] = _open_list,
) -> Unwatched:
    """`open_list` opens a directory for listing, or raises OSError. root_helper.py passes one that follows no link."""
    ignored = set(config.not_watched)
    declared = {lf.path for s in config.sources for lf in s.logs}
    owner: dict[str, str] = {}  # running service name -> declared source name
    for s in config.sources:
        owner.setdefault(s.name, s.name)
        if s.service:
            owner[s.service] = s.name

    def wanted(path: str) -> bool:
        if not path.isprintable():  # shown on a terminal and in notifications: no control characters
            return False
        return path not in declared and path not in ignored and not path.startswith(OWN_LOG_DIR + "/")

    services: list[NewService] = []
    logs: dict[str, NewLog] = {}
    for found in suggest_sources(run_dir, initd_dir):
        name = found["name"]
        if name in ignored:
            continue
        paths = [(lf["path"], lf["format"]) for lf in found["logs"] if wanted(lf["path"])]
        if name not in owner:
            services.append(NewService(name, tuple(LogFile(p, f) for p, f in paths)))  # type: ignore[arg-type]
        else:
            for p, f in paths:
                logs.setdefault(p, NewLog(owner[name], p, f))

    for s in config.sources:
        for directory in sorted({os.path.dirname(lf.path) for lf in s.logs}):
            for p in _sibling_logs(directory, open_list):
                if wanted(p):
                    logs.setdefault(p, NewLog(s.name, p, guess_format(p)))

    return Unwatched(tuple(services), tuple(sorted(logs.values(), key=lambda l: (l.source, l.path))))
