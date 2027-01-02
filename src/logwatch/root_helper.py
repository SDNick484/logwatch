"""logwatch-root: the one thing in this repo that writes, for a tap on a phone. Runs as root through doas.

    logwatch-root watch     add one unwatched service or log to the config
    logwatch-root ignore    put it under not_watched: instead

The single-use token comes on standard input, so that the two doas rules can name the complete command
line (doas matches arguments literally, and could not limit a token given as one).

The caller is the logwatch user, and everything that user can write is hostile here, the pending item
included: a taken-over logwatch can write any token and any item, and change a file while it is read. So the
pending item only selects. What is written comes from this program's own scan of OpenRC's records and of
the directories the config already declares, and it must pass the checks below as well. The worst a hostile
caller can do is approve something that the scan really offers, MAX_PER_DAY times a day.

deploy/install.sh --approvals copies this module and the few it imports to /usr/local/lib/logwatch-root. Root never
runs the copy in the release tree, which changes on every deploy. It therefore imports nothing but the
standard library, PyYAML, and modules on the installer's list (tests/test_root_helper.py checks that).

It grants no file access, runs no shell, and does not open logwatch's database: SQLite on a file that
another user controls follows that user's journal and WAL files.
"""
from __future__ import annotations

import errno
import fcntl
import hashlib
import hmac
import json
import math
import os
import pwd
import re
import secrets
import select
import signal
import stat
import struct
import subprocess
import sys
import time
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Callable, Iterator

from . import limits
from .config import Config, ConfigError, parse_config
from .unwatched import NewLog, NewService, find_unwatched
from .update import EditError, Plan, apply_plan, read_acl, write_acl

VERBS = ("watch", "ignore")
USER = "logwatch"
MAX_PER_DAY = 5  # changes in any 24 hours, counted in LEDGER_DIR
CONFIG = "/etc/logwatch/config.yaml"
LEDGER_DIR = "/var/lib/logwatch-root"  # root only: the logwatch user cannot reset the count
VAR_RUN = ("/var/run", "/run")  # the one link a pid file's path may go through, and where it has to lead
PENDING = "approval.json"  # in state_dir, written by approvals.py
PYTHONS = ("/opt/logwatch/current/venv/bin/python", "/opt/logwatch/venv/bin/python")
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8"}
SYSTEM_DIRS = ("/", "/etc", "/root", "/run", "/var", "/var/log", "/var/log/audit", "/var/log/journal", "/var/log/logwatch")

MAX_PENDING_BYTES = 8192
MAX_FILE_BYTES = 1024 * 1024
MAX_LIFE_S = 31 * 86400  # the config allows 30 days at most
LEDGER_KEEP_S = 2 * MAX_LIFE_S  # longer than any token lives, so a used one is never forgotten too early
TOKEN_WAIT_S = 5.0
LOCK_WAIT_S = 10.0
CHECK_S = 30.0
REAP_WAIT_S = 5.0
RESTART_DELAY_S = 3.0  # lets the caller, which the restart stops, record the answer first

_TOKEN = re.compile(r"[0-9a-f]{32}")
_NAME = re.compile(r"[A-Za-z0-9._-]{1,100}")
_IGNORED = (signal.SIGINT, signal.SIGQUIT, signal.SIGHUP, signal.SIGTERM, signal.SIGTSTP, signal.SIGTTIN, signal.SIGTTOU)


class Refused(Exception):
    """Nothing is changed (or it was put back). The text goes to the owner."""


# -- files ------------------------------------------------------------------------------


def _open_dir(path: str) -> int:
    """A directory, opened one component at a time from / so that no part of the path may be a symlink."""
    if not path.startswith("/") or os.path.normpath(path) != path or path.startswith("//"):
        raise Refused(f"{path} is not a plain absolute path")
    fd = os.open("/", os.O_PATH | os.O_DIRECTORY)
    for part in path.split("/"):
        if not part:
            continue
        try:
            deeper = os.open(part, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
        except OSError as e:
            link = e.errno in (errno.ELOOP, errno.ENOTDIR)
            raise Refused(f"{path}: {'part of the path is a symbolic link' if link else e.strerror}") from e
        finally:
            os.close(fd)
        fd = deeper
    return fd


def _open_list(path: str) -> int:
    """The directory of a declared log, for find_unwatched, which passes over one that raises OSError. One
    behind a link is passed over, so the answer is the same wherever that leads."""
    try:
        dir_fd = _open_dir(os.path.normpath(path))  # an odd spelling is refused later, by _check_log
    except Refused as e:
        raise OSError(errno.ELOOP, str(e)) from e
    try:
        return os.open(".", os.O_RDONLY | os.O_DIRECTORY, dir_fd=dir_fd)
    finally:
        os.close(dir_fd)


def _read_at(dir_fd: int, name: str, what: str, limit: int) -> tuple[bytes, os.stat_result, bytes | None]:
    """The bytes of a regular file that is not a symlink, and the stat and the ACL of that same open file."""
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)  # a FIFO must not hang us
    except OSError as e:
        raise Refused(f"cannot read {what}: {e.strerror}") from e
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise Refused(f"{what} is not a regular file")
        data = b""
        while len(data) <= limit and (chunk := os.read(fd, limit + 1 - len(data))):
            data += chunk
        acl = read_acl(fd)
    finally:
        os.close(fd)
    if len(data) > limit:
        raise Refused(f"{what} is too large")
    return data, st, acl


def _write_at(dir_fd: int, name: str, data: bytes, like: os.stat_result | None = None, acl: bytes | None = None) -> None:
    """Create `name`, which must not exist, with the owner and mode of `like` and this ACL, and get it on the disk."""
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=dir_fd)
    try:
        if like is not None:
            os.fchown(fd, like.st_uid, like.st_gid)
            write_acl(fd, acl)
            os.fchmod(fd, stat.S_IMODE(like.st_mode))
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view):]
        os.fsync(fd)
    except BaseException:
        os.unlink(name, dir_fd=dir_fd)
        raise
    finally:
        os.close(fd)


def _rename(dir_fd: int, old: str, new: str) -> None:
    os.rename(old, new, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)


def _sync(dir_fd: int) -> None:
    """Get a rename on the disk."""
    fd = os.open(".", os.O_RDONLY | os.O_DIRECTORY, dir_fd=dir_fd)  # fsync needs more than O_PATH
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _sweep(dir_fd: int, prefix: str) -> None:
    """Remove the temporary files of an earlier run that was cut short. Only with the lock held, and only in a
    directory that nobody but root can write."""
    ours = re.compile(re.escape(prefix) + r"[0-9a-f]{16}")
    fd = os.open(".", os.O_RDONLY | os.O_DIRECTORY, dir_fd=dir_fd)  # so does listing it
    try:
        for name in os.listdir(fd):
            if ours.fullmatch(name) and stat.S_ISREG(os.stat(name, dir_fd=fd, follow_symlinks=False).st_mode):
                os.unlink(name, dir_fd=fd)
    except OSError:
        pass  # they are in nobody's way
    finally:
        os.close(fd)


def _only_ours(st: os.stat_result, owner: int, what: str) -> None:
    if st.st_uid != owner or st.st_mode & 0o022:
        raise Refused(f"{what} must belong to root and be writable by nobody else")


# -- what it runs -----------------------------------------------------------------------


def check_config(config: str) -> str | None:
    """`logwatch check-config`, as the logwatch user and with the deployed code. None when it passes.

    It guards against mistakes: a config that the running logwatch would not load. It is no check on a hostile
    caller, who is the same user and can make it pass or fail. What a caller may change is decided before it.
    """
    python = next((p for p in PYTHONS if os.path.exists(p)), None)
    if python is None:
        return "logwatch is not installed"
    pw = pwd.getpwnam(USER)
    end = time.monotonic() + CHECK_S
    try:
        with _alarm(CHECK_S):  # Popen waits for the exec, and by then the process is the logwatch user's to stop
            proc = subprocess.Popen(
                [python, "-I", "-m", "logwatch", "check-config", config],
                user=pw.pw_uid, group=pw.pw_gid, extra_groups=os.getgrouplist(USER, pw.pw_gid),
                env=ENV, cwd="/", stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                start_new_session=True,
            )
    except TimeoutError:
        return "it did not finish in time"
    return _verdict(proc, end - time.monotonic())


@contextmanager
def _alarm(seconds: float) -> Iterator[None]:
    """Raise TimeoutError if the body takes longer. Main thread only."""
    def ring(signum, frame):  # noqa: ARG001
        raise TimeoutError

    before = signal.signal(signal.SIGALRM, ring)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, before)


def _verdict(proc: subprocess.Popen, timeout: float) -> str | None:
    """Wait for it. Its output is the logwatch user's: kept short, and never waited for past the timeout."""
    assert proc.stdout is not None
    fd, end, tail = proc.stdout.fileno(), time.monotonic() + timeout, b""
    try:
        while True:
            if not select.select([fd], [], [], max(0.0, end - time.monotonic()))[0]:
                return "it did not finish in time"
            chunk = os.read(fd, 4096)
            if not chunk:
                break
            tail = (tail + chunk)[-4096:]
        code = proc.wait(timeout=max(0.1, end - time.monotonic()))
    except subprocess.TimeoutExpired:
        return "it did not finish in time"
    finally:
        if proc.returncode is None:
            os.killpg(proc.pid, signal.SIGKILL)  # its own session, and not reaped yet, so the id is still its
            try:
                proc.wait(timeout=REAP_WAIT_S)
            except subprocess.TimeoutExpired:
                pass  # its user can keep it from being reaped; init takes it over when we exit
        proc.stdout.close()
    if code == 0:
        return None
    lines = tail.decode("utf-8", "replace").split("\n")
    last = next((l for l in reversed(lines) if l.strip()), "")
    return "".join(c for c in last if c.isprintable())[:200] or f"exit status {code}"


def restart_service(run_dir: str) -> bool:
    """Restart logwatch a moment from now, from a process that outlives the service it stops.

    False when the service is not running: then a restart would start something the owner stopped.
    """
    if not os.path.lexists(f"{run_dir}/started/{USER}"):
        return False
    pid = os.fork()
    if pid == 0:
        try:
            os.setsid()
            if os.fork():
                os._exit(0)
            null = os.open("/dev/null", os.O_RDWR)
            for fd in (0, 1, 2):  # the caller reads our standard output to its end
                os.dup2(null, fd)
            time.sleep(RESTART_DELAY_S)
            os.umask(0o022)
            for sig in signal.valid_signals() - {signal.SIGKILL, signal.SIGSTOP}:
                signal.signal(sig, signal.SIG_DFL)  # an ignored one survives an exec, ours and the caller's
            os.execve("/sbin/rc-service", ["rc-service", USER, "restart"], ENV)
        finally:
            os._exit(127)
    os.waitpid(pid, 0)
    return True


def _user_ids() -> tuple[int, set[int]]:
    """The logwatch user's id, and the ids of its groups."""
    pw = pwd.getpwnam(USER)
    return pw.pw_uid, {pw.pw_gid, *os.getgrouplist(USER, pw.pw_gid)}


@dataclass(frozen=True)
class Host:
    """Where things are. main() uses the defaults, and nothing a caller controls can change them."""

    config: str = CONFIG
    ledger_dir: str = LEDGER_DIR
    run_dir: str = "/run/openrc"
    initd_dir: str = "/etc/init.d"
    proc_dir: str = "/proc"
    system_dirs: tuple[str, ...] = SYSTEM_DIRS
    owner: int = 0
    check: Callable[[str], str | None] = check_config
    restart: Callable[[str], bool] = restart_service
    now: Callable[[], float] = time.time
    user_ids: Callable[[], tuple[int, set[int]]] = _user_ids
    pending_owner: Callable[[], int] = lambda: _user_ids()[0]


# -- the checks -------------------------------------------------------------------------


def _pending(host: Host, config: Config, token: str) -> tuple[str, str]:
    """(kind, item) that logwatch's state holds for this token. Only a choice: see _find."""
    unreadable = "the pending item is not readable"  # all it says: the caller decides what is at that path
    try:
        dir_fd = _open_dir(config.state_dir.rstrip("/"))
        try:
            raw, st, _ = _read_at(dir_fd, PENDING, "the pending item", MAX_PENDING_BYTES)
        finally:
            os.close(dir_fd)
    except (Refused, OSError) as e:
        raise Refused(unreadable) from e
    if st.st_nlink != 1 or st.st_uid != host.pending_owner():
        raise Refused(unreadable)
    try:
        data = json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError) as e:
        raise Refused(unreadable) from e
    if not isinstance(data, dict) or set(data) != {"token", "kind", "item", "expires"}:
        raise Refused(unreadable)
    held, kind, item, expires = data["token"], data["kind"], data["item"], data["expires"]
    if not (isinstance(held, str) and _TOKEN.fullmatch(held) and kind in ("service", "log") and isinstance(item, str)
            and type(expires) in (int, float) and math.isfinite(expires)):
        raise Refused(unreadable)
    if not hmac.compare_digest(held, token):
        raise Refused("the token is unknown")
    if not 0 < expires - host.now() <= MAX_LIFE_S:
        raise Refused("the token has expired")
    return kind, item


def _can_write(st: os.stat_result, acl: bytes | None, uid: int, gids: set[int]) -> bool:
    """Whether this user can write, or make writable, what has this stat and access ACL. In doubt, yes: every
    entry that names the user or one of its groups counts, not only the one the kernel would go by."""
    if st.st_uid == uid:
        return True
    if acl is None:
        return bool(st.st_mode & stat.S_IWGRP and st.st_gid in gids or st.st_mode & stat.S_IWOTH)
    # linux/posix_acl_xattr.h: a version, then (tag, permissions, id) for each entry
    entries = list(struct.iter_unpack("<HHI", acl[4:]))
    mask = next((perm for tag, perm, _ in entries if tag == 0x10), 7)
    for tag, perm, who in entries:
        named = (tag == 0x02 and who == uid) or (tag == 0x04 and st.st_gid in gids) or (tag == 0x08 and who in gids)
        if (named and perm & mask & 2) or (tag == 0x20 and perm & 2):
            return True
    return False


def _check_log(host: Host, path: str, declared: set[str] | None) -> None:
    """Refuse a log path unless it is a plain *.log file in an app's own directory.

    `declared`: the directories of the logs the config already has; None for a log that OpenRC's own
    records name for a service, which has a directory of its own.
    """
    directory = os.path.dirname(path)
    if (not path.endswith(".log") or not path.isprintable() or not path.startswith("/") or path.startswith("//")
            or os.path.normpath(path) != path):
        raise Refused("it is not a plain path to a .log file")
    if directory in host.system_dirs:
        raise Refused("it is in a system log directory")
    if declared is not None and directory not in declared:
        raise Refused("it is not beside a log that is already watched")
    dir_fd = _open_dir(directory)
    try:
        st = os.fstat(dir_fd)
        if st.st_mode & stat.S_IWOTH:
            raise Refused("anyone can write to its directory")
        if _can_write(st, read_acl(f"/proc/self/fd/{dir_fd}"), *host.user_ids()):  # no xattr call takes an O_PATH fd
            raise Refused("logwatch can write to its directory")
        for system in host.system_dirs:  # the same place under another name, such as a bind mount
            try:
                if os.path.samestat(st, os.stat(system)):
                    raise Refused("it is in a system log directory")
            except OSError:
                continue
        try:
            fd = os.open(os.path.basename(path), os.O_PATH | os.O_NOFOLLOW, dir_fd=dir_fd)
        except OSError as e:
            raise Refused(f"cannot look at it: {e.strerror}") from e
        try:
            st = os.fstat(fd)
        finally:
            os.close(fd)
    finally:
        os.close(dir_fd)
    if stat.S_ISLNK(st.st_mode):
        raise Refused("it is a symbolic link")
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        raise Refused("it is not an ordinary file with one name")


def _open_pidfile(path: str) -> int:
    path = re.sub("/+", "/", path)
    link, target = VAR_RUN
    if path.startswith(f"{link}/") and os.path.islink(link):
        if os.path.normpath(os.path.join(os.path.dirname(link), os.readlink(link))) == target:
            path = target + path[len(link):]
    directory, name = os.path.split(path)
    dir_fd = _open_dir(directory)
    try:
        return os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
    finally:
        os.close(dir_fd)


def _running(host: Host, name: str) -> bool:
    """Marked started by OpenRC, and every pid it recorded is alive (as OpenRCProbe decides it)."""
    if not os.path.lexists(f"{host.run_dir}/started/{name}"):
        return False
    try:
        records = sorted(Path(host.run_dir, "daemons", name).iterdir())
        pidfiles = [l.split("=", 1)[1] for r in records for l in r.read_text(errors="replace").splitlines()
                    if l.startswith("pidfile=/")]
        for pidfile in pidfiles:  # written by the daemon, perhaps in a directory of its own user
            fd = _open_pidfile(pidfile)
            try:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    return False
                pid = int(os.read(fd, 32).split()[0])
            finally:
                os.close(fd)
            if pid <= 0 or not os.path.exists(f"{host.proc_dir}/{pid}"):
                return False
    except (Refused, OSError, ValueError, IndexError):
        return False
    return True


def _find(host: Host, config: Config, kind: str, item: str) -> tuple[NewService | NewLog, int]:
    """The item as our own scan sees it now, checked, and how many of a service's logs were left out."""
    found = find_unwatched(config, Path(host.run_dir), Path(host.initd_dir), _open_list)
    if kind == "log":
        log = next((l for l in found.logs if l.path == item), None)
        if log is None:
            raise Refused("it is gone, or it is already watched or ignored")
        _check_log(host, log.path, {os.path.dirname(lf.path) for s in config.sources for lf in s.logs})
        return log, 0
    svc = next((s for s in found.services if s.name == item), None)
    if svc is None or not _NAME.fullmatch(svc.name):
        raise Refused("it is gone, or it is already watched or ignored")
    if not os.path.isfile(f"{host.initd_dir}/{svc.name}"):
        raise Refused("it has no init script")
    if not _running(host, svc.name):
        raise Refused("it is not running")
    good = []
    for lf in svc.logs:
        try:
            _check_log(host, lf.path, None)
            good.append(lf)
        except Refused:
            pass  # the service is still worth watching; the owner is told that a log needs a terminal
    return NewService(svc.name, tuple(good)), len(svc.logs) - len(good)


# -- the count --------------------------------------------------------------------------


def _lock(dir_fd: int) -> int:
    fd = os.open("lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600, dir_fd=dir_fd)
    end = time.monotonic() + LOCK_WAIT_S
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return fd
        except BlockingIOError:
            if time.monotonic() >= end:
                os.close(fd)
                raise Refused("another approval is being applied") from None
            time.sleep(0.1)


def _ledger(host: Host, dir_fd: int, token: str) -> list[dict]:
    """Earlier changes. Refuses when the day's are used up, on a token used before, and on an unreadable file."""
    try:
        os.stat("ledger.json", dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        return []
    raw, st, _ = _read_at(dir_fd, "ledger.json", "the record of earlier approvals", MAX_FILE_BYTES)
    _only_ours(st, host.owner, "the record of earlier approvals")
    now = host.now()
    try:
        entries = [e for e in json.loads(raw) if float(e["at"]) > now - LEDGER_KEEP_S]
        used = {e["token"] for e in entries}
        today = sum(1 for e in entries if float(e["at"]) > now - 86400)  # a clock set back counts more, not less
    except (ValueError, KeyError, TypeError, RecursionError) as e:
        raise Refused("the record of earlier approvals is not readable") from e
    if _digest(token) in used:
        raise Refused("the token was used before")
    if today >= MAX_PER_DAY:
        raise Refused(f"{MAX_PER_DAY} approvals were applied in the last 24 hours, which is the limit")
    return entries


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def _record(host: Host, dir_fd: int, entries: list[dict], token: str, verb: str, key: str) -> None:
    entries = [*entries, {"at": host.now(), "token": _digest(token), "verb": verb, "item": key}]
    tmp = f".ledger.{secrets.token_hex(8)}"
    _write_at(dir_fd, tmp, json.dumps(entries, indent=1).encode("ascii"))
    _rename(dir_fd, tmp, "ledger.json")
    _sync(dir_fd)


# -- the change -------------------------------------------------------------------------


def _same_file(a: os.stat_result, b: os.stat_result) -> bool:
    return (a.st_dev, a.st_ino, a.st_mtime_ns, a.st_size) == (b.st_dev, b.st_ino, b.st_mtime_ns, b.st_size)


def _replace(host: Host, dir_fd: int, name: str, old: bytes, st: os.stat_result, acl: bytes | None, new: bytes) -> str:
    """Back up, swap the new config in, and run check-config. Puts the old one back if that fails."""
    def current() -> os.stat_result:
        return os.stat(name, dir_fd=dir_fd, follow_symlinks=False)

    stamp = f"{name}.bak-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
    for backup in (stamp, *(f"{stamp}-{n}" for n in range(2, 10))):
        try:
            _write_at(dir_fd, backup, old, st, acl)
            break
        except FileExistsError:
            continue
    else:
        raise Refused("could not name a backup file")
    tmp, made = f".{name}.{secrets.token_hex(8)}", False
    try:
        _write_at(dir_fd, tmp, new, st, acl)
        made = True
        ours = os.stat(tmp, dir_fd=dir_fd, follow_symlinks=False)
        if not _same_file(current(), st):
            raise Refused("the config was edited at the same time")
        _rename(dir_fd, tmp, name)
    except BaseException:
        if made:
            os.unlink(tmp, dir_fd=dir_fd)
        if _same_file(current(), st):  # not replaced, so there is nothing to go back to
            os.unlink(backup, dir_fd=dir_fd)
        raise
    # The new config is in place. From here on, whatever goes wrong puts the old one back.
    try:
        _sync(dir_fd)
        why = host.check(host.config)
    except Exception as e:  # noqa: BLE001 - a check that cannot run has not passed
        why = getattr(e, "strerror", None) or type(e).__name__
    if why is not None:
        if not _same_file(current(), ours):
            raise Refused(f"check-config failed ({why}), and the config was edited meanwhile. It was left as it is; "
                          f"the version before the approval is {backup}")
        _rename(dir_fd, backup, name)  # the very bytes, owner, mode, and ACL, and it needs no free space
        try:
            _sync(dir_fd)
        except OSError:
            pass  # it is back; only a power cut could still undo that
        raise Refused(f"check-config failed, so the previous config is back: {why}")
    return backup


def apply(host: Host, verb: str, token: str) -> dict:
    """Apply one decision, or raise Refused."""
    if verb not in VERBS or not _TOKEN.fullmatch(token):
        raise Refused("the token is unknown")
    ledger_fd = _open_dir(host.ledger_dir)
    try:
        _only_ours(os.fstat(ledger_fd), host.owner, host.ledger_dir)
        lock_fd = _lock(ledger_fd)
        try:
            _sweep(ledger_fd, ".ledger.")
            return _locked(host, verb, token, ledger_fd)
        finally:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)  # closing is not enough while a child still has it open
            os.close(lock_fd)
    finally:
        os.close(ledger_fd)


def _locked(host: Host, verb: str, token: str, ledger_fd: int) -> dict:
    directory, name = os.path.split(host.config)
    dir_fd = _open_dir(directory)
    try:
        _only_ours(os.fstat(dir_fd), host.owner, directory)
        _sweep(dir_fd, f".{name}.")
        old, st, acl = _read_at(dir_fd, name, host.config, MAX_FILE_BYTES)
        _only_ours(st, host.owner, host.config)
        try:
            text = old.decode("utf-8")
            config = parse_config(text, host.config)
        except (ConfigError, UnicodeDecodeError) as e:
            raise Refused(f"the config does not load: {e}") from e
        if config.approvals is None:
            raise Refused("approvals are off in the config")
        entries = _ledger(host, ledger_fd, token)
        kind, item = _pending(host, config, token)
        found, left_out = _find(host, config, kind, item)
        if verb == "ignore":
            plan = Plan(ignore=[item])
        else:
            plan = Plan(services=[found]) if isinstance(found, NewService) else Plan(logs=[found])
        try:
            new = apply_plan(text, plan)
            parse_config(new, host.config)
        except (EditError, ConfigError) as e:
            raise Refused(f"the config cannot be edited safely, it needs a terminal: {e}") from e
        _record(host, ledger_fd, entries, token, verb, f"{kind}:{item}")  # before the change: a try counts
        _replace(host, dir_fd, name, old, st, acl, new.encode("utf-8"))
    finally:
        os.close(dir_fd)
    try:
        restarted = host.restart(host.run_dir)
    except OSError:
        restarted = False
    if verb == "ignore":
        return {"result": "ignored", "restarted": restarted}
    return {"result": "watched", "restarted": restarted, "logs": plan.added_paths(), "left_out": left_out}


# -- the command ------------------------------------------------------------------------


def _harden() -> str | None:
    """Undo what a process inherits from a hostile caller through doas. Arguments and ids are checked in main.

    Returns the name of a resource limit that is too low to work with and cannot be raised.
    """
    for fd in (0, 1, 2):  # a closed one would be given to the next file we open, the config perhaps
        try:
            os.fstat(fd)
        except OSError:
            os.open("/dev/null", os.O_RDWR)
    left = limits.reset()  # the launcher did this already; here for a caller that is not the launcher
    for sig in _IGNORED:  # a terminal the caller holds could send these halfway through
        signal.signal(sig, signal.SIG_IGN)
    signal.signal(signal.SIGCHLD, signal.SIG_DFL)  # if ignored, a failed check-config would read as passed
    signal.pthread_sigmask(signal.SIG_SETMASK, [])
    os.umask(0o077)
    os.chdir("/")
    os.environ.clear()
    os.environ.update(ENV)
    return left


def _read_token(fd: int = 0) -> str:
    data, end = b"", time.monotonic() + TOKEN_WAIT_S
    while len(data) < 64 and b"\n" not in data:
        if not select.select([fd], [], [], max(0.0, end - time.monotonic()))[0]:
            raise Refused("no token was given")
        chunk = os.read(fd, 64 - len(data))
        if not chunk:
            break
        data += chunk
    token = data.removesuffix(b"\n").decode("ascii", "replace")
    if not _TOKEN.fullmatch(token):
        raise Refused("the token is unknown")
    return token


def main(argv: list[str]) -> int:
    left = _harden()
    if len(argv) != 1 or argv[0] not in VERBS:
        print("usage: logwatch-root watch|ignore  (the token on standard input)", file=sys.stderr)
        return 2
    if os.getuid() != 0 or os.geteuid() != 0:
        print("logwatch-root: runs as root only, through doas", file=sys.stderr)
        return 2
    try:
        if left is not None:
            raise Refused(f"the {left} limit it was started with cannot be lifted")
        answer = apply(Host(), argv[0], _read_token())
    except Refused as e:
        answer = {"result": "refused", "reason": str(e)}
    except OSError as e:
        answer = {"result": "refused", "reason": f"the system refused: {e.strerror}"}
    except Exception as e:  # noqa: BLE001 - the owner gets an answer, and the caller no internals
        answer = {"result": "refused", "reason": f"unexpected {type(e).__name__}"}
    try:
        print(json.dumps(answer), flush=True)
    except OSError:
        pass  # the caller went away; what was done stays done
    return 0 if answer["result"] != "refused" else 1
