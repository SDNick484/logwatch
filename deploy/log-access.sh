# shellcheck shell=sh
# Shared by install.sh and update-sources.sh. Sourced, not run.
# The caller defines run (prints, then runs a command) and note (prints a message).

# log_access state|plan|grant PATH: the work behind the two functions below, in Python because a shell
# cannot open a path one component at a time. It runs as root, from root's own files only.
log_access() {
	python3 -IB - "$@" <<'EOF_PY'
import os
import pwd
import stat
import subprocess
import sys

USER = "logwatch"


class Refused(Exception):
    pass


def walk(path):
    """[(open file, path)] for each directory below / and for the log itself. No part may be a link."""
    if not path.startswith("/") or path.startswith("//") or os.path.normpath(path) != path:
        raise Refused("it is not a plain absolute path")
    held, at, fd = [], "", os.open("/", os.O_PATH)
    for part in path.split("/")[1:]:
        at += "/" + part
        fd = os.open(part, os.O_PATH | os.O_NOFOLLOW, dir_fd=fd)
        if stat.S_ISLNK(os.fstat(fd).st_mode):
            raise Refused(f"{at} is a symbolic link; declare the real path in the config")
        held.append((fd, at))
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        raise Refused("it is not an ordinary file with one name")
    return held


def allowed(attempt):
    """Whether USER can do it, by trying: mode bits alone would miss an ACL. The child that tries has a
    session of its own and no terminal, and runs no other program."""
    pid = os.fork()
    if pid == 0:
        try:
            os.setsid()
            null = os.open("/dev/null", os.O_RDWR)
            for fd in (0, 1, 2):
                os.dup2(null, fd)
            user = pwd.getpwnam(USER)
            if os.getuid() != user.pw_uid:
                os.initgroups(USER, user.pw_gid)
                os.setgid(user.pw_gid)
                os.setuid(user.pw_uid)
            attempt()
            os._exit(0)
        finally:
            os._exit(1)
    return os.waitpid(pid, 0)[1] == 0


def state(path):
    if allowed(lambda: os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOCTTY)):
        return "readable"
    try:
        walk(path)
    except FileNotFoundError:
        return "missing"
    except Refused as e:
        return f"refused: {e}"
    except OSError as e:
        return f"refused: {e.strerror}"
    return "unreadable"


def setfacl(entry, fd, path, dry_run):
    """On the open file, which is the one that was checked."""
    print(f"+ setfacl -m u:{USER}:{entry} {path}", flush=True)
    if dry_run:
        return
    done = subprocess.run(["setfacl", "-m", f"u:{USER}:{entry}", f"/proc/self/fd/{fd}"], pass_fds=[fd])
    if done.returncode != 0:
        raise Refused(f"setfacl failed on {path}")


def grant(path, dry_run):
    *directories, log = walk(path)
    for fd, at in directories:
        if not allowed(lambda: os.fchdir(fd)):
            setfacl("x", fd, at, dry_run)
    setfacl("r", *log, dry_run)


if sys.argv[1] == "state":
    print(state(sys.argv[2]))
else:
    try:
        grant(sys.argv[2], dry_run=sys.argv[1] == "plan")
    except (Refused, OSError) as e:
        sys.exit(f"   refused: {getattr(e, 'strerror', None) or e}")
EOF_PY
}

# log_state PATH prints one of:
#   readable      logwatch can read it, through links too if the path has any
#   missing       there is no such file (yet)
#   unreadable    an ordinary file that logwatch cannot read: grant_read can change that
#   refused: WHY  grant_read would refuse it: a symbolic link somewhere in the path, a second hard
#                 link, or not a regular file
log_state() {
	log_access state "$1" || echo "refused: cannot look at it"
}

# Give logwatch read on one file: read on the file, traverse on each directory above it. Only on
# what really is at that path. No symbolic link is followed, in any part of it. It prints each setfacl,
# and with DRY_RUN=1 runs none.
grant_read() {
	command -v setfacl >/dev/null 2>&1 || run apk add --no-cache acl
	_how=grant
	[ "${DRY_RUN:-0}" -eq 0 ] || _how=plan
	log_access "$_how" "$1" 2>&1 || note "no access given to $1"
}
