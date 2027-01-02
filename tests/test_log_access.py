"""deploy/log-access.sh: read access goes to the file that really is at the path, and to nothing else."""
import os
import pwd
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
LIB = ROOT / "deploy" / "log-access.sh"
# Who stands in for the logwatch user: root can become anybody, and anybody else only themselves.
USER = "nobody" if os.getuid() == 0 else pwd.getpwuid(os.getuid()).pw_name


class Lib:
    """log-access.sh for USER, with a setfacl that only notes which file it was given."""

    def __init__(self, tmp):
        self.calls = tmp / "calls"
        self.calls.write_text("")
        self.lib = tmp / "log-access.sh"
        self.lib.write_text(LIB.read_text().replace('USER = "logwatch"', f'USER = "{USER}"'))
        (tmp / "bin").mkdir()
        fake = tmp / "bin" / "setfacl"
        fake.write_text(f'#!/bin/sh\necho "$2 $(readlink -f "$3")" >>{self.calls}\n')
        fake.chmod(0o755)
        self.env = {**os.environ, "PATH": f"{tmp}/bin:{os.environ['PATH']}"}

    def sh(self, command, path):
        code = f'run() {{ "$@"; }}; note() {{ echo "note: $*"; }}; . "$1"; {command} "$2"'
        return subprocess.run(["sh", "-euc", code, "sh", str(self.lib), str(path)], env=self.env,
                              stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)

    def grant(self, path):
        """(what was printed, the files that got read access)"""
        r = self.sh("grant_read", path)
        assert r.returncode == 0, r.stderr
        rows = [line.split(" ", 1) for line in self.calls.read_text().splitlines()]
        return r.stdout, [target for entry, target in rows if entry == "u:logwatch:r" or entry == f"u:{USER}:r"]

    def state(self, path):
        r = self.sh("log_state", path)
        assert r.returncode == 0, r.stderr
        return r.stdout.strip()


@pytest.fixture
def lib(tmp_path):
    return Lib(tmp_path)


@pytest.fixture
def app(tmp_path):
    (tmp_path / "logs" / "app").mkdir(parents=True)
    log = tmp_path / "logs" / "app" / "app.log"
    log.write_text("")
    log.chmod(0)
    (tmp_path / "other").mkdir()
    (tmp_path / "other" / "app.log").write_text("x")
    return log


def test_an_ordinary_log_gets_read_access(lib, app):
    assert lib.grant(app)[1] == [str(app)]


def test_a_symbolic_link_is_refused(lib, app, tmp_path):
    app.unlink()
    app.symlink_to(tmp_path / "other" / "app.log")
    out, granted = lib.grant(app)
    assert granted == [] and lib.calls.read_text() == "" and f"{app} is a symbolic link" in out


def test_a_symbolic_link_in_the_path_is_refused(lib, app, tmp_path):
    app.unlink()
    app.parent.rmdir()
    app.parent.symlink_to(tmp_path / "other")
    out, granted = lib.grant(app)
    assert granted == [] and lib.calls.read_text() == "" and f"{app.parent} is a symbolic link" in out


def test_a_file_with_a_second_name_or_of_another_kind_is_refused(lib, app, tmp_path):
    os.link(tmp_path / "other" / "app.log", app.parent / "hard.log")
    os.mkfifo(app.parent / "fifo.log")
    (app.parent / "dir.log").mkdir()
    for name in ("hard.log", "fifo.log", "dir.log"):
        out, granted = lib.grant(app.parent / name)
        assert granted == [] and lib.calls.read_text() == "" and "not an ordinary file with one name" in out
    out, granted = lib.grant(f"{app.parent}/../app/app.log")
    assert granted == [] and "not a plain absolute path" in out


def test_the_grant_names_the_open_file_and_not_the_path(lib, app, tmp_path):
    fake = tmp_path / "bin" / "setfacl"
    fake.write_text(f'#!/bin/sh\n[ -e {app}.1 ] || {{ mv {app} {app}.1; ln -s {tmp_path}/other/app.log {app}; }}\n' + fake.read_text())
    assert lib.grant(app)[1] == [f"{app}.1"]  # replaced just before: the file that was checked gets it


def test_a_dry_run_prints_the_commands_and_runs_none(lib, app):
    r = lib.sh('run() { echo "+ $*"; }; DRY_RUN=1; grant_read', app)
    assert r.returncode == 0 and lib.calls.read_text() == ""
    lines = r.stdout.splitlines()
    assert lines[-1] == f"+ setfacl -m u:{USER}:r {app}"
    assert all(line.startswith(f"+ setfacl -m u:{USER}:x /") for line in lines[:-1])
    link = app.parent / "link.log"
    link.symlink_to(app)
    assert f"{link} is a symbolic link" in lib.sh("DRY_RUN=1; grant_read", link).stdout


# -- what the callers go by ----------------------------------------------------------------


def test_state_of_a_log(lib, app, tmp_path):
    other = tmp_path / "other" / "app.log"
    (app.parent / "link.log").symlink_to(app)
    (app.parent / "ok.log").symlink_to(other)
    if os.getuid() == 0:  # pytest's directories are root's alone
        for d in (tmp_path, *tmp_path.parents):
            if d.stat().st_uid == 0 and d != d.parent:
                d.chmod(d.stat().st_mode | 0o011)
        for d in (app.parent, app.parent.parent, other.parent):
            d.chmod(0o755)
    assert lib.state(app) == "unreadable"
    assert lib.state(other) == "readable"
    assert lib.state(app.parent / "ok.log") == "readable"  # logwatch follows the links it can follow anyway
    assert lib.state(app.parent / "none.log") == "missing"
    assert lib.state(app.parent / "link.log").startswith(f"refused: {app.parent}/link.log is a symbolic link")
    app.unlink()
    assert lib.state(app.parent / "link.log").startswith("refused: ")


def test_only_an_unreadable_ordinary_file_is_offered_or_granted():
    for name in ("install.sh", "update-sources.sh"):
        text = (ROOT / "deploy" / name).read_text()
        before, grant = text.split("grant_read ", 1)
        assert "grant_read " not in grant
        last = [line.strip() for line in before.splitlines() if line.strip().endswith(")") and "$" not in line][-1]
        assert last == "unreadable)", name


# -- nothing that runs as logwatch gets root's terminal ------------------------------------


def on_a_terminal(code, *args, env=None):
    """Run sh code on a terminal of its own, and return what it printed there."""
    spawn = "import os, pty, sys; sys.exit(os.waitstatus_to_exitcode(pty.spawn(sys.argv[1:])))"
    return subprocess.run([sys.executable, "-c", spawn, "sh", "-c", code, "sh", *map(str, args)], env=env,
                          stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)


def test_the_probe_does_not_hold_the_terminal(lib):
    assert "has a terminal" in on_a_terminal(": </dev/tty && echo has a terminal").stdout
    r = on_a_terminal('run() { "$@"; }; . "$1"; log_state /dev/tty', lib.lib, env=lib.env)
    assert r.stdout.startswith("refused: it is not an ordinary file"), r.stdout


def test_the_probe_has_no_terminal_open(lib, tmp_path):
    text = lib.lib.read_text()
    assert text.count("            attempt()\n") == 1
    lib.lib.write_text(text.replace("attempt()\n", "os.write(9, repr([os.isatty(n) for n in (0, 1, 2)]).encode())\n"))
    on_a_terminal('. "$1"; log_state / 9>"$2"', lib.lib, tmp_path / "report", env=lib.env)
    assert (tmp_path / "report").read_text() == "[False, False, False]"


@pytest.mark.parametrize("name,status", [("install.sh", 0), ("update-sources.sh", 3)])
def test_the_config_check_does_not_hold_the_terminal(lib, tmp_path, name, status):
    [line] = [l for l in (ROOT / "deploy" / name).read_text().splitlines() if "check-config $" in l and "sh -c" in l]
    fake = tmp_path / "bin" / "su"
    fake.write_text('#!/bin/sh\n(: </dev/tty) 2>/dev/null && echo HELD\nfor n in 0 1 2; do [ ! -t $n ] || echo HELD; done\n'
                    f'echo "su $*"\nexit {status}\n')
    fake.chmod(0o755)
    code = f'run() {{ "$@"; }}; CONFD=/dev/null LW=lw CONF=c.yaml ETC=/e\n{line}\necho "failed"'
    out = on_a_terminal(code, env=lib.env).stdout
    assert "su logwatch -s /bin/sh -c lw check-config " in out and "HELD" not in out
    assert ("failed" in out) is (status != 0)
