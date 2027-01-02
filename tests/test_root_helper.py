"""The root helper, against a fake host. Everything the logwatch user can write is hostile input here."""
import json
import os
import stat
import subprocess
import sys
import threading
import time
from dataclasses import replace
from pathlib import Path

import pytest

from logwatch import root_helper as rh
from logwatch.root_helper import Host, Refused, apply
from openrc_box import box

ROOT = Path(__file__).resolve().parent.parent
T1, T2 = "a" * 32, "b" * 32
NOW = 1_800_000_000.0
CONFIG = """\
# my config, with comments
state_dir: {state}
report_dir: {state}/reports
rules_path: /etc/logwatch/rules.yaml
llm: {{enabled: false, base_url: http://x, model: m, api_key_env: K}}
notify: {{base_url: http://x, token_env: T, service: svc}}
approvals:
  entity: sensor.logwatch_taps
sources:
  - name: tracker   # the first app
    service: tracker
    logs:
      - path: {logs}/tracker/app.log
        format: plain
"""


class Box:
    def __init__(self, tmp):
        self.tmp = tmp
        self.etc, self.state, self.logs, self.ledger = (tmp / n for n in ("etc", "state", "log", "ledger"))
        for d in (self.etc, self.state, self.logs / "tracker", self.logs / "woodshed", self.ledger):
            d.mkdir(parents=True)
            d.chmod(0o755)
        for f in ("tracker/app.log", "tracker/access.log", "woodshed/app.log"):
            (self.logs / f).write_text("")
        self.config = self.etc / "config.yaml"
        self.config.write_text(CONFIG.format(state=self.state, logs=self.logs))
        self.config.chmod(0o640)
        self.run, self.initd = box(tmp, {"woodshed": (["/bin/app", "--log-file", f"{self.logs}/woodshed/app.log"], "#!/sbin/openrc-run\n")})
        (self.run / "started").mkdir()
        (self.run / "started" / "woodshed").touch()
        (self.run / "daemons" / "woodshed" / "001").write_text(
            f"exec=/bin/app\nargv_0=/bin/app\nargv_1=--log-file\nargv_2={self.logs}/woodshed/app.log\npidfile={tmp}/app.pid\n")
        (tmp / "app.pid").write_text(f"{os.getpid()}\n")
        self.checks, self.restarts, self.failure = [], [], None
        self.host = Host(config=str(self.config), ledger_dir=str(self.ledger), run_dir=str(self.run), initd_dir=str(self.initd),
                         system_dirs=(*rh.SYSTEM_DIRS, str(self.logs)), owner=os.getuid(), check=self.check,
                         restart=self.restart, now=lambda: NOW)
        self.before = self.config.read_bytes()

    def check(self, path):
        self.checks.append(Path(path).read_text())
        return self.failure

    def restart(self, run_dir):
        self.restarts.append(run_dir)
        return True

    def pend(self, item, kind="service", token=T1, expires=NOW + 60, raw=None):
        row = {"token": token, "kind": kind, "item": str(item), "expires": expires}
        (self.state / rh.PENDING).write_text(raw if raw is not None else json.dumps(row))

    def backups(self):
        return sorted(self.etc.glob("config.yaml.bak-*"))

    def refuses(self, match, verb="watch", token=T1):
        with pytest.raises(Refused, match=match):
            apply(self.host, verb, token)
        assert self.config.read_bytes() == self.before and self.restarts == []
        assert [p.name for p in self.etc.iterdir()] == ["config.yaml"]


@pytest.fixture
def b(tmp_path):
    return Box(tmp_path)


# -- what it does -------------------------------------------------------------------------


def test_watch_adds_one_service_with_the_logs_from_openrc(b):
    b.pend("woodshed")
    log = f"{b.logs}/woodshed/app.log"
    assert apply(b.host, "watch", T1) == {"result": "watched", "restarted": True, "logs": [log], "left_out": 0}
    text = b.config.read_text()
    assert text == b.before.decode() + (f"  - name: woodshed\n    service: woodshed\n    logs:\n"
                                        f"      - path: \"{log}\"\n        format: plain\n")
    assert b.checks == [text] and len(b.restarts) == 1
    [backup] = b.backups()
    assert backup.read_bytes() == b.before
    for p in (b.config, backup):
        assert stat.S_IMODE(p.stat().st_mode) == 0o640
    assert len(list(b.etc.iterdir())) == 2  # no temporary file left


def test_watch_adds_one_log_to_the_source_beside_it(b):
    b.pend(b.logs / "tracker/access.log", "log")
    assert apply(b.host, "watch", T1)["logs"] == [f"{b.logs}/tracker/access.log"]
    assert b.config.read_text() == b.before.decode() + f"      - path: \"{b.logs}/tracker/access.log\"\n        format: combined\n"


@pytest.mark.parametrize("kind,item", [("service", "woodshed"), ("log", "tracker/access.log")])
def test_ignore_adds_to_not_watched_only(b, kind, item):
    item = item if kind == "service" else f"{b.logs}/{item}"
    b.pend(item, kind)
    assert apply(b.host, "ignore", T1) == {"result": "ignored", "restarted": True}
    config = rh.parse_config(b.config.read_text(), "x")
    assert config.not_watched == (item,) and len(config.sources) == 1
    assert len(b.backups()) == 1 and len(b.restarts) == 1


def test_the_state_cannot_say_what_to_write(b):
    b.pend("x", raw=json.dumps({"token": T1, "kind": "service", "item": "woodshed", "expires": NOW + 9,
                                "logs": ["/etc/shadow.log"]}))
    b.refuses("not readable")


# -- tokens and the pending item ------------------------------------------------------------


def test_token_must_be_the_pending_one_and_unexpired(b):
    b.pend("woodshed")
    b.refuses("unknown", token=T2)
    b.refuses("unknown", token="../../etc")
    b.refuses("unknown", verb="restart")
    for expires in (NOW, NOW - 1, NOW + rh.MAX_LIFE_S + 1):  # a caller cannot make one that lives for ever
        b.pend("woodshed", expires=expires)
        b.refuses("expired")


def test_token_works_once_even_if_the_state_offers_it_again(b):
    b.pend("woodshed")
    apply(b.host, "watch", T1)
    b.pend(b.logs / "tracker/access.log", "log")
    with pytest.raises(Refused, match="used before"):
        apply(b.host, "watch", T1)


@pytest.mark.parametrize("raw", [
    "", "null", "[]", "{}", "[" * 8000, "\xff", '{"token": 1, "kind": "log", "item": "x", "expires": 1}',
    json.dumps({"token": T1, "kind": "path", "item": "x", "expires": NOW + 1}),
    json.dumps({"token": T1, "kind": "log", "item": ["x"], "expires": NOW + 1}),
    json.dumps({"token": T1, "kind": "log", "item": "x", "expires": True}),
    json.dumps({"token": T1, "kind": "log", "item": "x", "expires": float("nan")}),
])
def test_malformed_pending_item(b, raw):
    b.pend("x", raw=raw)
    b.refuses("not readable")


def test_pending_file_is_opened_without_trust(b, tmp_path):
    pending = b.state / rh.PENDING
    b.refuses("cannot read the pending item")  # missing
    pending.write_text("x" * (rh.MAX_PENDING_BYTES + 1))
    b.refuses("too large")
    pending.unlink()
    (tmp_path / "elsewhere").write_text(json.dumps({"token": T1, "kind": "service", "item": "woodshed", "expires": NOW + 9}))
    pending.symlink_to(tmp_path / "elsewhere")
    b.refuses("cannot read the pending item")
    pending.unlink()
    os.mkfifo(pending)  # must not hang
    b.refuses("not a regular file")
    pending.unlink()
    b.state.rename(tmp_path / "moved")
    b.state.symlink_to(tmp_path / "moved")
    b.refuses("symbolic link")


# -- services -------------------------------------------------------------------------------


@pytest.mark.parametrize("item", ["nothing-like-it", "logwatch", "tracker", "../woodshed", "woodshed\n", "", "a: b"])
def test_service_the_scan_does_not_offer(b, item):
    b.pend(item)
    b.refuses("gone, or it is already")


def test_service_without_an_init_script(b):
    (b.initd / "woodshed").unlink()
    b.pend("woodshed")
    b.refuses("no init script")


def test_service_that_is_not_running(b, tmp_path):
    b.pend("woodshed")
    (tmp_path / "app.pid").write_text("0\n")
    b.refuses("not running")
    (tmp_path / "app.pid").unlink()
    b.refuses("not running")
    (tmp_path / "app.pid").write_text(f"{os.getpid()}\n")
    (b.run / "started" / "woodshed").unlink()
    b.refuses("not running", verb="ignore")


def test_service_logs_that_fail_the_checks_are_left_out(b):
    log = b.logs / "woodshed/app.log"
    log.unlink()
    log.symlink_to("/etc/passwd")
    b.pend("woodshed")
    assert apply(b.host, "watch", T1) == {"result": "watched", "restarted": True, "logs": [], "left_out": 1}
    assert "passwd" not in b.config.read_text() and "woodshed/app.log" not in b.config.read_text()


# -- log paths ------------------------------------------------------------------------------


def log_case(b, path):
    b.pend(path, "log")


def test_log_that_is_gone_or_not_offered(b):
    for path in ("/etc/shadow", "/var/log/messages.log", b.logs / "woodshed/app.log", b.logs / "tracker/gone.log",
                 b.logs / "tracker/app.log", f"{b.logs}/tracker/../tracker/access.log"):
        log_case(b, path)
        b.refuses("gone, or it is already")


def test_log_symlink_is_refused(b, tmp_path):
    (tmp_path / "secret").write_text("x")
    (b.logs / "tracker/evil.log").symlink_to(tmp_path / "secret")
    log_case(b, b.logs / "tracker/evil.log")
    b.refuses("symbolic link")
    b.refuses("symbolic link", verb="ignore")


def test_log_in_a_linked_directory_is_refused(b, tmp_path):
    (b.logs / "tracker").rename(tmp_path / "moved")
    (b.logs / "tracker").symlink_to(tmp_path / "moved")
    log_case(b, b.logs / "tracker/access.log")
    b.refuses("symbolic link")


def test_hard_link_and_open_directory_are_refused(b, tmp_path):
    (tmp_path / "secret").write_text("x")
    os.link(tmp_path / "secret", b.logs / "tracker/hard.log")
    log_case(b, b.logs / "tracker/hard.log")
    b.refuses("one name")
    (b.logs / "tracker").chmod(0o777)
    log_case(b, b.logs / "tracker/access.log")
    b.refuses("anyone can write")


def test_directory_named_like_a_log_is_not_offered(b):
    (b.logs / "tracker/dir.log").mkdir()
    log_case(b, b.logs / "tracker/dir.log")
    b.refuses("gone, or it is already")


@pytest.mark.parametrize("spelling", ["{logs}/flat.log", "{logs}/./flat.log", "{logs}/tracker/../flat.log"])
def test_system_log_directory_is_refused_however_the_config_spells_it(b, spelling):
    for name in ("flat.log", "other.log"):
        (b.logs / name).write_text("")
    declared = spelling.format(logs=b.logs)
    b.config.write_text(b.before.decode() + f"      - path: {declared}\n")
    b.before = b.config.read_bytes()
    log_case(b, os.path.join(os.path.dirname(declared), "other.log"))
    b.refuses("system log directory|not a plain path")


def test_var_log_is_a_system_directory():
    for path in ("/var/log/messages.log", "/var/log/logwatch/error.log", "/etc/x.log", "/x.log"):
        with pytest.raises(Refused, match="system log directory"):
            rh._check_log(Host(), path, None)
    with pytest.raises(Refused, match="not beside"):
        rh._check_log(Host(), "/var/log/app/x.log", {"/var/log/other"})
    for path in ("/var/log/app/x.txt", "/var/log/app//x.log", "//var/log/app/x.log", "/var/log/app/../x.log", "app/x.log"):
        with pytest.raises(Refused, match="not a plain path"):
            rh._check_log(Host(), path, None)


def test_system_directory_under_another_name(b, monkeypatch):
    # A bind mount cannot be made here: the same inode is what gives it away.
    host = replace(b.host, system_dirs=(str(b.logs / "tracker" / "."),))
    with pytest.raises(Refused, match="system log directory"):
        rh._check_log(host, f"{b.logs}/tracker/access.log", None)


# -- the config -----------------------------------------------------------------------------


def test_failed_check_restores_the_config_byte_for_byte(b):
    b.failure = "logwatch: rules file: no such file"
    inode = b.config.stat()
    b.pend("woodshed")
    with pytest.raises(Refused, match="previous config is back: logwatch: rules file"):
        apply(b.host, "watch", T1)
    after = b.config.stat()
    assert b.config.read_bytes() == b.before and b.restarts == [] and len(b.checks) == 1
    assert (after.st_mode, after.st_uid, after.st_gid) == (inode.st_mode, inode.st_uid, inode.st_gid)
    assert [p.name for p in b.etc.iterdir()] == ["config.yaml"]


def test_check_that_cannot_run_counts_as_failed(b):
    def boom(path):
        raise KeyError("no such user")

    b.host = replace(b.host, check=boom)
    b.pend("woodshed")
    b.refuses("previous config is back: KeyError")


def test_an_edit_made_during_the_check_is_not_overwritten(b):
    def edit(path):
        b.config.write_text("# someone is editing\n")
        return "bad"

    b.host = replace(b.host, check=edit)
    b.pend("woodshed")
    with pytest.raises(Refused, match="edited meanwhile"):
        apply(b.host, "watch", T1)
    assert b.config.read_text() == "# someone is editing\n" and b.backups()[0].read_bytes() == b.before


def test_an_edit_made_before_the_swap_wins(b, monkeypatch):
    real = rh._record

    def record(*args):
        real(*args)
        b.config.write_bytes(b.before + b"# edited by hand\n")

    monkeypatch.setattr(rh, "_record", record)
    b.pend("woodshed")
    with pytest.raises(Refused, match="edited at the same time"):
        apply(b.host, "watch", T1)
    assert b.config.read_bytes() == b.before + b"# edited by hand\n" and b.checks == []


@pytest.mark.parametrize("verb", ["watch", "ignore"])
def test_layout_the_editor_refuses_writes_nothing(b, verb):
    text = b.before.decode()
    head, _ = text.split("sources:\n")
    log = f"{b.logs}/tracker/app.log"
    b.config.write_text(head + f"not_watched: [other]\nsources: [{{name: tracker, service: tracker, logs: [{{path: {log}}}]}}]\n")
    b.before = b.config.read_bytes()
    b.pend("woodshed")
    b.refuses("needs a terminal", verb=verb)
    assert not (b.ledger / "ledger.json").exists()  # nothing was tried, so nothing is counted


def test_off_in_the_config_means_off_in_the_helper(b):
    b.config.write_text(b.before.decode().replace("approvals:\n  entity: sensor.logwatch_taps\n", ""))
    b.before = b.config.read_bytes()
    b.pend("woodshed")
    b.refuses("approvals are off")


def test_config_and_its_directory_must_be_root_only(b, tmp_path):
    b.pend("woodshed")
    b.config.chmod(0o660)
    b.refuses("writable by nobody else")
    b.config.chmod(0o640)
    b.etc.chmod(0o775)
    b.refuses("writable by nobody else")
    b.etc.chmod(0o755)
    b.host = replace(b.host, owner=os.getuid() + 1)
    b.refuses("must belong to root")


def test_config_that_is_a_symlink_is_refused(b, tmp_path):
    b.config.rename(tmp_path / "real.yaml")
    b.config.symlink_to(tmp_path / "real.yaml")
    b.pend("woodshed")
    with pytest.raises(Refused, match="cannot read"):
        apply(b.host, "watch", T1)
    assert (tmp_path / "real.yaml").read_bytes() == b.before


# -- the limit ------------------------------------------------------------------------------


def seed(b, ages, **kw):
    (b.ledger / "ledger.json").write_text(json.dumps(
        [{"at": NOW - age, "token": f"{i}", "verb": "watch", "item": "x"} for i, age in enumerate(ages)]))


def test_daily_limit_is_counted_in_the_root_only_ledger(b):
    b.pend("woodshed")
    seed(b, [10] * rh.MAX_PER_DAY)
    b.refuses("5 approvals were applied")
    seed(b, [-9999] * rh.MAX_PER_DAY)  # the clock was set back: still counted
    b.refuses("5 approvals were applied")
    seed(b, [10] * (rh.MAX_PER_DAY - 1) + [86401, rh.LEDGER_KEEP_S + 1])
    apply(b.host, "watch", T1)
    rows = json.loads((b.ledger / "ledger.json").read_text())
    assert len(rows) == rh.MAX_PER_DAY + 1 and rows[-1]["item"] == "service:woodshed" and T1 not in str(rows)
    assert stat.S_IMODE((b.ledger / "ledger.json").stat().st_mode) == 0o600


def test_a_failed_check_counts_against_the_limit(b):
    b.failure = "no"
    for i in range(rh.MAX_PER_DAY):
        b.pend("woodshed", token=f"{i:032x}")
        b.refuses("previous config is back", token=f"{i:032x}")
    b.pend("woodshed")
    b.refuses("which is the limit")
    assert len(b.checks) == rh.MAX_PER_DAY


@pytest.mark.parametrize("raw", ["", "{}x", "3", '[{"at": "x"}]', '["a"]', "[null]"])
def test_unreadable_ledger_refuses(b, raw):
    b.pend("woodshed")
    (b.ledger / "ledger.json").write_text(raw)
    b.refuses("record of earlier approvals is not readable")


def test_ledger_must_be_there_and_root_only(b):
    b.pend("woodshed")
    b.ledger.chmod(0o777)
    b.refuses("writable by nobody else")
    b.ledger.rmdir()
    b.refuses("No such file")


def test_two_at_once_apply_one_after_the_other(b, monkeypatch):
    slow = threading.Event()
    answers = {}

    def check(path):
        slow.set()
        time.sleep(0.3)
        return None

    b.host = replace(b.host, check=check)
    b.pend("woodshed")
    first = threading.Thread(target=lambda: answers.update(a=apply(b.host, "watch", T1)))
    first.start()
    assert slow.wait(5)
    monkeypatch.setattr(rh, "LOCK_WAIT_S", 0.0)
    with pytest.raises(Refused, match="another approval"):
        apply(b.host, "watch", T2)
    monkeypatch.setattr(rh, "LOCK_WAIT_S", 5.0)
    with pytest.raises(Refused, match="used before"):  # waited, then saw what the first one recorded
        apply(b.host, "watch", T1)
    first.join()
    assert answers["a"]["result"] == "watched" and len(b.backups()) == 1


# -- the check's process ----------------------------------------------------------------------


def verdict(code, timeout=10.0):
    proc = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True)
    return rh._verdict(proc, timeout)


def test_verdict_of_the_check():
    assert verdict("print('ok: 1 sources')") is None
    assert verdict("print('a'); print('logwatch: \\x1b[2Jbad'); raise SystemExit(2)") == "logwatch: [2Jbad"
    assert verdict("raise SystemExit(3)") == "exit status 3"
    assert len(verdict("print('x' * 300_000); raise SystemExit(1)")) == 200


def test_check_that_hangs_or_never_stops_talking_is_killed():
    start = time.monotonic()
    assert verdict("import time; time.sleep(60)", 0.5) == "it did not finish in time"
    assert verdict("import os, time\nos.close(1); os.close(2); time.sleep(60)", 0.5) == "it did not finish in time"
    assert time.monotonic() - start < 20


def test_check_runs_as_the_logwatch_user_without_a_shell(monkeypatch):
    import pwd

    seen = {}

    def popen(argv, **kw):
        seen.update(argv=argv, **kw)
        raise OSError("stop here")

    monkeypatch.setattr(rh.subprocess, "Popen", popen)
    monkeypatch.setattr(rh.os.path, "exists", lambda p: p == rh.PYTHONS[0])
    monkeypatch.setattr(rh.pwd, "getpwnam", lambda n: pwd.struct_passwd((n, "x", 1234, 2345, "", "/", "/sbin/nologin")))
    monkeypatch.setattr(rh.os, "getgrouplist", lambda n, g: [g, 77])
    with pytest.raises(OSError):
        rh.check_config("/etc/logwatch/config.yaml")
    assert seen["argv"] == [rh.PYTHONS[0], "-I", "-m", "logwatch", "check-config", "/etc/logwatch/config.yaml"]
    assert (seen["user"], seen["group"], seen["extra_groups"]) == (1234, 2345, [2345, 77])
    assert seen["env"] == rh.ENV and seen["cwd"] == "/" and "shell" not in seen


def test_a_stopped_service_is_not_started(tmp_path):
    assert rh.restart_service(str(tmp_path)) is False


def test_no_shell_and_no_acl_in_the_code():
    code = Path(rh.__file__).read_text()
    for word in ("shell=", "os.system", "setfacl", "/bin/sh", "sqlite3"):
        assert word not in code


# -- the command as installed -------------------------------------------------------------------


@pytest.fixture
def installed(tmp_path):
    """The launcher and exactly the modules install.sh copies, in a directory of their own."""
    text = (ROOT / "deploy/install.sh").read_text()
    modules = next(l for l in text.splitlines() if l.startswith("ROOT_MODULES=")).split('"')[1].split()
    lib = tmp_path / "lib"
    (lib / "logwatch").mkdir(parents=True)
    for m in modules:
        (lib / "logwatch" / f"{m}.py").write_bytes((ROOT / "src/logwatch" / f"{m}.py").read_bytes())
    launcher = (ROOT / "deploy/logwatch-root").read_text()
    assert launcher.startswith("#!/usr/bin/python3 -IB\n") and launcher.count('"/usr/local/lib/logwatch-root"') == 1
    return lib, launcher.replace("/usr/local/lib/logwatch-root", str(lib))


def python(code, *args, **kw):
    return subprocess.run([sys.executable, "-IB", "-c", code, *args], capture_output=True, text=True, timeout=30, **kw)


def test_installed_copy_imports_only_itself(installed):
    lib, _ = installed
    r = python(f"import sys; sys.path.insert(0, {str(lib)!r}); import logwatch.root_helper, json\n"
               "print(json.dumps([[n, m.__file__] for n, m in sys.modules.items() if getattr(m, '__file__', None)]))")
    assert r.returncode == 0, r.stderr
    loaded = dict(json.loads(r.stdout))
    ours = {n for n in loaded if n.split(".")[0] == "logwatch"}
    assert {Path(loaded[n]).parent for n in ours} == {lib / "logwatch"}
    assert ours == {"logwatch"} | {f"logwatch.{p.stem}" for p in (lib / "logwatch").glob("*.py") if p.stem != "__init__"}
    assert not {"httpx", "sqlite3"} & set(loaded) and not list(lib.rglob("*.pyc"))


@pytest.mark.parametrize("args", [[], ["watch", "x"], ["restart"], ["--help"], ["-c", "x"]])
def test_any_other_command_line_is_refused(installed, args):
    r = python(installed[1], *args)
    assert r.returncode == 2 and "usage: logwatch-root watch|ignore" in r.stderr and r.stdout == ""


def test_caller_environment_and_directory_do_not_reach_it(installed, tmp_path):
    evil = tmp_path / "evil"
    evil.mkdir()
    for name in ("json", "yaml", "logwatch"):
        (evil / f"{name}.py").write_text("raise SystemExit('hijacked')")
    r = python(installed[1], "nope", cwd=evil, env={"PYTHONPATH": str(evil), "PYTHONSTARTUP": str(evil / "json.py")})
    assert r.returncode == 2 and "hijacked" not in r.stderr


def test_it_runs_as_root_only(installed):
    if os.getuid() == 0:
        pytest.skip("running as root")
    r = python(installed[1], "watch", input=T1)
    assert r.returncode == 2 and "root only" in r.stderr


def test_harden_undoes_what_a_caller_leaves_behind():
    code = (
        "import os, signal, sys\n"
        "from logwatch import root_helper as rh\n"
        "signal.signal(signal.SIGCHLD, signal.SIG_IGN); signal.alarm(1); os.umask(0)\n"
        "signal.pthread_sigmask(signal.SIG_BLOCK, [signal.SIGCHLD]); os.environ['LD_PRELOAD'] = 'x'\n"
        "out = os.dup(1); os.close(1); os.close(0)\n"
        "rh._harden()\n"
        "ok = (signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL and signal.alarm(0) == 0 and os.umask(0) == 0o077\n"
        "      and not signal.pthread_sigmask(signal.SIG_BLOCK, []) and dict(os.environ) == rh.ENV and os.getcwd() == '/'\n"
        "      and signal.getsignal(signal.SIGINT) == signal.SIG_IGN and os.open('/dev/null', os.O_RDONLY) > 2)\n"
        "os.write(out, b'ok' if ok else b'no')\n")
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=30)
    assert r.stdout == "ok", r.stderr


def test_read_token_is_bounded(monkeypatch):
    def read(data, close=True):
        r, w = os.pipe()
        os.write(w, data)
        if close:
            os.close(w)
        try:
            return rh._read_token(r)
        finally:
            os.close(r)
            if not close:
                os.close(w)

    assert read(T1.encode()) == read(T1.encode() + b"\n", close=False) == T1
    for bad in (b"", b"\n", T1.encode() + b"x\n", T1.upper().encode(), b"\xff" * 64, b"a" * 5000):
        with pytest.raises(Refused, match="unknown"):
            read(bad)
    monkeypatch.setattr(rh, "TOKEN_WAIT_S", 0.1)
    with pytest.raises(Refused, match="no token"):
        read(b"abc", close=False)
