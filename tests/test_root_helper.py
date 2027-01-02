"""The root helper, against a fake host. Everything the logwatch user can write is hostile input here."""
import errno
import json
import os
import stat
import struct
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
LOGWATCH = 4242  # the logwatch user's id, and its group's, on the fake host
ACL = "system.posix_acl_access"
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
                         restart=self.restart, now=lambda: NOW, user_ids=lambda: (LOGWATCH, {LOGWATCH}), pending_owner=os.getuid)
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
    unreadable = "^the pending item is not readable$"  # one answer, whatever is there instead
    b.refuses(unreadable)  # missing
    pending.write_text("x" * (rh.MAX_PENDING_BYTES + 1))
    b.refuses(unreadable)
    pending.unlink()
    pending.mkdir()
    b.refuses(unreadable)
    pending.rmdir()
    (tmp_path / "elsewhere").write_text(json.dumps({"token": T1, "kind": "service", "item": "woodshed", "expires": NOW + 9}))
    pending.symlink_to(tmp_path / "elsewhere")
    b.refuses(unreadable)
    pending.unlink()
    pending.symlink_to(tmp_path / "nowhere")
    b.refuses(unreadable)
    pending.unlink()
    os.link(tmp_path / "elsewhere", pending)
    b.refuses(unreadable)
    pending.unlink()
    os.mkfifo(pending)  # must not hang
    b.refuses(unreadable)
    pending.unlink()
    b.pend("woodshed")
    b.host = replace(b.host, pending_owner=lambda: LOGWATCH)
    b.refuses(unreadable)
    b.host = replace(b.host, pending_owner=os.getuid)
    b.state.rename(tmp_path / "moved")
    b.state.symlink_to(tmp_path / "moved")
    b.refuses(unreadable)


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


def test_pid_file_behind_a_link_does_not_count(b, tmp_path):
    record = b.run / "daemons" / "woodshed" / "001"
    (tmp_path / "pids").mkdir()
    (tmp_path / "pids" / "app.pid").write_text(f"{os.getpid()}\n")
    (tmp_path / "linked").symlink_to(tmp_path / "pids")
    record.write_text(record.read_text().replace(f"{tmp_path}/app.pid", f"{tmp_path}/linked/app.pid"))
    b.pend("woodshed")
    b.refuses("not running")
    record.write_text(record.read_text().replace(f"{tmp_path}/linked/app.pid", f"{tmp_path}/pids//app.pid"))
    assert apply(b.host, "watch", T1)["result"] == "watched"


def test_pid_file_under_var_run_counts(b, tmp_path, monkeypatch):
    record = b.run / "daemons" / "woodshed" / "001"
    (tmp_path / "real-run").mkdir()
    (tmp_path / "real-run" / "app.pid").write_text(f"{os.getpid()}\n")
    (tmp_path / "var").mkdir()
    var_run = tmp_path / "var" / "run"
    monkeypatch.setattr(rh, "VAR_RUN", (str(var_run), f"{tmp_path}/real-run"))
    record.write_text(record.read_text().replace(f"{tmp_path}/app.pid", f"{var_run}/app.pid"))
    b.pend("woodshed")
    var_run.symlink_to(tmp_path)  # a link to some other place is a link like any other
    (tmp_path / "app.pid").write_text(f"{os.getpid()}\n")
    b.refuses("not running")
    var_run.unlink()
    var_run.symlink_to("../real-run")
    assert apply(b.host, "watch", T1)["result"] == "watched"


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


def test_log_symlink_is_refused_wherever_it_leads(b, tmp_path):
    (tmp_path / "secret").write_text("x")
    for target in ("secret", "nothing", "."):
        link = b.logs / "tracker/evil.log"
        link.symlink_to(tmp_path / target)
        log_case(b, link)
        b.refuses("gone, or it is already")
        b.refuses("gone, or it is already", verb="ignore")
        with pytest.raises(Refused, match="symbolic link"):
            rh._check_log(b.host, str(link), None)
        link.unlink()


def test_log_in_a_linked_directory_is_refused(b, tmp_path):
    (b.logs / "tracker").rename(tmp_path / "moved")
    (b.logs / "tracker").symlink_to(tmp_path / "moved")
    for name in ("access.log", "none.log"):  # the same answer, whatever is there
        log_case(b, b.logs / "tracker" / name)
        b.refuses("gone, or it is already")
    with pytest.raises(Refused, match="symbolic link"):
        rh._check_log(b.host, f"{b.logs}/tracker/access.log", None)


def test_hard_link_and_open_directory_are_refused(b, tmp_path):
    (tmp_path / "secret").write_text("x")
    os.link(tmp_path / "secret", b.logs / "tracker/hard.log")
    log_case(b, b.logs / "tracker/hard.log")
    b.refuses("one name")
    (b.logs / "tracker").chmod(0o777)
    log_case(b, b.logs / "tracker/access.log")
    b.refuses("anyone can write")


def acl(*entries):
    """An access ACL as the kernel stores it, from (tag, permissions, id)."""
    return struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *e) for e in sorted(entries))


OWNER, NAMED_USER, GROUP, NAMED_GROUP, MASK, OTHER, NO_ID = 1, 2, 4, 8, 16, 32, 0xFFFFFFFF


def test_directory_that_logwatch_can_write_is_refused(b):
    app = b.logs / "tracker"
    log_case(b, app / "access.log")
    b.host = replace(b.host, user_ids=lambda: (LOGWATCH, {LOGWATCH, app.stat().st_gid}))
    app.chmod(0o775)
    b.refuses("logwatch can write")
    b.host = replace(b.host, user_ids=lambda: (app.stat().st_uid, {LOGWATCH}))
    app.chmod(0o555)  # its owner can change that
    b.refuses("logwatch can write")


@pytest.mark.parametrize("entry", [(NAMED_USER, 7, LOGWATCH), (NAMED_GROUP, 7, LOGWATCH)])
def test_directory_that_logwatch_can_write_through_an_acl_is_refused(b, entry):
    app = b.logs / "tracker"
    log_case(b, app / "access.log")
    os.setxattr(app, ACL, acl((OWNER, 7, NO_ID), entry, (GROUP, 5, NO_ID), (MASK, 7, NO_ID), (OTHER, 5, NO_ID)))
    b.refuses("logwatch can write")
    os.setxattr(app, ACL, acl((OWNER, 7, NO_ID), entry, (GROUP, 5, NO_ID), (MASK, 5, NO_ID), (OTHER, 5, NO_ID)))
    apply(b.host, "watch", T1)  # the mask takes the write permission away


def test_directory_that_logwatch_reads_through_its_group_is_fine(b):
    app = b.logs / "tracker"
    log_case(b, app / "access.log")
    b.host = replace(b.host, user_ids=lambda: (LOGWATCH, {LOGWATCH, app.stat().st_gid}))
    app.chmod(0o750)
    assert apply(b.host, "watch", T1)["result"] == "watched"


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


READABLE = acl((OWNER, 6, NO_ID), (NAMED_USER, 4, LOGWATCH), (GROUP, 0, NO_ID), (MASK, 4, NO_ID), (OTHER, 0, NO_ID))


def test_the_acl_of_the_config_stays_on_it_and_on_its_backup(b):
    os.setxattr(b.config, ACL, READABLE)
    mode = b.config.stat().st_mode
    b.pend("woodshed")
    apply(b.host, "watch", T1)
    for p in (b.config, *b.backups()):
        assert os.getxattr(p, ACL) == READABLE and p.stat().st_mode == mode
    b.before, b.failure, b.restarts = b.config.read_bytes(), "bad", []
    b.backups()[0].unlink()
    b.pend(b.logs / "tracker/access.log", "log", token=T2)
    b.refuses("previous config is back", token=T2)
    assert os.getxattr(b.config, ACL) == READABLE and b.config.stat().st_mode == mode


def test_a_config_without_an_acl_gets_none_from_its_directory(b):
    os.setxattr(b.etc, "system.posix_acl_default",
                acl((OWNER, 7, NO_ID), (NAMED_USER, 4, LOGWATCH), (GROUP, 5, NO_ID), (MASK, 7, NO_ID), (OTHER, 5, NO_ID)))
    b.pend("woodshed")
    apply(b.host, "watch", T1)
    for p in (b.config, *b.backups()):
        assert ACL not in os.listxattr(p) and stat.S_IMODE(p.stat().st_mode) == 0o640


def test_a_filesystem_without_acls_works(b, monkeypatch):
    def unsupported(*args, **kw):
        raise OSError(errno.ENOTSUP, "Operation not supported")

    for name in ("getxattr", "setxattr", "removexattr"):
        monkeypatch.setattr(os, name, unsupported)
    b.pend("woodshed")
    assert apply(b.host, "watch", T1)["result"] == "watched"


def test_an_error_after_the_swap_puts_the_config_back(b, monkeypatch):
    real, failed = os.fsync, []

    def fsync(fd):
        if os.path.samestat(os.fstat(fd), b.etc.stat()):
            failed.append(b.config.read_bytes() != b.before)
            raise OSError(errno.EIO, "I/O error")
        real(fd)

    monkeypatch.setattr(os, "fsync", fsync)
    b.pend("woodshed")
    b.refuses("previous config is back")
    assert failed[0] and b.checks == []


def test_a_failed_swap_leaves_nothing_behind(b, monkeypatch):
    real = os.rename

    def rename(old, new, **kw):
        if new == "config.yaml":
            raise OSError(errno.EIO, "I/O error")
        real(old, new, **kw)

    monkeypatch.setattr(os, "rename", rename)
    b.pend("woodshed")
    with pytest.raises(OSError):
        apply(b.host, "watch", T1)
    assert b.config.read_bytes() == b.before and [p.name for p in b.etc.iterdir()] == ["config.yaml"]


def test_temporary_files_of_an_interrupted_run_are_removed(b, tmp_path):
    ours = [b.etc / f".config.yaml.{'a' * 16}", b.ledger / f".ledger.{'b' * 16}"]
    (tmp_path / "elsewhere").write_text("x")
    link = b.etc / f".config.yaml.{'c' * 16}"
    link.symlink_to(tmp_path / "elsewhere")
    others = [b.etc / ".config.yaml.swp", b.etc / f".config.yaml.{'a' * 17}", b.etc / f"xconfig.yaml.{'a' * 16}",
              b.etc / f".config-yaml.{'a' * 16}", b.etc / f"config.yaml.bak-{'a' * 16}", b.ledger / f".ledger.{'B' * 16}"]
    for p in (*ours, *others):
        p.write_text("x")
    b.pend("woodshed")
    apply(b.host, "watch", T1)
    assert not any(p.exists() for p in ours)
    assert all(p.exists() for p in others) and link.is_symlink() and (tmp_path / "elsewhere").read_text() == "x"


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


class Held(subprocess.Popen):
    """A process that wait() never reports as finished."""

    def wait(self, timeout=None):
        assert timeout is not None, "waits with no limit"
        raise subprocess.TimeoutExpired(self.args, timeout)


def test_check_that_cannot_be_reaped_counts_as_failed(b):
    held = []

    def check(path):
        held.append(Held([sys.executable, "-c", "print('ok')"], stdout=subprocess.PIPE, start_new_session=True))
        return rh._verdict(held[0], 5.0)

    b.host = replace(b.host, check=check)
    b.pend("woodshed")
    b.refuses("previous config is back: it did not finish in time")
    b.refuses("used before")  # the lock was released
    subprocess.Popen.wait(held[0])


def test_check_that_does_not_start_in_time_counts_as_failed(monkeypatch):
    monkeypatch.setattr(rh.subprocess, "Popen", lambda *a, **kw: time.sleep(5))
    monkeypatch.setattr(rh.os.path, "exists", lambda p: p == rh.PYTHONS[0])
    monkeypatch.setattr(rh.pwd, "getpwnam", lambda n: __import__("pwd").struct_passwd((n, "x", 1, 1, "", "/", "")))
    monkeypatch.setattr(rh.os, "getgrouplist", lambda n, g: [g])
    monkeypatch.setattr(rh, "CHECK_S", 0.2)
    start = time.monotonic()
    assert rh.check_config("/etc/logwatch/config.yaml") == "it did not finish in time"
    assert time.monotonic() - start < 3


def test_the_lock_is_released_while_a_child_still_has_it_open(b):
    pids = []

    def restart(run_dir):
        pids.append(os.fork())
        if pids[-1] == 0:
            time.sleep(5)
            os._exit(0)
        return True

    b.host = replace(b.host, restart=restart)
    b.pend("woodshed")
    apply(b.host, "watch", T1)
    try:
        start = time.monotonic()
        with pytest.raises(Refused, match="used before"):
            apply(b.host, "watch", T1)
        assert time.monotonic() - start < 3
    finally:
        os.kill(pids[0], 9)
        os.waitpid(pids[0], 0)


def test_the_waits_add_up_to_less_than_the_caller_allows():
    from logwatch import approvals

    assert rh.TOKEN_WAIT_S + rh.LOCK_WAIT_S + rh.CHECK_S + rh.REAP_WAIT_S < approvals.HELPER_S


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


LIMITED = (  # a process with other timers, signals, and limits than the helper sets
    "import os, resource, signal, sys\n"
    "for t in (signal.ITIMER_REAL, signal.ITIMER_VIRTUAL, signal.ITIMER_PROF): signal.setitimer(t, 1000)\n"
    "for s in (signal.SIGUSR1, signal.SIGCHLD): signal.signal(s, signal.SIG_IGN)\n"
    "def soft(name, n):\n"
    "    which = getattr(resource, 'RLIMIT_' + name)\n"
    "    resource.setrlimit(which, (n, resource.getrlimit(which)[1]))\n"
    "for name, n in dict(CPU=100, FSIZE=100, DATA=2**32, AS=2**32, STACK=2**20, NOFILE=32, NPROC=4000, CORE=0).items(): soft(name, n)\n")
STATE = (
    "def state():\n"
    "    limits = {n: resource.getrlimit(getattr(resource, 'RLIMIT_' + n)) for n in ('CPU', 'FSIZE', 'DATA', 'AS', 'NPROC')}\n"
    "    return {'timers': [signal.getitimer(t)[0] for t in (signal.ITIMER_REAL, signal.ITIMER_VIRTUAL, signal.ITIMER_PROF)],\n"
    "            'lifted': all(soft == hard for soft, hard in limits.values()),\n"
    "            'files': resource.getrlimit(resource.RLIMIT_NOFILE)[0], 'stack': resource.getrlimit(resource.RLIMIT_STACK)[0],\n"
    "            'ignored': [l.split()[1] for l in open('/proc/self/status') if l.startswith('SigIgn')][0]}\n")
CLEAN = {"timers": [0.0, 0.0, 0.0], "lifted": True, "files": 1024, "stack": 8 * 1024 * 1024}


def ignores(state, *signals):
    return all(int(state["ignored"], 16) >> (s - 1) & 1 for s in signals)


def test_harden_lifts_the_limits_and_stops_the_timers_of_the_caller():
    code = LIMITED + STATE + "import json\nfrom logwatch import root_helper as rh\nrh._harden()\nprint(json.dumps(state()))\n"
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    got = json.loads(r.stdout)
    assert CLEAN.items() <= got.items()
    assert ignores(got, rh.signal.SIGPROF, rh.signal.SIGVTALRM, rh.signal.SIGXCPU, rh.signal.SIGTTIN, rh.signal.SIGTTOU)


def test_the_launcher_does_that_before_its_other_imports(installed):
    lib, launcher = installed
    head, rest = launcher.split("from logwatch.root_helper import main")
    assert "import" not in rest
    r = python(LIMITED + STATE + "import json\n" + head + "\nprint(json.dumps([state(), sorted(sys.modules)]))")
    assert r.returncode == 0, r.stderr
    got, modules = json.loads(r.stdout)
    assert CLEAN.items() <= got.items() and not {"yaml", "subprocess", "logwatch.config"} & set(modules)


def test_it_is_not_the_first_to_go_when_memory_runs_out():
    code = ("from logwatch import limits\n"
            "def put(n):\n    with open('/proc/self/oom_score_adj', 'w') as f: f.write(n)\n"
            "def get():\n    return open('/proc/self/oom_score_adj').read()\n"
            "put('900')\n"
            "try: put('0')\nexcept OSError: pass\n"  # as low as this process may go
            "low = get()\nput('900')\nlimits.reset()\nprint(get() == low)")
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=30)
    assert r.stdout == "True\n", r.stderr


def test_reset_also_covers_what_only_slows_it_down():
    """Where the system does not let it, it goes on with what it has."""
    code = ("import os, resource\nfrom logwatch import limits\n"
            "was = os.sched_getaffinity(0)\nos.sched_setaffinity(0, {min(was)})\n"
            "want = {'MEMLOCK': 8 * 1024 * 1024, 'MSGQUEUE': 819200, 'RTPRIO': 0, 'NICE': 0}\n"
            "hard = {n: resource.getrlimit(getattr(resource, 'RLIMIT_' + n))[1] for n in want}\n"
            "for n in want: resource.setrlimit(getattr(resource, 'RLIMIT_' + n), (0, hard[n]))\n"
            "start = os.getpriority(os.PRIO_PROCESS, 0)\nos.nice(3)\n"
            "try: os.setpriority(os.PRIO_PROCESS, 0, 0)\nexcept OSError: pass\n"
            "low = os.getpriority(os.PRIO_PROCESS, 0)\nos.setpriority(os.PRIO_PROCESS, 0, max(low, start + 3))\n"
            "left = limits.reset()\n"
            "assert left is None, left\nassert os.sched_getaffinity(0) >= was\nassert os.getpriority(os.PRIO_PROCESS, 0) == low\n"
            "for n, soft in want.items():\n"
            "    got = resource.getrlimit(getattr(resource, 'RLIMIT_' + n))[0]\n"
            "    assert got == soft or got == hard[n] < soft, (n, got)\n"
            "for n in want: resource.setrlimit(getattr(resource, 'RLIMIT_' + n), (0, 0))\n"
            "assert limits.reset() is None\n")
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr


def test_reset_asks_for_every_value_it_sets():
    """Whatever this system allows. In a process of its own: it changes timers and signals."""
    code = ("import os, resource\nfrom logwatch import limits\n"
            "nice, asked = [], {}\n"
            "os.setpriority = lambda *a: nice.append(a)\n"
            "resource.getrlimit = lambda which: (1, 1)\n"
            "resource.setrlimit = lambda which, pair: asked.__setitem__(which, pair)\n"
            "assert limits.reset() is None\n"
            "assert nice == [(os.PRIO_PROCESS, 0, 0)], nice\n"
            "for name, pair in {'MEMLOCK': (8 << 20, 8 << 20), 'MSGQUEUE': (819200, 819200), 'RTPRIO': (0, 1), 'NICE': (0, 1)}.items():\n"
            "    assert asked[getattr(resource, 'RLIMIT_' + name)] == pair, name\n")
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr


def test_a_limit_that_cannot_be_lifted_is_refused(monkeypatch, capsys):
    code = ("import resource\nresource.setrlimit(resource.RLIMIT_CPU, (100, 200))\nfrom logwatch import limits\n"
            "left = limits.reset()\nhard = resource.getrlimit(resource.RLIMIT_CPU)[1]\n"
            "print((left, hard) in ((None, resource.RLIM_INFINITY), ('CPU', 200)))")
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=30)
    assert r.stdout == "True\n", r.stderr
    monkeypatch.setattr(rh, "_harden", lambda: "CPU")
    monkeypatch.setattr(rh.os, "getuid", lambda: 0)
    monkeypatch.setattr(rh.os, "geteuid", lambda: 0)
    monkeypatch.setattr(rh, "apply", lambda *a: pytest.fail("applied"))
    assert rh.main(["watch"]) == 1
    assert json.loads(capsys.readouterr().out) == {"result": "refused", "reason": "the CPU limit it was started with cannot be lifted"}


def test_the_restarted_service_inherits_nothing_from_the_caller(tmp_path):
    (tmp_path / "started").mkdir()
    (tmp_path / "started" / "logwatch").touch()
    out = tmp_path / "state"
    code = LIMITED + STATE + (
        "import json, time\nfrom logwatch import root_helper as rh\nrh._harden()\nrh.RESTART_DELAY_S = 0\n"
        f"def execve(*args):\n    open({str(out)!r} + '.new', 'w').write(json.dumps([args[1], state()]))\n"
        f"    os.rename({str(out)!r} + '.new', {str(out)!r})\n"
        f"os.execve = execve\nassert rh.restart_service({str(tmp_path)!r})\n")
    subprocess.run([sys.executable, "-c", code], check=True, timeout=30)
    end = time.monotonic() + 10
    while not out.exists() and time.monotonic() < end:
        time.sleep(0.05)
    argv, got = json.loads(out.read_text())
    assert argv == ["rc-service", "logwatch", "restart"]
    assert CLEAN.items() <= got.items()
    assert not [s for s in rh.signal.valid_signals() if ignores(got, s)]  # musl keeps one of its own, which no program can set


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
