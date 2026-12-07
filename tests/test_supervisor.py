"""The supervisor with a fake spawn, a fake /proc, and a fake clock: no real processes here."""
import os
import signal
import sys
from datetime import timedelta

import pytest

from logwatch.intake import tier1_trigger, trigger
from logwatch.supervisor import Supervisor, is_our_worker, read_cmdline, scrubbed_env, worker_argv
from test_investigate import NOW, setup

CONFIG_PATH = "/etc/logwatch/config.yaml"
ENV = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "K": "sk-test-key", "T": "ha-token", "CF_TOKEN": "cf",
       "HOME": "/var/lib/logwatch", "PYTHONPATH": "/tmp/evil"}


class FakeProc:
    def __init__(self, pid):
        self.pid = pid
        self.code = None
        self.signals = []

    def poll(self):
        return self.code

    def terminate(self):
        self.signals.append("TERM")

    def kill(self):
        self.signals.append("KILL")


class Clock:
    def __init__(self, now=NOW):
        self.now = now

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += timedelta(seconds=seconds)


class Harness:
    """A Supervisor wired to fakes. `procs` maps pid -> cmdline for the fake /proc."""

    def __init__(self, tmp_path, fail_spawns=0, **inv):
        inv.setdefault("max_seconds", 10)
        inv.setdefault("worker_grace_s", 5)
        self.config, self.state = setup(tmp_path, **inv)
        self.clock = Clock()
        self.spawned = []
        self.children = []
        self.signals = []
        self.procs = {}
        self.dies_on_term = set()
        self.fail_spawns = fail_spawns

    def spawn(self, argv, env):
        if self.fail_spawns:
            self.fail_spawns -= 1
            raise OSError("no such interpreter")
        self.spawned.append((argv, env))
        proc = FakeProc(4000 + len(self.spawned))
        self.children.append(proc)
        return proc

    def signal_pid(self, pid, sig):
        self.signals.append((pid, sig))
        if sig == signal.SIGKILL or pid in self.dies_on_term:
            self.procs.pop(pid, None)

    def cmdline(self, pid):
        return self.procs.get(pid)

    def supervisor(self, **kw):
        return Supervisor(self.config, CONFIG_PATH, self.state, ENV, spawn=self.spawn, cmdline=self.cmdline,
                          signal_pid=self.signal_pid, utcnow=self.clock, sleep=lambda s: self.clock.advance(s), **kw)

    def queue(self, source="app"):
        res = trigger(self.config, self.state, tier1_trigger(source, "service_down", f"Service down: {source}", "m", None),
                      self.clock())
        assert res.status == "queued", res
        return res.id

    def row(self, inv_id):
        return self.state.get_investigation(inv_id)


def test_claims_oldest_and_spawns_with_scrubbed_env(tmp_path):
    h = Harness(tmp_path)
    first, second = h.queue("app"), h.queue("db")
    h.supervisor().tick()
    ((argv, env),) = h.spawned
    row = h.row(first)
    assert argv == [sys.executable, "-m", "logwatch", "investigate-worker", CONFIG_PATH, str(first), row.run_token]
    assert env == {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "K": "sk-test-key"}  # no HA, Cloudflare, or PYTHONPATH
    assert (row.status, row.owner, row.pid) == ("running", "service", 4001)
    assert row.deadline == NOW + timedelta(seconds=10) and len(row.run_token) >= 32
    assert h.row(second).status == "queued"


def test_helpers():
    assert worker_argv("/c.yaml", 7, "tok") == [sys.executable, "-m", "logwatch", "investigate-worker", "/c.yaml", "7", "tok"]
    assert scrubbed_env({"PATH": "p", "K": "k", "OTHER": "o"}, "K") == {"PATH": "p", "K": "k"}
    assert scrubbed_env({}, "K") == {}
    ok = [sys.executable, "-m", "logwatch", "investigate-worker", "/c.yaml", "7", "tok"]
    assert is_our_worker(ok, 7, "tok")
    assert is_our_worker(["/usr/bin/python3", "/opt/logwatch/venv/bin/logwatch", "investigate-worker", "/c", "7", "tok"], 7, "tok")
    assert not is_our_worker(ok, 8, "tok") and not is_our_worker(ok, 7, "other") and not is_our_worker(ok, 7, "")
    assert not is_our_worker(None, 7, "tok") and not is_our_worker([], 7, "tok")
    assert not is_our_worker(["/usr/bin/vim", "investigate-worker", "/c", "7", "tok"], 7, "tok")
    assert not is_our_worker([sys.executable, "-m", "logwatch", "investigate", "/c", "7", "tok"], 7, "tok")
    assert is_our_worker(ok, 7, "tok", "/c.yaml") and is_our_worker(ok, 7, "tok", "/etc/../c.yaml")
    assert not is_our_worker(ok, 7, "tok", "/etc/logwatch/other.yaml")
    rel = [*ok[:4], "c.yaml", "7", "tok"]
    assert is_our_worker(rel, 7, "tok", os.path.abspath("c.yaml"))
    mine = read_cmdline(os.getpid())
    assert mine and os.path.basename(mine[0]).startswith("python")
    assert read_cmdline(2**22 + 12345) is None


def test_one_at_a_time(tmp_path):
    h = Harness(tmp_path)
    first, second = h.queue("app"), h.queue("db")
    sup = h.supervisor()
    sup.tick()
    sup.tick()
    assert len(h.spawned) == 1 and h.row(second).status == "queued"
    # the worker finishes its row and exits: the next pass reaps it and starts the next row
    row = h.row(first)
    assert h.state.finish(first, row.run_token, status="done", reason="", outcome="complete", now=h.clock())
    h.children[0].code = 0
    sup.tick()
    assert len(h.spawned) == 2 and h.row(second).status == "running"
    assert (h.row(first).status, h.row(first).outcome) == ("done", "complete")


def test_worker_exit_without_finishing_is_recorded(tmp_path):
    h = Harness(tmp_path)
    inv = h.queue()
    sup = h.supervisor()
    sup.tick()
    h.children[0].code = 2  # e.g. the worker could not load its config
    sup.tick()
    assert (h.row(inv).status, h.row(inv).reason) == ("failed", "worker_exit:2")


def test_deadline_term_then_kill_then_failed_timeout(tmp_path):
    h = Harness(tmp_path)  # max_seconds 10, worker_grace_s 5
    inv, later = h.queue("app"), h.queue("db")
    sup = h.supervisor()
    sup.tick()
    proc = h.children[0]
    h.clock.advance(14.9)
    sup.tick()
    assert proc.signals == []
    h.clock.advance(0.1)  # deadline + grace
    sup.tick()
    assert proc.signals == ["TERM"] and h.row(inv).status == "running"
    h.clock.advance(5)
    sup.tick()  # still alive on the next pass
    assert proc.signals == ["TERM", "KILL"]
    assert (h.row(inv).status, h.row(inv).reason) == ("failed", "timeout")
    sup.tick()
    assert proc.signals == ["TERM", "KILL"] and len(h.spawned) == 1  # not reaped yet: nothing new starts
    proc.code = -9
    sup.tick()
    assert (h.row(inv).status, h.row(inv).reason) == ("failed", "timeout")
    assert len(h.spawned) == 2 and h.row(later).status == "running"
    assert h.signals == []  # its own child is signalled through the handle, never by pid


def test_deadline_kill_keeps_a_row_the_worker_finished(tmp_path):
    h = Harness(tmp_path)
    inv = h.queue()
    sup = h.supervisor()
    sup.tick()
    h.clock.advance(15)
    sup.tick()
    assert h.children[0].signals == ["TERM"]
    # the worker wrote its partial report and finished before the signal landed
    assert h.state.finish(inv, h.row(inv).run_token, status="done", reason="deadline", outcome="budget_exhausted", now=h.clock())
    h.children[0].code = -15
    sup.tick()
    assert (h.row(inv).status, h.row(inv).outcome) == ("done", "budget_exhausted")


def test_kill_switch_terminates_after_grace(tmp_path):
    stop = tmp_path / "investigator.stop"
    h = Harness(tmp_path, kill_file=str(stop))
    inv, later = h.queue("app"), h.queue("db")
    sup = h.supervisor()
    sup.tick()
    proc = h.children[0]
    stop.touch()
    sup.tick()
    h.clock.advance(4.9)
    sup.tick()
    assert proc.signals == []  # the worker gets worker_grace_s to stop at its own boundary
    h.clock.advance(0.1)
    sup.tick()
    assert proc.signals == ["TERM"]
    h.clock.advance(5)
    sup.tick()
    assert proc.signals == ["TERM", "KILL"]
    proc.code = -9
    sup.tick()
    assert (h.row(inv).status, h.row(inv).reason) == ("failed", "kill_switch")
    assert len(h.spawned) == 1 and h.row(later).status == "queued"  # kept while the switch is set


def test_kill_switch_worker_that_stops_itself_is_not_signalled(tmp_path):
    stop = tmp_path / "investigator.stop"
    h = Harness(tmp_path, kill_file=str(stop))
    inv = h.queue()
    sup = h.supervisor()
    sup.tick()
    stop.touch()
    sup.tick()
    h.clock.advance(1)
    assert h.state.finish(inv, h.row(inv).run_token, status="done", reason="kill_switch", outcome="kill_switch", now=h.clock())
    h.children[0].code = 0
    sup.tick()
    assert h.children[0].signals == []
    assert (h.row(inv).status, h.row(inv).outcome) == ("done", "kill_switch")


def test_kill_file_at_start_keeps_queue(tmp_path):
    stop = tmp_path / "investigator.stop"
    h = Harness(tmp_path, kill_file=str(stop))
    first, second = h.queue("app"), h.queue("db")
    stop.touch()
    sup = h.supervisor()
    for _ in range(3):
        sup.tick()
        h.clock.advance(5)
    assert h.spawned == []
    assert [h.row(i).status for i in (first, second)] == ["queued", "queued"]  # kept, not skipped
    stop.unlink()
    sup.tick()
    assert len(h.spawned) == 1 and h.row(first).status == "running"


def test_stale_rows_skipped_when_resumed(tmp_path):
    stop = tmp_path / "investigator.stop"
    h = Harness(tmp_path, kill_file=str(stop))
    old = h.queue("app")
    stop.touch()
    sup = h.supervisor()
    h.clock.advance(31 * 60)
    sup.tick()
    assert h.row(old).status == "queued"
    stop.unlink()
    fresh = h.queue("db")
    sup.tick()
    assert (h.row(old).status, h.row(old).reason) == ("skipped", "stale")
    assert h.row(fresh).status == "running" and len(h.spawned) == 1


def test_budget_checked_before_claiming(tmp_path):
    h = Harness(tmp_path, max_per_day=1)
    first = h.queue("app")
    h.state._db.execute("INSERT INTO investigations (signature, kind, source, title, payload, requested, started, status) "
                        "VALUES ('x', 'tier1', 'db', 't', '{}', ?, ?, 'done')", (NOW.timestamp(), NOW.timestamp()))
    h.supervisor().tick()
    assert h.spawned == [] and (h.row(first).status, h.row(first).reason) == ("skipped", "max_per_day")


def test_spawn_failure_marks_error_and_continues(tmp_path, capsys):
    h = Harness(tmp_path, fail_spawns=1)
    first, second = h.queue("app"), h.queue("db")
    sup = h.supervisor()
    sup.tick()
    assert (h.row(first).status, h.row(first).reason) == ("failed", "error:spawn")
    assert len([l for l in capsys.readouterr().err.splitlines() if l]) == 1
    sup.tick()
    assert len(h.spawned) == 1 and h.row(second).status == "running"


def test_tick_never_raises(tmp_path, capsys, monkeypatch):
    h = Harness(tmp_path)
    h.queue()
    sup = h.supervisor()

    def broken():
        raise RuntimeError("database is gone")

    monkeypatch.setattr(h.state, "running", broken)
    sup.tick()
    err = [l for l in capsys.readouterr().err.splitlines() if l]
    assert len(err) == 1 and "RuntimeError" in err[0]


def _claimed(h, owner, pid, source="app"):
    inv = h.queue(source)
    token = f"tok-{inv}-0123456789abcdef"
    assert h.state.claim(inv, token, owner, h.clock() + timedelta(seconds=10), h.clock())
    if pid is not None:
        h.state.set_pid(inv, token, pid)
    return inv, worker_argv(CONFIG_PATH, inv, token)


def test_recover_marks_interrupted_and_requeues_once(tmp_path):
    h = Harness(tmp_path)
    inv, _ = _claimed(h, "service", 777)  # its worker is gone
    (retry,) = h.supervisor().recover()
    old, new = h.row(inv), h.row(retry)
    assert (old.status, old.reason) == ("failed", "interrupted")
    assert (new.status, new.kind, new.retry_of) == ("queued", "retry", inv)
    assert (new.signature, new.source, new.title) == (old.signature, old.source, old.title)
    assert new.payload["alert_kind"] == "service_down"
    assert h.signals == []
    # the retry is interrupted too: it stays failed, and no third row appears
    sup = h.supervisor()
    sup.tick()
    assert h.row(retry).status == "running"
    assert h.supervisor().recover() == []
    assert (h.row(retry).status, h.row(retry).reason) == ("failed", "interrupted")
    assert h.state._db.execute("SELECT COUNT(*) FROM investigations").fetchone()[0] == 2


def test_recover_terminates_the_previous_services_live_worker(tmp_path):
    h = Harness(tmp_path)
    inv, argv = _claimed(h, "service", 777)
    h.procs[777] = argv  # alive and ours; it ignores SIGTERM, so SIGKILL follows after the grace
    (retry,) = h.supervisor().recover()
    assert h.signals == [(777, signal.SIGTERM), (777, signal.SIGKILL)]
    assert (h.row(inv).status, h.row(inv).reason) == ("failed", "interrupted")
    assert h.row(retry).retry_of == inv


def test_recover_leaves_live_cli_worker_alone(tmp_path):
    h = Harness(tmp_path)
    inv, argv = _claimed(h, "cli", 888)
    h.procs[888] = argv
    sup = h.supervisor()
    assert sup.recover() == []
    assert h.row(inv).status == "running" and h.signals == []
    sup.tick()
    assert h.spawned == [] and h.signals == []  # not ours to start over; one at a time
    h.clock.advance(15)  # its deadline + grace: tick enforces it from now on
    sup.tick()
    assert h.signals == [(888, signal.SIGTERM)]
    sup.tick()
    assert h.signals == [(888, signal.SIGTERM), (888, signal.SIGKILL)]
    assert (h.row(inv).status, h.row(inv).reason) == ("failed", "timeout")


def test_cli_worker_that_exits_after_term_is_failed_timeout(tmp_path):
    h = Harness(tmp_path)
    inv, argv = _claimed(h, "cli", 888)
    h.procs[888] = argv
    h.dies_on_term.add(888)
    sup = h.supervisor()
    h.clock.advance(15)
    sup.tick()
    sup.tick()
    assert h.signals == [(888, signal.SIGTERM)]
    assert (h.row(inv).status, h.row(inv).reason) == ("failed", "timeout")


def test_dead_cli_worker_is_interrupted(tmp_path):
    h = Harness(tmp_path)
    inv, _ = _claimed(h, "cli", 888)  # no such process
    h.supervisor().tick()
    assert (h.row(inv).status, h.row(inv).reason) == ("failed", "interrupted") and h.signals == []
    assert h.state.queued() == [] and h.spawned == []  # a CLI run is never requeued: its question was not stored


def test_recover_never_requeues_a_dead_cli_row(tmp_path):
    h = Harness(tmp_path)
    inv, argv = _claimed(h, "cli", 888)
    h.procs[888] = ["/usr/bin/vim"]  # pid reused
    assert h.supervisor().recover() == []
    assert (h.row(inv).status, h.row(inv).reason) == ("failed", "interrupted")
    assert h.state.queued() == [] and h.signals == []


def test_tick_requeues_a_dead_service_row_once(tmp_path):
    h = Harness(tmp_path)
    inv, _ = _claimed(h, "service", 777)  # a previous service's worker, gone, that recover did not see
    sup = h.supervisor()
    sup.tick()
    assert (h.row(inv).status, h.row(inv).reason) == ("failed", "interrupted")
    (retry,) = [r for r in h.state.list_investigations(NOW - timedelta(days=1)) if r.retry_of == inv]
    assert h.row(retry.id).status == "running"  # the same pass started it
    sup.tick()
    assert len([r for r in h.state.list_investigations(NOW - timedelta(days=1)) if r.retry_of == inv]) == 1


def test_config_through_a_symlink_still_matches(tmp_path):
    real = tmp_path / "etc" / "config.yaml"
    real.parent.mkdir()
    real.write_text("x")
    link = tmp_path / "config-link.yaml"
    link.symlink_to(real)
    argv = worker_argv(str(link), 7, "tok")
    assert argv[4] == str(real)  # every worker carries the canonical path
    assert is_our_worker(argv, 7, "tok", str(link)) and is_our_worker(argv, 7, "tok", str(real))
    # a worker started with the link in its argv (not through worker_argv) is still ours
    assert is_our_worker([*argv[:4], str(link), "7", "tok"], 7, "tok", str(real))
    # and a supervisor built from the link spawns that canonical path and keeps a live worker alive
    h = Harness(tmp_path / "h")
    inv, _ = _claimed(h, "cli", 888)
    h.procs[888] = [*worker_argv(str(link), inv, h.row(inv).run_token)]
    sup = Supervisor(h.config, str(real), h.state, ENV, spawn=h.spawn, cmdline=h.cmdline, signal_pid=h.signal_pid,
                     utcnow=h.clock, sleep=lambda s: None)
    h.procs[888] = [*h.procs[888][:4], str(link), *h.procs[888][5:]]
    assert sup.recover() == [] and h.row(inv).status == "running"
    sup.tick()
    assert h.row(inv).status == "running" and h.signals == []


def test_worker_for_another_config_is_not_signalled(tmp_path):
    h = Harness(tmp_path)
    inv, argv = _claimed(h, "cli", 888)
    h.procs[888] = [*argv[:4], "/etc/logwatch/other.yaml", *argv[5:]]
    h.clock.advance(60)
    h.supervisor().tick()
    assert h.signals == [] and (h.row(inv).status, h.row(inv).reason) == ("failed", "interrupted")


def test_retry_keeps_the_original_severity(tmp_path):
    import json

    h = Harness(tmp_path)
    medium, _ = _claimed(h, "service", 777, "app")
    legacy, _ = _claimed_after(h, medium, "service", 778, "db")
    assert h.row(medium).payload["severity"] == "high"  # intake stores it
    h.state._db.execute("UPDATE investigations SET payload=? WHERE id=?",
                        (json.dumps({**h.row(medium).payload, "severity": "medium"}), medium))
    old = {k: v for k, v in h.row(legacy).payload.items() if k != "severity"}
    h.state._db.execute("UPDATE investigations SET payload=? WHERE id=?", (json.dumps(old), legacy))
    by_parent = {h.row(r).retry_of: h.row(r) for r in h.supervisor().recover()}
    assert by_parent[medium].payload["severity"] == "medium"
    assert by_parent[legacy].payload["severity"] == "high"  # unknown: written before intake stored it
    assert by_parent[medium].payload["alert_kind"] == "service_down"


def _claimed_after(h, running_id, owner, pid, source):
    """A second running row (claim allows one at a time, so the first is parked briefly)."""
    h.state._db.execute("UPDATE investigations SET status='queued' WHERE id=?", (running_id,))
    inv, argv = _claimed(h, owner, pid, source)
    h.state._db.execute("UPDATE investigations SET status='running' WHERE id=?", (running_id,))
    return inv, argv


def test_signalled_rows_are_forgotten(tmp_path):
    h = Harness(tmp_path)
    killed, argv = _claimed(h, "cli", 888)
    h.procs[888] = argv
    sup = h.supervisor()
    h.clock.advance(15)
    sup.tick()
    assert sup._signalled == {killed: "timeout"}
    sup.tick()
    assert h.signals[-1] == (888, signal.SIGKILL) and sup._signalled == {}
    # a worker that finishes its row after SIGTERM is forgotten too
    done, argv2 = _claimed(h, "cli", 889, "db")
    h.procs[889] = argv2
    h.clock.advance(15)
    sup.tick()
    assert sup._signalled == {done: "timeout"}
    assert h.state.finish(done, h.row(done).run_token, status="done", reason="deadline", outcome="budget_exhausted",
                          now=h.clock())
    sup.tick()
    assert sup._signalled == {} and h.row(done).outcome == "budget_exhausted"


def test_pid_reuse_not_signalled(tmp_path):
    h = Harness(tmp_path)
    inv, _ = _claimed(h, "cli", 999)
    h.procs[999] = ["/usr/bin/vim", "notes.txt"]  # the pid now belongs to another program
    h.clock.advance(60)  # far past its deadline
    h.supervisor().tick()
    assert h.signals == []
    assert (h.row(inv).status, h.row(inv).reason) == ("failed", "interrupted")
    assert h.state.queued() == []  # CLI-owned: not requeued
    other, argv = _claimed(h, "service", 1000, "db")
    h.procs[1000] = [*argv[:-1], "another-token"]  # a worker for another run
    assert len(h.supervisor().recover()) == 1  # service-owned: one retry
    assert h.signals == [] and h.row(other).reason == "interrupted"


def test_row_claimed_without_pid_is_left_until_its_deadline(tmp_path):
    h = Harness(tmp_path)
    inv, _ = _claimed(h, "cli", None)  # a CLI run in process records no pid
    sup = h.supervisor()
    assert sup.recover() == []
    sup.tick()
    assert h.row(inv).status == "running"
    h.clock.advance(15)
    sup.tick()
    assert (h.row(inv).status, h.row(inv).reason) == ("failed", "timeout") and h.signals == []


def test_shutdown_terminates_own_child_and_requeues(tmp_path):
    h = Harness(tmp_path)
    inv = h.queue()
    sup = h.supervisor()
    sup.tick()
    proc = h.children[0]
    proc.terminate = lambda: (proc.signals.append("TERM"), setattr(proc, "code", -15))
    sup.shutdown()
    assert proc.signals == ["TERM"]
    assert (h.row(inv).status, h.row(inv).reason) == ("failed", "interrupted")
    (retry,) = [r for r in h.state.queued()]
    assert retry.retry_of == inv
    sup.shutdown()  # nothing left: a no-op


def test_shutdown_kills_a_worker_that_ignores_term(tmp_path):
    h = Harness(tmp_path, worker_grace_s=1)
    h.queue()
    sup = h.supervisor()
    sup.tick()
    proc = h.children[0]
    proc.kill = lambda: (proc.signals.append("KILL"), setattr(proc, "code", -9))
    sup.shutdown()
    assert proc.signals == ["TERM", "KILL"]


def test_cli_shutdown_does_not_requeue(tmp_path):
    h = Harness(tmp_path)
    inv = h.queue()
    sup = h.supervisor(owner="cli")
    sup.tick()
    proc = h.children[0]
    proc.terminate = lambda: (proc.signals.append("TERM"), setattr(proc, "code", -15))
    sup.shutdown()
    assert (h.row(inv).status, h.row(inv).reason) == ("failed", "interrupted") and h.state.queued() == []


@pytest.mark.parametrize("owner", ["service", "cli"])
def test_claim_owner(tmp_path, owner):
    h = Harness(tmp_path)
    inv = h.queue()
    h.supervisor(owner=owner).tick()
    assert h.row(inv).owner == owner


# -- the retry rule: an interrupted or crashed run is requeued once unless it is a hand-run CLI request ----

def _retries(h, inv):
    return [r for r in h.state.list_investigations(NOW - timedelta(days=1)) if r.retry_of == inv]


def test_own_child_death_requeues_a_service_row_once(tmp_path):
    h = Harness(tmp_path)
    inv = h.queue()
    sup = h.supervisor()
    sup.tick()
    h.children[0].code = -9  # killed from outside (the OOM killer) before it finished its row
    sup.tick()
    assert (h.row(inv).status, h.row(inv).reason) == ("failed", "worker_exit:-9")
    (retry,) = _retries(h, inv)
    assert (h.row(retry.id).status, h.row(retry.id).kind) == ("running", "retry")  # the same pass started it
    h.children[1].code = -9  # the retry dies too: it stays failed, and no third row appears
    sup.tick()
    assert (h.row(retry.id).status, h.row(retry.id).reason) == ("failed", "worker_exit:-9")
    assert _retries(h, retry.id) == [] and h.state.queued() == []


def test_own_child_death_never_requeues_a_cli_row(tmp_path):
    h = Harness(tmp_path)
    inv = h.queue()
    sup = h.supervisor(owner="cli")
    sup.tick()
    h.children[0].code = 1
    sup.tick()
    assert (h.row(inv).status, h.row(inv).reason) == ("failed", "worker_exit:1") and _retries(h, inv) == []


def test_own_child_that_finished_its_row_is_not_requeued(tmp_path):
    h = Harness(tmp_path)
    inv = h.queue()
    sup = h.supervisor()
    sup.tick()
    assert h.state.finish(inv, h.row(inv).run_token, status="failed", reason="error:no-key", outcome="", now=h.clock())
    h.children[0].code = 1
    sup.tick()
    assert h.row(inv).reason == "error:no-key" and _retries(h, inv) == []


def test_once_investigate_claims_as_owner_service(tmp_path, monkeypatch):
    import logwatch.supervisor as supervisor_mod

    h = Harness(tmp_path)
    inv = h.queue()
    owners = []

    def spawn(argv, env):  # a worker that finishes its row at once
        proc = h.spawn(argv, env)
        assert h.state.finish(int(argv[-2]), argv[-1], status="done", reason="", outcome="complete", now=h.clock())
        proc.code = 0
        return proc

    def make(*args, **kw):
        owners.append(kw.get("owner"))
        return Supervisor(*args, **kw, spawn=spawn, cmdline=h.cmdline, signal_pid=h.signal_pid, utcnow=h.clock)

    monkeypatch.setattr(supervisor_mod, "Supervisor", make)
    assert supervisor_mod.run_queue(h.config, CONFIG_PATH, h.state, ENV, pause_s=0) == [inv]
    assert owners == ["service"] and h.row(inv).owner == "service"


def test_requeue_is_idempotent(tmp_path):
    # `once investigate` and the service can both see the same dying worker: one retry row, not two.
    h = Harness(tmp_path)
    inv, _ = _claimed(h, "service", 777)
    h.state.fail(inv, "interrupted", h.clock())
    first = h.supervisor()._requeue(inv, h.clock())
    assert first is not None
    assert h.supervisor()._requeue(inv, h.clock()) is None
    assert [r.id for r in _retries(h, inv)] == [first]
