"""Isolation with real processes: a stuck or stopped investigation never delays Tier 1.

A real `python -m logwatch investigate-worker` talks to FakeMessagesServer on 127.0.0.1; the Service runs
in this process (or, for the crash test, as `python -m logwatch run` in a child) with tier1_interval_s 1.
"""
import os
import signal
import socket
import subprocess
import sys
import threading
import time
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path

import pytest

from fake_api import FakeMessagesServer
from logwatch.config import InvestigatorConfig, load_config
from logwatch.intake import tier1_trigger, trigger
from logwatch.notify import MemoryNotifier
from logwatch.replay import replay
from logwatch.rules import RuleSet
from logwatch.runner import Runtime, Service, make_supervisor
from logwatch.services import ScriptedProbe
from logwatch.state import State
from logwatch.supervisor import Supervisor, is_our_worker, popen_spawn, read_cmdline
from test_investigate import ROOT, ev, read_log, resp, verdict

pytestmark = pytest.mark.slow

KEY_VAR = "LOGWATCH_INVESTIGATOR_API_KEY"
KEY = "sk-test-isolation-0123456789"
TITLE = "Service down: app"
LINES = ["worker started", "ERROR database at 192.0.2.10:5432 refused the connection", "worker exited with code 1"]
FIXTURES = ROOT / "fixtures"
PHASE1 = sorted(p.name for p in FIXTURES.iterdir() if (p / "fixture.json").exists() and not p.name.startswith("investigate-"))

CONFIG = """\
state_dir: {state}
report_dir: {reports}
rules_path: {rules}
tier1_interval_s: 1
collect_interval_s: 3600
llm: {{enabled: false, base_url: "{nowhere}", model: m, api_key_env: LOGWATCH_LLM_API_KEY}}
notify: {{base_url: "{nowhere}", token_env: LOGWATCH_HA_TOKEN, service: svc}}
investigator:
  enabled: true
  base_url: {base}
  api_key_env: {key_var}
  max_seconds: {max_seconds}
  worker_grace_s: {grace}
  kill_file: {stop}
sources:
  - name: app
    service: app-svc
    logs:
      - {{path: {log}, format: plain}}
"""


def nowhere():
    """A local URL that refuses connections at once (a closed port), so a notification fails fast."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return f"http://127.0.0.1:{s.getsockname()[1]}"


def write_config(tmp_path, base_url, max_seconds=30, grace=2):
    log = tmp_path / "app.log"
    log.write_text("".join(line + "\n" for line in LINES))
    path = tmp_path / "config.yaml"
    path.write_text(CONFIG.format(state=tmp_path / "state", reports=tmp_path / "reports", rules=ROOT / "rules" / "default.yaml",
                                  base=base_url, key_var=KEY_VAR, max_seconds=max_seconds, grace=grace,
                                  stop=tmp_path / "investigator.stop", log=log, nowhere=nowhere()))
    return path


def now():
    return datetime.now(timezone.utc)


def queue_crash(config, state):
    res = trigger(config, state, tier1_trigger("app", "service_down", TITLE, "crashed", None), now())
    assert res.status == "queued", res
    state.set_kv("digest:last", datetime.now().astimezone().isoformat())  # no digest during the test
    return res.id


def good_responder(body):
    """Any number of runs: read the log first, then a verdict citing it."""
    return resp(read_log()) if len(body["messages"]) == 1 else verdict(evidence=[ev()])


class RecordingProbe(ScriptedProbe):
    """Tier 1 asks for app-svc's status once per cycle: each call is one Tier 1 pass."""

    def __init__(self):
        super().__init__([{}])
        self.calls: list[float] = []

    def status(self, name):
        self.calls.append(time.monotonic())
        return super().status(name)


class Spawned:
    """popen_spawn that remembers its children, so the test can prove none is left behind."""

    def __init__(self):
        self.procs = []

    def __call__(self, argv, env):
        p = popen_spawn(argv, env)
        self.procs.append(p)
        return p

    def cleanup(self):
        left = [p for p in self.procs if p.poll() is None]
        for p in left:
            p.kill()
            p.wait(5)
        return left


def service_for(path, spawn):
    config = load_config(path)
    state = State(Path(config.state_dir) / "logwatch.db")
    probe = RecordingProbe()
    rt = Runtime(probe=probe, notifier=MemoryNotifier(), client=None, rules=RuleSet.load(Path(config.rules_path)), cf_fetch=None)
    sup = Supervisor(config, str(path), state, {"PATH": os.environ.get("PATH", ""), KEY_VAR: KEY}, spawn=spawn)
    return config, state, probe, sup, Service(config, str(path), rt, state, sup)


def drive(service, seconds, done=lambda: False, after=0.0):
    """Run the loop with a short pass interval; stop `after` seconds once done() holds. Returns the longest tick."""
    longest = 0.0
    end = time.monotonic() + seconds
    finished_at = None
    while time.monotonic() < end:
        t0 = time.monotonic()
        service.tick(t0)
        longest = max(longest, time.monotonic() - t0)
        if finished_at is None and done():
            finished_at = time.monotonic()
        if finished_at is not None and time.monotonic() - finished_at >= after:
            break
        time.sleep(0.1)
    return longest


def assert_cadence(calls, at_least):
    gaps = [b - a for a, b in zip(calls, calls[1:])]
    assert len(calls) >= at_least, calls
    assert all(0.5 <= g <= 1.5 for g in gaps), gaps


def test_hung_model_tier1_on_schedule(tmp_path):
    spawn = Spawned()
    # trickle: the response never completes and never goes quiet, so the worker's own read timeout cannot
    # end it. Only the supervisor's deadline (max_seconds 3 + grace 1) can.
    with FakeMessagesServer(trickle=True) as api:
        path = write_config(tmp_path, api.base_url, max_seconds=3, grace=1)
        config, state, probe, sup, service = service_for(path, spawn)
        try:
            inv = queue_crash(config, state)
            longest = drive(service, 8)
            row = state.get_investigation(inv)
            assert (row.status, row.reason) == ("failed", "timeout")
            assert len(api.requests) >= 1  # the worker was in its model call when it was stopped
            assert longest < 0.5
            assert_cadence(probe.calls, 7)
            assert [p.poll() for p in spawn.procs] == [-signal.SIGTERM]
        finally:
            assert spawn.cleanup() == []
            state.close()


def test_kill_switch_mid_run_tier1_keeps_cycling(tmp_path):
    stop = tmp_path / "investigator.stop"

    def touch_then_more(body):
        stop.touch()  # the owner pulls the switch while the model is answering, after the first tool call
        return resp(read_log("t2"))

    spawn = Spawned()
    with FakeMessagesServer([resp(read_log("t1")), touch_then_more]) as api:
        path = write_config(tmp_path, api.base_url, max_seconds=30, grace=3)
        config, state, probe, sup, service = service_for(path, spawn)
        try:
            inv = queue_crash(config, state)
            later = trigger(config, state, tier1_trigger("db", "service_down", "Service down: db", "m", None), now()).id
            longest = drive(service, 12, done=lambda: state.get_investigation(inv).status != "running", after=3)
            row = state.get_investigation(inv)
            assert (row.status, row.outcome) == ("done", "kill_switch")
            assert len(api.requests) == 2 and longest < 0.5
            assert [p.poll() for p in spawn.procs] == [0]  # it stopped itself; the supervisor never signalled it
            assert state.get_investigation(later).status == "queued"  # kept while the switch is set
            assert_cadence(probe.calls, 4)
        finally:
            assert spawn.cleanup() == []
            state.close()


def test_service_killed_mid_run_recovered(tmp_path):
    gate = threading.Event()

    def first_call(body):
        gate.wait(20)  # the first worker is mid-call when its service dies
        return resp(read_log())

    service = None
    orphan = None
    spawn = Spawned()
    with FakeMessagesServer([first_call], responder=good_responder) as api:
        path = write_config(tmp_path, api.base_url, max_seconds=30, grace=2)
        config = load_config(path)
        state = State(Path(config.state_dir) / "logwatch.db")
        try:
            inv = queue_crash(config, state)
            env = {"PATH": os.environ.get("PATH", ""), KEY_VAR: KEY, "LOGWATCH_HA_TOKEN": "ha-token"}
            service = subprocess.Popen([sys.executable, "-m", "logwatch", "run", str(path)], env=env,
                                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            end = time.monotonic() + 15
            while time.monotonic() < end:
                row = state.get_investigation(inv)
                if row.pid and api.requests:
                    break
                time.sleep(0.1)
            row = state.get_investigation(inv)
            assert (row.status, row.owner) == ("running", "service") and row.pid and api.requests
            orphan = (row.pid, row.id, row.run_token)
            service.send_signal(signal.SIGKILL)
            service.wait(5)
            assert is_our_worker(read_cmdline(row.pid), row.id, row.run_token)  # the worker outlived its service

            sup = Supervisor(config, str(path), state, {"PATH": os.environ.get("PATH", ""), KEY_VAR: KEY}, spawn=spawn)
            (retry,) = sup.recover()
            assert not is_our_worker(read_cmdline(row.pid), row.id, row.run_token)  # terminated by recovery
            gate.set()  # if it had survived, its late answer would arrive now and its finish would be fenced
            old = state.get_investigation(inv)
            assert (old.status, old.reason) == ("failed", "interrupted")

            end = time.monotonic() + 15
            while time.monotonic() < end and (state.running() or state.queued()):
                sup.tick()
                time.sleep(0.1)
            new = state.get_investigation(retry)
            assert (new.status, new.outcome, new.retry_of) == ("done", "complete", inv)
            assert state._db.execute("SELECT COUNT(*) FROM investigations WHERE retry_of=?", (inv,)).fetchone()[0] == 1
            titles = [t for (t,) in state._db.execute("SELECT title FROM outbox")]
            assert titles.count(f"Investigation: {TITLE}") == 1
        finally:
            gate.set()
            if service is not None and service.poll() is None:
                service.kill()
                service.wait(5)
            if orphan is not None and is_our_worker(read_cmdline(orphan[0]), orphan[1], orphan[2]):
                os.kill(orphan[0], signal.SIGKILL)
            assert spawn.cleanup() == []
            state.close()


@pytest.mark.parametrize("block", [None, InvestigatorConfig(enabled=False)], ids=["absent", "disabled"])
def test_phase1_unchanged_when_disabled(tmp_path, monkeypatch, block):
    import logwatch.supervisor as supervisor

    def no_spawn(*a, **k):
        raise AssertionError("a worker was started with the investigator off")

    monkeypatch.setattr(supervisor.subprocess, "Popen", no_spawn)
    for case in PHASE1:
        assert replay(FIXTURES / case, ROOT / "rules" / "default.yaml", investigator=block) == [], case

    # the service as run_forever builds it: no supervisor, and its passes start nothing
    path = write_config(tmp_path, nowhere())
    config = replace(load_config(path), investigator=block)
    state = State(Path(config.state_dir) / "logwatch.db")
    assert make_supervisor(config, str(path), state, {"PATH": "/bin", KEY_VAR: KEY}) is None
    probe = RecordingProbe()
    rt = Runtime(probe=probe, notifier=MemoryNotifier(), client=None, rules=RuleSet.load(Path(config.rules_path)), cf_fetch=None)
    service = Service(config, str(path), rt, state, None)
    state.set_kv("digest:last", datetime.now().astimezone().isoformat())
    for i in range(3):
        service.tick(1000.0 + i)
    assert len(probe.calls) == 3
    assert state._db.execute("SELECT COUNT(*) FROM investigations").fetchone()[0] == 0
    state.close()
