"""The supervisor: one investigation at a time, as a child process the service loop can always stop.

Each pass of the service loop calls tick(), which never blocks: it reaps the child with poll(), enforces the
deadline (the row's deadline plus worker_grace_s) and the kill switch with SIGTERM and then SIGKILL on the
next pass, and, when nothing runs and the kill switch is clear, claims the oldest queued row and starts
`python -m logwatch investigate-worker <config> <id> <run_token>` with an argument list (never a shell) and
an environment holding only PATH, LANG, and the investigator's key variable.

Rows this supervisor did not start (a CLI run, or a previous service instance) are watched too, but their pid
is signalled only while /proc/<pid>/cmdline still shows a logwatch investigate-worker carrying that row's id
and run token, so a reused pid is never signalled. A dead or mismatched worker fails its row as interrupted.

recover() runs once at service start, before the first tick. Failing a row without its token is what fences a
worker out: its late compare-and-set matches nothing, so it sends nothing (see worker.py).
"""
from __future__ import annotations

import os
import secrets
import signal
import sqlite3
import subprocess
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable, Mapping, Protocol

from .config import Config
from .controls import kill_switch_set
from .intake import Trigger, trigger
from .state import Investigation, State
from .worker import existing_transcript, next_queued

ENV_KEEP = ("PATH", "LANG")
RECOVER_POLL_S = 0.1
SHUTDOWN_POLL_S = 0.05


class ProcHandle(Protocol):
    pid: int

    def poll(self) -> int | None: ...
    def terminate(self) -> None: ...
    def kill(self) -> None: ...


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def worker_argv(config_path: str, inv_id: int, run_token: str) -> list[str]:
    """The worker's argument list. The config path is canonical (realpath), so is_our_worker can match it."""
    return [sys.executable, "-m", "logwatch", "investigate-worker", os.path.realpath(config_path), str(inv_id), run_token]


def scrubbed_env(env: Mapping[str, str], key_var: str) -> dict[str, str]:
    """Only what the worker needs: never the notification or Cloudflare tokens, nor PYTHONPATH and friends."""
    return {k: env[k] for k in (*ENV_KEEP, key_var) if k in env}


def popen_spawn(argv: list[str], env: dict[str, str]) -> ProcHandle:
    return subprocess.Popen(argv, env=env, stdin=subprocess.DEVNULL, close_fds=True)


def read_cmdline(pid: int) -> list[str] | None:
    """/proc/<pid>/cmdline split on NUL; None when there is no such process or it has exited (a zombie's is empty)."""
    try:
        raw = Path(f"/proc/{int(pid)}/cmdline").read_bytes()
    except (OSError, ValueError):
        return None
    if not raw:
        return None
    parts = raw.split(b"\0")
    if parts[-1] == b"":
        parts.pop()
    return [p.decode("utf-8", "surrogateescape") for p in parts]


def is_our_worker(cmdline: list[str] | None, inv_id: int, run_token: str, config_path: str | None = None) -> bool:
    """True only for a logwatch investigate-worker for this row and this run token (and this config, when given)."""
    if not cmdline or not run_token or len(cmdline) < 5:
        return False
    if cmdline[-4] != "investigate-worker" or cmdline[-2] != str(inv_id) or cmdline[-1] != run_token:
        return False
    # realpath on both sides: a config reached through a symlink or a relative path is the same config
    if config_path is not None and os.path.realpath(cmdline[-3]) != os.path.realpath(config_path):
        return False
    return any(os.path.basename(part) == "logwatch" for part in cmdline[:-4])


@dataclass
class _Child:
    proc: ProcHandle
    inv_id: int
    token: str
    stop_at: datetime  # the row's deadline plus worker_grace_s
    why: str = ""      # set when signalled: timeout or kill_switch
    killed: bool = False


class Supervisor:
    def __init__(self, config: Config, config_path: str, state: State, env: Mapping[str, str], *,
                 spawn: Callable[[list[str], dict[str, str]], ProcHandle] = popen_spawn,
                 cmdline: Callable[[int], list[str] | None] = read_cmdline,
                 signal_pid: Callable[[int, int], None] = os.kill, utcnow: Callable[[], datetime] = utcnow,
                 owner: str = "service", sleep: Callable[[float], None] = time.sleep) -> None:
        ic = config.investigator
        if ic is None:
            raise ValueError("the supervisor needs an investigator block")
        self.config = config
        self.config_path = os.path.realpath(config_path)
        self.state = state
        self.env = env
        self.owner = owner
        self._spawn = spawn
        self._cmdline = cmdline
        self._signal_pid = signal_pid
        self._now = utcnow
        self._sleep = sleep
        self._grace = timedelta(seconds=ic.worker_grace_s)
        self._child: _Child | None = None
        self._kill_since: datetime | None = None
        self._signalled: dict[int, str] = {}  # rows we did not start, sent SIGTERM: id -> why
        self.started: list[int] = []  # rows this supervisor claimed, in order

    @property
    def busy(self) -> bool:
        """True while this supervisor's own child has not been reaped."""
        return self._child is not None

    # -- the pass ----------------------------------------------------------------------------

    def tick(self) -> None:
        """One pass. Never blocks and never raises: a failure is one stderr line, and Tier 1 goes on."""
        try:
            self._tick()
        except Exception as e:  # noqa: BLE001
            print(f"logwatch: supervisor pass failed: {type(e).__name__}: {e}", file=sys.stderr)

    def _tick(self) -> None:
        now = self._now()
        stop = kill_switch_set(self.config)
        if not stop:
            self._kill_since = None
        elif self._kill_since is None:
            self._kill_since = now
        kill_due = stop and self._kill_since is not None and now - self._kill_since >= self._grace
        if self._child is not None:
            self._watch_child(now, kill_due)
        own = self._child.inv_id if self._child is not None else None
        running = self.state.running()
        for gone in set(self._signalled) - {r.id for r in running}:
            del self._signalled[gone]  # finished by its worker after SIGTERM
        for row in running:
            if row.id != own:
                self._watch_other(row, now, kill_due)
        if self._child is None and not stop:
            self._start_next(now)

    def _watch_child(self, now: datetime, kill_due: bool) -> None:
        c = self._child
        assert c is not None
        code = c.proc.poll()
        if code is not None:
            self._child = None
            # A row the worker finished is not running any more, and fail() leaves it as it is.
            self._fail(c.inv_id, c.why or f"worker_exit:{code}", now)
            if not c.why:
                self._requeue(c.inv_id, now)  # it died on its own: one retry when the retry rule allows
            return
        if c.why:
            if not c.killed:  # still alive a pass after SIGTERM
                c.proc.kill()
                c.killed = True
                self._fail(c.inv_id, c.why, now)
            return
        why = "timeout" if now >= c.stop_at else ("kill_switch" if kill_due else "")
        if why:
            c.why = why
            c.proc.terminate()

    def _watch_other(self, row: Investigation, now: datetime, kill_due: bool) -> None:
        """A running row whose worker this supervisor did not start (a CLI run, a previous service)."""
        overdue = row.deadline is not None and now >= row.deadline + self._grace
        if row.pid is None:
            # Claimed but no worker recorded: a CLI run in its own process, or a start cut short. Nothing can be
            # signalled; once past its deadline and grace it is failed, which fences out anything still running.
            if overdue:
                self._fail(row.id, "timeout", now)
            return
        signalled = self._signalled.pop(row.id, None)
        if not self._ours(row):
            self._fail(row.id, signalled or "interrupted", now)
            if signalled is None:
                self._requeue(row.id, now)  # a service-owned run gets its one retry; a CLI run never does
            return
        if signalled is not None:
            # still alive a pass after SIGTERM: SIGKILL, and the row is settled (failed rows are not watched)
            self._signal(row.pid, signal.SIGKILL)
            self._fail(row.id, signalled, now)
            return
        why = "timeout" if overdue else ("kill_switch" if kill_due else "")
        if why:
            self._signal(row.pid, signal.SIGTERM)
            self._signalled[row.id] = why

    def _start_next(self, now: datetime) -> None:
        ic = self.config.investigator
        assert ic is not None
        inv = next_queued(self.config, self.state, now)
        if inv is None:
            return
        token = secrets.token_hex(16)
        try:
            claimed = self.state.claim(inv.id, token, self.owner, now + timedelta(seconds=ic.max_seconds), now)
        except sqlite3.OperationalError:
            return  # busy: not claimed this pass
        if not claimed:
            return
        self.started.append(inv.id)
        try:
            proc = self._spawn(worker_argv(self.config_path, inv.id, token), scrubbed_env(self.env, ic.api_key_env))
        except Exception as e:  # noqa: BLE001 - one row fails; the next pass takes the next one
            print(f"logwatch: investigation {inv.id}: could not start the worker: {type(e).__name__}: {e}", file=sys.stderr)
            self._fail(inv.id, "error:spawn", now)
            return
        self._child = _Child(proc, inv.id, token, now + timedelta(seconds=ic.max_seconds) + self._grace)
        try:
            self.state.set_pid(inv.id, token, proc.pid)
        except sqlite3.Error as e:  # the child is still tracked through its handle
            print(f"logwatch: investigation {inv.id}: could not record the worker pid: {type(e).__name__}", file=sys.stderr)

    def _fail(self, inv_id: int, reason: str, now: datetime) -> None:
        """Fail a row without its token, recording the transcript a stopped worker left (SIGTERM writes one)."""
        self.state.fail(inv_id, reason, now, existing_transcript(self.config, inv_id))

    def _signal(self, pid: int, sig: int) -> None:
        try:
            self._signal_pid(pid, sig)
        except ProcessLookupError:
            pass
        except OSError as e:
            print(f"logwatch: could not signal worker {pid}: {e}", file=sys.stderr)

    # -- start and stop ----------------------------------------------------------------------

    def recover(self) -> list[int]:
        """At service start, before the first tick: settle rows a previous run left running.

        A dead or foreign worker's row, and a live worker a previous service instance started (terminated
        first), become failed/interrupted; service-owned ones are requeued once through intake as a retry
        (CLI-owned ones never are). A live CLI worker is left alone (tick enforces its deadline). Returns the
        ids of the rows written for the requeues.
        """
        now = self._now()
        new: list[int] = []
        for row in self.state.running():
            alive = self._ours(row)
            if row.owner == "cli" and (alive or row.pid is None):
                continue  # a hand-run investigation, possibly in progress: tick enforces its deadline
            if alive:
                assert row.pid is not None
                self._terminate_pid(row)
            self._fail(row.id, "interrupted", self._now())
            requeued = self._requeue(row.id, now)
            if requeued is not None:
                new.append(requeued)
        return new

    def _ours(self, row: Investigation) -> bool:
        """The row's pid is still a logwatch worker for this row, token, and config (guards against pid reuse)."""
        return row.pid is not None and is_our_worker(self._cmdline(row.pid), row.id, row.run_token, self.config_path)

    def _terminate_pid(self, row: Investigation) -> None:
        """SIGTERM, up to worker_grace_s for it to go, then SIGKILL. Only while the pid is still that worker."""
        assert row.pid is not None
        for sig in (signal.SIGTERM, signal.SIGKILL):
            if not self._ours(row):
                return
            self._signal(row.pid, sig)
            for _ in range(int(self._grace.total_seconds() / RECOVER_POLL_S) + 1):
                if not self._ours(row):
                    return
                self._sleep(RECOVER_POLL_S)

    def _requeue(self, inv_id: int, now: datetime) -> int | None:
        """The retry rule, the same on every path (own child died, another worker gone, recover, shutdown):
        an interrupted or crashed run is requeued once unless it is a hand-run CLI request.

        Never for a retry (interrupted twice stays failed) and never for a CLI-owned row: the owner's question
        is not stored, so a retry could not repeat what was asked. `logwatch once investigate` claims as owner
        service, so its rows follow the service's rule.
        """
        row = self.state.get_investigation(inv_id)
        if row is None or row.status != "failed" or not (row.reason == "interrupted" or row.reason.startswith("worker_exit:")):
            return None  # the worker finished it first, or it was stopped on purpose (timeout, kill switch)
        if row.kind == "retry" or row.retry_of is not None or row.owner == "cli":
            return None
        if self.state.has_retry(inv_id):
            return None  # another supervisor (the service or `once investigate`) already requeued it
        payload = {k: v for k, v in row.payload.items() if k not in ("alert_kind", "severity")}
        alert_kind = str(row.payload.get("alert_kind") or row.kind)
        severity = row.payload.get("severity")
        if severity not in ("low", "medium", "high"):
            severity = "high"  # rows written before intake stored it
        res = trigger(self.config, self.state, Trigger("retry", alert_kind, str(severity), row.source, row.signature,
                                                       row.title, payload, row.alert_id, retry_of=row.id), now)
        return res.id

    def shutdown(self) -> None:
        """Service stop: terminate this supervisor's child, waiting at most worker_grace_s, then kill it.

        A row it did not finish is failed/interrupted and requeued once, as crash recovery would do.
        """
        c = self._child
        if c is None:
            return
        if c.proc.poll() is None:
            c.proc.terminate()
            for _ in range(int(self._grace.total_seconds() / SHUTDOWN_POLL_S) + 1):
                if c.proc.poll() is not None:
                    break
                self._sleep(SHUTDOWN_POLL_S)
            else:
                c.proc.kill()
                for _ in range(20):
                    if c.proc.poll() is not None:
                        break
                    self._sleep(SHUTDOWN_POLL_S)
        self._child = None
        now = self._now()
        self._fail(c.inv_id, c.why or "interrupted", now)
        if not c.why:
            self._requeue(c.inv_id, now)


def run_queue(config: Config, config_path: str, state: State, env: Mapping[str, str] = os.environ,
              pause_s: float = 0.2) -> list[int]:
    """`logwatch once investigate`: supervisor passes until nothing is running or queued. Returns the rows started.

    Rows are claimed as owner service: they carry no question, so an interrupted one is requeued once as the
    service would.

    Unlike the service, this waits between passes. The overall cap is max_seconds + 2 * worker_grace_s per
    row present at the start; the supervisor's own deadline handling ends each run well before that.
    """
    ic = config.investigator
    assert ic is not None
    sup = Supervisor(config, config_path, state, env, owner="service")  # the service's retry rule applies
    rows = len(state.queued()) + len(state.running())
    cap = time.monotonic() + max(1, rows) * (ic.max_seconds + 2 * ic.worker_grace_s)
    try:
        while True:
            sup.tick()
            if not sup.busy and not state.running() and (not state.queued() or kill_switch_set(config)):
                break
            if time.monotonic() > cap:
                print("logwatch: investigations did not finish in time; stopping", file=sys.stderr)
                break
            time.sleep(pause_s)
    finally:
        sup.shutdown()
    return sup.started
