"""Answer a first-seen notice from a phone: offer Watch and Ignore, read the taps, and ask the root helper.

logwatch itself changes nothing. It makes a random single-use token for each item, puts the token and the
verb in the two buttons, reads one Home Assistant entity that holds the recent taps, and for a token that is
pending runs `doas logwatch-root watch|ignore`. What is then allowed is decided there (root_helper.py), not here.

Everything in the entity is data from outside: an entry counts only if it is exactly a verb and a token that
this process made, has not used, and has not let expire. Nothing else from it is stored, printed, or sent on.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import signal
import subprocess
import sys
from contextlib import contextmanager
from datetime import datetime, timedelta
from pathlib import Path
from typing import Callable, Iterator

import httpx

from .config import Config
from .notify import enqueue
from .state import State
from .unwatched import UPDATE_HINT, Unwatched

DOAS = "/usr/bin/doas"
HELPER = "/usr/local/sbin/logwatch-root"
PENDING = "approval.json"  # in state_dir; the helper reads the one item being answered from it
HELPER_S = 75.0  # the helper's own limits add up to less
MAX_OFFERS = 5  # notices with buttons per scan, the same as the helper's changes per day
MAX_BYTES = 64 * 1024
MAX_ENTRIES = 100  # the sensor in deploy/install.md keeps 20
READ_S = 10.0
_ENTRY = re.compile(r"LOGWATCH_(WATCH|IGNORE)_([0-9a-f]{32})")

Run = Callable[[str, str], dict]


class TapsProblem(Exception):
    """Why the entity cannot be used. The text is ours: nothing from the answer is in it."""


def offer(config: Config, state: State, unwatched: Unwatched, new: list[str], now: datetime) -> list[str]:
    """One notice with Watch and Ignore per new item. Returns the keys left for the plain notice."""
    assert config.approvals is not None
    logs = {f"service:{s.name}": [lf.path for lf in s.logs] for s in unwatched.services}
    for key in new[:MAX_OFFERS]:
        token = secrets.token_hex(16)
        state.add_approval(token, key, now, now + timedelta(days=config.approvals.answer_days))
        about = f"{_name(key)} (logs: {', '.join(logs[key][:3])})" if logs.get(key) else _name(key)
        enqueue(state, "Not watched yet", f"{about[:600]}. Answer here, or run as root: {UPDATE_HINT}", "low",
                actions=[{"action": f"LOGWATCH_{verb}_{token}", "title": verb.capitalize(),
                          "authenticationRequired": True} for verb in ("WATCH", "IGNORE")])
    return new[MAX_OFFERS:]


def _name(key: str) -> str:
    return key.partition(":")[2]


def run_helper(verb: str, token: str) -> dict:
    """Run the helper as root and return its answer. Never raises for what the helper or doas does."""
    try:
        proc = subprocess.Popen([DOAS, "-n", HELPER, verb], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, cwd="/", env={"PATH": "/usr/bin:/bin"})
    except OSError:
        return _refused("doas is not installed; run install.sh --approvals")
    try:
        out, _ = proc.communicate(token.encode("ascii") + b"\n", timeout=HELPER_S)
    except subprocess.TimeoutExpired:  # it runs as root, so it cannot be stopped from here
        return _refused("the root helper did not answer in time, so look at the config")
    try:
        answer = json.loads(out)
        if answer["result"] in ("watched", "ignored", "refused"):
            return answer
    except (ValueError, KeyError, TypeError):
        pass
    return _refused("the root helper is not installed, or doas does not allow it; run install.sh --approvals")


def _refused(reason: str) -> dict:
    return {"result": "refused", "reason": reason}


def _readable(path: str) -> bool:
    try:
        os.close(os.open(path, os.O_RDONLY | os.O_NONBLOCK))
        return True
    except OSError:
        return False


def _describe(answer: dict) -> tuple[str, str]:
    """(title, what happened) for the owner."""
    if answer["result"] == "refused":
        return "Not applied", f"refused: {answer.get('reason', 'no reason given')}. Use the terminal, as root: {UPDATE_HINT}"
    parts = [answer["result"]]
    title = answer["result"].capitalize()
    blocked = [p for p in answer.get("logs", []) if not _readable(p)]
    if blocked:
        title = "Watched, but unreadable"
        parts.append(f"logwatch cannot read {', '.join(blocked[:3])}: needs a terminal for read access, run as root: {UPDATE_HINT}")
    if answer.get("left_out"):
        parts.append(f"{answer['left_out']} of its logs could not be added from here, run as root: {UPDATE_HINT}")
    if not answer.get("restarted"):
        parts.append("logwatch was not restarted, run as root: rc-service logwatch restart")
    return title, ". ".join(parts)


@contextmanager
def _deadline(seconds: float) -> Iterator[None]:
    """Raise TapsProblem if the body takes longer, wherever it is: httpx limits each read, not the request.
    Main thread only, which is where the service makes its passes."""
    def ring(signum, frame):  # noqa: ARG001
        raise TapsProblem("the answer took too long")

    before = signal.signal(signal.SIGALRM, ring)
    try:
        signal.setitimer(signal.ITIMER_REAL, seconds, 1.0)  # again each second, should a cleanup swallow one
        yield
    finally:
        try:
            signal.setitimer(signal.ITIMER_REAL, 0)
        finally:  # it may ring just before that
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, before)


class Approver:
    def __init__(self, config: Config, ha_token: str, http_client: httpx.Client | None = None, run: Run = run_helper):
        assert config.approvals is not None
        self._url = f"{config.notify.base_url}/api/states/{config.approvals.entity}"
        self._token = ha_token
        self._pending = Path(config.state_dir) / PENDING
        self._http = http_client or httpx.Client(timeout=5.0)
        self._run = run

    def cycle(self, state: State, now: datetime) -> None:
        """Read the taps and apply at most one change: that restarts the service, and the rest keep till then."""
        if not state.has_open_approvals(now):
            return  # no tap could be accepted
        try:
            taps = self._read()
        except TapsProblem as e:
            if state.get_kv("approvals:problem") != str(e):  # say it once, not every cycle
                print(f"logwatch: cannot read taps from Home Assistant: {e}", file=sys.stderr)
                state.set_kv("approvals:problem", str(e))
            return
        if state.get_kv("approvals:problem"):
            state.set_kv("approvals:problem", "")

        # The entity keeps old taps, so remember which were looked at: each is counted once.
        marks = [hashlib.sha256(json.dumps(t if isinstance(t, str) else type(t).__name__).encode()).hexdigest()[:16]
                 for t in taps]
        seen = set(json.loads(state.get_kv("approvals:seen") or "[]")) & set(marks)
        dropped = 0
        applied = False
        for tap, mark in zip(taps, marks):
            m = _ENTRY.fullmatch(tap) if isinstance(tap, str) else None
            taken = state.take_approval(m[2], m[1].lower(), now) if m else None
            if taken is None:
                dropped += mark not in seen
            seen.add(mark)
            if m and taken and self._apply(state, m[1].lower(), m[2], *taken):
                applied = True
                break
        if sorted(seen) != json.loads(state.get_kv("approvals:seen") or "[]"):
            state.set_kv("approvals:seen", json.dumps(sorted(seen)))
        if dropped:
            total = int(state.get_kv("approvals:dropped") or 0) + dropped
            state.set_kv("approvals:dropped", str(total))
            print(f"logwatch: dropped {dropped} taps that answer no open notice ({total} so far)", file=sys.stderr)
        if applied:
            print("logwatch: applied a change approved from a phone", file=sys.stderr)

    def _apply(self, state: State, verb: str, token: str, item: str, expires: float) -> bool:
        kind, _, name = item.partition(":")
        self._export({"token": token, "kind": kind, "item": name, "expires": expires})
        try:
            answer = self._run(verb, token)
        finally:
            self._pending.unlink(missing_ok=True)
        title, what = _describe(answer)
        state.finish_approval(token, what)
        enqueue(state, title, f"{name[:300]}: {what}", "low")
        return answer["result"] != "refused"

    def _export(self, row: dict) -> None:
        tmp = self._pending.with_name(f".{PENDING}.new")
        tmp.unlink(missing_ok=True)
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="ascii") as f:
            json.dump(row, f)
        os.replace(tmp, self._pending)

    def _read(self) -> list:
        """The entity's `taps` attribute, as it came. Raises TapsProblem."""
        body = b""
        try:
            # iter_raw and identity: a small compressed answer must not become a large one
            with _deadline(READ_S), self._http.stream("GET", self._url, headers={"Authorization": f"Bearer {self._token}",
                                                                              "Accept-Encoding": "identity"}) as resp:
                if resp.status_code != 200:
                    raise TapsProblem(f"HTTP {resp.status_code}")
                for chunk in resp.iter_raw(8192):
                    body += chunk
                    if len(body) > MAX_BYTES:
                        raise TapsProblem(f"the answer is larger than {MAX_BYTES} bytes")
        except httpx.HTTPError as e:
            raise TapsProblem(type(e).__name__) from e
        try:
            data = json.loads(body.decode("utf-8"))
        except (ValueError, RecursionError) as e:
            raise TapsProblem("the answer is not JSON") from e
        attributes = data.get("attributes") if isinstance(data, dict) else None
        taps = attributes.get("taps", []) if isinstance(attributes, dict) else None
        if taps is None and isinstance(attributes, dict):
            return []  # the sensor has had no tap yet
        if not isinstance(taps, list):
            raise TapsProblem("the entity has no list of taps")
        if len(taps) > MAX_ENTRIES:
            raise TapsProblem(f"the entity holds more than {MAX_ENTRIES} taps")
        return taps
