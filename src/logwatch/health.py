"""An optional health listener for a deployer on the same host: GET /healthz on 127.0.0.1, nothing else.

Off unless LOGWATCH_HEALTH_PORT is set. It answers {"status": "ok", "commit": "<sha>"}, or 503 with
"status": "stale" when the watch loop has not finished a pass lately. It says nothing about what is
watched or what was seen, takes no input beyond the request line, and the address is not configurable.

One thread serves one connection at a time, and each connection has one time limit for everything, so
a client that connects and stalls (or sends a byte now and then) cannot hold it.
"""
from __future__ import annotations

import json
import socket
import sys
import threading
import time
from pathlib import Path
from typing import Callable, Mapping

from .release import home, read_commit

HOST = "127.0.0.1"
PORT_ENV = "LOGWATCH_HEALTH_PORT"
DEADLINE_S = 2.0  # for one whole connection, not per read
MAX_REQUEST = 4096  # bytes of request line and headers
STALE_PASSES = 3  # missed Tier 1 intervals before the loop counts as stuck
STALE_FLOOR_S = 60.0  # the loop itself pauses 5 s between passes, so a tiny interval must not read as stuck
_REASONS = {200: "OK", 400: "Bad Request", 404: "Not Found", 405: "Method Not Allowed", 503: "Service Unavailable"}


def health_port(env: Mapping[str, str]) -> int | None:
    """The port from the environment, None when unset or empty. ValueError when it is not a port."""
    raw = env.get(PORT_ENV, "").strip()
    if not raw:
        return None
    if not (raw.isascii() and raw.isdigit() and len(raw) <= 5 and 1 <= int(raw) <= 65535):
        raise ValueError(f"{PORT_ENV} must be a port number from 1 to 65535")
    return int(raw)


class HealthListener:
    def __init__(self, port: int, tier1_interval_s: float, commit_file: Path | None = None,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self._commit_file = commit_file or home() / "COMMIT"  # the place is fixed at start, the content is not
        self._stale_after = max(STALE_FLOOR_S, STALE_PASSES * tier1_interval_s)
        self._clock = clock
        self._last_pass = clock()  # a start counts as a pass: the first real one may take a while
        self._closed = False
        self._sock = socket.create_server((HOST, port), backlog=8)
        self.address = self._sock.getsockname()
        self._thread = threading.Thread(target=self._serve, name="healthz", daemon=True)
        self._thread.start()

    def passed(self) -> None:
        """The watch loop finished a pass."""
        self._last_pass = self._clock()

    def close(self) -> None:
        self._closed = True
        try:
            self._sock.shutdown(socket.SHUT_RDWR)  # wakes accept(); closing alone would not
        except OSError:
            pass
        self._thread.join(DEADLINE_S + 1)
        self._sock.close()

    def _serve(self) -> None:
        while not self._closed:
            try:
                conn, _ = self._sock.accept()
            except OSError:
                if not self._closed:
                    time.sleep(1)  # out of file descriptors, for example: try again, without spinning
                continue
            with conn:
                try:
                    self._handle(conn)
                except OSError:
                    pass  # timed out or went away; nobody is left to tell
                except Exception as e:  # noqa: BLE001 - the thread must outlive one bad connection
                    print(f"logwatch: health listener: {type(e).__name__}", file=sys.stderr)

    def _handle(self, conn: socket.socket) -> None:
        deadline = time.monotonic() + DEADLINE_S
        request = b""
        while b"\r\n\r\n" not in request and len(request) < MAX_REQUEST:
            left = deadline - time.monotonic()
            if left <= 0:
                return
            conn.settimeout(left)
            chunk = conn.recv(MAX_REQUEST - len(request))
            if not chunk:
                return
            request += chunk
        conn.settimeout(max(0.1, deadline - time.monotonic()))
        conn.sendall(self._answer(request))

    def _answer(self, request: bytes) -> bytes:
        words = request.split(b"\r\n", 1)[0].split(b" ")
        if b"\r\n\r\n" not in request or len(words) != 3 or not words[2].startswith(b"HTTP/1."):
            return _response(400)
        if words[1] != b"/healthz":
            return _response(404)
        if words[0] != b"GET":
            return _response(405, extra="Allow: GET\r\n")
        stale = self._clock() - self._last_pass > self._stale_after
        body = {"status": "stale" if stale else "ok"}
        commit = read_commit(self._commit_file)
        if commit is not None:
            body["commit"] = commit
        return _response(503 if stale else 200, json.dumps(body).encode("ascii"))


def _response(status: int, body: bytes = b"", extra: str = "") -> bytes:
    kind = "Content-Type: application/json\r\n" if body else ""
    head = (f"HTTP/1.1 {status} {_REASONS[status]}\r\n{kind}{extra}Content-Length: {len(body)}\r\n"
            "Cache-Control: no-store\r\nConnection: close\r\n\r\n")
    return head.encode("ascii") + body


def start_health(tier1_interval_s: float, env: Mapping[str, str]) -> HealthListener | None:
    """The listener, or None when it is off or cannot start: that is said on stderr, and the watch goes on."""
    try:
        port = health_port(env)
        return None if port is None else HealthListener(port, tier1_interval_s)
    except (OSError, ValueError) as e:
        print(f"logwatch: no health listener: {e}", file=sys.stderr)
        return None
