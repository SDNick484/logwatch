"""A local stand-in for the Messages API: scripted replies in order, or a request that never returns.

Stdlib only. Binds 127.0.0.1 on a free port, so no test touches the network.
"""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class FakeMessagesServer:
    """Context manager. POST /v1/messages answers script[0], script[1], ... in order.

    With hang=True every request is read and then never answered until the server stops.
    With trickle=True every request gets its headers and then one body byte every 0.2 s, never finishing:
    a call that a client's read timeout never ends (only killing the client does). A script entry of
    "trickle" does the same for that one request.
    A script entry may be a callable of the request body (it runs in the request's thread, so it may wait);
    it returns the reply. `responder`, when set, answers every request the script does not.
    `requests` keeps (headers, body) of every request, body decoded from JSON.
    """

    def __init__(self, script: list | None = None, hang: bool = False, trickle: bool = False, responder=None):
        self.script = list(script or [])
        self.hang = hang
        self.trickle = trickle
        self.responder = responder
        self.requests: list[tuple[dict[str, str], dict]] = []
        self._lock = threading.Lock()
        self._release = threading.Event()
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def base_url(self) -> str:
        assert self._server is not None
        host, port = self._server.server_address[:2]
        return f"http://{host}:{port}"

    @property
    def bodies(self) -> list[dict]:
        return [b for _, b in self.requests]

    def _handler(self) -> type[BaseHTTPRequestHandler]:
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args) -> None:  # keep test output quiet
                pass

            def do_POST(self) -> None:  # noqa: N802 - http.server naming
                length = int(self.headers.get("content-length") or 0)
                raw = self.rfile.read(length)
                try:
                    body = json.loads(raw)
                except ValueError:
                    body = {"_raw": raw.decode("utf-8", "replace")}
                with fake._lock:
                    fake.requests.append(({k.lower(): v for k, v in self.headers.items()}, body))
                    reply = fake.script.pop(0) if fake.script else None
                if self.path != "/v1/messages":
                    self.send_response(404)
                    self.end_headers()
                    return
                if fake.hang:
                    fake._release.wait()
                    return
                if fake.trickle or reply == "trickle":
                    self.send_response(200)
                    self.send_header("content-type", "application/json")
                    self.send_header("content-length", "1000000")
                    self.end_headers()
                    try:
                        while not fake._release.wait(0.2):
                            self.wfile.write(b" ")
                            self.wfile.flush()
                    except OSError:
                        pass  # the client went away (killed)
                    return
                if reply is None and fake.responder is not None:
                    reply = fake.responder
                if callable(reply):
                    reply = reply(body)
                if reply is None:
                    reply = {"content": [{"type": "text", "text": "out of script"}], "stop_reason": "end_turn",
                             "usage": {"input_tokens": 1, "output_tokens": 1}}
                data = json.dumps(reply).encode()
                self.send_response(200)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        return Handler

    def __enter__(self) -> "FakeMessagesServer":
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), self._handler())
        self._server.daemon_threads = True
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self._release.set()
        assert self._server is not None
        self._server.shutdown()
        self._server.server_close()
