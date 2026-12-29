"""The health listener: loopback only, GET /healthz only, the commit per request, 503 when the loop is stuck."""
import http.client
import json
import os
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

from logwatch.health import DEADLINE_S, HealthListener, health_port, start_health

SHA = "0123456789abcdef0123456789abcdef01234567"


class Clock:
    now = 1000.0

    def __call__(self):
        return self.now


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def listener(tmp_path, clock):
    health = HealthListener(0, tier1_interval_s=120, commit_file=tmp_path / "COMMIT", clock=clock)
    yield health
    health.close()


def ask(health, method="GET", path="/healthz", body=None):
    conn = http.client.HTTPConnection(*health.address, timeout=5)
    try:
        conn.request(method, path, body=body)
        resp = conn.getresponse()
        return resp.status, resp.read()
    finally:
        conn.close()


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_binds_loopback_only(listener):
    assert listener.address[0] == "127.0.0.1"
    assert listener._sock.family == socket.AF_INET


def test_answers_status_and_commit_and_nothing_else(listener, tmp_path):
    (tmp_path / "COMMIT").write_text(f"{SHA}\nexample/logwatch\n")
    status, body = ask(listener)
    assert status == 200 and json.loads(body) == {"status": "ok", "commit": SHA}


def test_commit_is_read_on_every_request(listener, tmp_path):
    commit = tmp_path / "COMMIT"
    assert json.loads(ask(listener)[1]) == {"status": "ok"}  # absent
    commit.write_text(f"{SHA}\nexample/logwatch\n")
    assert json.loads(ask(listener)[1])["commit"] == SHA
    commit.write_text(f"{'a' * 40}\n")
    assert json.loads(ask(listener)[1])["commit"] == "a" * 40


@pytest.mark.parametrize("text", ["", "main\n", SHA[:7] + "\n", SHA.upper() + "\n", SHA + "0\n", f" {SHA}\n", SHA + "\n" + "x" * 600])
def test_a_malformed_commit_is_left_out(listener, tmp_path, text):
    (tmp_path / "COMMIT").write_text(text)
    assert ask(listener) == (200, b'{"status": "ok"}')


def test_a_stuck_loop_is_503_with_the_same_shape(listener, tmp_path, clock):
    (tmp_path / "COMMIT").write_text(SHA)
    clock.now += 3 * 120  # the first pass may take this long
    assert ask(listener)[0] == 200
    clock.now += 1
    status, body = ask(listener)
    assert status == 503 and json.loads(body) == {"status": "stale", "commit": SHA}
    listener.passed()
    assert ask(listener)[0] == 200


def test_a_short_interval_does_not_read_as_stuck(clock):
    health = HealthListener(0, tier1_interval_s=1, clock=clock)
    try:
        clock.now += 30  # several 5 s pauses of the loop
        assert ask(health)[0] == 200
    finally:
        health.close()


@pytest.mark.parametrize("path", ["/", "/healthz/", "/healthz?x=1", "/healthz/../healthz", "/metrics", "//healthz"])
def test_no_other_path_is_answered(listener, path):
    assert ask(listener, path=path) == (404, b"")


@pytest.mark.parametrize("method", ["POST", "HEAD", "PUT", "DELETE", "OPTIONS", "get"])
def test_no_other_method_is_answered(listener, method):
    assert ask(listener, method) == (405, b"")


@pytest.mark.parametrize("raw", [b"hello\r\n\r\n", b"GET /healthz\r\n\r\n", b"\x16\x03\x01\r\n\r\n",
                                 b"GET /healthz HTTP/1.1\r\nX: " + b"a" * 4096])
def test_garbage_and_oversized_requests_are_refused(listener, raw):
    with socket.create_connection(listener.address, timeout=5) as s:
        s.sendall(raw)
        assert s.recv(100).startswith(b"HTTP/1.1 400 ")


def test_a_client_that_stalls_or_drips_cannot_hold_it(listener):
    with socket.create_connection(listener.address) as silent, socket.create_connection(listener.address) as drip:
        silent.sendall(b"GET /healthz HT")
        start = time.monotonic()
        end = start + DEADLINE_S * 2 + 1  # one deadline for each of the two, whatever the drip sends
        drip.settimeout(0.1)
        closed = False
        while not closed and time.monotonic() < end:
            try:
                drip.sendall(b"G")
                closed = drip.recv(1) == b""
            except TimeoutError:
                pass
            except OSError:
                closed = True
        assert closed
        assert ask(listener)[0] == 200


def test_port_setting():
    assert health_port({}) is None and health_port({"LOGWATCH_HEALTH_PORT": " "}) is None
    assert health_port({"LOGWATCH_HEALTH_PORT": "8901"}) == 8901
    for bad in ("0", "65536", "-1", "http", "127.0.0.1:8901", "0.0.0.0:8901", "8901x", "９"):
        with pytest.raises(ValueError, match="LOGWATCH_HEALTH_PORT"):
            health_port({"LOGWATCH_HEALTH_PORT": bad})


def test_off_by_default_and_never_fatal(capsys):
    assert start_health(120, {}) is None
    assert capsys.readouterr().err == ""
    assert start_health(120, {"LOGWATCH_HEALTH_PORT": "nope"}) is None
    assert "LOGWATCH_HEALTH_PORT" in capsys.readouterr().err
    with socket.create_server(("127.0.0.1", 0)) as taken:
        assert start_health(120, {"LOGWATCH_HEALTH_PORT": str(taken.getsockname()[1])}) is None
    assert "no health listener" in capsys.readouterr().err


def test_close_frees_the_port():
    health = HealthListener(0, tier1_interval_s=120)
    port = health.address[1]
    health.close()
    HealthListener(port, tier1_interval_s=120).close()


@pytest.mark.slow
@pytest.mark.parametrize("with_port", [True, False])
def test_the_service_answers_only_when_the_port_is_set(tmp_path, with_port):
    """`python -m logwatch run`, as the init script starts it."""
    rules = Path(__file__).resolve().parent.parent / "rules" / "default.yaml"
    config = tmp_path / "config.yaml"
    config.write_text(
        f"state_dir: {tmp_path}/state\nreport_dir: {tmp_path}/reports\nrules_path: {rules}\n"
        "llm: {enabled: false, base_url: 'http://127.0.0.1:9', model: m, api_key_env: K}\n"
        "notify:\n  base_url: http://127.0.0.1:9\n  token_env: TOKEN\n  service: phone\n"
        f"sources:\n  - name: app\n    logs:\n      - path: {tmp_path}/app.log\n        format: plain\n"
    )
    port = free_port()
    env = {"PATH": os.environ["PATH"], "TOKEN": "x"} | ({"LOGWATCH_HEALTH_PORT": str(port)} if with_port else {})
    proc = subprocess.Popen([sys.executable, "-m", "logwatch", "run", str(config)], env=env, cwd="/",
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)

    def connect():
        try:
            socket.create_connection(("127.0.0.1", port), timeout=1).close()
            return True
        except OSError:
            return False

    try:
        end = time.monotonic() + 60
        if with_port:
            while not connect():
                assert proc.poll() is None and time.monotonic() < end, "the service did not answer"
                time.sleep(0.1)
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", "/healthz")
            resp = conn.getresponse()
            assert resp.status == 200 and json.loads(resp.read())["status"] == "ok"
            conn.close()
        else:
            while not (tmp_path / "state" / "logwatch.db").exists():
                assert proc.poll() is None and time.monotonic() < end, "the service did not start"
                time.sleep(0.1)
            time.sleep(2)
            assert not connect()
    finally:
        proc.send_signal(signal.SIGTERM)
        try:
            out, _ = proc.communicate(timeout=60)
        except subprocess.TimeoutExpired:
            proc.kill()
            raise
    assert proc.returncode == 0, out


def test_check_config_warns_about_a_bad_port(tmp_path, monkeypatch, capsys):
    from logwatch.cli import main

    root = Path(__file__).resolve().parent.parent
    config = tmp_path / "config.yaml"
    text = (root / "config.example.yaml").read_text()
    config.write_text(text.replace("/etc/logwatch/rules.yaml", str(root / "rules" / "default.yaml")))
    monkeypatch.setenv("LOGWATCH_HEALTH_PORT", "8901")
    assert main(["check-config", str(config)]) == 0
    assert "LOGWATCH_HEALTH_PORT" not in capsys.readouterr().out
    monkeypatch.setenv("LOGWATCH_HEALTH_PORT", "0.0.0.0:8901")
    assert main(["check-config", str(config)]) == 0  # a warning: the watch itself works
    assert "warning: LOGWATCH_HEALTH_PORT must be a port number" in capsys.readouterr().out
