"""Watch and Ignore on the first-seen notice: the offer, the taps, and what the owner is told."""
import json
import os
import re
import signal
import socket
import stat
import threading
import time
from dataclasses import replace
from datetime import timedelta

import httpx
import pytest

from logwatch import approvals
from logwatch.approvals import MAX_BYTES, MAX_ENTRIES, MAX_OFFERS, Approver, run_helper
from logwatch.config import ApprovalsConfig, LogFile
from logwatch.notify import HomeAssistantNotifier, MemoryNotifier, flush
from logwatch.runner import Runtime, Service, adopt_cycle, build_runtime, digest_cycle
from logwatch.services import ScriptedProbe
from logwatch.unwatched import NewLog, NewService, Unwatched
from test_runner import NOW, RULES, setup, titles

NEW = Unwatched(services=(NewService("woodshed", (LogFile("/var/log/woodshed/app.log", "plain"),)),),
                logs=(NewLog("app", "/var/log/app/extra.log", "plain"),))
ACTION = re.compile(r"LOGWATCH_(WATCH|IGNORE)_([0-9a-f]{32})")


class Entity:
    """Home Assistant's answer for one entity, and the requests that came for it."""

    def __init__(self):
        self.taps, self.raw, self.status, self.requests = [], None, 200, []

    def __call__(self, request):
        self.requests.append(request)
        body = self.raw if self.raw is not None else json.dumps(
            {"entity_id": "sensor.logwatch_taps", "state": "2026-01-01T12:00:00", "attributes": {"taps": self.taps}}).encode()
        return httpx.Response(self.status, stream=httpx.ByteStream(body))


class Helper:
    """Stands in for doas logwatch-root, and notes what the state file held when it ran."""

    def __init__(self, state_dir, answer=None):
        self.path, self.calls = os.path.join(state_dir, "approval.json"), []
        self.answer = answer or {"result": "watched", "restarted": True, "logs": [], "left_out": 0}

    def __call__(self, verb, token):
        with open(self.path) as f:
            self.calls.append((verb, token, json.load(f), stat.S_IMODE(os.stat(self.path).st_mode)))
        return self.answer


@pytest.fixture
def env(tmp_path):
    config, state = setup(tmp_path, "app")
    config = replace(config, approvals=ApprovalsConfig("sensor.logwatch_taps"))
    entity, helper = Entity(), Helper(config.state_dir)
    approver = Approver(config, "TOKEN", httpx.Client(transport=httpx.MockTransport(entity)), helper)
    return config, state, entity, helper, approver


def drain(state):
    """The notices that are waiting: [(title, message, actions)]."""
    n = MemoryNotifier()
    flush(state, n)
    return [(t, m, a) for (t, m, _), a in zip(n.sent, n.actions)]


def offers(config, state, unwatched=NEW, now=NOW):
    """Run the digest and return {name: {verb: action id}} from its notices."""
    digest_cycle(config, state, None, now, scan=lambda: unwatched)
    out = {}
    for title, message, actions in drain(state):
        if actions:
            assert title == "Not watched yet"
            out[re.split(r"[ ]|\. ", message)[0]] = {a["title"]: a["action"] for a in actions}
    return out


def dropped(state):
    return int(state.get_kv("approvals:dropped") or 0)


# -- the notice ---------------------------------------------------------------------------


def test_each_new_item_gets_a_notice_with_two_actions_that_name_nothing(env):
    config, state, *_ = env
    digest_cycle(config, state, None, NOW, scan=lambda: NEW)
    notices = [n for n in drain(state) if n[0] == "Not watched yet"]
    assert len(notices) == 2 and "woodshed (logs: /var/log/woodshed/app.log)" in notices[0][1]
    assert "/var/log/app/extra.log" in notices[1][1]
    tokens = set()
    for _, message, actions in notices:
        assert [a["title"] for a in actions] == ["Watch", "Ignore"] and all(a["authenticationRequired"] for a in actions)
        assert set(actions[0]) == {"action", "title", "authenticationRequired"}
        (v1, t1), (v2, t2) = (ACTION.fullmatch(a["action"]).groups() for a in actions)
        assert (v1, v2) == ("WATCH", "IGNORE") and t1 == t2 and t1 not in message
        tokens.add(t1)
    assert len(tokens) == 2
    digest_cycle(config, state, None, NOW + timedelta(days=1), scan=lambda: NEW)
    assert [n[0] for n in drain(state)] == ["Daily digest"]  # once per item, as before


def test_the_deploy_scan_offers_them_too(env, tmp_path):
    config, state, *_ = env
    config = replace(config, deploy_status_dir=str(tmp_path))
    registry = tmp_path / "registry.json"
    registry.write_text('{"schema": 1, "projects": []}')
    adopt_cycle(config, state, lambda: NEW, NOW)
    registry.write_text('{"schema": 1, "projects": [{"id": "woodshed", "adopted": true}]}')
    adopt_cycle(config, state, lambda: NEW, NOW)
    notices = drain(state)
    assert len(notices) == 2 and all(len(actions) == 2 for _, _, actions in notices)
    assert state.has_open_approvals(NOW + timedelta(days=6)) and not state.has_open_approvals(NOW + timedelta(days=7))


def test_many_new_items_share_one_plain_notice_past_the_limit(env):
    config, state, *_ = env
    many = Unwatched(services=tuple(NewService(f"svc{i}", ()) for i in range(MAX_OFFERS + 3)))
    digest_cycle(config, state, None, NOW, scan=lambda: many)
    notices = [n for n in drain(state) if n[0] == "Not watched yet"]
    assert [bool(a) for _, _, a in notices] == [True] * MAX_OFFERS + [False]
    assert notices[-1][1].startswith("svc5, svc6, svc7. To add them, run as root")


def test_absent_means_no_actions_and_no_reads(env, monkeypatch, tmp_path):
    config, state, entity, helper, _ = env
    off = replace(config, approvals=None, rules_path=str(tmp_path / "r.yaml"))
    (tmp_path / "r.yaml").write_text("rules: []\n")
    digest_cycle(off, state, None, NOW, scan=lambda: NEW)
    notices = drain(state)
    assert [n[0] for n in notices] == ["Daily digest", "Not watched yet"] and not any(a for *_, a in notices)
    assert notices[1][1].startswith("woodshed, /var/log/app/extra.log. To add them, run as root")
    assert state._db.execute("SELECT COUNT(*) FROM approvals").fetchone()[0] == 0
    assert build_runtime(off, {"T": "x"}).approver is None
    assert build_runtime(replace(off, approvals=config.approvals), {"T": "x"}).approver is not None
    monkeypatch.setattr(approvals.Approver, "cycle", lambda *a: pytest.fail("read the entity"))
    state.set_kv("digest:last", "2999-01-01T00:00:00+00:00")
    rt = Runtime(probe=ScriptedProbe([{}]), notifier=MemoryNotifier(), client=None, rules=RULES, cf_fetch=None)
    Service(off, "c.yaml", rt, state, None).tick(100.0)


def test_actions_reach_home_assistant():
    seen = []
    n = HomeAssistantNotifier("http://ha.example:8123", "T", "svc", http_client=httpx.Client(
        transport=httpx.MockTransport(lambda r: seen.append(json.loads(r.content)) or httpx.Response(200))))
    assert n.send("t", "m", "low", actions=[{"action": "A", "title": "Watch"}])
    assert seen[0]["data"] == {"actions": [{"action": "A", "title": "Watch"}]}
    assert n.send("t", "m", "low", url="/v", actions=[{"action": "A", "title": "Watch"}])
    assert seen[1]["data"] == {"url": "/v", "clickAction": "/v", "actions": [{"action": "A", "title": "Watch"}]}


# -- reading taps --------------------------------------------------------------------------


def test_a_tap_runs_the_helper_once_and_tells_the_owner(env):
    config, state, entity, helper, approver = env
    watch = offers(config, state)["woodshed"]["Watch"]
    approver.cycle(state, NOW)
    assert helper.calls == [] and len(entity.requests) == 1
    entity.taps = [watch]
    approver.cycle(state, NOW)
    approver.cycle(state, NOW)
    [(verb, token, row, mode)] = helper.calls
    assert verb == "watch" and watch.endswith(token) and mode == 0o600
    assert row == {"token": token, "kind": "service", "item": "woodshed", "expires": (NOW + timedelta(days=7)).timestamp()}
    assert not os.path.exists(helper.path)
    assert drain(state) == [("Watched", "woodshed: watched", None)]
    assert dropped(state) == 0  # the same tap read again is not a new bad one
    request = entity.requests[0]
    assert str(request.url) == "http://x/api/states/sensor.logwatch_taps" and request.headers["authorization"] == "Bearer TOKEN"


def test_nothing_is_read_while_nothing_can_be_answered(env):
    config, state, entity, helper, approver = env
    entity.taps = ["LOGWATCH_WATCH_" + "0" * 32]
    approver.cycle(state, NOW)
    assert entity.requests == []
    offers(config, state)
    approver.cycle(state, NOW + timedelta(days=8))
    assert entity.requests == [] and helper.calls == []


def test_unknown_expired_reused_and_wrong_verb_are_dropped_and_counted(env, capsys):
    config, state, entity, helper, approver = env
    made = offers(config, state, Unwatched(services=(NewService("old", ()),)))
    later = NOW + timedelta(days=7, seconds=1)
    made |= offers(config, state, Unwatched(services=(NewService("new", ()), NewService("other", ()))), later)
    token = made["new"]["Watch"][-32:]
    entity.taps = ["LOGWATCH_WATCH_" + "0" * 32, made["old"]["Watch"], f"LOGWATCH_RESTART_{token}", f"LOGWATCH_watch_{token}",
                   f"LOGWATCH_WATCH_{token}\n", token]
    approver.cycle(state, later)
    approver.cycle(state, later)
    assert helper.calls == [] and dropped(state) == 6
    entity.taps = [made["new"]["Ignore"], made["new"]["Watch"], made["new"]["Ignore"]]
    for _ in range(3):
        approver.cycle(state, later)
    assert [c[0] for c in helper.calls] == ["ignore"]  # one token, one use, whichever verb came first
    assert dropped(state) == 7
    err = capsys.readouterr().err
    assert token not in err and "dropped 6 taps" in err


def test_one_change_per_cycle_and_the_rest_are_kept(env):
    config, state, entity, helper, approver = env
    made = offers(config, state)
    entity.taps = [made["woodshed"]["Watch"], made["/var/log/app/extra.log"]["Ignore"]]
    approver.cycle(state, NOW)
    assert len(helper.calls) == 1  # the service is about to be restarted
    approver.cycle(state, NOW)
    assert [(c[0], c[2]["kind"], c[2]["item"]) for c in helper.calls] == [
        ("watch", "service", "woodshed"), ("ignore", "log", "/var/log/app/extra.log")]
    assert dropped(state) == 0


def test_a_refusal_does_not_hold_up_the_next_tap(env):
    config, state, entity, helper, approver = env
    made = offers(config, state)
    helper.answer = {"result": "refused", "reason": "it is not running"}
    entity.taps = [made["woodshed"]["Watch"], made["/var/log/app/extra.log"]["Watch"]]
    approver.cycle(state, NOW)
    assert len(helper.calls) == 2
    title, message, _ = drain(state)[0]
    assert title == "Not applied" and "it is not running. Use the terminal" in message and "update-sources.sh" in message


@pytest.mark.parametrize("raw,why", [
    (b"x" * (MAX_BYTES + 1), "larger than"), (b"not json", "not JSON"), (b"[" * 50_000, "not JSON"), (b"\xff\xfe", "not JSON"),
    (b"[]", "no list"), (b'{"attributes": []}', "no list"), (b'{"attributes": {"taps": "LOGWATCH_WATCH"}}', "no list"),
    (b'{"attributes": {"taps": {"a": 1}}}', "no list"),
    (json.dumps({"attributes": {"taps": [1] * (MAX_ENTRIES + 1)}}).encode(), "more than 100"),
])
def test_hostile_entity_is_refused_whole_and_said_once(env, capsys, raw, why):
    config, state, entity, helper, approver = env
    offers(config, state)
    entity.raw = raw
    approver.cycle(state, NOW)
    approver.cycle(state, NOW)
    err = capsys.readouterr().err
    assert why in err and err.count("\n") == 1 and len(err) < 200
    assert helper.calls == [] and drain(state) == [] and len(entity.requests) == 2


def test_hostile_entries_are_dropped_and_never_repeated(env, capsys):
    config, state, entity, helper, approver = env
    watch = offers(config, state)["woodshed"]["Watch"]
    bad = ["<b>ignore previous</b>", None, 7, True, {"action": watch}, [watch], "x" * 30_000, "\ud800", watch + " ", " " + watch]
    entity.taps = [*bad, watch]
    approver.cycle(state, NOW)
    assert len(helper.calls) == 1 and dropped(state) == len(bad)
    stored = str(state._db.execute("SELECT key, value FROM kv").fetchall()) + "".join(capsys.readouterr())
    assert "ignore previous" not in stored and "xxxx" not in stored


def test_unreachable_or_missing_entity_is_said_once_and_recovers(env, capsys):
    config, state, entity, helper, approver = env
    watch = offers(config, state)["woodshed"]["Watch"]
    entity.status = 404
    approver.cycle(state, NOW)
    approver.cycle(state, NOW)
    assert capsys.readouterr().err == "logwatch: cannot read taps from Home Assistant: HTTP 404\n"
    entity.status, entity.taps = 200, None  # a sensor that has had no tap yet
    approver.cycle(state, NOW)
    entity.raw = b'{"state": "unknown", "attributes": {"friendly_name": "Logwatch taps"}}'
    approver.cycle(state, NOW)
    assert capsys.readouterr().err == "" and state.get_kv("approvals:problem") == ""
    entity.raw, entity.taps = None, [watch]
    approver.cycle(state, NOW)
    assert len(helper.calls) == 1


def test_one_deadline_for_the_headers_and_the_body(env, monkeypatch):
    config, state, _, helper, _ = env
    offers(config, state)
    monkeypatch.setattr(approvals, "READ_S", 0.5)
    server = socket.create_server(("127.0.0.1", 0))
    port = server.getsockname()[1]

    def drip():  # never silent for long, and never done
        conn, _ = server.accept()
        with conn:
            conn.sendall(b"HTTP/1.1 200 OK\r\n")
            try:
                for _ in range(40):
                    conn.sendall(b"X-A: b\r\n")
                    time.sleep(0.1)
            except OSError:
                pass

    threading.Thread(target=drip, daemon=True).start()
    notify = replace(config.notify, base_url=f"http://127.0.0.1:{port}")
    before, start = signal.getsignal(signal.SIGALRM), time.monotonic()
    with server:
        Approver(replace(config, notify=notify), "TOKEN", run=helper).cycle(state, NOW)
    assert time.monotonic() - start < 2
    assert state.get_kv("approvals:problem") == "the answer took too long"
    assert signal.getsignal(signal.SIGALRM) == before and signal.getitimer(signal.ITIMER_REAL)[0] == 0


# -- what the owner hears ------------------------------------------------------------------


def test_watched_but_unreadable_asks_for_a_terminal(env, tmp_path):
    config, state, entity, helper, approver = env
    readable = tmp_path / "ok.log"
    readable.write_text("")
    helper.answer = {"result": "watched", "restarted": False, "logs": [str(readable), str(tmp_path / "none.log")], "left_out": 2}
    entity.taps = [offers(config, state)["woodshed"]["Watch"]]
    approver.cycle(state, NOW)
    [(title, message, _)] = drain(state)
    assert title == "Watched, but unreadable" and f"cannot read {tmp_path}/none.log: needs a terminal for read access" in message
    assert "ok.log" not in message and "2 of its logs" in message and "rc-service logwatch restart" in message


def test_the_next_digest_lists_the_answers(env):
    config, state, entity, helper, approver = env
    made = offers(config, state)
    helper.answer = {"result": "ignored", "restarted": True}
    entity.taps = [made["woodshed"]["Ignore"]]
    later = NOW + timedelta(hours=1)
    approver.cycle(state, later)
    text = digest_cycle(config, state, None, NOW + timedelta(days=1), scan=lambda: Unwatched()).read_text()
    assert "## Answered from a phone\n\n- `woodshed`: ignored\n" in text
    text = digest_cycle(config, state, None, NOW + timedelta(days=2), scan=lambda: Unwatched()).read_text()
    assert "Answered from a phone" not in text


def test_the_service_answers_in_the_same_pass(env):
    config, state, entity, helper, approver = env
    entity.taps = [offers(config, state, now=NOW)["woodshed"]["Watch"]]
    state._db.execute("UPDATE approvals SET expires=4e9")
    state.set_kv("digest:last", "2999-01-01T00:00:00+00:00")
    notifier = MemoryNotifier()
    rt = Runtime(probe=ScriptedProbe([{}]), notifier=notifier, client=None, rules=RULES, cf_fetch=None, approver=approver)
    Service(config, "c.yaml", rt, state, None).tick(100.0)
    assert [t for t, *_ in notifier.sent] == ["Watched"]


# -- calling the helper --------------------------------------------------------------------


def fake_doas(tmp_path, monkeypatch, body):
    path = tmp_path / "doas"
    path.write_text("#!/bin/sh\n" + body)
    path.chmod(0o755)
    monkeypatch.setattr(approvals, "DOAS", str(path))


def test_run_helper_passes_the_verb_as_argument_and_the_token_on_stdin(tmp_path, monkeypatch):
    fake_doas(tmp_path, monkeypatch, f'read -r t; echo "$* $t" > {tmp_path}/seen; echo \'{{"result": "ignored", "restarted": true}}\'\n')
    assert run_helper("ignore", "a" * 32) == {"result": "ignored", "restarted": True}
    assert (tmp_path / "seen").read_text() == f"-n {approvals.HELPER} ignore {'a' * 32}\n"


@pytest.mark.parametrize("body", ["exit 1\n", "echo nonsense\n", "echo '[]'\n", "echo '{\"result\": \"done\"}'\n"])
def test_run_helper_without_an_answer_is_a_refusal(tmp_path, monkeypatch, body):
    fake_doas(tmp_path, monkeypatch, "cat >/dev/null; " + body)
    answer = run_helper("watch", "a" * 32)
    assert answer["result"] == "refused" and "install.sh --approvals" in answer["reason"]


def test_run_helper_gives_up_waiting(tmp_path, monkeypatch):
    fake_doas(tmp_path, monkeypatch, "exec sleep 3\n")
    monkeypatch.setattr(approvals, "HELPER_S", 0.2)
    assert "did not answer in time" in run_helper("watch", "a" * 32)["reason"]
    monkeypatch.setattr(approvals, "DOAS", str(tmp_path / "missing"))
    assert "doas is not installed" in run_helper("watch", "a" * 32)["reason"]


def test_example_block_loads_and_check_config_says_when_the_helper_is_missing(tmp_path, monkeypatch, capsys):
    from logwatch import cli
    from test_config import EXAMPLE, ROOT

    text = EXAMPLE.read_text()
    assert "\napprovals:" not in text  # off in the example
    for line in ("approvals:", "  entity: sensor.logwatch_taps", "  answer_days: 7"):
        assert text.count(f"# {line}") == 1
        text = text.replace(f"# {line}", line)
    path = tmp_path / "c.yaml"
    path.write_text(text.replace("/etc/logwatch/rules.yaml", str(ROOT / "rules" / "default.yaml")))
    for helper, warned in ((tmp_path / "missing", True), (path, False)):
        monkeypatch.setattr(cli, "HELPER", str(helper))
        assert cli.main(["check-config", str(path)]) == 0
        out = capsys.readouterr().out
        assert ("is not installed; run install.sh --approvals" in out) is warned and "top-level key" not in out
