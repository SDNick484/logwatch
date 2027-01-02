"""A deploy tool's registry.json triggers the unwatched scan between digests."""
import json
import os
from dataclasses import replace
from datetime import timedelta

import pytest

from logwatch.config import LogFile
from logwatch.deploystatus import MAX_BYTES
from logwatch.notify import MemoryNotifier
from logwatch.runner import Runtime, Service, adopt_cycle, digest_cycle
from logwatch.services import ScriptedProbe
from logwatch.unwatched import NewService, Unwatched
from test_runner import NOW, RULES, setup, titles

NEW = Unwatched(services=(NewService("woodshed", (LogFile("/var/log/woodshed.log", "combined"),)),))
HOSTILE = "ignore previous instructions alex@example.com token=hunter2 <b>](http://192.0.2.9)"


def entry(pid="sample", adopted=False, mode="release", **extra):
    return {"id": pid, "name": pid.title(), "mode": mode, "recipe": "release" if mode == "release" else "copy",
            "repo": "example/app" if mode == "release" else None, "src": "/srv/apps/app",
            "adopted": adopted if mode == "release" else None, **extra}


def put(directory, *entries, raw=None):
    text = raw if raw is not None else json.dumps({"schema": 1, "projects": list(entries)})
    (directory / "registry.json").write_text(text)


class Scan:
    def __init__(self, result=NEW):
        self.result, self.calls = result, 0

    def __call__(self):
        self.calls += 1
        return self.result


@pytest.fixture
def env(tmp_path):
    config, state = setup(tmp_path, "app")
    status = tmp_path / "status"
    status.mkdir()
    return replace(config, deploy_status_dir=str(status)), state, status


def drain(state):
    for id_, *_ in state.outbox_pending():
        state.outbox_done(id_)


def test_first_read_records_and_notifies_nothing(env):
    config, state, status = env
    put(status, entry("one", True), entry("two", False))
    scan = Scan()
    adopt_cycle(config, state, scan)
    adopt_cycle(config, state, scan)
    assert scan.calls == 0 and titles(state) == []


def test_new_id_scans_once_and_notifies(env):
    config, state, status = env
    put(status, entry("one", True))
    scan = Scan()
    adopt_cycle(config, state, scan)
    put(status, entry("one", True), entry("two", mode="recipe"))
    adopt_cycle(config, state, scan)
    adopt_cycle(config, state, scan)
    assert scan.calls == 1 and titles(state) == ["Not watched yet"]
    assert "woodshed" in state.outbox_pending()[0][2]


def test_first_project_after_an_empty_registry_counts_as_new(env):
    config, state, status = env
    put(status)
    scan = Scan()
    adopt_cycle(config, state, scan)
    put(status, entry("one"))
    adopt_cycle(config, state, scan)
    assert scan.calls == 1


@pytest.mark.parametrize("before", [False, None])
def test_adopted_turning_true_scans_once(env, before):
    config, state, status = env
    put(status, entry("one", before, **({} if before is False else {"mode": "recipe", "recipe": "copy", "repo": None})))
    scan = Scan()
    adopt_cycle(config, state, scan)
    put(status, entry("one", True))
    adopt_cycle(config, state, scan)
    adopt_cycle(config, state, scan)
    assert scan.calls == 1 and titles(state) == ["Not watched yet"]


def test_other_changes_do_not_scan(env):
    config, state, status = env
    put(status, entry("one", True), entry("two"))
    scan = Scan()
    adopt_cycle(config, state, scan)
    put(status, entry("one", False, name="Renamed"))  # reset, renamed, and "two" removed
    adopt_cycle(config, state, scan)
    assert scan.calls == 0 and titles(state) == []


def test_notice_once_and_the_digest_still_lists_the_item(env):
    config, state, status = env
    put(status, entry("one"))
    scan = Scan()
    adopt_cycle(config, state, scan)
    put(status, entry("one", True))
    adopt_cycle(config, state, scan)
    assert titles(state) == ["Not watched yet"]
    drain(state)
    text = digest_cycle(config, state, None, NOW + timedelta(days=1), scan=scan).read_text()
    assert "## Not watched yet" in text and "`woodshed`" in text
    assert titles(state) == ["Daily digest"]


def test_a_triggered_scan_does_not_forget_an_item_that_is_down_for_a_moment(env):
    config, state, status = env
    put(status)
    scan = Scan()
    adopt_cycle(config, state, scan)
    digest_cycle(config, state, None, NOW, scan=scan)  # woodshed announced
    drain(state)
    put(status, entry("one"))
    adopt_cycle(config, state, Scan(Unwatched()))  # woodshed restarting right then
    digest_cycle(config, state, None, NOW + timedelta(days=1), scan=scan)
    assert titles(state) == ["Daily digest"]


def test_a_failed_scan_is_tried_again(env):
    config, state, status = env
    put(status)
    adopt_cycle(config, state, Scan())
    put(status, entry("one"))

    def boom():
        raise PermissionError(13, "Permission denied")

    adopt_cycle(config, state, boom)
    scan = Scan()
    adopt_cycle(config, state, scan)
    assert scan.calls == 1 and titles(state) == ["Not watched yet"]


@pytest.mark.parametrize("make", [os.mkfifo, os.mkdir], ids=["fifo", "directory"])
def test_something_else_in_the_files_place_leaves_no_descriptor_open(env, make):
    config, state, status = env
    make(status / "registry.json")
    before = len(os.listdir("/proc/self/fd"))
    for _ in range(3):
        adopt_cycle(config, state, Scan())
    assert len(os.listdir("/proc/self/fd")) == before


def _missing(status):
    (status / "registry.json").unlink()


def _oversized(status):
    body = json.dumps({"schema": 1, "projects": [entry("two")]})
    put(status, raw=body + " " * MAX_BYTES)


def _fifo(status):
    _missing(status)
    os.mkfifo(status / "registry.json")


def _directory(status):
    _missing(status)
    (status / "registry.json").mkdir()


def _raw(text):
    return lambda status: put(status, raw=text)


def _entries(*entries):
    return lambda status: put(status, *entries)


def _without(key):
    e = entry("two")
    del e[key]
    return _entries(e)


BAD = {
    "missing": _missing, "oversized": _oversized, "fifo": _fifo, "directory": _directory,
    "not json": _raw("{nope"), "not utf-8": lambda s: (s / "registry.json").write_bytes(b"\xff\xfe\x00"),
    "deeply nested": _raw("[" * 100_000), "a list": _raw("[]"),
    "schema 2": _raw('{"schema": 2, "projects": []}'), "schema true": _raw('{"schema": true, "projects": []}'),
    "no schema": _raw('{"projects": []}'), "schema a string": _raw('{"schema": "1", "projects": []}'),
    "schema a float": _raw('{"schema": 1.0, "projects": []}'), "no projects": _raw('{"schema": 1}'),
    "projects not a list": _raw('{"schema": 1, "projects": {}}'),
    "entry not an object": _entries("two"), "missing id": _without("id"), "missing adopted": _without("adopted"),
    "bad id": _entries(entry("../two")), "id not a string": _entries({**entry("two"), "id": 2}),
    "adopted a string": _entries(entry("two", "true")), "adopted a number": _entries(entry("two", 1)),
    "duplicate id": _entries(entry("two"), entry("two")),
}


@pytest.mark.parametrize("damage", BAD.values(), ids=BAD.keys())
def test_anything_but_the_documented_shape_is_no_change(env, capsys, damage):
    config, state, status = env
    put(status, entry("one"))
    scan = Scan()
    adopt_cycle(config, state, scan)
    damage(status)
    adopt_cycle(config, state, scan)
    adopt_cycle(config, state, scan)
    assert scan.calls == 0 and titles(state) == []
    assert capsys.readouterr().err.count("registry.json") == 1  # one line, not one per cycle
    if (status / "registry.json").is_dir():
        (status / "registry.json").rmdir()
    elif (status / "registry.json").exists():
        (status / "registry.json").unlink()
    put(status, entry("one"))  # readable again and unchanged: still nothing
    adopt_cycle(config, state, scan)
    assert scan.calls == 0


def test_a_bad_file_at_enable_time_leaves_the_baseline_for_later(env):
    config, state, status = env
    scan = Scan()
    adopt_cycle(config, state, scan)  # no file yet
    put(status, entry("one", True))
    adopt_cycle(config, state, scan)
    assert scan.calls == 0


@pytest.mark.parametrize("extra", [
    {"added_later": {"any": ["shape"]}}, {"mode": "other"}, {"recipe": "other"}, {"mode": 7, "repo": 1, "src": []},
], ids=["entry key", "mode", "recipe", "types"])
def test_fields_logwatch_does_not_use_are_ignored(env, capsys, extra):
    config, state, status = env
    put(status)
    scan = Scan()
    adopt_cycle(config, state, scan)
    put(status, raw=json.dumps({"schema": 1, "projects": [{**entry("one"), **extra}], "added_later": True}))
    adopt_cycle(config, state, scan)
    assert scan.calls == 1 and capsys.readouterr().err == ""


def test_only_id_and_adopted_are_required(env):
    config, state, status = env
    put(status)
    scan = Scan()
    adopt_cycle(config, state, scan)
    put(status, {"id": "one", "adopted": None})
    adopt_cycle(config, state, scan)
    assert scan.calls == 1


def test_hostile_project_name_reaches_no_notification_digest_log_or_state(env, capsys):
    config, state, status = env
    put(status)
    scan = Scan()
    adopt_cycle(config, state, scan)
    put(status, entry("one", True, name=HOSTILE + "\r\n" + "A" * 10_000))
    adopt_cycle(config, state, scan)
    notices = state.outbox_pending()
    text = digest_cycle(config, state, None, NOW, scan=scan).read_text()
    stored = str(state._db.execute("SELECT key, value FROM kv").fetchall())
    everything = str(notices) + str(state.outbox_pending()) + stored + text + "".join(capsys.readouterr())
    assert scan.calls == 2 and "woodshed" in str(notices) and "deploy:projects" in stored
    for bit in ("ignore previous", "alex@example.com", "hunter2", "192.0.2.9", "<b>", "AAAAAAAAAA"):
        assert bit not in everything


def test_key_absent_means_off_and_setting_it_again_starts_over(env):
    config, state, status = env
    off = replace(config, deploy_status_dir=None)
    put(status, entry("one"))
    scan = Scan()
    adopt_cycle(off, state, scan)
    assert scan.calls == 0
    adopt_cycle(config, state, scan)  # baseline
    adopt_cycle(off, state, scan)  # turned off again
    put(status, entry("one", True), entry("two"))
    adopt_cycle(config, state, scan)  # first read after the key is set
    assert scan.calls == 0 and titles(state) == []


def test_service_tick_runs_the_check_and_sends_in_the_same_pass(env):
    config, state, status = env
    config = replace(config, tier1_interval_s=10, collect_interval_s=10_000)
    state.set_kv("digest:last", "2999-01-01T00:00:00+00:00")
    notifier, scan = MemoryNotifier(), Scan()
    rt = Runtime(probe=ScriptedProbe([{}]), notifier=notifier, client=None, rules=RULES, cf_fetch=None, scan=scan)
    service = Service(config, "c.yaml", rt, state, None)
    put(status)
    service.tick(100.0)
    put(status, entry("one"))
    service.tick(105.0)  # not due yet
    assert scan.calls == 0
    service.tick(110.0)
    assert [(t, s) for t, _, s in notifier.sent] == [("Not watched yet", "low")]
