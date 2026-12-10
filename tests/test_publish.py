import json
from datetime import datetime, timezone

import httpx
import pytest

from logwatch.config import Config, LLMConfig, NotifyConfig, ReportsConfig, Source
from logwatch.publish import cap_markdown, mark_report, publish_pending, report_url
from logwatch.state import State

NOW = datetime(2026, 1, 1, 7, 0, tzinfo=timezone.utc)
ENV = {"HOOK": "SECRET"}
REPORTS = ReportsConfig("/logwatch-reports", "HOOK", 14000)


def _config(tmp_path, reports=REPORTS):
    return Config(
        sources=(Source("app", "app", None, (), None),), state_dir=str(tmp_path / "state"),
        report_dir=str(tmp_path / "reports"), rules_path="x", llm=LLMConfig(False, "http://x", "m", "K"),
        notify=NotifyConfig("http://x", "T", "svc", reports),
    )


def _state(tmp_path):
    return State(tmp_path / "s.db")


def _report(tmp_path, name="digest-2026-01-01.md", text="# Logwatch digest: 2026-01-01\n\nbody\n"):
    p = tmp_path / name
    p.write_text(text, encoding="utf-8")
    return str(p)


def _client(responses, seen):
    """A fake Home Assistant: answers with each status (or raises each exception) in turn, then 200."""
    answers = list(responses)

    def handler(request):
        seen.append(request)
        nxt = answers.pop(0) if answers else 200
        if isinstance(nxt, type):
            raise nxt("boom http://x/api/webhook/SECRET-digest", request=request)
        return httpx.Response(nxt)

    return httpx.Client(transport=httpx.MockTransport(handler))


# -- the cap ----------------------------------------------------------------------------

def test_cap_short_text_is_unchanged():
    assert cap_markdown("# t\n\nbody\n", 1000, "/r/d.md") == "# t\n\nbody\n"


def test_cap_cuts_on_a_line_and_stays_under_the_limit():
    lines = [f"| {i} | dinner-app | é漢字 {'x' * 60} |\n" for i in range(400)]
    trailer = "\n\nTruncated. Full report: `/r/d.md`\n"
    out = cap_markdown("".join(lines), 2000, "/r/d.md")
    assert len(out.encode("utf-8")) <= 2000
    assert out.endswith(trailer)
    kept = out[: -len(trailer)].splitlines(keepends=True)
    assert kept and kept == lines[: len(kept)]
    assert len("".join(lines[: len(kept) + 1]).encode("utf-8")) + len(trailer.encode("utf-8")) > 2000  # no room for one more


def test_cap_of_one_huge_line_still_fits():
    out = cap_markdown("x" * 5000, 1000, "/r/d.md")
    assert len(out.encode("utf-8")) <= 1000 and "Truncated. Full report: `/r/d.md`" in out


# -- publishing -------------------------------------------------------------------------

def test_publish_posts_json_to_the_kind_webhook(tmp_path):
    config, state, seen = _config(tmp_path), _state(tmp_path), []
    path = _report(tmp_path)
    mark_report(state, "digest", path, NOW, "low")
    http = _client([], seen)
    assert publish_pending(config, state, ENV, http) == 1
    [request] = seen
    assert request.method == "POST" and str(request.url) == "http://x/api/webhook/SECRET-digest"
    assert "authorization" not in request.headers
    assert json.loads(request.content) == {
        "kind": "digest", "generated": NOW.astimezone().strftime("%Y-%m-%d %H:%M %Z"), "severity": "low",
        "markdown": "# Logwatch digest: 2026-01-01\n\nbody\n",
    }
    assert publish_pending(config, state, ENV, http) == 0 and len(seen) == 1


def test_investigation_kind_uses_its_own_webhook(tmp_path):
    config, state, seen = _config(tmp_path), _state(tmp_path), []
    mark_report(state, "investigation", _report(tmp_path, "inv.md"), NOW, "low")
    assert publish_pending(config, state, ENV, _client([], seen)) == 1
    assert str(seen[0].url) == "http://x/api/webhook/SECRET-investigation"
    assert json.loads(seen[0].content)["kind"] == "investigation"


def test_new_report_replaces_the_old_one(tmp_path):
    config, state, seen = _config(tmp_path), _state(tmp_path), []
    http = _client([], seen)
    mark_report(state, "digest", _report(tmp_path, "a.md", "# a\n"), NOW, "low")
    publish_pending(config, state, ENV, http)
    mark_report(state, "digest", _report(tmp_path, "b.md", "# b\n"), NOW, "high")
    assert publish_pending(config, state, ENV, http) == 1
    assert [json.loads(r.content)["markdown"] for r in seen] == ["# a\n", "# b\n"]
    assert json.loads(seen[1].content)["severity"] == "high"


def test_long_report_is_capped_before_it_is_sent(tmp_path):
    config, state, seen = _config(tmp_path, ReportsConfig("/v", "HOOK", 1000)), _state(tmp_path), []
    path = _report(tmp_path, text="# big\n" + "line of text\n" * 500)
    mark_report(state, "digest", path, NOW, "low")
    publish_pending(config, state, ENV, _client([], seen))
    sent = json.loads(seen[0].content)["markdown"]
    assert len(sent.encode("utf-8")) <= 1000 and sent.endswith(f"Truncated. Full report: `{path}`\n")


def test_failure_is_retried_and_logged_once(tmp_path, capsys):
    config, state, seen = _config(tmp_path), _state(tmp_path), []
    mark_report(state, "digest", _report(tmp_path), NOW, "low")
    http = _client([500, 500], seen)
    assert [publish_pending(config, state, ENV, http, now=1000.0 + 60 * i) for i in range(3)] == [0, 0, 1]
    err = capsys.readouterr().err
    assert len(err.splitlines()) == 1 and "digest" in err and "500" in err


@pytest.mark.parametrize("answer", [httpx.ConnectError, httpx.ReadTimeout, 404])
def test_nothing_printed_contains_the_webhook_id(tmp_path, capsys, answer):
    config, state, seen = _config(tmp_path), _state(tmp_path), []
    mark_report(state, "digest", _report(tmp_path), NOW, "low")
    assert publish_pending(config, state, ENV, _client([answer], seen)) == 0
    out = capsys.readouterr()
    assert out.err and "SECRET" not in out.err and "SECRET" not in out.out


def test_the_webhook_id_is_never_stored(tmp_path):
    config, state, seen = _config(tmp_path), _state(tmp_path), []
    mark_report(state, "digest", _report(tmp_path), NOW, "low")
    publish_pending(config, state, ENV, _client([500], seen))
    publish_pending(config, state, ENV, _client([], seen))
    state.close()
    assert b"SECRET" not in (tmp_path / "s.db").read_bytes()


def test_reports_absent_is_a_no_op(tmp_path, capsys):
    config, state, seen = _config(tmp_path, reports=None), _state(tmp_path), []
    mark_report(state, "digest", _report(tmp_path), NOW, "low")
    assert publish_pending(config, state, ENV, _client([], seen)) == 0
    assert seen == [] and capsys.readouterr().err == ""
    assert report_url(config) is None


def test_unset_webhook_env_is_a_no_op_with_one_line(tmp_path, capsys):
    config, state, seen = _config(tmp_path), _state(tmp_path), []
    mark_report(state, "digest", _report(tmp_path), NOW, "low")
    http = _client([], seen)
    assert [publish_pending(config, state, {}, http) for _ in range(2)] == [0, 0]
    err = capsys.readouterr().err
    assert seen == [] and len(err.splitlines()) == 1 and "HOOK" in err


def test_a_webhook_id_that_cannot_go_in_a_url_is_refused(tmp_path, capsys):
    config, state, seen = _config(tmp_path), _state(tmp_path), []
    mark_report(state, "digest", _report(tmp_path), NOW, "low")
    assert publish_pending(config, state, {"HOOK": "a/../../services/x?y"}, _client([], seen)) == 0
    assert seen == [] and "services" not in capsys.readouterr().err


def test_missing_report_file_does_not_raise(tmp_path, capsys):
    config, state, seen = _config(tmp_path), _state(tmp_path), []
    mark_report(state, "digest", str(tmp_path / "gone.md"), NOW, "low")
    assert publish_pending(config, state, ENV, _client([], seen)) == 0
    assert seen == [] and len(capsys.readouterr().err.splitlines()) == 1


def test_one_kind_failing_does_not_stop_the_other(tmp_path):
    config, state, seen = _config(tmp_path), _state(tmp_path), []
    mark_report(state, "digest", str(tmp_path / "gone.md"), NOW, "low")
    mark_report(state, "investigation", _report(tmp_path, "inv.md"), NOW, "low")
    assert publish_pending(config, state, ENV, _client([], seen)) == 1


def test_report_url(tmp_path):
    assert report_url(_config(tmp_path)) == "/logwatch-reports"


def test_a_failed_publish_waits_a_minute_before_the_next_try(tmp_path):
    # the service calls this on every pass of its loop: a Home Assistant that is down must not be hammered,
    # and must not hold each pass up for a timeout
    config, state, seen = _config(tmp_path), _state(tmp_path), []
    mark_report(state, "digest", _report(tmp_path), NOW, "low")
    http = _client([500], seen)
    assert publish_pending(config, state, ENV, http, now=1000.0) == 0
    assert publish_pending(config, state, ENV, http, now=1030.0) == 0 and len(seen) == 1
    assert publish_pending(config, state, ENV, http, now=1060.0) == 1 and len(seen) == 2


def test_a_newer_report_does_not_wait_for_the_old_one_s_retry(tmp_path):
    config, state, seen = _config(tmp_path), _state(tmp_path), []
    http = _client([500], seen)
    mark_report(state, "digest", _report(tmp_path, "a.md", "# a\n"), NOW, "low")
    assert publish_pending(config, state, ENV, http, now=1000.0) == 0
    mark_report(state, "digest", _report(tmp_path, "b.md", "# b\n"), NOW, "low")
    assert publish_pending(config, state, ENV, http, now=1001.0) == 1


def test_generated_is_shown_in_local_time_whatever_zone_it_was_recorded_in(tmp_path, monkeypatch):
    monkeypatch.setenv("TZ", "America/Los_Angeles")
    import time
    time.tzset()
    try:
        config, state, seen = _config(tmp_path), _state(tmp_path), []
        mark_report(state, "investigation", _report(tmp_path, "inv.md"), NOW, "low")  # recorded in UTC
        publish_pending(config, state, ENV, _client([], seen))
        assert json.loads(seen[0].content)["generated"] == "2025-12-31 23:00 PST"
    finally:
        monkeypatch.delenv("TZ")
        time.tzset()
