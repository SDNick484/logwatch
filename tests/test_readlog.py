import json
import time
from datetime import datetime, timezone

import pytest

from logwatch import readlog
from logwatch.config import LogFile, Source
from logwatch.readlog import ToolError, compile_grep, file_names, parse_range, read_window, regex_deadline
from logwatch.tools import REGISTRY
from logwatch.tools import Outbound
from test_tools import NOW, inner, make


def call(ctx, **kw):
    args = {"source": "app", "file": "app.log", "since": None, "until": None, "grep": None, "regex": None, **kw}
    return REGISTRY.call(ctx, "read_log", args)


def test_file_names_duplicates_numbered():
    src = Source("s", None, None, (LogFile("/a/app.log", "plain"), LogFile("/b/other.log", "plain"),
                                   LogFile("/b/app.log", "plain"), LogFile("/c/app.log", "plain")), None)
    assert list(file_names(src)) == ["app.log", "other.log", "app.log#2", "app.log#3"]


@pytest.mark.parametrize("name", ["/etc/shadow", "../app.log", "app.log/", "app.log.1", "", None, ["app.log"]])
def test_rejects_paths_and_unknown_names(tmp_path, name):
    ctx, reads = make(tmp_path)
    r = call(ctx, file=name)
    assert r.is_error and r.data == {"error": "unknown file; use a file name from list_sources"}
    assert reads == []


def test_absolute_line_numbers_past_window(tmp_path):
    ctx, reads = make(tmp_path)
    path = tmp_path / "app.log"
    with open(path, "w") as f:
        for i in range(1, 200_001):
            f.write(f"line {i:07d} " + "x" * 38 + "\n")  # 50 bytes each, 10 MB
    rows = read_window(str(path), 1_000_000)
    assert 19_000 < len(rows) < 20_001
    n, text = rows[0]
    assert text.startswith(f"line {n:07d} ") and n > 180_000
    assert rows[-1][0] == 200_000
    ctx.context_bytes = 1_000_000
    data = inner(call(ctx, grep="line 0199999").text)
    assert data["lines"] == [{"line": 199_999, "text": "line 0199999 " + "x" * 38}]
    assert len(reads) == 1


def test_window_starting_on_a_line_boundary_keeps_that_line(tmp_path):
    p = tmp_path / "w.log"
    p.write_text("aaaa\nbbbb\ncccc\n")
    assert read_window(str(p), 10) == [(2, "bbbb"), (3, "cccc")]
    assert read_window(str(p), 9) == [(3, "cccc")]


def test_reads_rotated_dot_one_first(tmp_path):
    ctx, _ = make(tmp_path, ["new 1", "new 2"])
    (tmp_path / "app.log.1").write_text("old 1\nold 2\nold 3\n")
    assert read_window(str(tmp_path / "app.log"), 1000) == [(1, "old 1"), (2, "old 2"), (3, "old 3"), (1, "new 1"), (2, "new 2")]
    rows = inner(call(ctx).text)["lines"]
    assert [(r.get("file"), r["line"], r["text"]) for r in rows] == [
        ("app.log.1", 1, "old 1"), ("app.log.1", 2, "old 2"), ("app.log.1", 3, "old 3"),
        (None, 1, "new 1"), (None, 2, "new 2")]
    # the byte cap covers both files, from the end
    assert read_window(str(tmp_path / "app.log"), 18) == [(3, "old 3"), (1, "new 1"), (2, "new 2")]


def test_grep_matches_redacted_text_not_secrets(tmp_path):
    ctx, _ = make(tmp_path, ["login ok password=hunter2 user=alex", "other line"])
    assert inner(call(ctx, grep="hunter2").text)["lines"] == []
    assert inner(call(ctx, grep="hunter", regex=True).text)["lines"] == []
    assert [r["line"] for r in inner(call(ctx, grep="login ok").text)["lines"]] == [1]


def test_grep_cannot_probe_addresses_the_model_sees_as_stand_ins(tmp_path):
    ctx, _ = make(tmp_path, ["conn from 203.0.113.77 refused", "ok"])
    for g, rx in [("203.0.113.77", False), ("113.77", False), (r"203\.0\.113\.7.", True), ("203.0.113.77", True)]:
        assert inner(call(ctx, grep=g, regex=rx).text)["lines"] == []
    rows = inner(call(ctx, grep="<ip-1>").text)["lines"]
    assert rows == [{"line": 1, "text": "conn from <ip-1> refused"}]
    assert inner(call(ctx, grep=r"<ip-\d>", regex=True).text)["lines"] == rows


def test_rotated_symlink_is_not_followed(tmp_path):
    ctx, _ = make(tmp_path, ["main line"])
    secret = tmp_path / "secret.txt"
    secret.write_text("TOPSECRET-VALUE\n")
    (tmp_path / "app.log.1").symlink_to(secret)
    r = call(ctx)
    data = inner(r.text)
    assert "TOPSECRET" not in r.text and data["rotated_unreadable"] is True
    assert [x["text"] for x in data["lines"]] == ["main line"]


def test_rotated_fifo_returns_promptly(tmp_path):
    import os
    ctx, _ = make(tmp_path, ["main line"])
    os.mkfifo(tmp_path / "app.log.1")
    t0 = time.monotonic()
    data = inner(call(ctx).text)
    assert time.monotonic() - t0 < 1.0 and data["rotated_unreadable"] is True
    assert [x["text"] for x in data["lines"]] == ["main line"]


def test_main_fifo_is_a_tool_error_promptly(tmp_path):
    import os
    ctx, _ = make(tmp_path)
    (tmp_path / "app.log").unlink()
    os.mkfifo(tmp_path / "app.log")
    t0 = time.monotonic()
    r = call(ctx)
    assert time.monotonic() - t0 < 1.0 and r.is_error and r.data["error"].startswith("cannot read the log:")


def test_main_symlink_declared_path_is_followed(tmp_path):
    ctx, _ = make(tmp_path, ["real content"])
    real = tmp_path / "real.log"
    (tmp_path / "app.log").rename(real)
    (tmp_path / "app.log").symlink_to(real)
    assert [x["text"] for x in inner(call(ctx).text)["lines"]] == ["real content"]
    assert "rotated_unreadable" not in inner(call(ctx).text)


def test_range_clamps_and_naive_is_utc():
    a = parse_range("2026-01-01T06:00:00", "2026-01-01T08:00:00", NOW)
    b = parse_range("2026-01-01T06:00:00+00:00", "2026-01-01T08:00:00Z", NOW)
    assert a == b and a[0].tzinfo is not None
    lo, hi = parse_range("2025-12-31T00:00:00Z", "2026-01-01T11:00:00Z", NOW)
    assert hi - lo == readlog.MAX_RANGE and hi.hour == 11
    assert parse_range("2026-01-01T06:00:00Z", "2026-01-05T00:00:00Z", NOW)[1] == NOW
    with pytest.raises(ToolError, match="until is before since"):
        parse_range("2026-01-01T08:00:00Z", "2026-01-01T06:00:00Z", NOW)


def test_range_older_than_seven_days_clamped():
    lo, hi = parse_range("2025-12-20T00:00:00Z", "2025-12-26T12:00:00Z", NOW)
    assert lo == datetime(2025, 12, 25, 12, tzinfo=timezone.utc) == NOW - readlog.MAX_AGE and hi == datetime(2025, 12, 26, 12, tzinfo=timezone.utc)
    with pytest.raises(ToolError):
        parse_range("2025-12-01T00:00:00Z", "2025-12-02T00:00:00Z", NOW)


def test_range_filter_inherits_timestamps_and_excludes_leading_untimestamped(tmp_path):
    ctx, _ = make(tmp_path, [
        "orphan before any time",
        "2026-01-01 09:00:00 early",
        "  continuation of early",
        "2026-01-01 10:30:00 inside",
        "  Traceback inside",
        "2026-01-01T11:30:00Z late",
        "  continuation of late",
    ])
    rows = inner(call(ctx, since="2026-01-01T10:00:00Z", until="2026-01-01T11:00:00Z").text)["lines"]
    assert [(r["line"], r["text"]) for r in rows] == [(4, "2026-01-01 10:30:00 inside"), (5, "  Traceback inside")]


def test_combined_format_timestamps(tmp_path):
    ctx, _ = make(tmp_path, [
        '192.0.2.1 - - [01/Jan/2026:10:30:00 +0000] "GET /a HTTP/1.1" 200 5',
        '192.0.2.1 - - [01/Jan/2026:03:30:00 +0000] "GET /b HTTP/1.1" 200 5',
    ])
    rows = inner(call(ctx, since="2026-01-01T10:00:00Z", until="2026-01-01T11:00:00Z").text)["lines"]
    assert [r["line"] for r in rows] == [1]


def test_literal_grep_is_not_regex(tmp_path):
    ctx, _ = make(tmp_path, ["a.b", "axb", "a.*b"])
    assert [r["line"] for r in inner(call(ctx, grep="a.b").text)["lines"]] == [1]
    assert [r["line"] for r in inner(call(ctx, grep="a.b", regex=True).text)["lines"]] == [1, 2]
    assert [r["line"] for r in inner(call(ctx, grep="a.*b").text)["lines"]] == [3]


def test_returns_last_200_matches_cut_to_500_chars(tmp_path):
    ctx, _ = make(tmp_path, [f"hit {i} " + "y" * 600 for i in range(300)])
    ctx.outbound = Outbound(10**7)
    rows = inner(call(ctx, grep="hit").text)["lines"]
    assert len(rows) == 200 and rows[0]["line"] == 101 and rows[-1]["line"] == 300
    assert all(len(r["text"]) <= 500 for r in rows)


@pytest.mark.parametrize("pattern", ["(a+)+", "(?:a*)*", "(a|b+)*c", "(?=x)", "(?!x)", "(?<=x)y", r"(a)\1", "(?P<n>a)(?P=n)", "(a)?(?(1)b|c)", "x" * 65])
def test_regex_rejections(tmp_path, pattern):
    ctx, _ = make(tmp_path)
    r = call(ctx, grep=pattern, regex=True)
    assert r.is_error
    assert pattern not in json.dumps(r.data)  # fixed text, never the pattern


def test_regex_acceptances_and_non_string_grep(tmp_path):
    for ok in ["error|warn", "a+b*", "(foo|bar)+", "x" * 64, r"\d{3}"]:
        compile_grep(ok, True)
    with pytest.raises(ToolError):
        compile_grep(5, None)
    with pytest.raises(ToolError):
        compile_grep("(unclosed", True)
    with pytest.raises(ToolError):
        compile_grep("a", "yes")


def test_regex_timeout_interrupts(tmp_path, monkeypatch):
    monkeypatch.setattr(readlog, "REGEX_SECONDS", 0.2)
    ctx, _ = make(tmp_path, ["a " * 2000])  # grep sees redacted text, and long unbroken runs are redacted away
    compile_grep(".*.*.*.*b", True)  # passes the safety check
    t0 = time.monotonic()
    r = call(ctx, grep=".*.*.*.*b", regex=True)
    assert r.is_error and r.data == {"error": "grep timed out"}
    assert time.monotonic() - t0 < 1.0


def test_deadline_restores_handler_and_timer():
    import signal
    before = signal.getsignal(signal.SIGALRM)
    with regex_deadline(5):
        pass
    assert signal.getsignal(signal.SIGALRM) is before
    assert signal.getitimer(signal.ITIMER_REAL) == (0.0, 0.0)


def test_deadline_restores_a_prior_timer():
    import signal
    seen = []
    old = signal.signal(signal.SIGALRM, lambda *a: seen.append(1))
    try:
        signal.setitimer(signal.ITIMER_REAL, 30)
        with regex_deadline(5):
            assert signal.getitimer(signal.ITIMER_REAL)[0] <= 5
        left = signal.getitimer(signal.ITIMER_REAL)[0]
        assert 20 < left <= 30
        assert signal.getsignal(signal.SIGALRM) is not None and seen == []
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, old)


def test_deadline_is_a_noop_off_the_main_thread():
    import threading
    out = []

    def run():
        with regex_deadline(0.01):
            time.sleep(0.05)
            out.append("done")

    t = threading.Thread(target=run)
    t.start()
    t.join()
    assert out == ["done"]


def test_unreadable_file_is_tool_error(tmp_path):
    ctx, _ = make(tmp_path)
    (tmp_path / "app.log").unlink()
    r = call(ctx)
    assert r.is_error and r.data["error"].startswith("cannot read the log:")
    assert str(tmp_path) not in r.text


def test_bad_range_and_regex_types_are_tool_errors(tmp_path):
    ctx, _ = make(tmp_path)
    assert call(ctx, since="not a time").is_error
    assert call(ctx, grep=None, regex=True).is_error is False  # no grep: regex is ignored
    assert call(ctx, grep="x", regex="yes").is_error
