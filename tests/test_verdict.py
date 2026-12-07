import json
from datetime import datetime, timezone

from logwatch.notify import MAX_MESSAGE_CHARS
from logwatch.state import Investigation
from logwatch.tools import ToolResult
from logwatch.verdict import (
    CallRecord, LABEL, SUBMIT_VERDICT, memory_row, render_notification, render_report, schema_errors,
    validate_verdict,
)

NOW = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)


def inv(kind="tier1", payload=None, source="app", title="Service down: app"):
    return Investigation(7, "sig", kind, source, title, payload if payload is not None else {"alert_kind": "service_down"},
                         NOW, "done")


def result(data, is_error=False):
    plain = json.dumps(data)
    return ToolResult("<log_data>" + plain + "</log_data>", " ".join(
        str(v) for v in _strings(data)), data, is_error)


def _strings(d):
    if isinstance(d, str):
        yield d
    elif isinstance(d, dict):
        for v in d.values():
            yield from _strings(v)
    elif isinstance(d, list):
        for v in d:
            yield from _strings(v)


READ = {"source": "app", "file": "app.log", "lines": [
    {"line": 10, "text": "start"}, {"line": 11, "text": "Out of memory: killed  worker"}, {"line": 12, "text": "end"},
    {"line": 3, "text": "old rotated line", "file": "app.log.1"}]}
CALLS = [
    CallRecord(1, "read_log", {"source": "app", "file": "app.log"}, result(READ)),
    CallRecord(2, "service_status", {"source": "app"}, result({"source": "app", "service": {"name": "app", "state": "stopped"}})),
]


def raw(**kw):
    base = {"cause_category": "oom", "cause": "The kernel killed the worker.", "confidence": "high", "timeline": [],
            "evidence": [], "suggested_next_steps": ["Check memory."], "suspicious_content": False}
    base.update(kw)
    return base


def ev(call=1, source="app", file="app.log", line=11, quote="Out of memory"):
    return {"call": call, "source": source, "file": file, "line": line, "quote": quote}


def test_schema_errors_list_fields():
    errs = schema_errors(raw(cause_category="all clear"))
    assert len(errs) == 1 and "cause_category" in errs[0] and "all clear" not in errs[0]
    assert schema_errors(raw()) == []
    assert schema_errors("x")
    assert any("cause" in e for e in schema_errors({}))


def test_submit_verdict_schema_is_strict():
    assert SUBMIT_VERDICT["name"] == "submit_verdict" and SUBMIT_VERDICT["strict"] is True
    assert SUBMIT_VERDICT["input_schema"]["additionalProperties"] is False


def test_evidence_line_must_exist():
    v = validate_verdict(raw(evidence=[ev(line=11), ev(line=99)]), CALLS, False)
    assert [e["line"] for e in v["evidence"]] == [11]
    assert v["confidence"] == "high"


def test_evidence_whitespace_normalised():
    v = validate_verdict(raw(evidence=[ev(quote="killed   worker")]), CALLS, False)
    assert len(v["evidence"]) == 1


def test_evidence_wrong_file_dropped():
    v = validate_verdict(raw(evidence=[ev(file="other.log"), ev(file="app.log", line=3, quote="old rotated")]), CALLS, False)
    assert v["evidence"] == [] and v["confidence"] == "low"
    v = validate_verdict(raw(evidence=[ev(file="app.log.1", line=3, quote="old rotated")]), CALLS, False)
    assert len(v["evidence"]) == 1


def test_evidence_bad_call_or_quote_dropped():
    v = validate_verdict(raw(evidence=[ev(call=9), ev(quote="not there")]), CALLS, False)
    assert v["evidence"] == []


def test_evidence_non_log_tool_quote_only():
    ok = {"call": 2, "source": None, "file": None, "line": None, "quote": "stopped"}
    bad = {"call": 2, "source": "app", "file": None, "line": None, "quote": "stopped"}
    v = validate_verdict(raw(evidence=[ok, bad]), CALLS, False)
    assert len(v["evidence"]) == 1 and v["evidence"][0]["call"] == 2


def test_cluster_context_evidence():
    data = {"cluster_id": "c11111111", "source": "app", "template": "t", "matches": [
        {"log": 0, "file": "app.log", "before": ["b"], "line": 5, "text": "boom happened", "after": ["a"]}]}
    calls = [CallRecord(1, "cluster_context", {"cluster_id": "c11111111"}, result(data))]
    e = {"call": 1, "source": "app", "file": "app.log", "line": 5, "quote": "boom"}
    assert len(validate_verdict(raw(evidence=[e]), calls, False)["evidence"]) == 1
    assert validate_verdict(raw(evidence=[{**e, "line": 6}]), calls, False)["evidence"] == []


def test_no_evidence_forces_low():
    assert validate_verdict(raw(), CALLS, False)["confidence"] == "low"


def test_flagged_forces_low_and_suspicious():
    v = validate_verdict(raw(evidence=[ev()]), CALLS, True)
    assert v["confidence"] == "low" and v["suspicious_content"] is True
    v = validate_verdict(raw(evidence=[ev()], suspicious_content=True), CALLS, False)
    assert v["confidence"] == "low" and v["suspicious_content"] is True


def test_unusable_returns_none():
    assert validate_verdict(raw(cause_category="nope"), CALLS, False) is None


def test_links_removed_and_clamped():
    v = validate_verdict(raw(cause="see http://evil.example.com/x now" + "x" * 400,
                             suggested_next_steps=["go to www.evil.example.com", "b", "c", "d"],
                             timeline=[{"time": "t", "what": "y" * 500}] * 12), CALLS, False)
    assert "http" not in v["cause"] and len(v["cause"]) <= 300
    assert "www" not in v["suggested_next_steps"][0] and len(v["suggested_next_steps"]) == 3
    assert len(v["timeline"]) == 10 and len(v["timeline"][0]["what"]) == 160


def test_partial_report_has_no_log_text():
    secret = {"source": "app", "file": "app.log", "lines": [{"line": 4, "text": "SECRET-LOOKING-LINE"}, {"line": 9, "text": "x"}]}
    calls = [CallRecord(1, "read_log", {"source": "app", "file": "app.log"}, result(secret))]
    out = render_report(inv(), None, "kill_switch", calls, (10, 5), 0.01)
    assert "SECRET-LOOKING-LINE" not in out
    assert "call 1, read_log(" in out and "lines 4-9" in out
    assert "unknown" in out and "low" in out and "kill_switch" in out


def test_full_report_shape():
    v = validate_verdict(raw(evidence=[ev()]), CALLS, True)
    out = render_report(inv(), v, "complete", CALLS, (1, 2), 0.5)
    assert LABEL in out and "oom" in out and "Out of memory" in out
    assert "addressed the reader" in out


def test_notification_body_shape():
    v = validate_verdict(raw(evidence=[ev()]), CALLS, False)
    title, body = render_notification(inv(), v, "complete", "/r/investigations/x.md")
    assert title == "Investigation: Service down: app"
    assert "oom" in body and "high" in body and "/r/investigations/x.md" in body
    assert "addressed" not in body
    v = validate_verdict(raw(evidence=[ev()]), CALLS, True)
    _, body = render_notification(inv(), v, "complete", "/r/x.md")
    assert "addressed the reader" in body and "/r/x.md" in body
    v["cause"] = "z" * 300
    v["suspicious_content"] = True
    _, body = render_notification(inv(title="t" * 500), v, "complete", "/r/" + "p" * 200)
    assert len(body) <= MAX_MESSAGE_CHARS and "p" * 200 in body
    _, body = render_notification(inv(), None, "fallback", "/r/x.md")
    assert "unknown" in body and "/r/x.md" in body


def test_memory_row_complete():
    v = validate_verdict(raw(evidence=[ev()]), CALLS, False)
    row = memory_row(inv(), v, "complete", set(), {"app"}, "2026-01-01")
    assert row == (7, "2026-01-01", "app", "service_down", "oom", "high", "complete")


def test_memory_row_excludes_suspicious():
    v = validate_verdict(raw(suspicious_content=True), CALLS, False)
    assert memory_row(inv(), v, "complete", set(), {"app"}, "2026-01-01") is None


def test_memory_row_partial_is_unknown_low():
    row = memory_row(inv(), None, "budget_exhausted", set(), {"app"}, "2026-01-01")
    assert row[4:] == ("unknown", "low", "budget_exhausted")


def test_memory_row_rejects_unknown_rule_or_source():
    f = inv("finding", {"finding": "ssh-bruteforce"})
    assert memory_row(f, None, "fallback", {"ssh-bruteforce"}, {"app"}, "d")[3] == "finding:ssh-bruteforce"
    assert memory_row(f, None, "fallback", {"other"}, {"app"}, "d") is None
    assert memory_row(inv(), None, "fallback", set(), {"web"}, "d") is None
    assert memory_row(inv(payload={}), None, "fallback", set(), {"app"}, "d") is None  # tier1 without alert_kind
    assert memory_row(inv(payload={"alert_kind": "bogus"}), None, "fallback", set(), {"app"}, "d") is None
    assert memory_row(inv("cluster", {}), None, "fallback", set(), {"app"}, "d")[3] == "cluster"
    assert memory_row(inv("manual", {}), None, "fallback", set(), {"app"}, "d")[3] == "manual"


def test_partial_report_ranges_are_per_file():
    out = render_report(inv(), None, "fallback", CALLS, (0, 0), 0.0)
    assert "app.log.1 lines 3-3" in out and "app.log lines 10-12" in out and "lines 3-12" not in out


def test_partial_report_never_shows_grep_or_links():
    calls = [CallRecord(1, "read_log", {"source": "app", "file": "app.log", "grep": "https://example.com/x"}, result(READ))]
    out = render_report(inv(), None, "fallback", calls, (0, 0), 0.0)
    assert "example.com" not in out and "grep=<21 chars>" in out
    calls = [CallRecord(1, "service_status", {"source": "see http://example.com/y"}, result({}))]
    assert "example.com" not in render_report(inv(), None, "fallback", calls, (0, 0), 0.0)


def test_memory_row_excludes_flagged_partial():
    assert memory_row(inv(), None, "fallback", set(), {"app"}, "d", flagged=True) is None
    assert memory_row(inv(), None, "fallback", set(), {"app"}, "d") is not None


def test_quote_json_escapes_decoded():
    data = {"source": "app", "file": "app.log", "lines": [{"line": 1, "text": 'say "hi" <b> now'}]}
    calls = [CallRecord(1, "read_log", {}, result(data))]
    for q in ('say \\"hi\\" \\u003cb\\u003e now', 'say "hi" <b> now'):
        v = validate_verdict(raw(evidence=[ev(line=1, quote=q)]), calls, False)
        assert len(v["evidence"]) == 1, q
