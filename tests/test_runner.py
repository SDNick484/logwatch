import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx

from logwatch.config import Config, LLMConfig, LogFile, NotifyConfig, Source
from logwatch.events import Event
from logwatch.rules import RuleSet
from logwatch.runner import collect_cycle, digest_cycle, digest_due
from logwatch.state import State

RULES = RuleSet.load(Path(__file__).resolve().parent.parent / "rules" / "default.yaml")
NOW = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)


def setup(tmp_path, *names):
    sources = []
    for n in names:
        (tmp_path / n).mkdir()
        (tmp_path / n / "access.log").write_text("")
        sources.append(Source(n, None, None, (LogFile(str(tmp_path / n / "access.log"), "combined"),), None))
    config = Config(
        sources=tuple(sources), state_dir=str(tmp_path / "state"), report_dir=str(tmp_path / "reports"), rules_path="x",
        llm=LLMConfig(True, "http://x", "m", "K"), notify=NotifyConfig("http://x", "T", "svc"),
    )
    state = State(tmp_path / "state" / "s.db")
    collect_cycle(config, state, RULES, NOW)  # first sight: cursors at end of file
    return config, state


def write(tmp_path, name, path, status, n, ip="203.0.113.9"):
    with open(tmp_path / name / "access.log", "a") as f:
        for _ in range(n):
            f.write(f'{ip} - - [01/Jan/2026:12:00:00 +0000] "GET {path} HTTP/1.1" {status} 10 "-" "ua"\n')


def titles(state):
    return [t for _, t, _, _ in state.outbox_pending()]


def test_collect_advances_cursors(tmp_path):
    config, state = setup(tmp_path, "app")
    write(tmp_path, "app", "/.env", 404, 25)
    collect_cycle(config, state, RULES, NOW)
    assert [(f.rule, f.count) for f in state.findings_since(NOW)] == [("path-scanning", 25)]
    collect_cycle(config, state, RULES, NOW + timedelta(hours=1))
    assert len(state.findings_since(NOW)) == 1  # nothing new, nothing recounted


def test_missing_file_alert_others_continue(tmp_path):
    config, state = setup(tmp_path, "bad", "good")
    (tmp_path / "bad" / "access.log").unlink()
    write(tmp_path, "good", "/.env", 404, 25)
    collect_cycle(config, state, RULES, NOW)
    collect_cycle(config, state, RULES, NOW + timedelta(hours=1))
    assert titles(state) == ["Cannot read log: bad"]
    assert [f.source for f in state.findings_since(NOW)] == ["good"]


def test_unreadable_clears_when_fixed(tmp_path):
    config, state = setup(tmp_path, "bad")
    (tmp_path / "bad" / "access.log").unlink()
    collect_cycle(config, state, RULES, NOW)
    assert len(state.open_alerts()) == 1
    (tmp_path / "bad" / "access.log").write_text("")
    collect_cycle(config, state, RULES, NOW)
    assert state.open_alerts() == []


def denied(n, app="dinner.example.com"):
    return [Event("cloudflare-access", "api", NOW, f"access denied app={app}", {"app": app, "action": "denied", "ip": "198.51.100.7"})] * n


def test_high_finding_escalates_immediately(tmp_path):
    config, state = setup(tmp_path, "app")
    collect_cycle(config, state, RULES, NOW, cf_fetch=lambda since: denied(40))
    assert titles(state) == ["access-denied: dinner.example.com"]
    assert state.outbox_pending()[0][3] == "high"


def test_medium_finding_waits_for_digest(tmp_path):
    config, state = setup(tmp_path, "app")
    write(tmp_path, "app", "/.env", 404, 300)
    collect_cycle(config, state, RULES, NOW)
    assert titles(state) == []
    digest_cycle(config, state, None, NOW)
    assert titles(state) == ["Daily digest"]


def test_cf_http_error_returns_empty_and_alerts(tmp_path):
    config, state = setup(tmp_path, "app")

    def boom(since):
        raise httpx.ConnectError("unreachable")

    write(tmp_path, "app", "/.env", 404, 25)
    collect_cycle(config, state, RULES, NOW, cf_fetch=boom)
    collect_cycle(config, state, RULES, NOW, cf_fetch=boom)
    assert titles(state) == ["Cannot read Cloudflare Access logs"]
    assert len(state.findings_since(NOW)) == 1


def test_cf_since_moves_forward(tmp_path):
    config, state = setup(tmp_path, "app")
    asked = []

    def fetch(since):
        asked.append(since)
        return [Event("cloudflare-access", "api", NOW + timedelta(minutes=5), "x", {"app": "a", "action": "allowed"})]

    collect_cycle(config, state, RULES, NOW, cf_fetch=fetch)
    collect_cycle(config, state, RULES, NOW + timedelta(hours=1), cf_fetch=fetch)
    assert asked[0] == NOW - timedelta(seconds=3600)
    assert asked[1] > NOW + timedelta(minutes=5)


def test_remainder_survives_restart(tmp_path):
    config, state = setup(tmp_path, "app")
    write(tmp_path, "app", "/odd/endpoint", 200, 3)
    collect_cycle(config, state, RULES, NOW)
    state.close()
    state = State(tmp_path / "state" / "s.db")
    path = digest_cycle(config, state, None, NOW)
    assert "/odd/endpoint" in path.read_text()
    assert state.take_remainder() == []


class FakeLLM:
    def __init__(self, text):
        self.text, self.calls = text, 0

    def complete(self, system, user):
        self.calls += 1
        if callable(self.text):
            return self.text(user)
        return self.text


def test_digest_uses_llm_and_writes_audit(tmp_path):
    config, state = setup(tmp_path, "app")
    write(tmp_path, "app", "/odd/endpoint", 200, 3)
    collect_cycle(config, state, RULES, NOW)

    def answer(user):
        cid = json.loads(user.split("<log_data>")[1].split("</log_data>")[0])[0]["id"]
        return json.dumps([{"cluster_id": cid, "category": "security", "severity": "high", "summary": "Odd endpoint probing", "suspicious_content": False}])

    path = digest_cycle(config, state, FakeLLM(answer), NOW)
    text = path.read_text()
    assert "Odd endpoint probing" in text
    assert path.parent == tmp_path / "reports" and path.name == "digest-2026-01-01.md"
    assert len(list((tmp_path / "state" / "audit").iterdir())) == 1
    assert state.outbox_pending()[-1][3] == "high"


def test_digest_with_garbage_llm_still_ships(tmp_path):
    config, state = setup(tmp_path, "app")
    write(tmp_path, "app", "/odd/endpoint", 200, 3)
    collect_cycle(config, state, RULES, NOW)
    text = digest_cycle(config, state, FakeLLM("no json here"), NOW).read_text()
    assert "Model classification unavailable" in text


def test_digest_quiet_day_skips_llm(tmp_path):
    config, state = setup(tmp_path, "app")
    llm = FakeLLM("[]")
    text = digest_cycle(config, state, llm, NOW).read_text()
    assert "Nothing notable in the last 24 hours." in text
    assert llm.calls == 0


def test_digest_only_covers_findings_since_last_digest(tmp_path):
    config, state = setup(tmp_path, "app")
    write(tmp_path, "app", "/.env", 404, 300)
    collect_cycle(config, state, RULES, NOW)
    digest_cycle(config, state, None, NOW + timedelta(minutes=1))
    text = digest_cycle(config, state, None, NOW + timedelta(days=1)).read_text()
    assert "path-scanning" not in text


def test_digest_due():
    at = lambda h, m=0, d=2: datetime(2026, 1, d, h, m).astimezone()
    assert digest_due(at(6, 59), None, "07:00") is False
    assert digest_due(at(7, 0), None, "07:00") is True
    assert digest_due(at(9), at(7, 1), "07:00") is False
    assert digest_due(at(9), at(7, 1, d=1), "07:00") is True
    assert digest_due(at(6), at(7, 1, d=1), "07:00") is False


# -- unwatched services and logs ------------------------------------------------------

from logwatch.unwatched import NewLog, NewService, Unwatched  # noqa: E402

NEW = Unwatched(services=(NewService("woodshed", (LogFile("/var/log/woodshed.log", "combined"),)),))


def test_unwatched_listed_in_digest_and_notified_once(tmp_path):
    config, state = setup(tmp_path, "app")
    text = digest_cycle(config, state, None, NOW, scan=lambda: NEW).read_text()
    assert "## Not watched yet" in text and "`woodshed`" in text and "update-sources.sh" in text
    assert titles(state) == ["Daily digest", "Not watched yet"]
    assert "woodshed" in state.outbox_pending()[1][2]
    for id, *_ in state.outbox_pending():
        state.outbox_done(id)
    text = digest_cycle(config, state, None, NOW + timedelta(days=1), scan=lambda: NEW).read_text()
    assert "## Not watched yet" in text  # still listed in the report
    assert titles(state) == ["Daily digest"]  # but not notified again


def test_only_the_new_item_is_notified(tmp_path):
    config, state = setup(tmp_path, "app")
    digest_cycle(config, state, None, NOW, scan=lambda: NEW)
    more = Unwatched(NEW.services, (NewLog("app", "/var/log/app/x.log", "plain"),))
    for id, *_ in state.outbox_pending():
        state.outbox_done(id)
    digest_cycle(config, state, None, NOW + timedelta(days=1), scan=lambda: more)
    assert titles(state) == ["Daily digest", "Not watched yet"]
    body = state.outbox_pending()[1][2]
    assert "/var/log/app/x.log" in body and "woodshed" not in body


def test_item_that_comes_back_is_notified_again(tmp_path):
    config, state = setup(tmp_path, "app")
    digest_cycle(config, state, None, NOW, scan=lambda: NEW)
    digest_cycle(config, state, None, NOW + timedelta(days=1), scan=lambda: Unwatched())
    for id, *_ in state.outbox_pending():
        state.outbox_done(id)
    digest_cycle(config, state, None, NOW + timedelta(days=2), scan=lambda: NEW)
    assert "Not watched yet" in titles(state)


def test_failing_scan_does_not_cost_the_digest(tmp_path):
    config, state = setup(tmp_path, "app")

    def boom():
        raise PermissionError(13, "Permission denied")

    text = digest_cycle(config, state, None, NOW, scan=boom).read_text()
    assert "Not watched yet" not in text and titles(state) == ["Daily digest"]


# -- usage, cluster history, and the investigator wiring --------------------------------

from dataclasses import replace  # noqa: E402

from logwatch.config import InvestigatorConfig  # noqa: E402
from logwatch.llm import AnthropicClient  # noqa: E402
from logwatch.runner import build_runtime  # noqa: E402


def test_tier2_usage_rows_and_digest_line(tmp_path):
    config, state = setup(tmp_path, "app")
    write(tmp_path, "app", "/odd/endpoint", 200, 3)
    collect_cycle(config, state, RULES, NOW)

    def handler(request):
        user = json.loads(request.content)["messages"][0]["content"]
        cid = json.loads(user.split("<log_data>")[1].split("</log_data>")[0])[0]["id"]
        text = json.dumps([{"cluster_id": cid, "category": "benign", "severity": "low", "summary": "s", "suspicious_content": False}])
        return httpx.Response(200, json={"content": [{"type": "text", "text": text}],
                                         "usage": {"input_tokens": 700, "output_tokens": 40, "cache_read_input_tokens": 0}})

    client = AnthropicClient("https://llm.example", "k", "claude-haiku-5-5", http_client=httpx.Client(transport=httpx.MockTransport(handler)))
    text = digest_cycle(config, state, client, NOW).read_text()
    assert state.usage_summary(NOW - timedelta(hours=1)) == {"classify": (1, 700, 40)}
    (audit,) = list((tmp_path / "state" / "audit").iterdir())
    assert state._db.execute("SELECT audit, model FROM usage").fetchall() == [(audit.name, "m")]
    assert "Model use since the last digest: classify 1 call, 700 tokens in, 40 out." in text


def test_digest_records_cluster_history(tmp_path):
    config, state = setup(tmp_path, "app")
    write(tmp_path, "app", "/odd/endpoint", 200, 3)
    collect_cycle(config, state, RULES, NOW)

    def answer(user):
        cid = json.loads(user.split("<log_data>")[1].split("</log_data>")[0])[0]["id"]
        return json.dumps([{"cluster_id": cid, "category": "security", "severity": "medium", "summary": "s", "suspicious_content": False}])

    digest_cycle(config, state, FakeLLM(answer), NOW)
    (row,) = state._db.execute("SELECT day, source, count, category, severity, suspicious FROM cluster_history").fetchall()
    assert row == ("2026-01-01", "app", 3, "security", "medium", 0)


def test_digest_prunes_old_rows(tmp_path):
    config, state = setup(tmp_path, "app")
    state.add_usage(NOW - timedelta(days=91), "classify", "m", {"input_tokens": 1}, "x")
    state.add_cluster_history("2025-11-01", [("c00000001", "app", "t", 1, None, None, None)])
    state.add_investigation("tier1:app", "tier1", "app", "t", {}, NOW - timedelta(days=31), status="skipped", reason="stale")
    digest_cycle(config, state, None, NOW)
    for table in ("usage", "cluster_history", "investigations"):
        assert state._db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] == 0


def _inv_config(tmp_path):
    from logwatch.config import load_config

    import yaml

    root = Path(__file__).resolve().parent.parent
    data = yaml.safe_load((root / "config.example.yaml").read_text())
    data["rules_path"] = str(root / "rules" / "default.yaml")
    data["investigator"] = {"enabled": True, "base_url": "https://llm.example", "api_key_env": "LOGWATCH_INVESTIGATOR_API_KEY"}
    p = tmp_path / "c.yaml"
    p.write_text(yaml.safe_dump(data))
    return load_config(p)


def test_runtime_without_investigator_key_is_silent(tmp_path, capsys):
    rt = build_runtime(_inv_config(tmp_path), env={"LOGWATCH_HA_TOKEN": "t"})
    assert rt.investigator is not None and rt.investigator.client is None
    assert "LOGWATCH_INVESTIGATOR_API_KEY" not in capsys.readouterr().err  # the worker reports a missing key


def test_runtime_never_builds_a_model_client_for_the_investigator(tmp_path):
    # The service only queues: the worker process holds the key and calls the model.
    rt = build_runtime(_inv_config(tmp_path), env={"LOGWATCH_HA_TOKEN": "t", "LOGWATCH_INVESTIGATOR_API_KEY": "k2"})
    assert rt.investigator.client is None and rt.investigator.probe is rt.probe and rt.investigator.rules is rt.rules


def test_runtime_investigator_absent(tmp_path):
    config = replace(_inv_config(tmp_path), investigator=None)
    assert build_runtime(config, env={"LOGWATCH_HA_TOKEN": "t"}).investigator is None


def test_high_finding_gets_alert_row(tmp_path):
    config, state = setup(tmp_path, "app")
    collect_cycle(config, state, RULES, NOW, cf_fetch=lambda since: denied(40))
    rows = state.recent_alerts(NOW - timedelta(hours=1))
    assert [(r.kind, r.key, r.source) for r in rows] == [
        ("finding", "finding:access-denied:dinner.example.com", "cloudflare-access")]


def _medium_finding_rows(tmp_path, **inv):
    from dataclasses import replace

    from logwatch.config import InvestigatorConfig, TriggerPolicy

    config, state = setup(tmp_path, "app")
    policy = TriggerPolicy(**inv) if inv else TriggerPolicy()
    config = replace(config, investigator=InvestigatorConfig(enabled=True, base_url="http://x", api_key_env="K", triggers=policy))
    write(tmp_path, "app", "/.env", 404, 25)
    collect_cycle(config, state, RULES, NOW)
    assert [f.severity for f in state.findings_since(NOW)] == ["medium"]
    return [(r.kind, r.status, r.alert_id) for r in state.queued()], titles(state)


def test_medium_finding_is_queued_when_the_policy_floor_is_medium(tmp_path):
    queued, notes = _medium_finding_rows(tmp_path, findings_min_severity="medium")
    assert queued == [("finding", "queued", None)] and notes == []  # medium findings still do not notify


def test_medium_finding_writes_no_row_under_the_default_policy(tmp_path):
    assert _medium_finding_rows(tmp_path) == ([], [])


# -- the service loop --------------------------------------------------------------------

def test_service_tick_keeps_the_cycle_order_and_runs_the_supervisor_last(tmp_path, monkeypatch):
    import logwatch.runner as runner
    from logwatch.notify import MemoryNotifier
    from logwatch.runner import Runtime, Service
    from logwatch.services import ScriptedProbe

    config, state = setup(tmp_path, "app")
    config = replace(config, tier1_interval_s=10, collect_interval_s=20)
    order = []
    monkeypatch.setattr(runner, "tier1_cycle", lambda *a: order.append("tier1"))
    monkeypatch.setattr(runner, "collect_cycle", lambda *a: order.append("collect"))
    monkeypatch.setattr(runner, "flush", lambda *a: order.append("notify"))
    state.set_kv("digest:last", datetime.now().astimezone().isoformat())

    class Sup:
        def tick(self):
            order.append("supervisor")
            raise RuntimeError("a broken pass must not stop the loop")

    rt = Runtime(probe=ScriptedProbe([{}]), notifier=MemoryNotifier(), client=None, rules=RULES, cf_fetch=None)
    service = Service(config, "c.yaml", rt, state, Sup())
    service.tick(100.0)
    service.tick(105.0)
    service.tick(110.0)
    assert order == ["tier1", "collect", "notify", "supervisor", "notify", "supervisor",
                     "tier1", "notify", "supervisor"]
    Service(config, "c.yaml", rt, state, None).tick(100.0)  # Phase 1: no supervisor, nothing else runs


# -- reading the digest in Home Assistant -------------------------------------------------

from logwatch.config import ReportsConfig  # noqa: E402


def _with_reports(config):
    return replace(config, notify=replace(config.notify, reports=ReportsConfig("/logwatch-reports", "HOOK", 14000)))


def _digest_row(state):
    [(id_, title, message, _)] = [r for r in state.outbox_pending() if r[1] == "Daily digest"]
    return id_, message


def test_digest_message_lists_findings_and_marks_the_report(tmp_path):
    config, state = setup(tmp_path, "app")
    write(tmp_path, "app", "/.env", 404, 300)
    collect_cycle(config, state, RULES, NOW)
    path = digest_cycle(_with_reports(config), state, None, NOW)
    _, message = _digest_row(state)
    lines = message.splitlines()
    assert lines[0].startswith("0 high, 1 medium, 0 low findings.")
    assert lines[1] == "medium  path-scanning · app: 300"
    assert lines[-1] == f"Report: {path}" and "203.0.113.9" not in message
    assert json.loads(state.get_kv("report:pending:digest")) == {
        "path": str(path), "generated": NOW.isoformat(), "severity": "medium"}


def test_digest_message_without_findings_is_unchanged(tmp_path):
    config, state = setup(tmp_path, "app")
    path = digest_cycle(config, state, None, NOW)
    _, message = _digest_row(state)
    assert message == f"0 high, 0 medium, 0 low findings. 0 clusters of other activity (0 lines). Report: {path}"


def test_digest_notification_has_url_only_when_configured(tmp_path):
    config, state = setup(tmp_path, "app")
    digest_cycle(config, state, None, NOW)
    assert state.outbox_url(_digest_row(state)[0]) is None
    state.outbox_done(_digest_row(state)[0])
    digest_cycle(_with_reports(config), state, None, NOW + timedelta(days=1))
    assert state.outbox_url(_digest_row(state)[0]) == "/logwatch-reports"


def test_digest_cycle_never_talks_to_home_assistant(tmp_path, monkeypatch):
    # the cycle only records the report; the service publishes it, so a Home Assistant that is down costs nothing here
    def no_network(*a, **k):
        raise AssertionError("digest_cycle opened a connection")

    monkeypatch.setattr(httpx.Client, "post", no_network)
    config, state = setup(tmp_path, "app")
    path = digest_cycle(_with_reports(config), state, None, NOW)
    assert path.exists() and titles(state) == ["Daily digest"]


def test_service_publishes_reports_before_it_flushes(tmp_path, monkeypatch):
    import logwatch.runner as runner
    from logwatch.notify import MemoryNotifier
    from logwatch.runner import Runtime, Service
    from logwatch.services import ScriptedProbe

    config, state = setup(tmp_path, "app")
    order = []
    monkeypatch.setattr(runner, "tier1_cycle", lambda *a: None)
    monkeypatch.setattr(runner, "collect_cycle", lambda *a: None)
    monkeypatch.setattr(runner, "publish_pending", lambda c, s: order.append(("publish", c is config, s is state)))
    monkeypatch.setattr(runner, "flush", lambda *a: order.append("notify"))
    state.set_kv("digest:last", datetime.now().astimezone().isoformat())
    rt = Runtime(probe=ScriptedProbe([{}]), notifier=MemoryNotifier(), client=None, rules=RULES, cf_fetch=None)
    service = Service(config, "c.yaml", rt, state, None)
    service.tick(100.0)
    service.tick(101.0)
    assert order == [("publish", True, True), "notify"] * 2


def test_a_broken_publish_does_not_cost_the_flush(tmp_path, monkeypatch):
    import logwatch.runner as runner
    from logwatch.notify import MemoryNotifier, enqueue
    from logwatch.runner import Runtime, Service
    from logwatch.services import ScriptedProbe

    config, state = setup(tmp_path, "app")

    def boom(*a):
        raise RuntimeError("publish broke")

    monkeypatch.setattr(runner, "tier1_cycle", lambda *a: None)
    monkeypatch.setattr(runner, "collect_cycle", lambda *a: None)
    monkeypatch.setattr(runner, "publish_pending", boom)
    state.set_kv("digest:last", datetime.now().astimezone().isoformat())
    notifier = MemoryNotifier()
    enqueue(state, "t", "m", "high")
    rt = Runtime(probe=ScriptedProbe([{}]), notifier=notifier, client=None, rules=RULES, cf_fetch=None)
    Service(config, "c.yaml", rt, state, None).tick(100.0)
    assert [t for t, _, _ in notifier.sent] == ["t"]


def test_digest_message_with_findings_is_unchanged_when_not_opted_in(tmp_path):
    # the spec: nothing changes for an install without notify.reports, and that includes the message text
    config, state = setup(tmp_path, "app")
    write(tmp_path, "app", "/.env", 404, 300)
    collect_cycle(config, state, RULES, NOW)
    path = digest_cycle(config, state, None, NOW)
    _, message = _digest_row(state)
    assert message == f"0 high, 1 medium, 0 low findings. 0 clusters of other activity (0 lines). Report: {path}"
