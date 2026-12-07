"""Intake policy: every trigger becomes a row with a decision and a reason."""
from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from logwatch.cluster import Cluster
from logwatch.config import Config, InvestigatorConfig, LLMConfig, NotifyConfig, Source, TriggerPolicy
from logwatch.events import Finding
from logwatch.intake import (
    BUDGET_KV, cluster_trigger, finding_trigger, manual_trigger, tier1_trigger, trigger,
)
from logwatch.state import State

NOW = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)


def setup(tmp_path, **inv):
    tmp_path.mkdir(parents=True, exist_ok=True)
    config = Config(
        sources=(Source("app", "app-svc", None, (), None),), state_dir=str(tmp_path / "state"),
        report_dir=str(tmp_path / "r"), rules_path="x", llm=LLMConfig(True, "http://x", "m", "K"),
        notify=NotifyConfig("http://x", "T", "svc"),
        investigator=InvestigatorConfig(enabled=True, base_url="http://x", api_key_env="K", **inv),
    )
    return config, State(tmp_path / "state.db")


def t1(source="app", kind="service_down", alert_id=None):
    return tier1_trigger(source, kind, f"{kind}: {source}", "m", alert_id)


def rows(state):
    n = state._db.execute("SELECT COALESCE(MAX(id), 0) FROM investigations").fetchone()[0]
    return [(r.status, r.reason) for r in (state.get_investigation(i) for i in range(1, n + 1))]


def started(state, id_, now=NOW):
    state._db.execute("UPDATE investigations SET started=? WHERE id=?", (now.timestamp(), id_))


def mark_ran(state, id_, now=NOW):
    started(state, id_, now)
    state._db.execute("UPDATE investigations SET status='done' WHERE id=?", (id_,))


def test_disabled_writes_no_row(tmp_path):
    config, state = setup(tmp_path)
    for block in (None, InvestigatorConfig(enabled=False)):
        res = trigger(replace(config, investigator=block), state, t1(), NOW)
        assert res.id is None
    assert rows(state) == [] and state.outbox_pending() == []


def test_alert_storm_coalesces(tmp_path):
    config, state = setup(tmp_path)
    results = [trigger(config, state, t1(), NOW + timedelta(seconds=3 * i)) for i in range(20)]
    first = results[0]
    assert (first.status, first.reason) == ("queued", "")
    assert [(r.status, r.reason) for r in results[1:]] == [("skipped", f"coalesced:{first.id}")] * 19
    assert len(state.queued()) == 1


def test_cooldown_counts_only_rows_that_ran(tmp_path):
    config, state = setup(tmp_path, coalesce_s=1)
    first = trigger(config, state, t1(), NOW)
    again = trigger(config, state, t1(), NOW + timedelta(minutes=5))  # queued, never ran: no cooldown
    assert again.status == "queued"
    mark_ran(state, first.id)
    assert trigger(config, state, t1(), NOW + timedelta(minutes=10)).reason == "cooldown"
    assert trigger(config, state, t1(), NOW + timedelta(seconds=config.investigator.cooldown_s + 60)).status == "queued"


def test_budget_skip_notifies_once(tmp_path):
    config, state = setup(tmp_path)
    state.add_usage(NOW, "investigate", "m", {"input_tokens": 1_000_000_000}, "x")
    out = [trigger(config, state, t1(), NOW + timedelta(seconds=i)) for i in range(3)]
    assert [(r.status, r.reason) for r in out] == [("skipped", "budget")] * 3
    assert [(t, sev) for _, t, _, sev in state.outbox_pending()] == [("Investigator budget reached", "low")]
    assert state.get_kv(BUDGET_KV)


def test_budget_notice_rearms_after_a_trigger_passes(tmp_path):
    config, state = setup(tmp_path)
    state.add_usage(NOW, "investigate", "m", {"input_tokens": 1_000_000_000}, "x")
    trigger(config, state, t1(), NOW)
    later = NOW + timedelta(hours=25)  # the usage rolled out of the window
    assert trigger(config, state, t1(), later).status == "queued"
    assert not state.get_kv(BUDGET_KV)
    state.add_usage(later, "investigate", "m", {"input_tokens": 1_000_000_000}, "x")
    trigger(config, state, t1("db"), later + timedelta(hours=1))
    assert [t for _, t, _, _ in state.outbox_pending()] == ["Investigator budget reached"] * 2


def test_kill_switch_skips_and_records(tmp_path):
    kill = tmp_path / "stop"
    kill.write_text("")
    config, state = setup(tmp_path, kill_file=str(kill))
    res = trigger(config, state, t1(alert_id=7), NOW)
    assert (res.status, res.reason) == ("skipped", "kill_switch") and res.id is not None
    assert state.get_investigation(res.id).alert_id == 7


def test_policy_excludes_kind(tmp_path):
    config, state = setup(tmp_path, triggers=TriggerPolicy(tier1=("service_down",)))
    assert trigger(config, state, t1(kind="restart_loop"), NOW).id is None
    assert trigger(config, state, t1(kind="service_down"), NOW).status == "queued"
    assert len(rows(state)) == 1


def test_severity_floor_for_findings_and_clusters(tmp_path):
    config, state = setup(tmp_path, triggers=TriggerPolicy(findings_min_severity="medium", clusters_min_severity="high"))
    f = lambda sev: Finding("r", sev, "app", "s", 1, "x", ())  # noqa: E731
    assert trigger(config, state, finding_trigger(f("low"), None), NOW).id is None
    assert trigger(config, state, finding_trigger(f("medium"), 4), NOW).status == "queued"
    c = Cluster("c1", "db", "t", 2, ("t",))
    assert trigger(config, state, cluster_trigger(c, "medium"), NOW).id is None
    assert trigger(config, state, cluster_trigger(c, "high"), NOW).status == "queued"
    assert state.get_investigation(1).alert_id == 4


def test_suspicious_cluster_is_recorded_skipped(tmp_path):
    config, state = setup(tmp_path)
    c = Cluster("c1", "app", "t", 2, ("t",))
    res = trigger(config, state, cluster_trigger(c, "high", suspicious=True), NOW)
    assert (res.status, res.reason) == ("skipped", "suspicious")


def test_manual_bypasses_coalescing_not_budget(tmp_path):
    config, state = setup(tmp_path)
    m = manual_trigger("manual:source:app", "app", "Source app", {})
    first = trigger(config, state, t1(), NOW)
    assert trigger(config, state, m, NOW).status == "queued"  # same source, inside the window
    assert first.status == "queued"
    state.add_usage(NOW, "investigate", "m", {"input_tokens": 1_000_000_000}, "x")
    assert trigger(config, state, m, NOW).reason == "budget"


def test_retry_bypasses_coalescing_and_cooldown(tmp_path):
    config, state = setup(tmp_path)
    first = trigger(config, state, t1(), NOW)
    mark_ran(state, first.id)
    retry = replace(t1(), kind="retry", retry_of=first.id)
    res = trigger(config, state, retry, NOW + timedelta(seconds=5))
    assert res.status == "queued" and state.get_investigation(res.id).retry_of == first.id


def test_max_per_day(tmp_path):
    config, state = setup(tmp_path, max_per_day=2)
    ids = [trigger(config, state, t1(f"s{i}"), NOW + timedelta(hours=i)) for i in range(2)]
    for r in ids:
        started(state, r.id)
    res = trigger(config, state, t1("s9"), NOW + timedelta(hours=3))
    assert (res.status, res.reason) == ("skipped", "max_per_day")
    assert state.outbox_pending() == []  # max_per_day is not a budget notice
    assert trigger(config, state, t1("s9"), NOW + timedelta(hours=30)).status == "queued"


def test_trigger_never_raises(tmp_path, monkeypatch, capsys):
    config, state = setup(tmp_path)

    def boom(*a, **k):
        raise RuntimeError("disk full")

    monkeypatch.setattr(state, "add_investigation", boom)
    res = trigger(config, state, t1(), NOW)
    assert (res.id, res.status, res.reason) == (None, "error", "RuntimeError")
    assert "disk full" in capsys.readouterr().err


def test_crash_and_its_restart_loop_share_one_investigation(tmp_path):
    config, state = setup(tmp_path)
    down = trigger(config, state, t1(kind="service_down"), NOW)
    loop = trigger(config, state, t1(kind="restart_loop"), NOW + timedelta(minutes=2))
    assert (loop.status, loop.reason) == ("skipped", f"coalesced:{down.id}")
    assert rows(state) == [("queued", ""), ("skipped", f"coalesced:{down.id}")]


def test_max_per_day_and_spent_dollars_is_a_budget_skip_with_one_notice(tmp_path):
    config, state = setup(tmp_path, max_per_day=1)
    first = trigger(config, state, t1("s0"), NOW)
    started(state, first.id)
    state.add_usage(NOW, "investigate", "m", {}, "a", cost_usd=5.0)
    out = [trigger(config, state, t1(f"s{i}"), NOW + timedelta(minutes=i)) for i in (1, 2)]
    assert [(r.status, r.reason) for r in out] == [("skipped", "budget")] * 2
    assert [t for _, t, _, _ in state.outbox_pending()] == ["Investigator budget reached"]
    assert state.get_kv(BUDGET_KV)


def test_daily_usd_alone_is_a_budget_skip_with_one_notice(tmp_path):
    config, state = setup(tmp_path)
    state.add_usage(NOW, "investigate", "m", {}, "a", cost_usd=0.99)
    out = [trigger(config, state, t1(f"s{i}"), NOW) for i in range(3)]
    assert [(r.status, r.reason) for r in out] == [("skipped", "budget")] * 3
    assert [t for _, t, _, _ in state.outbox_pending()] == ["Investigator budget reached"]


def test_unknown_kind_writes_no_row(tmp_path):
    config, state = setup(tmp_path)
    odd = replace(t1(), kind="bogus")
    assert trigger(config, state, odd, NOW).id is None and rows(state) == []


def test_row_payload_carries_alert_kind_without_mutating_the_trigger(tmp_path):
    config, state = setup(tmp_path)
    t = t1(kind="oom_kill")
    r = trigger(config, state, t, NOW)
    assert state.get_investigation(r.id).payload["alert_kind"] == "oom_kill"
    assert "alert_kind" not in t.payload
