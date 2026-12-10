import sqlite3
from datetime import datetime, timedelta, timezone

import pytest

from logwatch.config import Config, InvestigatorConfig, LLMConfig, NotifyConfig
from logwatch.controls import budget_reason, call_cost_usd, kill_switch_set, worst_case_run_usd
from logwatch.state import State

NOW = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)


def _config(tmp_path, ic="default", **inv):
    if ic == "default":
        ic = InvestigatorConfig(enabled=True, base_url="http://x", api_key_env="K",
                                kill_file=str(tmp_path / "investigator.stop"), **inv)
    return Config(
        sources=(), state_dir=str(tmp_path), report_dir=str(tmp_path / "r"), rules_path="x",
        llm=LLMConfig(True, "http://x", "m", "K"), notify=NotifyConfig("http://x", "T", "svc"), investigator=ic,
    )


def test_kill_switch_file(tmp_path):
    c = _config(tmp_path)
    assert kill_switch_set(c) is False
    (tmp_path / "investigator.stop").touch()
    assert kill_switch_set(c) is True
    (tmp_path / "investigator.stop").unlink()
    assert kill_switch_set(c) is False


def test_kill_switch_when_disabled_or_absent(tmp_path):
    assert kill_switch_set(_config(tmp_path, InvestigatorConfig(enabled=False))) is True
    assert kill_switch_set(_config(tmp_path, None)) is True


def test_call_cost():
    ic = InvestigatorConfig()
    assert call_cost_usd(ic, {"input_tokens": 1_000_000}) == pytest.approx(2.0)
    assert call_cost_usd(ic, {"cache_read_input_tokens": 1_000_000}) == pytest.approx(0.1)
    assert call_cost_usd(ic, {"cache_creation_input_tokens": 1_000_000}) == pytest.approx(2.5)
    assert call_cost_usd(ic, {"output_tokens": 1_000_000}) == pytest.approx(10.0)
    assert call_cost_usd(ic, {"input_tokens": "bad", "output_tokens": True}) == 0.0


def test_worst_case_defaults():
    assert worst_case_run_usd(InvestigatorConfig()) == pytest.approx(0.23, abs=1e-9)


def test_budget_reserves_one_run(tmp_path):
    c = _config(tmp_path)
    s = State(tmp_path / "s.db")
    s.add_usage(NOW, "investigate", "m", {}, "a", cost_usd=0.77)
    assert budget_reason(c, s, NOW) is None
    s.add_usage(NOW, "investigate", "m", {}, "b", cost_usd=0.01)
    assert "daily_usd" in budget_reason(c, s, NOW)
    assert budget_reason(c, s, NOW + timedelta(hours=25)) is None  # rolling window


def test_budget_token_and_count_caps_still_apply(tmp_path):
    s = State(tmp_path / "s.db")
    c = _config(tmp_path, daily_input_tokens=100)
    s.add_usage(NOW, "investigate", "m", {"input_tokens": 100}, "a")
    assert "input token cap" in budget_reason(c, s, NOW)
    c = _config(tmp_path, daily_output_tokens=10)
    s.add_usage(NOW, "investigate", "m", {"output_tokens": 10}, "b")
    assert "output token cap" in budget_reason(c, s, NOW)
    s2 = State(tmp_path / "s2.db")
    c = _config(tmp_path, max_per_day=1)
    a = s2.add_investigation("sig", "cluster", "app", "t", {}, NOW, status="queued")
    assert s2.claim(a, "tok", "service", NOW + timedelta(minutes=3), NOW)
    assert "max_per_day" in budget_reason(c, s2, NOW)
    assert budget_reason(_config(tmp_path, None), s2, NOW) is None


def test_usage_cost_recorded_and_summed(tmp_path):
    s = State(tmp_path / "s.db")
    s.add_usage(NOW, "investigate", "m", {}, "a", cost_usd=0.25)
    s.add_usage(NOW, "investigate", "m", {}, "b", cost_usd=0.5)
    s.add_usage(NOW, "classify", "m", {}, "c", cost_usd=9)
    s.add_usage(NOW - timedelta(hours=30), "investigate", "m", {}, "d")
    assert s.spend_usd("investigate", NOW - timedelta(hours=1)) == pytest.approx(0.75)
    assert s.spend_usd("none", NOW - timedelta(hours=1)) == 0.0


def test_usage_cost_column_migrated_into_old_database(tmp_path):
    p = tmp_path / "old.db"
    s = State(p)
    s.close()
    db = sqlite3.connect(p, isolation_level=None)
    db.execute("ALTER TABLE usage DROP COLUMN cost_usd")
    db.execute("PRAGMA user_version=1")
    db.close()
    s = State(p)
    s.add_usage(NOW, "investigate", "m", {}, "a", cost_usd=0.5)
    assert s.spend_usd("investigate", NOW - timedelta(hours=1)) == pytest.approx(0.5)
    assert s._db.execute("PRAGMA user_version").fetchone()[0] == 4


def test_kill_switch_fails_closed_on_filesystem_error(tmp_path, monkeypatch):
    from pathlib import Path

    def boom(self, *a, **k):
        raise PermissionError(13, "denied")

    monkeypatch.setattr(Path, "exists", boom)
    assert kill_switch_set(_config(tmp_path)) is True


def test_spend_reason_ignores_max_per_day(tmp_path):
    from logwatch.controls import spend_reason

    c = _config(tmp_path, max_per_day=1)
    s = State(tmp_path / "s.db")
    s.add_investigation("a", "tier1", "app", "t", {}, NOW, status="queued")
    assert s.claim(1, "tok", "service", NOW + timedelta(minutes=3), NOW)
    assert spend_reason(c, s, NOW) is None and "max_per_day" in budget_reason(c, s, NOW)
    s.add_usage(NOW, "investigate", "m", {}, "a", cost_usd=5.0)
    assert "daily_usd" in spend_reason(c, s, NOW) and "daily_usd" in budget_reason(c, s, NOW)
