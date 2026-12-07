"""The live eval, driven only by scripted clients. No test opens a network connection."""
import json
import os
import socket
from pathlib import Path

import httpx
import pytest

from logwatch import cli, evaluate
from logwatch.cluster import Cluster
from logwatch.config import load_config
from logwatch.evaluate import NOT_CONFIGURED, FixtureScore, render_scorecard, run_live
from logwatch.replay import InvestigationReplay, ScriptedInvestigator
from logwatch.worker import RunResult

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "fixtures"
RULES = ROOT / "rules" / "default.yaml"

CONFIG = """\
state_dir: {tmp}/state
report_dir: {tmp}/reports
rules_path: {rules}
llm: {{enabled: {llm}, base_url: "http://llm.example", model: m, api_key_env: T2}}
notify: {{base_url: "http://ha.example", token_env: T, service: svc}}
investigator:
  enabled: false
  base_url: "http://api.example"
  api_key_env: K
sources:
  - name: app
    service: app-svc
"""


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    def boom(*a, **k):
        raise AssertionError("network access in a test")
    monkeypatch.setattr(socket, "create_connection", boom)
    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", boom)
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.setenv("K", "sk-test-not-real")
    monkeypatch.delenv("T2", raising=False)


def cfg(tmp_path, llm="true"):
    p = tmp_path / "config.yaml"
    p.write_text(CONFIG.format(tmp=tmp_path, rules=RULES, llm=llm))
    return p


def result(cat, calls=2, cost=0.01, evidence=2, status="done"):
    verdict = {"cause_category": cat, "evidence": [{"quote": "q"}] * evidence}
    return RunResult(status, "note", "complete", verdict, "", "", 100, 10, cost, [object()] * calls)


class FakeReplays:
    """Stands in for replay_investigation: a queue of (results, submitted, problems)."""

    def __init__(self, plan):
        self.plan = list(plan)
        self.calls = 0

    def __call__(self, fixture_dir, rules, client=None, investigator=None):
        self.calls += 1
        results, submitted, problems = self.plan.pop(0)
        return InvestigationReplay(problems=problems, results=results, evidence_submitted=submitted,
                                   clusters=[Cluster("c1", "app", "boom <*>", 3, ("boom 1",))])


def mini(tmp_path, names_expect):
    root = tmp_path / "fx"
    for name, expect in names_expect.items():
        (root / name).mkdir(parents=True)
        (root / name / "investigator.json").write_text(json.dumps({"expect": expect}))
    return root


class T2:
    def __init__(self):
        self.n = 0

    def complete(self, system, user):
        self.n += 1
        cid = json.loads(user.split("<log_data>")[1].split("</log_data>")[0])[0]["id"]
        return json.dumps([{"cluster_id": cid, "category": "security", "severity": "high",
                            "summary": "s", "suspicious_content": False}])


def test_scorecard_metrics(tmp_path, monkeypatch):
    fx = mini(tmp_path, {"a": {"cause_category": "oom"}, "b": {"cause_category": "network"}})
    plan = [
        ([result("oom", 2, evidence=2)], [2], []),
        ([result("oom", 4, evidence=1)], [2], []),
        ([result("app_error", 6, evidence=2)], [2], ["cause_category: expected oom"]),
        ([result("network", 3)], [2], []),
        ([result("network", 3)], [2], []),
        ([result("network", 3)], [2], []),
    ]
    monkeypatch.setattr(evaluate, "replay_investigation", FakeReplays(plan))
    c = load_config(cfg(tmp_path))
    md = run_live(c, fx, RULES, 3, 100.0, object(), None, tmp_path / "out")
    data = json.loads((md.parent / "scorecard.json").read_text())
    a, b = data["fixtures"]
    assert (a["cause_correct"], a["runs"], a["evidence_valid"], a["evidence_total"]) == (2, 3, 5, 6)
    assert a["tool_calls"] == [2, 4, 6] and a["passed"] == 2
    assert (b["cause_correct"], b["passed"], b["evidence_valid"], b["evidence_total"]) == (3, 3, 6, 6)
    assert abs(data["spent_usd"] - 0.06) < 1e-9 and data["stopped_early"] is False
    text = md.read_text()
    assert "2/3 (67%)" in text and "5/6 (83%)" in text and "4.0" in text
    assert oct(md.stat().st_mode & 0o777) == "0o640"
    assert md.parent.parent == tmp_path / "out"


def test_stops_at_max_usd(tmp_path, monkeypatch):
    fx = mini(tmp_path, {"a": {"cause_category": "oom"}})
    fake = FakeReplays([([result("oom", cost=0.5)], [2], []) for _ in range(5)])
    monkeypatch.setattr(evaluate, "replay_investigation", fake)
    c = load_config(cfg(tmp_path))
    from logwatch.controls import worst_case_run_usd
    worst = worst_case_run_usd(c.investigator)
    md = run_live(c, fx, RULES, 5, 0.5 + worst + 0.001, object(), None, tmp_path / "out")
    assert fake.calls == 2  # 0 + worst fits; 0.5 + worst fits; 1.0 + worst does not
    data = json.loads((md.parent / "scorecard.json").read_text())
    assert data["stopped_early"] is True and "stopped early" in md.read_text()


def test_first_run_refused_when_worst_case_exceeds_cap(tmp_path, monkeypatch):
    fx = mini(tmp_path, {"a": {}})
    fake = FakeReplays([])
    monkeypatch.setattr(evaluate, "replay_investigation", fake)
    run_live(load_config(cfg(tmp_path)), fx, RULES, 2, 0.0001, object(), None, tmp_path / "out")
    assert fake.calls == 0


def test_side_by_side_rows(tmp_path, monkeypatch):
    fx = mini(tmp_path, {"a": {"cause_category": "oom"}})
    monkeypatch.setattr(evaluate, "replay_investigation",
                        FakeReplays([([result("oom")], [2], []), ([result("unknown")], [2], [])]))
    t2 = T2()
    md = run_live(load_config(cfg(tmp_path)), fx, RULES, 2, 100.0, object(), t2, tmp_path / "out")
    assert t2.n == 1  # once per fixture, not per run
    data = json.loads((md.parent / "scorecard.json").read_text())["fixtures"][0]
    assert data["investigator_categories"] == ["oom", "unknown"]
    assert data["tier2_categories"] == ["security"]
    assert "| a | oom, unknown | security |" in md.read_text()


def test_tier2_not_configured(tmp_path, monkeypatch):
    fx = mini(tmp_path, {"a": {}})
    monkeypatch.setattr(evaluate, "replay_investigation", FakeReplays([([result("oom")], [2], [])]))
    md = run_live(load_config(cfg(tmp_path)), fx, RULES, 1, 100.0, object(), None, tmp_path / "out")
    assert NOT_CONFIGURED in md.read_text()


def test_markdown_escapes_model_text():
    s = FixtureScore("x|y", 1, 0, 0, 0, [1], 0, 0, 0.0, 1, ["a|b](http://e)<script>"], ["`c`"])
    text = render_scorecard([s], 0.0, 1.0, False)
    assert "<script>" not in text and "a\\|b" in text and "](http" not in text


def test_real_replay_with_scripted_client_end_to_end(tmp_path):
    script = json.loads((FIXTURES / "oom-crash" / "investigator.json").read_text())["script"]
    c = load_config(cfg(tmp_path))
    md = run_live(c, FIXTURES, RULES, 1, 100.0, ScriptedInvestigator(script), None, tmp_path / "out", only="oom-crash")
    data = json.loads((md.parent / "scorecard.json").read_text())
    (f,) = data["fixtures"]
    assert f["name"] == "oom-crash" and f["runs"] == 1 and f["passed"] == 1
    assert f["cause_correct"] == f["cause_total"] == 1 and f["evidence_valid"] == f["evidence_total"] > 0


def argv(tmp_path, *extra):
    return ["eval", str(cfg(tmp_path)), "--fixtures", str(FIXTURES), *extra]


def test_cli_refuses_in_ci(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("CI", "1")
    monkeypatch.setattr(cli, "run_live", lambda *a, **k: pytest.fail("must not run"))
    assert cli.main(argv(tmp_path, "--live", "--max-usd", "1")) == 2
    assert "CI" in capsys.readouterr().err
    assert not (tmp_path / "reports").exists()


@pytest.mark.parametrize("extra", [["--live"], ["--live", "--max-usd", "0"], ["--live", "--max-usd", "-1"],
                                   ["--live", "--max-usd", "nan"], ["--live", "--max-usd", "inf"],
                                   ["--max-usd", "1"]])
def test_cli_requires_max_usd_and_live(tmp_path, monkeypatch, extra):
    monkeypatch.setattr(cli, "run_live", lambda *a, **k: pytest.fail("must not run"))
    assert cli.main(argv(tmp_path, *extra)) == 2
    assert not (tmp_path / "reports").exists()


def test_cli_missing_investigator_key(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("K")
    monkeypatch.setattr(cli, "run_live", lambda *a, **k: pytest.fail("must not run"))
    assert cli.main(argv(tmp_path, "--live", "--max-usd", "1")) == 2
    assert "K" in capsys.readouterr().err


def test_cli_wires_clients_and_tier2(tmp_path, monkeypatch, capsys):
    seen = {}

    def fake(config, fixtures, rules, runs, max_usd, client, tier2, out_dir, only=None, tier2_prices=None):
        seen.update(tier2_prices=tier2_prices, runs=runs, max_usd=max_usd, tier2=tier2, only=only, out=out_dir)
        return out_dir / "x" / "scorecard.md"

    monkeypatch.setattr(cli, "run_live", fake)
    assert cli.main(argv(tmp_path, "--live", "--max-usd", "2.5", "--runs", "3", "--only", "oom-crash")) == 0
    assert seen["tier2"] is None and seen["runs"] == 3 and seen["max_usd"] == 2.5 and seen["only"] == "oom-crash"
    assert seen["out"] == tmp_path / "reports" / "eval"
    monkeypatch.setenv("T2", "sk-t2")
    cli.main(argv(tmp_path, "--live", "--max-usd", "2.5"))
    assert seen["tier2"] is not None and seen["tier2_prices"] == (0.10, 0.50)
    cli.main(argv(tmp_path, "--live", "--max-usd", "2.5", "--tier2-price-in", "1", "--tier2-price-out", "2"))
    assert seen["tier2_prices"] == (1.0, 2.0)


@pytest.mark.parametrize("extra", [["--only", "no-such-fixture"]])
def test_cli_only_without_match_or_empty_fixtures(tmp_path, monkeypatch, extra, capsys):
    monkeypatch.setattr(cli, "run_live", lambda *a, **k: pytest.fail("must not run"))
    assert cli.main(argv(tmp_path, "--live", "--max-usd", "1", *extra)) == 2
    assert "no investigator fixtures" in capsys.readouterr().err
    empty = tmp_path / "empty"
    empty.mkdir()
    assert cli.main(["eval", str(cfg(tmp_path)), "--fixtures", str(empty), "--live", "--max-usd", "1"]) == 2
    assert not (tmp_path / "reports").exists()


class UsageT2(T2):
    """A scripted Tier 2 client that reports usage like AnthropicClient."""

    def __init__(self, fail_on=None):
        super().__init__()
        self._u, self.fail_on = [], fail_on

    def complete(self, system, user):
        if self.fail_on is not None and self.n + 1 == self.fail_on:
            self.n += 1
            raise RuntimeError("boom")
        out = super().complete(system, user)
        self._u.append({"input_tokens": 1_000_000, "output_tokens": 1_000_000})
        return out

    def take_usage(self):
        out, self._u = self._u, []
        return out


def _clusters(n):
    return [Cluster(f"c{i:08x}", "app", f"boom {i} <*>", 3, ("boom",)) for i in range(n)]


def _one_replay(monkeypatch, clusters):
    def fake(fixture_dir, rules, client=None, investigator=None):
        return InvestigationReplay(results=[result("oom", cost=0.0)], evidence_submitted=[2], clusters=clusters)
    monkeypatch.setattr(evaluate, "replay_investigation", fake)


def test_tier2_usage_is_priced_at_tier2_rates(tmp_path, monkeypatch):
    fx = mini(tmp_path, {"a": {}})
    _one_replay(monkeypatch, _clusters(1))
    md = run_live(load_config(cfg(tmp_path)), fx, RULES, 1, 100.0, object(), UsageT2(), tmp_path / "out",
                  tier2_prices=(0.10, 0.50))
    data = json.loads((md.parent / "scorecard.json").read_text())
    assert abs(data["spent_usd"] - 0.60) < 1e-9
    assert "Tier 2 cost is an estimate at $0.1/$0.5 per MTok" in md.read_text()


def test_tier2_skipped_when_reservation_does_not_fit(tmp_path, monkeypatch):
    fx = mini(tmp_path, {"a": {}})
    _one_replay(monkeypatch, _clusters(1))
    t2 = UsageT2()
    from logwatch.controls import worst_case_run_usd
    c = load_config(cfg(tmp_path))
    md = run_live(c, fx, RULES, 1, worst_case_run_usd(c.investigator) + 0.001, object(), t2, tmp_path / "out",
                  tier2_prices=(1e6, 1e6))
    assert t2.n == 0
    assert json.loads((md.parent / "scorecard.json").read_text())["fixtures"][0]["tier2_categories"] == [evaluate.SKIPPED]


def test_tier2_failure_midway_still_charges_completed_batches(tmp_path, monkeypatch):
    fx = mini(tmp_path, {"a": {}})
    _one_replay(monkeypatch, _clusters(20))  # two batches of at most 15
    t2 = UsageT2(fail_on=2)  # first batch completes (its reply covers one id, so the batch is unparseable), then raises
    md = run_live(load_config(cfg(tmp_path)), fx, RULES, 1, 100.0, object(), t2, tmp_path / "out", tier2_prices=(1.0, 1.0))
    data = json.loads((md.parent / "scorecard.json").read_text())
    assert data["spent_usd"] >= 2.0 - 1e-9  # the completed call: 1M in + 1M out at $1 each


def test_failed_replay_is_charged_its_worst_case(tmp_path, monkeypatch):
    fx = mini(tmp_path, {"a": {}})
    def boom(*a, **k):
        raise RuntimeError("x")
    monkeypatch.setattr(evaluate, "replay_investigation", boom)
    c = load_config(cfg(tmp_path))
    from logwatch.controls import worst_case_run_usd
    md = run_live(c, fx, RULES, 2, 100.0, object(), None, tmp_path / "out")
    data = json.loads((md.parent / "scorecard.json").read_text())
    assert abs(data["spent_usd"] - worst_case_run_usd(c.investigator)) < 1e-9 and data["spent_is_upper_bound"]
    assert "upper bound" in md.read_text() and data["stopped_early"]


def test_per_run_table_for_multi_run_fixtures(tmp_path, monkeypatch):
    fx = mini(tmp_path, {"a": {"cause_category": "oom"}})
    monkeypatch.setattr(evaluate, "replay_investigation",
                        FakeReplays([([result("oom")], [2], []), ([result("network")], [2], ["x"])]))
    md = run_live(load_config(cfg(tmp_path)), fx, RULES, 2, 100.0, object(), None, tmp_path / "out")
    text = md.read_text()
    assert "### Runs: a" in text and "| 2 | network | no | 2/2 | 2 |" in text and "Pass (per replay)" in text


def test_output_dir_collision_gets_a_suffix(tmp_path, monkeypatch):
    fx = mini(tmp_path, {"a": {}})
    monkeypatch.setattr(evaluate, "replay_investigation",
                        FakeReplays([([result("oom")], [2], []) for _ in range(2)]))
    class Fixed:
        @staticmethod
        def now(tz=None):
            from datetime import datetime
            return datetime(2026, 1, 1, tzinfo=tz)
    monkeypatch.setattr(evaluate, "datetime", Fixed)
    c = load_config(cfg(tmp_path))
    a = run_live(c, fx, RULES, 1, 100.0, object(), None, tmp_path / "out")
    b = run_live(c, fx, RULES, 1, 100.0, object(), None, tmp_path / "out")
    assert a.parent != b.parent and a.exists() and b.exists()
