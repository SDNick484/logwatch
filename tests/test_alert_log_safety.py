"""The alert log is Phase 2 bookkeeping: a failing alert_log write must never cost a Phase 1 alert."""
from dataclasses import replace
from datetime import timedelta

import pytest

from logwatch.config import InvestigatorConfig
from logwatch.runner import collect_cycle
from logwatch.services import ScriptedProbe, tier1_cycle
from logwatch.state import State
from test_runner import NOW as RNOW, RULES, denied, setup as runner_setup, titles
from test_services import APP, T0, cfg, svc

BREAKS = {
    # every write to the table fails, reads still work
    "writes": ["CREATE TRIGGER no_insert BEFORE INSERT ON alert_log BEGIN SELECT RAISE(ABORT, 'disk I/O'); END",
               "CREATE TRIGGER no_update BEFORE UPDATE ON alert_log BEGIN SELECT RAISE(ABORT, 'disk I/O'); END"],
    # the table is gone: reads fail too
    "dropped": ["DROP TABLE alert_log"],
}


def broken(state: State, how: str) -> State:
    for sql in BREAKS[how]:
        state._db.execute(sql)
    return state


def sent(state):
    return [(t, sev) for _, t, _, sev in state.outbox_pending()]


@pytest.mark.parametrize("how", sorted(BREAKS))
@pytest.mark.parametrize("investigator", [False, True])
def test_service_down_and_recovery_still_notify(tmp_path, capsys, how, investigator):
    config = cfg(APP)
    if investigator:
        config = replace(config, investigator=InvestigatorConfig(enabled=True, base_url="http://x", api_key_env="K"))
    state = broken(State(tmp_path / "s.db"), how)
    probe = ScriptedProbe([svc("crashed"), svc("crashed"), svc("started", 11)])
    for i in range(3):
        tier1_cycle(config, state, probe, T0 + timedelta(seconds=120 * i))
        probe.advance()
    assert sent(state) == [("Service down: app", "high"), ("Recovered: app", "low")]
    assert "alert log" in capsys.readouterr().err


@pytest.mark.parametrize("how", sorted(BREAKS))
def test_oom_still_notifies(tmp_path, how):
    state = broken(State(tmp_path / "s.db"), how)
    probe = ScriptedProbe([{"oom": ["app-svc"]}, {}])
    tier1_cycle(cfg(APP), state, probe, T0)
    assert sent(state) == [("OOM kill: app", "high")]


@pytest.mark.parametrize("how", sorted(BREAKS))
def test_high_finding_still_notifies(tmp_path, how):
    config, state = runner_setup(tmp_path, "app")
    broken(state, how)
    collect_cycle(config, state, RULES, RNOW, cf_fetch=lambda since: denied(40))
    assert titles(state) == ["access-denied: dinner.example.com"]
    assert [f.rule for f in state.findings_since(RNOW)] == ["access-denied"]


def test_log_alert_returns_none_when_the_write_fails(tmp_path, capsys):
    state = broken(State(tmp_path / "s.db"), "writes")
    assert state.log_alert("oom_kill", "app", "oom:app", "high", "t", "m", T0) is None
    assert state.open_alert("k", "high", "t", "m", T0) is True  # the alert itself is still recorded
    assert state.alert_id("k") is None
    assert state.clear_alert("k", T0) is True
    assert capsys.readouterr().err.count("logwatch: could not record an alert") == 2  # the clear matched no row
