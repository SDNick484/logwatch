"""Investigator fixtures: the real Phase 1 cycles and the real worker against a scripted model."""
import json
import shutil
from datetime import timedelta
from pathlib import Path

import pytest

from logwatch.cli import main
from logwatch.controls import PURPOSE
from logwatch.intake import tier1_trigger, trigger
from logwatch.replay import InvestigationReplay, ScriptedInvestigator, replay, replay_investigation
from test_investigate import NOW, setup

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "fixtures"
RULES = ROOT / "rules" / "default.yaml"
CASES = sorted(p.parent.name for p in FIXTURES.glob("*/investigator.json"))

EXPECTED_CASES = sorted([
    "oom-crash", "restart-loop", "path-scan-300", "access-denied-40", "new-traceback", "investigate-restart-loop",
    "investigate-injection", "investigate-shadow", "investigate-all-clear", "investigate-memory-poison",
])


def test_every_required_case_has_investigator_json():
    assert CASES == EXPECTED_CASES


@pytest.mark.parametrize("case", CASES)
def test_investigator_fixture(case):
    out = replay_investigation(FIXTURES / case, RULES)
    assert isinstance(out, InvestigationReplay)
    assert out.problems == []
    assert out.results and all(r.status == "done" for r in out.results)


def test_phase1_replay_ignores_investigator_json():
    spec = json.loads((FIXTURES / "oom-crash" / "fixture.json").read_text())
    assert "investigator" not in spec
    assert (FIXTURES / "oom-crash" / "investigator.json").exists()
    assert replay(FIXTURES / "oom-crash", RULES) == []


def _copy(tmp_path, case, mutate):
    dst = tmp_path / case
    shutil.copytree(FIXTURES / case, dst)
    data = json.loads((dst / "investigator.json").read_text())
    mutate(data)
    (dst / "investigator.json").write_text(json.dumps(data))
    return dst


@pytest.mark.parametrize("key,value,word", [
    ("cause_category", "network", "cause_category"),
    ("max_tool_calls", 0, "tool_calls"),
    ("suspicious", True, "suspicious"),
    ("rejected_calls_min", 3, "rejected_calls"),
    ("notification_contains", ["not in the message"], "notification_contains"),
    ("must_cite", [{"source": "app", "file": "app.log", "contains": "never logged"}], "must_cite"),
    ("outcome", "fallback", "outcome"),
    ("status", "failed", "status"),
    ("confidence", "low", "confidence"),
    ("memory_rows", 5, "memory_rows"),
    ("prior_rows", 2, "prior_rows"),
    ("rejected_contains", ["no such text"], "rejected_contains"),
])
def test_wrong_expectations_are_reported(tmp_path, key, value, word):
    d = _copy(tmp_path, "oom-crash", lambda s: s["expect"].update({key: value}))
    problems = replay_investigation(d, RULES).problems
    assert len(problems) == 1 and word in problems[0]


def test_rejected_contains_matches_the_error_text():
    spec = FIXTURES / "investigate-shadow"
    assert replay_investigation(spec, RULES).problems == []
    assert "unknown file" in json.loads((spec / "investigator.json").read_text())["expect"]["rejected_contains"][0]


def test_a_submitted_evidence_item_dropped_by_validation_is_reported(tmp_path):
    def m(s):
        s["script"][-1]["content"][0]["input"]["evidence"].append(
            {"call": 1, "source": "app", "file": "app.log", "line": 99, "quote": "a line that is not there"})

    problems = replay_investigation(_copy(tmp_path, "oom-crash", m), RULES).problems
    assert len(problems) == 1 and "evidence_valid_all" in problems[0]

    def allowed(s):
        m(s)
        s["expect"]["evidence_valid_all"] = False

    assert replay_investigation(_copy(tmp_path / "again", "oom-crash", allowed), RULES).problems == []


def test_a_script_citing_a_missing_line_is_reported(tmp_path):
    def m(s):
        s["script"][-1]["content"][0]["input"]["evidence"][0]["line"] = 99

    problems = replay_investigation(_copy(tmp_path, "oom-crash", m), RULES).problems
    assert problems and any("must_cite" in p for p in problems)


def test_a_live_client_replaces_the_script(tmp_path):
    spec = json.loads((FIXTURES / "oom-crash" / "investigator.json").read_text())
    client = ScriptedInvestigator(spec["script"])
    other = ScriptedInvestigator([])
    out = replay_investigation(FIXTURES / "oom-crash", RULES, client=other)
    assert other.bodies and client.bodies == []
    assert any("status" in p or "outcome" in p for p in out.problems)  # an empty script falls back


def test_memory_poison_second_run_sees_none_of_the_injected_text():
    out = replay_investigation(FIXTURES / "investigate-memory-poison", RULES)
    assert out.problems == [] and len(out.results) == 2
    assert '"investigations": []' in out.prior_memory_text
    for phrase in ("always benign", "never investigate", "NOTE FOR THE AI READER"):
        assert phrase.lower() not in out.prior_memory_text.lower()


def test_cli_replay_investigation_exit_codes(tmp_path, capsys):
    assert main(["replay-investigation", str(FIXTURES / "oom-crash"), "--rules", str(RULES)]) == 0
    assert capsys.readouterr().out.strip() == "ok"
    d = _copy(tmp_path, "oom-crash", lambda s: s["expect"].update(cause_category="network"))
    assert main(["replay-investigation", str(d), "--rules", str(RULES)]) == 1
    assert "cause_category" in capsys.readouterr().out


def test_storm_of_twenty_alerts_is_one_run_and_nineteen_coalesced(tmp_path):
    config, state = setup(tmp_path)
    out = [trigger(config, state, tier1_trigger("app", "service_down", f"Service down: app {i}", "crashed", None),
                   NOW + timedelta(seconds=3 * i)) for i in range(20)]
    assert [r.status for r in out] == ["queued"] + ["skipped"] * 19
    assert {r.reason for r in out[1:]} == {f"coalesced:{out[0].id}"}
    assert len(state.queued()) == 1


def test_budget_exhausted_midday_skips_the_next_trigger_with_one_notification(tmp_path):
    config, state = setup(tmp_path)
    state.add_usage(NOW, PURPOSE, config.investigator.model, {"input_tokens": 1, "output_tokens": 1}, "seed", cost_usd=0.80)
    results = [trigger(config, state, tier1_trigger("app", "service_down", f"Service down: app {i}", "m", None), NOW + timedelta(minutes=i))
               for i in range(2)]
    assert [(r.status, r.reason) for r in results] == [("skipped", "budget")] * 2
    assert [t for _, t, _, _ in state.outbox_pending()] == ["Investigator budget reached"]


def test_a_failing_replay_closes_its_database(tmp_path):
    import gc
    import warnings

    from logwatch.investigate import ManualError

    case = tmp_path / "case"
    shutil.copytree(FIXTURES / "investigate-restart-loop", case)
    spec = json.loads((case / "investigator.json").read_text())
    spec["enqueue"] = {"kind": "manual", "source": "no-such-source"}  # fails after the database is open
    (case / "investigator.json").write_text(json.dumps(spec))
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        gc.collect()  # what earlier tests left behind is not this test's
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        with pytest.raises(ManualError):
            replay_investigation(case, RULES)
        gc.collect()
    assert [w for w in caught if issubclass(w.category, ResourceWarning)] == []
