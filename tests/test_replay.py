import json
import shutil
from pathlib import Path

import pytest
import yaml

from logwatch.cli import main
from logwatch.replay import replay

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "fixtures"
CASES = sorted(p.name for p in FIXTURES.iterdir() if (p / "fixture.json").exists())


def test_all_spec_cases_present():
    assert CASES == sorted([
        "access-denied-40", "injection-line", "investigate-all-clear", "investigate-injection",
        "investigate-memory-poison", "investigate-restart-loop", "investigate-shadow", "llm-garbage",
        "new-traceback", "oom-crash", "path-scan-300", "quiet-day", "restart-loop", "rotation-midrun",
    ])


# Every fixture is also a valid Phase 1 fixture; investigator.json (replay_investigation) is ignored here.
@pytest.mark.parametrize("case", CASES)
def test_fixture(case):
    assert replay(FIXTURES / case, ROOT / "rules" / "default.yaml") == []


def _broken_copy(tmp_path, mutate):
    dst = tmp_path / "case"
    shutil.copytree(FIXTURES / "path-scan-300", dst)
    data = json.loads((dst / "fixture.json").read_text())
    mutate(data)
    (dst / "fixture.json").write_text(json.dumps(data))
    return dst


def test_replay_reports_wrong_finding_count(tmp_path):
    d = _broken_copy(tmp_path, lambda f: f["expected"]["findings"][0].update(count=299))
    problems = replay(d, ROOT / "rules" / "default.yaml")
    assert len(problems) == 1 and "findings" in problems[0]


def test_replay_reports_missing_alert_and_digest_text(tmp_path):
    def m(f):
        f["expected"]["alerts"] = [["Service down: app", "high"]]
        f["expected"]["digest_contains"] = ["this text is not in the digest"]
        f["expected"]["digest_absent"] = ["path-scanning"]

    problems = replay(_broken_copy(tmp_path, m), ROOT / "rules" / "default.yaml")
    assert len(problems) == 3


def test_cli_replay_exit_codes(tmp_path, capsys):
    assert main(["replay", str(FIXTURES / "quiet-day"), "--rules", str(ROOT / "rules" / "default.yaml")]) == 0
    d = _broken_copy(tmp_path, lambda f: f["expected"]["findings"][0].update(count=1))
    assert main(["replay", str(d), "--rules", str(ROOT / "rules" / "default.yaml")]) == 1
    assert "findings" in capsys.readouterr().out


def _config(tmp_path, mutate=lambda d: None):
    data = yaml.safe_load((ROOT / "config.example.yaml").read_text())
    data["rules_path"] = str(ROOT / "rules" / "default.yaml")
    mutate(data)
    p = tmp_path / "config.yaml"
    p.write_text(yaml.safe_dump(data))
    return p


def test_check_config_exit_codes(tmp_path, capsys):
    assert main(["check-config", str(_config(tmp_path))]) == 0
    assert "sources" in capsys.readouterr().out
    assert main(["check-config", str(_config(tmp_path, lambda d: d.pop("sources")))]) == 2
    assert "sources" in capsys.readouterr().err
    assert main(["check-config", str(_config(tmp_path, lambda d: d.update(rules_path="/nonexistent/rules.yaml")))]) == 2
    assert "rules" in capsys.readouterr().err


def test_once_requires_notify_token(tmp_path, capsys, monkeypatch):
    monkeypatch.delenv("LOGWATCH_HA_TOKEN", raising=False)
    cfg = _config(tmp_path, lambda d: d.update(state_dir=str(tmp_path / "state"), report_dir=str(tmp_path / "reports")))
    assert main(["once", "collect", str(cfg)]) == 2
    assert "LOGWATCH_HA_TOKEN" in capsys.readouterr().err


def test_no_args_shows_usage(capsys):
    assert main([]) == 2


def test_check_config_distinguishes_missing_from_unreadable(tmp_path, capsys):
    present = tmp_path / "present.log"
    present.write_text("")

    def m(d):
        d["sources"] = [{"name": "app", "logs": [{"path": str(present)}, {"path": str(tmp_path / "not-yet.log")}]}]

    assert main(["check-config", str(_config(tmp_path, m))]) == 0
    out = capsys.readouterr().out
    assert "not-yet.log does not exist yet" in out
    assert "cannot read" not in out


def test_check_config_warns_about_the_investigator_key(tmp_path, capsys, monkeypatch):
    monkeypatch.delenv("LOGWATCH_INVESTIGATOR_API_KEY", raising=False)
    block = {"enabled": True, "base_url": "https://llm.example", "api_key_env": "LOGWATCH_INVESTIGATOR_API_KEY"}
    assert main(["check-config", str(_config(tmp_path, lambda d: d.update(investigator=block)))]) == 0
    assert "LOGWATCH_INVESTIGATOR_API_KEY is not set" in capsys.readouterr().out
    assert main(["check-config", str(_config(tmp_path))]) == 0
    assert "INVESTIGATOR" not in capsys.readouterr().out


def test_once_investigate_runs_the_pending_queue(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("LOGWATCH_HA_TOKEN", "t")
    monkeypatch.delenv("LOGWATCH_INVESTIGATOR_API_KEY", raising=False)
    block = {"enabled": True, "base_url": "https://llm.example", "api_key_env": "LOGWATCH_INVESTIGATOR_API_KEY"}
    state_dir = tmp_path / "state"
    cfg = _config(tmp_path, lambda d: d.update(investigator=block, state_dir=str(state_dir), report_dir=str(tmp_path / "r")))
    from datetime import datetime, timezone

    from logwatch.config import load_config
    from logwatch.intake import tier1_trigger, trigger
    from logwatch.state import State

    s = State(state_dir / "logwatch.db")
    trigger(load_config(cfg), s, tier1_trigger("dinner-app", "service_down", "Service down: dinner-app", "m", None), datetime.now(timezone.utc))
    s.close()
    import logwatch.notify as notify

    monkeypatch.setattr(notify.HomeAssistantNotifier, "send", lambda self, t, m, sev: True)
    assert main(["once", "investigate", str(cfg)]) == 0
    out = capsys.readouterr().out
    assert "investigation: failed: error:no-key" in out and "1 queued investigations run" in out


def test_check_config_warns_about_the_report_webhook(tmp_path, capsys, monkeypatch):
    monkeypatch.delenv("LOGWATCH_HA_REPORT_WEBHOOK", raising=False)
    reports = {"url": "/logwatch-reports", "webhook_env": "LOGWATCH_HA_REPORT_WEBHOOK"}
    assert main(["check-config", str(_config(tmp_path, lambda d: d["notify"].update(reports=reports)))]) == 0
    assert "LOGWATCH_HA_REPORT_WEBHOOK is not set" in capsys.readouterr().out
    monkeypatch.setenv("LOGWATCH_HA_REPORT_WEBHOOK", "SECRET")
    assert main(["check-config", str(_config(tmp_path, lambda d: d["notify"].update(reports=reports)))]) == 0
    out = capsys.readouterr().out
    assert "LOGWATCH_HA_REPORT_WEBHOOK" not in out and "SECRET" not in out
