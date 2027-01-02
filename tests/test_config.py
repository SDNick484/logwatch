from pathlib import Path

import pytest
import yaml

from logwatch.config import TOP_LEVEL_KEYS, ConfigError, load_config

ROOT = Path(__file__).resolve().parent.parent
EXAMPLE = ROOT / "config.example.yaml"


def _write(tmp_path, mutate):
    data = yaml.safe_load(EXAMPLE.read_text())
    mutate(data)
    p = tmp_path / "c.yaml"
    p.write_text(yaml.safe_dump(data))
    return p


def test_loads_example():
    cfg = load_config(EXAMPLE)
    names = [s.name for s in cfg.sources]
    assert names[:2] == ["dinner-app", "cloudflared"]
    assert (cfg.tier1_interval_s, cfg.collect_interval_s, cfg.digest_time) == (120, 3600, "07:00")
    assert (cfg.restart_threshold, cfg.restart_window_s) == (3, 600)
    assert cfg.sources[0].logs[0].format == "combined"
    assert cfg.sources[1].docker == "cloudflared"
    assert cfg.llm.model == "claude-haiku-5-5"
    assert cfg.cloudflare is not None


def test_cloudflare_optional(tmp_path):
    cfg = load_config(_write(tmp_path, lambda d: d.pop("cloudflare")))
    assert cfg.cloudflare is None


def test_docker_api_url_optional(tmp_path):
    assert load_config(EXAMPLE).docker_api_url is None
    cfg = load_config(_write(tmp_path, lambda d: d.update(docker_api_url="http://127.0.0.1:2375/")))
    assert cfg.docker_api_url == "http://127.0.0.1:2375"


def test_duplicate_source_name(tmp_path):
    p = _write(tmp_path, lambda d: d["sources"].append(dict(d["sources"][0])))
    with pytest.raises(ConfigError, match="dinner-app"):
        load_config(p)


def test_source_needs_service_docker_or_logs(tmp_path):
    p = _write(tmp_path, lambda d: d["sources"].append({"name": "empty"}))
    with pytest.raises(ConfigError, match="empty"):
        load_config(p)


def test_unknown_format(tmp_path):
    def m(d):
        d["sources"][0]["logs"][0]["format"] = "xml"

    with pytest.raises(ConfigError, match="xml"):
        load_config(_write(tmp_path, m))


def test_relative_log_path_rejected(tmp_path):
    def m(d):
        d["sources"][0]["logs"][0]["path"] = "var/log/x.log"

    with pytest.raises(ConfigError, match="absolute"):
        load_config(_write(tmp_path, m))


def test_bad_names_rejected(tmp_path):
    def m(d):
        d["sources"][0]["service"] = "x; rm -rf /"

    with pytest.raises(ConfigError, match="service"):
        load_config(_write(tmp_path, m))


def test_missing_file_is_config_error(tmp_path):
    with pytest.raises(ConfigError):
        load_config(tmp_path / "nope.yaml")


def test_not_a_mapping_is_config_error(tmp_path):
    p = tmp_path / "c.yaml"
    p.write_text("- just\n- a list\n")
    with pytest.raises(ConfigError):
        load_config(p)


def test_not_watched_accepts_names_and_absolute_paths(tmp_path):
    p = _write(tmp_path, lambda d: d.update(not_watched=["ha-deploy", "/var/log/x.log"]))
    assert load_config(p).not_watched == ("ha-deploy", "/var/log/x.log")
    assert load_config(EXAMPLE).not_watched == ()


@pytest.mark.parametrize("bad", ["ha-deploy", ["relative/path.log"], ["bad name"], [3]])
def test_not_watched_rejects_bad_entries(tmp_path, bad):
    with pytest.raises(ConfigError, match="not_watched"):
        load_config(_write(tmp_path, lambda d: d.update(not_watched=bad)))


# -- investigator ----------------------------------------------------------------------

def _example_investigator():
    """The commented-out block in config.example.yaml, uncommented."""
    lines, on = [], False
    for line in EXAMPLE.read_text().splitlines():
        if line.startswith("# investigator:"):
            on = True
        elif on and not line.startswith("#   "):
            break
        if on:
            lines.append(line[2:])
    return yaml.safe_load("\n".join(lines))["investigator"]


def test_investigator_absent_means_disabled():
    assert load_config(EXAMPLE).investigator is None


def test_example_investigator_block_matches_the_defaults(tmp_path):
    import dataclasses

    from logwatch.config import InvestigatorConfig

    block = _example_investigator()
    full = load_config(_write(tmp_path, lambda d: d.update(investigator=block)))
    cfg = full.investigator
    assert cfg == InvestigatorConfig(
        enabled=True, base_url="https://api.anthropic.com", api_key_env="LOGWATCH_INVESTIGATOR_API_KEY",
        kill_file=f"{full.state_dir}/investigator.stop")
    assert dataclasses.replace(cfg, kill_file="") == InvestigatorConfig(
        enabled=True, base_url="https://api.anthropic.com", api_key_env="LOGWATCH_INVESTIGATOR_API_KEY")
    assert (cfg.model, cfg.effort, cfg.cooldown_s, cfg.max_per_day, cfg.max_turns, cfg.max_seconds) == (
        "claude-sonnet-5-5", "medium", 21600, 5, 8, 180)
    assert (cfg.max_input_tokens, cfg.max_output_tokens, cfg.daily_input_tokens, cfg.daily_output_tokens) == (60000, 8000, 300000, 40000)
    assert (cfg.max_tool_result_chars, cfg.context_bytes) == (6000, 1048576)


def test_investigator_disabled_needs_nothing_else(tmp_path):
    cfg = load_config(_write(tmp_path, lambda d: d.update(investigator={"enabled": False})))
    assert cfg.investigator.enabled is False


@pytest.mark.parametrize("block,match", [
    ({"enabled": True, "api_key_env": "K"}, "base_url"),
    ({"enabled": True, "base_url": "https://x"}, "api_key_env"),
    ({"enabled": True, "base_url": "https://x", "api_key_env": "sk-ant-the actual key"}, "api_key_env"),
    ({"enabled": "yes"}, "enabled"),
    ({"enabled": False, "max_turns": 0}, "max_turns"),
    ({"enabled": False, "max_seconds": "90"}, "max_seconds"),
    ({"enabled": False, "effort": "extreme"}, "effort"),
    ({"enabled": False, "max_turn": 6}, "unknown"),
    (["enabled"], "mapping"),
])
def test_investigator_validation(tmp_path, block, match):
    with pytest.raises(ConfigError, match=match):
        load_config(_write(tmp_path, lambda d: d.update(investigator=block)))


def test_investigator_empty_effort_sends_nothing(tmp_path):
    for effort in ("", None):
        block = {"enabled": True, "base_url": "https://x/", "api_key_env": "K", "effort": effort}
        cfg = load_config(_write(tmp_path, lambda d: d.update(investigator=block))).investigator
        assert cfg.effort == "" and cfg.base_url == "https://x"


def _inv(tmp_path, block):
    return load_config(_write(tmp_path, lambda d: d.update(investigator=block)))


def test_investigator_new_defaults(tmp_path):
    from logwatch.config import TIER1_KINDS, TriggerPolicy

    cfg = _inv(tmp_path, {"enabled": False}).investigator
    assert (cfg.cooldown_s, cfg.coalesce_s, cfg.max_tool_calls, cfg.max_turns, cfg.max_seconds) == (21600, 600, 12, 8, 180)
    assert (cfg.worker_grace_s, cfg.max_parallel, cfg.max_per_day, cfg.daily_usd) == (15, 1, 5, 1.0)
    assert (cfg.price_input_per_mtok, cfg.price_output_per_mtok) == (2.0, 10.0)
    assert (cfg.price_cache_write_per_mtok, cfg.price_cache_read_per_mtok) == (2.5, 0.1)
    assert cfg.prompt_cache is True
    assert cfg.triggers == TriggerPolicy()
    assert cfg.triggers.tier1 == TIER1_KINDS
    assert (cfg.triggers.findings_min_severity, cfg.triggers.clusters_min_severity) == ("high", "high")


def test_kill_file_defaults_under_state_dir(tmp_path):
    full = _inv(tmp_path, {"enabled": False})
    assert full.investigator.kill_file == f"{full.state_dir}/investigator.stop"


def test_kill_file_explicit_absolute_kept(tmp_path):
    assert _inv(tmp_path, {"enabled": False, "kill_file": "/run/stop"}).investigator.kill_file == "/run/stop"


def test_kill_file_must_be_absolute(tmp_path):
    with pytest.raises(ConfigError, match="kill_file"):
        _inv(tmp_path, {"enabled": False, "kill_file": "stop"})


def test_max_parallel_only_one(tmp_path):
    assert _inv(tmp_path, {"enabled": False, "max_parallel": 1}).investigator.max_parallel == 1
    with pytest.raises(ConfigError, match="max_parallel"):
        _inv(tmp_path, {"enabled": False, "max_parallel": 2})


@pytest.mark.parametrize("key", ["daily_usd", "price_input_per_mtok", "price_output_per_mtok",
                                 "price_cache_write_per_mtok", "price_cache_read_per_mtok"])
@pytest.mark.parametrize("bad", [-1, "x", True])
def test_daily_usd_and_prices_non_negative_numbers(tmp_path, key, bad):
    with pytest.raises(ConfigError, match=key):
        _inv(tmp_path, {"enabled": False, key: bad})


def test_float_keys_accept_numbers(tmp_path):
    cfg = _inv(tmp_path, {"enabled": False, "daily_usd": 0.5, "price_input_per_mtok": 2}).investigator
    assert cfg.daily_usd == 0.5 and cfg.price_input_per_mtok == 2.0
    assert isinstance(cfg.price_input_per_mtok, float)


def test_triggers_unknown_tier1_kind(tmp_path):
    with pytest.raises(ConfigError, match="reboot"):
        _inv(tmp_path, {"enabled": False, "triggers": {"tier1": ["service_down", "reboot"]}})


def test_triggers_subset_and_severity(tmp_path):
    t = _inv(tmp_path, {"enabled": False, "triggers": {
        "tier1": ["oom_kill"], "findings_min_severity": "low", "clusters_min_severity": "medium"}}).investigator.triggers
    assert t.tier1 == ("oom_kill",) and (t.findings_min_severity, t.clusters_min_severity) == ("low", "medium")


def test_triggers_bad_severity(tmp_path):
    with pytest.raises(ConfigError, match="findings_min_severity"):
        _inv(tmp_path, {"enabled": False, "triggers": {"findings_min_severity": "critical"}})


def test_triggers_unknown_key_and_shape(tmp_path):
    with pytest.raises(ConfigError, match="unknown"):
        _inv(tmp_path, {"enabled": False, "triggers": {"bogus": 1}})
    with pytest.raises(ConfigError, match="triggers"):
        _inv(tmp_path, {"enabled": False, "triggers": ["tier1"]})


def test_prompt_cache_must_be_bool(tmp_path):
    assert _inv(tmp_path, {"enabled": False, "prompt_cache": False}).investigator.prompt_cache is False
    with pytest.raises(ConfigError, match="prompt_cache"):
        _inv(tmp_path, {"enabled": False, "prompt_cache": "yes"})


def test_fallbacks_key_is_unknown(tmp_path):
    with pytest.raises(ConfigError, match="unknown"):
        _inv(tmp_path, {"enabled": False, "fallbacks": "default"})


@pytest.mark.parametrize("key", ["daily_usd", "price_output_per_mtok"])
@pytest.mark.parametrize("bad", [float("nan"), float("inf")])
def test_non_finite_floats_rejected(tmp_path, key, bad):
    with pytest.raises(ConfigError, match=key):
        _inv(tmp_path, {"enabled": False, key: bad})


@pytest.mark.parametrize("bad", [True, 1.0])
def test_max_parallel_rejects_bool_and_float(tmp_path, bad):
    with pytest.raises(ConfigError, match="max_parallel"):
        _inv(tmp_path, {"enabled": False, "max_parallel": bad})


# -- notify.reports (optional) ----------------------------------------------------------

_REPORTS = {"url": "/logwatch-reports", "webhook_env": "LOGWATCH_HA_REPORT_WEBHOOK"}


def _with_reports(tmp_path, **over):
    block = {k: v for k, v in {**_REPORTS, **over}.items() if v is not None}
    return _write(tmp_path, lambda d: d["notify"].update(reports=block))


def test_reports_absent_is_none():
    assert load_config(EXAMPLE).notify.reports is None


def test_reports_parsed(tmp_path):
    from logwatch.config import ReportsConfig

    cfg = load_config(_with_reports(tmp_path))
    assert cfg.notify.reports == ReportsConfig("/logwatch-reports", "LOGWATCH_HA_REPORT_WEBHOOK", 14000)


@pytest.mark.parametrize("url", ["https://evil.example/x", "//evil.example", "logwatch-reports", 7])
def test_reports_url_must_be_a_path(tmp_path, url):
    with pytest.raises(ConfigError, match=r"notify\.reports\.url"):
        load_config(_with_reports(tmp_path, url=url))


@pytest.mark.parametrize("value, ok", [(999, False), (60001, False), (True, False), ("5000", False), (1000, True), (60000, True)])
def test_reports_max_bytes_bounds(tmp_path, value, ok):
    path = _with_reports(tmp_path, max_bytes=value)
    if ok:
        assert load_config(path).notify.reports.max_bytes == value
    else:
        with pytest.raises(ConfigError, match=r"notify\.reports\.max_bytes"):
            load_config(path)


def test_reports_needs_webhook_env(tmp_path):
    with pytest.raises(ConfigError, match="webhook_env"):
        load_config(_with_reports(tmp_path, webhook_env=None))


def test_reports_rejects_unknown_keys(tmp_path):
    with pytest.raises(ConfigError, match="webhook_id"):
        load_config(_with_reports(tmp_path, webhook_id="abc"))


# -- keys in the wrong place --------------------------------------------------------------

from logwatch.config import misplaced_keys  # noqa: E402


def test_example_has_no_misplaced_keys():
    assert misplaced_keys(EXAMPLE) == []


def test_reports_at_the_top_level_is_named_with_where_it_belongs(tmp_path):
    p = _write(tmp_path, lambda d: d.update(reports={"url": "/logwatch-reports", "webhook_env": "HOOK"}))
    assert misplaced_keys(p) == ["'reports' is not a top-level key; it belongs under notify:"]


def test_unknown_keys_are_listed_at_both_levels(tmp_path):
    def mutate(d):
        d["digest_tme"] = "07:00"
        d["notify"]["report"] = {"url": "/x"}
    p = _write(tmp_path, mutate)
    assert misplaced_keys(p) == ["unknown top-level key 'digest_tme'", "unknown key 'report' under notify:"]


def test_misplaced_keys_still_load(tmp_path):
    p = _write(tmp_path, lambda d: d.update(reports={"url": "/x", "webhook_env": "HOOK"}))
    assert load_config(p).notify.reports is None  # a warning, not an error: existing configs keep working


def test_deploy_status_dir(tmp_path):
    base = (Path(__file__).resolve().parent.parent / "config.example.yaml").read_text()
    path = tmp_path / "c.yaml"
    path.write_text(base)
    assert load_config(path).deploy_status_dir is None
    assert misplaced_keys(path) == []
    path.write_text(base + "\ndeploy_status_dir: /var/lib/example-deploy-status\n")
    assert load_config(path).deploy_status_dir == "/var/lib/example-deploy-status"
    assert misplaced_keys(path) == []
    for bad in ("relative/dir", "5", "''", "[/a]"):
        path.write_text(base + f"\ndeploy_status_dir: {bad}\n")
        with pytest.raises(ConfigError, match="deploy_status_dir"):
            load_config(path)


# -- approvals ------------------------------------------------------------------------------


def _with_approvals(tmp_path, block):
    path = tmp_path / "approvals.yaml"
    path.write_text("sources: [{name: a, service: a}]\nstate_dir: /s\nreport_dir: /r\nrules_path: /x\n"
                    "llm: {base_url: http://x, model: m, api_key_env: K}\n"
                    "notify: {base_url: http://x, token_env: T, service: s}\n" + block)
    return load_config(path)


def test_approvals_are_off_when_absent(tmp_path):
    assert _with_approvals(tmp_path, "").approvals is None


def test_approvals_block(tmp_path):
    a = _with_approvals(tmp_path, "approvals: {entity: sensor.logwatch_taps}\n").approvals
    assert (a.entity, a.answer_days) == ("sensor.logwatch_taps", 7)
    assert _with_approvals(tmp_path, "approvals: {entity: sensor.x, answer_days: 30}\n").approvals.answer_days == 30
    assert "approvals" in TOP_LEVEL_KEYS


@pytest.mark.parametrize("block", [
    "approvals: true", "approvals: {}", "approvals: {entity: 7}", "approvals: {entity: taps}", "approvals: {entity: sensor.a/../b}",
    "approvals: {entity: \"sensor.a\\n\"}", "approvals: {entity: 'sensor.a?x=1'}", "approvals: {entity: sensor.a, answer_days: 0}",
    "approvals: {entity: sensor.a, answer_days: 31}", "approvals: {entity: sensor.a, answer_days: true}",
    "approvals: {entity: sensor.a, token: x}",
])
def test_bad_approvals_block(tmp_path, block):
    with pytest.raises(ConfigError, match="approvals"):
        _with_approvals(tmp_path, block + "\n")
