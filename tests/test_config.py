from pathlib import Path

import pytest
import yaml

from logwatch.config import ConfigError, load_config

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
    from logwatch.config import InvestigatorConfig

    block = _example_investigator()
    cfg = load_config(_write(tmp_path, lambda d: d.update(investigator=block))).investigator
    assert cfg == InvestigatorConfig(enabled=True, base_url="https://api.anthropic.com", api_key_env="LOGWATCH_INVESTIGATOR_API_KEY")
    assert (cfg.model, cfg.effort, cfg.cooldown_s, cfg.max_per_day, cfg.max_turns, cfg.max_seconds) == (
        "claude-sonnet-5-5", "medium", 86400, 5, 6, 90)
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
