"""Load and validate the YAML config into frozen dataclasses."""
from __future__ import annotations

import math
import re
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Literal

import yaml

FORMATS = ("combined", "plain", "json")
_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_ENTITY_RE = re.compile(r"[a-z0-9_]{1,64}\.[a-z0-9_]{1,190}")
_TIME_RE = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")


class ConfigError(Exception):
    pass


@dataclass(frozen=True)
class LogFile:
    path: str
    format: Literal["combined", "plain", "json"]


@dataclass(frozen=True)
class Source:
    name: str
    service: str | None
    docker: str | None
    logs: tuple[LogFile, ...]
    quiet_minutes: int | None


@dataclass(frozen=True)
class LLMConfig:
    enabled: bool
    base_url: str
    model: str
    api_key_env: str


EFFORTS = ("", "low", "medium", "high", "xhigh", "max")


TIER1_KINDS = ("service_down", "restart_loop", "container_down", "oom_kill")
SEVERITIES = ("low", "medium", "high")


@dataclass(frozen=True)
class TriggerPolicy:
    """What may start an investigation: which Tier 1 kinds, and the minimum severity otherwise."""

    tier1: tuple[str, ...] = TIER1_KINDS
    findings_min_severity: str = "high"
    clusters_min_severity: str = "high"


@dataclass(frozen=True)
class InvestigatorConfig:
    """The optional Phase 2 investigator. Absent from the config means disabled."""

    enabled: bool = False
    base_url: str = ""
    model: str = "claude-sonnet-5-5"
    api_key_env: str = ""
    effort: str = "medium"  # sent as output_config.effort; empty sends nothing
    cooldown_s: int = 21600
    coalesce_s: int = 600
    max_per_day: int = 5
    max_tool_calls: int = 12
    max_turns: int = 8
    max_seconds: int = 180
    worker_grace_s: int = 15
    max_parallel: int = 1  # only 1 is accepted
    max_input_tokens: int = 60000
    max_output_tokens: int = 8000
    daily_input_tokens: int = 300000
    daily_output_tokens: int = 40000
    max_tool_result_chars: int = 6000
    context_bytes: int = 1048576
    daily_usd: float = 1.0
    price_input_per_mtok: float = 2.0
    price_output_per_mtok: float = 10.0
    price_cache_write_per_mtok: float = 2.5
    price_cache_read_per_mtok: float = 0.1
    kill_file: str = ""  # load_config fills <state_dir>/investigator.stop when empty
    triggers: TriggerPolicy = TriggerPolicy()
    prompt_cache: bool = True


_INVESTIGATOR_INTS = (
    "cooldown_s", "coalesce_s", "max_per_day", "max_tool_calls", "max_turns", "max_seconds", "worker_grace_s", "max_input_tokens", "max_output_tokens",
    "daily_input_tokens", "daily_output_tokens", "max_tool_result_chars", "context_bytes",
)
_INVESTIGATOR_FLOATS = (
    "daily_usd", "price_input_per_mtok", "price_output_per_mtok",
    "price_cache_write_per_mtok", "price_cache_read_per_mtok",
)


@dataclass(frozen=True)
class ReportsConfig:
    """Publishing the latest reports to Home Assistant, so a notification can open them."""
    url: str                 # tap target: a path inside Home Assistant, never another site
    webhook_env: str         # name of the env var holding the webhook id, never the id itself
    max_bytes: int = 14000   # cap on the markdown sent per report


@dataclass(frozen=True)
class NotifyConfig:
    base_url: str
    token_env: str
    service: str
    reports: ReportsConfig | None = None


@dataclass(frozen=True)
class CloudflareConfig:
    account_id_env: str
    token_env: str


@dataclass(frozen=True)
class ApprovalsConfig:
    """Watch and Ignore on the first-seen notice. Absent from the config means off."""
    entity: str            # the Home Assistant sensor that holds the recent taps
    answer_days: int = 7   # how long a notice can be answered


@dataclass(frozen=True, kw_only=True)
class Config:
    sources: tuple[Source, ...]
    state_dir: str
    report_dir: str
    rules_path: str
    llm: LLMConfig
    notify: NotifyConfig
    cloudflare: CloudflareConfig | None = None
    docker_api_url: str | None = None  # a GET-only socket proxy, never the raw socket
    tier1_interval_s: int = 120
    collect_interval_s: int = 3600
    digest_time: str = "07:00"
    restart_threshold: int = 3
    restart_window_s: int = 600
    not_watched: tuple[str, ...] = ()  # services and log paths update-sources.sh should stop offering
    investigator: InvestigatorConfig | None = None  # None: the block is absent, so disabled
    deploy_status_dir: str | None = None  # a deploy tool's status directory (registry.json); None is off
    approvals: ApprovalsConfig | None = None  # None: the block is absent, so no actions and nothing is read


def _need(d: dict, key: str, where: str) -> Any:
    if not isinstance(d, dict) or key not in d or d[key] is None:
        raise ConfigError(f"{where}: missing '{key}'")
    return d[key]


def _name(value: Any, what: str, where: str) -> str:
    if not isinstance(value, str) or not _NAME_RE.match(value):
        raise ConfigError(f"{where}: {what} {value!r} must match [A-Za-z0-9._-]+")
    return value


def _pos_int(value: Any, what: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
        raise ConfigError(f"{what} must be a positive integer, got {value!r}")
    return value


def _non_neg_float(value: Any, what: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value < 0:
        raise ConfigError(f"{what} must be a non-negative finite number, got {value!r}")
    return float(value)


def _triggers(raw: Any) -> TriggerPolicy:
    if not isinstance(raw, dict):
        raise ConfigError("investigator: triggers must be a mapping")
    unknown = sorted(set(raw) - {"tier1", "findings_min_severity", "clusters_min_severity"})
    if unknown:
        raise ConfigError(f"investigator: triggers: unknown key(s) {', '.join(unknown)}")
    opts: dict[str, Any] = {}
    if "tier1" in raw:
        kinds = raw["tier1"]
        if not isinstance(kinds, list):
            raise ConfigError("investigator: triggers: tier1 must be a list")
        for kind in kinds:
            if kind not in TIER1_KINDS:
                raise ConfigError(
                    f"investigator: triggers: tier1 kind {kind!r} must be one of {', '.join(TIER1_KINDS)}")
        opts["tier1"] = tuple(kinds)
    for key in ("findings_min_severity", "clusters_min_severity"):
        if key in raw:
            if raw[key] not in SEVERITIES:
                raise ConfigError(
                    f"investigator: triggers: {key} {raw[key]!r} must be one of {', '.join(SEVERITIES)}")
            opts[key] = raw[key]
    return TriggerPolicy(**opts)


def _source(raw: Any, seen: set[str]) -> Source:
    name = _name(_need(raw, "name", "source"), "name", "source")
    where = f"source '{name}'"
    if name in seen:
        raise ConfigError(f"duplicate source name '{name}'")
    seen.add(name)
    service = raw.get("service")
    docker = raw.get("docker")
    if service is not None:
        _name(service, "service", where)
    if docker is not None:
        _name(docker, "docker", where)
    logs = []
    for entry in raw.get("logs") or []:
        path = _need(entry, "path", where)
        fmt = entry.get("format", "plain")
        if not isinstance(path, str) or not path.startswith("/"):
            raise ConfigError(f"{where}: log path {path!r} must be absolute")
        if fmt not in FORMATS:
            raise ConfigError(f"{where}: unknown format '{fmt}' (use one of {', '.join(FORMATS)})")
        logs.append(LogFile(path=path, format=fmt))
    if service is None and docker is None and not logs:
        raise ConfigError(f"{where}: needs at least one of service, docker, or logs")
    quiet = raw.get("quiet_minutes")
    if quiet is not None:
        _pos_int(quiet, f"{where}: quiet_minutes")
    return Source(name=name, service=service, docker=docker, logs=tuple(logs), quiet_minutes=quiet)


def _investigator(raw: Any) -> InvestigatorConfig:
    if not isinstance(raw, dict):
        raise ConfigError("investigator must be a mapping")
    known = {"enabled", "base_url", "model", "api_key_env", "effort", "max_parallel", "kill_file",
             "triggers", "prompt_cache", *_INVESTIGATOR_INTS, *_INVESTIGATOR_FLOATS}
    unknown = sorted(set(raw) - known)
    if unknown:
        raise ConfigError(f"investigator: unknown key(s) {', '.join(unknown)}")
    enabled = raw.get("enabled", False)
    if not isinstance(enabled, bool):
        raise ConfigError("investigator: enabled must be true or false")
    opts: dict[str, Any] = {"enabled": enabled}
    for key in _INVESTIGATOR_INTS:
        if key in raw:
            opts[key] = _pos_int(raw[key], f"investigator: {key}")
    for key in _INVESTIGATOR_FLOATS:
        if key in raw:
            opts[key] = _non_neg_float(raw[key], f"investigator: {key}")
    mp = raw.get("max_parallel", 1)
    if isinstance(mp, bool) or not isinstance(mp, int) or mp != 1:
        raise ConfigError(f"investigator: max_parallel must be 1, got {mp!r}")
    if raw.get("kill_file") is not None:
        kill = raw["kill_file"]
        if not isinstance(kill, str) or not kill.startswith("/"):
            raise ConfigError(f"investigator: kill_file {kill!r} must be an absolute path")
        opts["kill_file"] = kill
    if raw.get("triggers") is not None:
        opts["triggers"] = _triggers(raw["triggers"])
    if "prompt_cache" in raw:
        if not isinstance(raw["prompt_cache"], bool):
            raise ConfigError("investigator: prompt_cache must be true or false")
        opts["prompt_cache"] = raw["prompt_cache"]
    if raw.get("model") is not None:
        opts["model"] = str(raw["model"])
    effort = raw.get("effort", "medium")
    effort = "" if effort is None else effort
    if effort not in EFFORTS:
        raise ConfigError(f"investigator: effort {effort!r} must be empty or one of {', '.join(EFFORTS[1:])}")
    opts["effort"] = effort
    if enabled:
        opts["base_url"] = str(_need(raw, "base_url", "investigator")).rstrip("/")
        opts["api_key_env"] = _name(_need(raw, "api_key_env", "investigator"), "api_key_env", "investigator")
    else:
        opts["base_url"] = str(raw.get("base_url") or "").rstrip("/")
        opts["api_key_env"] = str(raw.get("api_key_env") or "")
    return InvestigatorConfig(**opts)


def _reports(raw: Any) -> ReportsConfig:
    where = "notify.reports"
    if not isinstance(raw, dict):
        raise ConfigError(f"{where} must be a mapping")
    unknown = sorted(set(raw) - {"url", "webhook_env", "max_bytes"})
    if unknown:
        raise ConfigError(f"{where}: unknown key(s) {', '.join(unknown)}")
    url = _need(raw, "url", where)
    if not isinstance(url, str) or not url.startswith("/") or url.startswith("//"):
        raise ConfigError(f"{where}.url {url!r} must be a path inside Home Assistant, starting with one '/'")
    env = _need(raw, "webhook_env", where)
    if not isinstance(env, str) or not env:
        raise ConfigError(f"{where}.webhook_env must be the name of an environment variable")
    max_bytes = raw.get("max_bytes", 14000)
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or not 1000 <= max_bytes <= 60000:
        raise ConfigError(f"{where}.max_bytes must be an integer from 1000 to 60000, got {max_bytes!r}")
    return ReportsConfig(url=url, webhook_env=env, max_bytes=max_bytes)


def _approvals(raw: Any) -> ApprovalsConfig:
    if not isinstance(raw, dict):
        raise ConfigError("approvals must be a mapping")
    unknown = sorted(str(k) for k in set(raw) - {"entity", "answer_days"})
    if unknown:
        raise ConfigError(f"approvals: unknown key(s) {', '.join(unknown)}")
    entity = _need(raw, "entity", "approvals")
    if not isinstance(entity, str) or not _ENTITY_RE.fullmatch(entity):  # it becomes part of a URL
        raise ConfigError(f"approvals.entity {entity!r} must be an entity id such as sensor.logwatch_taps")
    days = raw.get("answer_days", 7)
    if isinstance(days, bool) or not isinstance(days, int) or not 1 <= days <= 30:
        raise ConfigError(f"approvals.answer_days must be an integer from 1 to 30, got {days!r}")
    return ApprovalsConfig(entity=entity, answer_days=days)


TOP_LEVEL_KEYS = frozenset({
    "sources", "llm", "notify", "cloudflare", "investigator", "state_dir", "report_dir", "rules_path",
    "tier1_interval_s", "collect_interval_s", "restart_threshold", "restart_window_s", "docker_api_url",
    "digest_time", "not_watched", "deploy_status_dir", "approvals",
})
NOTIFY_KEYS = frozenset({"base_url", "token_env", "service", "reports"})


def misplaced_keys(path: Path) -> list[str]:
    """Keys logwatch ignores: unknown at the top level or under notify:. For check-config to warn about.

    Warnings, not errors, so a config that loads today keeps loading. The case that bit: a `reports:` block
    at the top level loads fine and leaves publishing silently off.
    """
    try:
        data = yaml.safe_load(Path(path).read_text())
    except (OSError, yaml.YAMLError):
        return []  # load_config reports these
    if not isinstance(data, dict):
        return []
    out: list[str] = []
    for key in data:
        if key in TOP_LEVEL_KEYS:
            continue
        if key in NOTIFY_KEYS:
            out.append(f"'{key}' is not a top-level key; it belongs under notify:")
        else:
            out.append(f"unknown top-level key '{key}'")
    notify = data.get("notify")
    if isinstance(notify, dict):
        out += [f"unknown key '{key}' under notify:" for key in notify if key not in NOTIFY_KEYS]
    return out


def load_config(path: Path) -> Config:
    try:
        text = Path(path).read_text()
    except OSError as e:
        raise ConfigError(f"cannot read config {path}: {e.strerror}") from e
    return parse_config(text, path)


def parse_config(text: str, path: Path | str) -> Config:
    """The config in `text`. `path` is only for messages: root_helper.py checks the very bytes it opened."""
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as e:
        raise ConfigError(f"config {path} is not valid YAML: {e}") from e
    if not isinstance(data, dict):
        raise ConfigError(f"config {path} must be a mapping at the top level")

    raw_sources = _need(data, "sources", "config")
    if not isinstance(raw_sources, list) or not raw_sources:
        raise ConfigError("config: 'sources' must be a non-empty list")
    seen: set[str] = set()
    sources = tuple(_source(s, seen) for s in raw_sources)

    llm_raw = _need(data, "llm", "config")
    llm = LLMConfig(
        enabled=bool(llm_raw.get("enabled", True)),
        base_url=str(_need(llm_raw, "base_url", "llm")).rstrip("/"),
        model=str(_need(llm_raw, "model", "llm")),
        api_key_env=str(_need(llm_raw, "api_key_env", "llm")),
    )
    n_raw = _need(data, "notify", "config")
    notify = NotifyConfig(
        base_url=str(_need(n_raw, "base_url", "notify")).rstrip("/"),
        token_env=str(_need(n_raw, "token_env", "notify")),
        service=_name(_need(n_raw, "service", "notify"), "service", "notify"),
        reports=_reports(n_raw["reports"]) if n_raw.get("reports") is not None else None,
    )
    cf = None
    if data.get("cloudflare"):
        c = data["cloudflare"]
        cf = CloudflareConfig(
            account_id_env=str(_need(c, "account_id_env", "cloudflare")),
            token_env=str(_need(c, "token_env", "cloudflare")),
        )

    opts: dict[str, Any] = {}
    for key in ("tier1_interval_s", "collect_interval_s", "restart_threshold", "restart_window_s"):
        if key in data:
            opts[key] = _pos_int(data[key], key)
    if data.get("docker_api_url"):
        opts["docker_api_url"] = str(data["docker_api_url"]).rstrip("/")
    if "digest_time" in data:
        if not isinstance(data["digest_time"], str) or not _TIME_RE.match(data["digest_time"]):
            raise ConfigError("digest_time must be a quoted HH:MM string")
        opts["digest_time"] = data["digest_time"]

    if data.get("deploy_status_dir") is not None:
        status_dir = data["deploy_status_dir"]
        if not isinstance(status_dir, str) or not status_dir.startswith("/"):
            raise ConfigError(f"deploy_status_dir {status_dir!r} must be an absolute path")
        opts["deploy_status_dir"] = status_dir

    if data.get("approvals") is not None:
        opts["approvals"] = _approvals(data["approvals"])

    raw_ignored = data.get("not_watched") or []
    if not isinstance(raw_ignored, list):
        raise ConfigError("not_watched must be a list of service names and absolute log paths")
    for item in raw_ignored:
        if not isinstance(item, str) or not (item.startswith("/") or _NAME_RE.match(item)):
            raise ConfigError(f"not_watched: {item!r} must be a service name or an absolute log path")
    opts["not_watched"] = tuple(raw_ignored)
    state_dir = str(_need(data, "state_dir", "config"))
    if data.get("investigator") is not None:
        inv = _investigator(data["investigator"])
        if not inv.kill_file:
            inv = replace(inv, kill_file=f"{state_dir.rstrip('/')}/investigator.stop")
        opts["investigator"] = inv

    return Config(
        sources=sources,
        state_dir=state_dir,
        report_dir=str(_need(data, "report_dir", "config")),
        rules_path=str(_need(data, "rules_path", "config")),
        llm=llm,
        notify=notify,
        cloudflare=cf,
        **opts,
    )
