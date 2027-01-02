"""The collect and digest cycles, and the long-running loop that schedules them."""
from __future__ import annotations

import os
import signal
import sys
import threading
import time
import traceback
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable, Mapping

import json

import httpx

from .approvals import Approver, offer
from .cloudflare import fetch_access_events
from .cluster import Cluster, cluster
from .config import Config, ConfigError
from .deploystatus import RegistryProblem, read_registry
from .events import Event
from .health import start_health
from .intake import cluster_trigger, finding_trigger, trigger
from .investigate import InvestigatorDeps, enabled as investigator_enabled
from .llm import AnthropicClient, Classification, LLMClient, classify
from .notify import HomeAssistantNotifier, Notifier, enqueue, flush
from .parse import parse_line
from .publish import mark_report, publish_pending, report_url
from .report import SUSPICIOUS_RULE, finding_lines, render_digest, summarize
from .rules import RuleSet
from .services import OpenRCProbe, ServiceProbe, tier1_cycle
from .state import State
from .tail import read_new
from .unwatched import UPDATE_HINT, Unwatched, find_unwatched
from .supervisor import Supervisor

CfFetch = Callable[[datetime], list[Event]]
Scan = Callable[[], Unwatched]
CF_ALERT = "src:cloudflare-access:unreadable"
DEPLOY_SEEN = "deploy:projects"
DEPLOY_PROBLEM = "deploy:problem"


def collect_cycle(config: Config, state: State, rules: RuleSet, now: datetime, cf_fetch: CfFetch | None = None) -> list[Event]:
    """Read new lines from every declared file, apply rules, store findings. Returns the remainder."""
    events: list[Event] = []
    for src in config.sources:
        for lf in src.logs:
            key = f"src:{lf.path}:unreadable"
            try:
                lines, cursor = read_new(lf.path, state.get_cursor(lf.path))
            except OSError as e:
                if state.open_alert(key, "low", f"Cannot read log: {src.name}", lf.path, now):
                    enqueue(state, f"Cannot read log: {src.name}", f"{lf.path}: {e.strerror or type(e).__name__}", "low")
                continue
            state.clear_alert(key, now)
            state.set_cursor(lf.path, cursor)
            events += [parse_line(src.name, lf.path, lf.format, line) for line in lines if line.strip()]

    if cf_fetch is not None:
        stored = state.get_kv("cf:since")
        since = datetime.fromisoformat(stored) if stored else now - timedelta(seconds=config.collect_interval_s)
        try:
            fetched = cf_fetch(since)
        except (httpx.HTTPError, ValueError) as e:
            if state.open_alert(CF_ALERT, "low", "Cannot read Cloudflare Access logs", "", now):
                enqueue(state, "Cannot read Cloudflare Access logs", f"API call failed: {type(e).__name__}", "low")
        else:
            state.clear_alert(CF_ALERT, now)
            newest = max((e.ts for e in fetched if e.ts is not None), default=None)
            state.set_kv("cf:since", ((newest + timedelta(seconds=1)) if newest else now).isoformat())
            events += fetched
            if investigator_enabled(config):
                state.add_access_events(fetched, now)

    findings, remainder = rules.apply(events)
    state.add_findings(findings, now)
    for f in findings:
        alert_id = None
        if f.severity == "high":
            enqueue(state, f"{f.rule}: {f.subject}", f"{f.summary} (source: {f.source})", "high")  # the alert first
            alert_id = state.log_alert("finding", f.source, f"finding:{f.rule}:{f.subject}", "high",
                                       f"{f.rule}: {f.subject}", f.summary, now)
        trigger(config, state, finding_trigger(f, alert_id), now)
    state.add_remainder(remainder)
    return remainder


def _scan_unwatched(scan: Scan | None) -> Unwatched | None:
    if scan is None:
        return None
    try:
        return scan()
    except OSError as e:  # the scan is a convenience; it must never cost the digest
        print(f"logwatch: could not look for unwatched services: {e}", file=sys.stderr)
        return None


def _nudge_unwatched(config: Config, state: State, unwatched: Unwatched, now: datetime, forget: bool = True) -> None:
    """The first-seen notice: one per newly unwatched service or log, not one per day.

    `forget` drops the items this scan no longer finds, so they are announced again if they return.
    A scan run in the middle of a deploy passes False: a service may be down just then.
    With `approvals:` set, items get a notice each, with Watch and Ignore on it (approvals.offer).
    """
    keys = unwatched.keys()
    told = set(json.loads(state.get_kv("unwatched:notified") or "[]"))
    new = [key for key in keys if key not in told]
    if new and config.approvals is not None:
        new = offer(config, state, unwatched, new, now)
    fresh = [label for key, label in zip(keys, unwatched.labels()) if key in new]
    if fresh:
        shown = ", ".join(fresh[:5]) + (f" and {len(fresh) - 5} more" if len(fresh) > 5 else "")
        enqueue(state, "Not watched yet", f"{shown}. To add them, run as root: {UPDATE_HINT}", "low")
    keep = set(keys) if forget else told | set(keys)  # forget what was added or ignored
    state.set_kv("unwatched:notified", json.dumps(sorted(keep)))


def adopt_cycle(config: Config, state: State, scan: Scan | None, now: datetime | None = None) -> None:
    """Look for unwatched services as soon as the deploy tool adds or adopts an app.

    Off without `deploy_status_dir`. The first good read only records what is there.
    """
    stored = state.get_kv(DEPLOY_SEEN)
    if config.deploy_status_dir is None:
        if stored:  # so that setting the key again starts with a fresh first read
            state.set_kv(DEPLOY_SEEN, "")
            state.set_kv(DEPLOY_PROBLEM, "")
        return
    try:
        projects = read_registry(config.deploy_status_dir)
    except RegistryProblem as e:
        if state.get_kv(DEPLOY_PROBLEM) != str(e):  # say it once, not every cycle
            print(f"logwatch: {e}; treating it as no change", file=sys.stderr)
            state.set_kv(DEPLOY_PROBLEM, str(e))
        return
    if state.get_kv(DEPLOY_PROBLEM):
        state.set_kv(DEPLOY_PROBLEM, "")
    if stored:
        seen = json.loads(stored)
        if any(pid not in seen or (adopted is True and seen[pid] is not True) for pid, adopted in projects.items()):
            unwatched = _scan_unwatched(scan)
            if unwatched is None:
                return  # not recorded, so the next cycle tries again
            _nudge_unwatched(config, state, unwatched, now or datetime.now(timezone.utc), forget=False)
    current = json.dumps(projects, sort_keys=True)
    if current != stored:
        state.set_kv(DEPLOY_SEEN, current)


def _guard(what: str, fn: Callable[[], object]) -> object:
    """For the digest's extras: a failure is printed and the digest ships without it."""
    try:
        return fn()
    except Exception as e:  # noqa: BLE001
        print(f"logwatch: {what} failed: {type(e).__name__}: {e}", file=sys.stderr)
        return None


def _record_history(state: State, clusters: list[Cluster], classifications: list[Classification] | None, day: str) -> None:
    by_id = {c.cluster_id: c for c in classifications or []}
    rows = []
    for c in clusters:
        if c.id == "cother":
            continue
        k = by_id.get(c.id)
        rows.append((c.id, c.source, c.template, c.count, k.category if k else None, k.severity if k else None,
                     k.suspicious_content if k else None))
    state.add_cluster_history(day, rows)


def _investigate_clusters(
    config: Config, state: State, deps: InvestigatorDeps | None, clusters: list[Cluster],
    classifications: list[Classification] | None, now: datetime,
) -> None:
    """Non-benign clusters are triggered (queued, not run); intake applies the clusters_min_severity floor.

    Suspicious ones (flagged by the model or by the instruction-like-text rule) are recorded as skipped.
    """
    if deps is None or not investigator_enabled(config) or not classifications:
        return
    by_id = {c.cluster_id: c for c in classifications}
    for c in clusters:
        k = by_id.get(c.id)
        if k is None or k.category == "benign":
            continue
        flagged = deps.rules is not None and any(deps.rules.text_matches(SUSPICIOUS_RULE, t) for t in (c.template, *c.samples))
        trigger(config, state, cluster_trigger(c, k.severity, suspicious=k.suspicious_content or flagged), now)


def _prune(config: Config, state: State, now: datetime) -> None:
    cooldown = config.investigator.cooldown_s if config.investigator else 0
    state.prune_investigations(now - max(timedelta(days=30), timedelta(seconds=cooldown)))
    state.prune_cluster_history((now.date() - timedelta(days=30)).isoformat())
    state.prune_usage(now - timedelta(days=90))
    state.prune_alert_log(now - timedelta(days=30))
    state.prune_access_events(now - timedelta(days=7))
    state.prune_approvals(now - timedelta(days=30))


def digest_cycle(
    config: Config, state: State, client: LLMClient | None, now: datetime, scan: Scan | None = None,
    investigator: InvestigatorDeps | None = None,
) -> Path:
    """Write the digest report and enqueue its notification. Returns the report path."""
    last = state.get_kv("digest:last")
    since = datetime.fromisoformat(last) if last else now - timedelta(hours=24)
    findings = state.findings_since(since)
    clusters = cluster(state.take_remainder(), max_clusters=100)
    usage: list = []
    if not clusters:
        classifications = []
    elif client is None:
        classifications = None
    else:
        classifications = classify(clusters, client, Path(config.state_dir) / "audit", usage)

    _guard("recording token usage", lambda: [state.add_usage(now, "classify", config.llm.model, u, ref) for u, ref in usage])
    day = now.date().isoformat()
    _guard("recording cluster history", lambda: _record_history(state, clusters, classifications, day))
    _guard("investigating clusters", lambda: _investigate_clusters(config, state, investigator, clusters, classifications, now))
    investigations = _guard("listing investigations", lambda: state.finished_since(since))
    spent = _guard("summing token usage", lambda: state.usage_summary(since))

    report_dir = Path(config.report_dir)
    report_dir.mkdir(parents=True, exist_ok=True)
    path = report_dir / f"digest-{day}.md"
    unwatched = _scan_unwatched(scan)
    answered = _guard("listing answered notices", lambda: state.answered_since(since))
    path.write_text(render_digest(findings, clusters, classifications, now, unwatched, investigations, spent, answered))

    severity, counts = summarize(findings, clusters, classifications)
    note = "" if classifications is not None else " Model classification was unavailable."
    _guard("recording the report", lambda: mark_report(state, "digest", str(path), now, severity))
    # Only for an install that opted in to reading reports in Home Assistant: without the block, nothing changes.
    lines = finding_lines(findings) if config.notify.reports is not None else []
    message = "\n".join([f"{counts}{note}", *lines, f"Report: {path}"]) if lines else f"{counts}{note} Report: {path}"
    enqueue(state, "Daily digest", message, severity, url=report_url(config))
    if unwatched is not None:
        _nudge_unwatched(config, state, unwatched, now)
    state.set_kv("digest:last", now.isoformat())
    state.prune_findings(now - timedelta(days=7))
    _guard("pruning", lambda: _prune(config, state, now))
    return path


def digest_due(now_local: datetime, last: datetime | None, digest_time: str) -> bool:
    hour, minute = (int(x) for x in digest_time.split(":"))
    slot = now_local.replace(hour=hour, minute=minute, second=0, microsecond=0)
    return now_local >= slot and (last is None or last < slot)


@dataclass
class Runtime:
    probe: ServiceProbe
    notifier: Notifier
    client: LLMClient | None
    rules: RuleSet
    cf_fetch: CfFetch | None
    scan: Scan | None = None
    investigator: InvestigatorDeps | None = None
    approver: Approver | None = None  # None: `approvals:` is absent, so nothing reads taps


def build_runtime(config: Config, env: Mapping[str, str] = os.environ) -> Runtime:
    """Wire real implementations from config and environment. Secrets come only from env."""
    token = env.get(config.notify.token_env)
    if not token:
        raise ConfigError(f"environment variable {config.notify.token_env} is not set (notification token)")
    client: LLMClient | None = None
    if config.llm.enabled:
        key = env.get(config.llm.api_key_env)
        if key:
            client = AnthropicClient(config.llm.base_url, key, config.llm.model)
        else:
            print(f"logwatch: {config.llm.api_key_env} is not set; digests will ship without model classification", file=sys.stderr)
    cf_fetch: CfFetch | None = None
    if config.cloudflare:
        account, cf_token = env.get(config.cloudflare.account_id_env), env.get(config.cloudflare.token_env)
        if account and cf_token:
            http = httpx.Client(timeout=30.0)
            cf_fetch = lambda since: fetch_access_events(account, cf_token, since, http)  # noqa: E731
        else:
            print("logwatch: Cloudflare env vars are not set; Access logs will not be collected", file=sys.stderr)
    probe = OpenRCProbe(docker_api_url=config.docker_api_url)
    rules = RuleSet.load(Path(config.rules_path))
    investigator: InvestigatorDeps | None = None
    if config.investigator is not None and config.investigator.enabled:
        # The service only queues: the worker process reads the key and calls the model. The rules are for
        # intake (flagging clusters whose text addresses an AI reader).
        investigator = InvestigatorDeps(client=None, probe=probe, rules=rules)
    return Runtime(
        probe=probe,
        notifier=HomeAssistantNotifier(config.notify.base_url, token, config.notify.service),
        client=client,
        rules=rules,
        cf_fetch=cf_fetch,
        scan=lambda: find_unwatched(config),
        investigator=investigator,
        approver=Approver(config, token) if config.approvals is not None else None,
    )


def _safe(what: str, fn: Callable[[], object]) -> None:
    """One failing cycle must not stop the others."""
    try:
        fn()
    except Exception:  # noqa: BLE001
        print(f"logwatch: {what} cycle failed", file=sys.stderr)
        traceback.print_exc()


def make_supervisor(config: Config, config_path: str, state: State, env: Mapping[str, str] = os.environ) -> Supervisor | None:
    """A supervisor when the investigator is enabled; None otherwise, and Phase 1 runs unchanged."""
    if not investigator_enabled(config):
        return None
    return Supervisor(config, config_path, state, env)


class Service:
    """The service loop's state and one pass of it. A pass never waits on an investigation."""

    def __init__(self, config: Config, config_path: str, rt: Runtime, state: State, supervisor: Supervisor | None) -> None:
        self.config = config
        self.config_path = config_path
        self.rt = rt
        self.state = state
        self.supervisor = supervisor
        self._last_tier1 = self._last_collect = self._last_digest_try = float("-inf")

    def tick(self, mono: float) -> None:
        config, state, rt = self.config, self.state, self.rt
        now = datetime.now(timezone.utc)
        if mono - self._last_tier1 >= config.tier1_interval_s:
            self._last_tier1 = mono
            _safe("tier1", lambda: tier1_cycle(config, state, rt.probe, now))
            _safe("deploy status", lambda: adopt_cycle(config, state, rt.scan, now))
            if rt.approver is not None:
                _safe("approvals", lambda: rt.approver.cycle(state, now))
        if mono - self._last_collect >= config.collect_interval_s:
            self._last_collect = mono
            _safe("collect", lambda: collect_cycle(config, state, rt.rules, now, rt.cf_fetch))
        local = datetime.now().astimezone()
        stored = state.get_kv("digest:last")
        due = digest_due(local, datetime.fromisoformat(stored) if stored else None, config.digest_time)
        if due and mono - self._last_digest_try >= 600:  # a failing digest is retried every 10 minutes, not every loop
            self._last_digest_try = mono
            _safe("digest", lambda: digest_cycle(config, state, rt.client, local, rt.scan, rt.investigator))
        # Before flush, so the report a notification links to is already in Home Assistant when it arrives.
        _safe("publish", lambda: publish_pending(config, state))
        _safe("notify", lambda: flush(state, rt.notifier))
        # After flush, so the alert is delivered before the model is called. The supervisor never blocks: the
        # investigation runs in a child process it can always stop.
        if self.supervisor is not None:
            _safe("investigate", self.supervisor.tick)


def run_forever(config: Config, config_path: str) -> None:
    rt = build_runtime(config)
    state = State(Path(config.state_dir) / "logwatch.db")
    supervisor = make_supervisor(config, config_path, state)
    service = Service(config, config_path, rt, state, supervisor)
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())

    # Only now: the config, the rules, and the database have all loaded, so an answer means this code can run.
    health = start_health(config.tier1_interval_s, os.environ)
    if supervisor is not None:
        _safe("recover", supervisor.recover)  # before the first pass
    try:
        while not stop.is_set():
            service.tick(time.monotonic())
            if health is not None:
                health.passed()
            stop.wait(5)
    finally:
        if health is not None:
            health.close()
        if supervisor is not None:
            _safe("shutdown", supervisor.shutdown)  # the child first, so a stop leaves no orphan
        state.close()
