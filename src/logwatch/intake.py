"""Intake: every trigger becomes an investigation row with a decision and a reason.

The policy runs in a fixed order (see docs/phase2-design.md). A disabled investigator, or a kind the trigger
policy excludes, writes no row, so Phase 1 behavior is untouched. Everything else is recorded, so the audit
trail shows what was not investigated and why.
"""
from __future__ import annotations

import sys
from dataclasses import dataclass
from datetime import datetime, timedelta

from .cluster import Cluster
from .config import Config
from .controls import kill_switch_set, spend_reason
from .events import Finding
from .notify import enqueue
from .state import State

BUDGET_KV = "investigator:budget_notified"
SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2}


@dataclass(frozen=True)
class Trigger:
    kind: str            # tier1 | finding | cluster | manual | retry
    alert_kind: str      # service_down | restart_loop | container_down | oom_kill | finding:<rule> | cluster | manual
    severity: str
    source: str
    signature: str
    title: str
    payload: dict
    alert_id: int | None = None
    retry_of: int | None = None
    suspicious: bool = False  # a cluster whose text addresses an AI reader: recorded, never sent to a model


@dataclass(frozen=True)
class TriggerResult:
    id: int | None  # None only when no row is written
    status: str     # queued | skipped | ignored (no row) | error (no row)
    reason: str


def tier1_trigger(source: str, alert_kind: str, title: str, message: str, alert_id: int | None) -> Trigger:
    """A crash, the restart loop that follows it, and its OOM kill share one signature."""
    return Trigger("tier1", alert_kind, "high", source, f"tier1:{source}", title,
                   {"alert": title, "message": message}, alert_id)


def finding_trigger(f: Finding, alert_id: int | None) -> Trigger:
    payload = {"finding": f.rule, "subject": f.subject, "count": f.count, "summary": f.summary, "samples": list(f.samples)}
    return Trigger("finding", f"finding:{f.rule}", f.severity, f.source, f"finding:{f.rule}:{f.source}:{f.subject}",
                   f"{f.rule}: {f.subject}", payload, alert_id)


def cluster_trigger(c: Cluster, severity: str, suspicious: bool = False) -> Trigger:
    payload = {"cluster_id": c.id, "template": c.template, "count": c.count, "samples": list(c.samples)}
    return Trigger("cluster", "cluster", severity, c.source, c.id, f"Cluster {c.id} in {c.source}", payload,
                   suspicious=suspicious)


def manual_trigger(signature: str, source: str, title: str, payload: dict) -> Trigger:
    return Trigger("manual", "manual", "high", source, signature, title, payload)


def _in_policy(config: Config, t: Trigger) -> bool:
    policy = config.investigator.triggers  # type: ignore[union-attr]
    if t.kind == "tier1":
        return t.alert_kind in policy.tier1
    if t.kind in ("manual", "retry"):
        return True  # not subject to the policy
    floor = {"finding": policy.findings_min_severity, "cluster": policy.clusters_min_severity}.get(t.kind)
    if floor is None:
        return False  # an unknown kind writes no row
    return SEVERITY_RANK.get(t.severity, -1) >= SEVERITY_RANK.get(floor, 99)


def trigger(config: Config, state: State, t: Trigger, now: datetime) -> TriggerResult:
    """Apply the intake policy and record the decision. Never raises."""
    try:
        return _decide(config, state, t, now)
    except Exception as e:  # noqa: BLE001 - a failed trigger must never cost the alert or the cycle
        print(f"logwatch: could not record a trigger: {type(e).__name__}: {e}", file=sys.stderr)
        return TriggerResult(None, "error", type(e).__name__)


def _decide(config: Config, state: State, t: Trigger, now: datetime) -> TriggerResult:
    ic = config.investigator
    if ic is None or not ic.enabled:
        return TriggerResult(None, "ignored", "disabled")
    if not _in_policy(config, t):
        return TriggerResult(None, "ignored", "policy")

    def record(status: str, reason: str = "") -> TriggerResult:
        stored = {**t.payload, "alert_kind": t.alert_kind, "severity": t.severity}  # a retry repeats both
        id_ = state.add_investigation(t.signature, t.kind, t.source, t.title, stored, now, status=status,
                                      reason=reason, alert_id=t.alert_id, retry_of=t.retry_of)
        return TriggerResult(id_, status, reason)

    if kill_switch_set(config):
        return record("skipped", "kill_switch")
    if t.suspicious:
        return record("skipped", "suspicious")

    over = spend_reason(config, state, now)
    if over is not None:
        if not state.get_kv(BUDGET_KV):
            enqueue(state, "Investigator budget reached", over, "low")
            state.set_kv(BUDGET_KV, "1")
        return record("skipped", "budget")
    if state.get_kv(BUDGET_KV):
        state.set_kv(BUDGET_KV, "")  # the budget has room again: the next exhaustion notifies once more

    if t.kind not in ("manual", "retry"):
        joined = state.active_for_source(t.source, now - timedelta(seconds=ic.coalesce_s))
        if joined is not None:
            return record("skipped", f"coalesced:{joined.id}")
        if state.ran_for_signature(t.signature, now - timedelta(seconds=ic.cooldown_s)):
            return record("skipped", "cooldown")
    if state.started_since(now - timedelta(hours=24)) >= ic.max_per_day:
        return record("skipped", "max_per_day")
    return record("queued")
