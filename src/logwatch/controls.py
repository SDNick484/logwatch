"""Governance controls: the kill switch, the cost estimate, and the hard daily budget.

Intake, the worker, and the supervisor all decide through these functions, so there is one place to change.
"""
from __future__ import annotations

from datetime import datetime, timedelta
from pathlib import Path

from .config import Config, InvestigatorConfig
from .state import State, token_count

PURPOSE = "investigate"


def kill_switch_set(config: Config) -> bool:
    """True when the investigator must not run: block absent, disabled, or the kill file exists."""
    ic = config.investigator
    if ic is None or not ic.enabled:
        return True
    if not ic.kill_file:
        return False
    try:
        return Path(ic.kill_file).exists()
    except OSError:
        return True  # fail closed: a control that cannot be read counts as set


def call_cost_usd(ic: InvestigatorConfig, usage: dict) -> float:
    """Estimated dollars for one model call, from the prices in config."""
    def n(key: str) -> int:
        return token_count(usage, key)

    return (
        n("input_tokens") * ic.price_input_per_mtok
        + n("cache_creation_input_tokens") * ic.price_cache_write_per_mtok
        + n("cache_read_input_tokens") * ic.price_cache_read_per_mtok
        + n("output_tokens") * ic.price_output_per_mtok
    ) / 1_000_000


def worst_case_run_usd(ic: InvestigatorConfig) -> float:
    """The most one run can cost: the input cap priced as cache writes plus the output cap."""
    return (ic.max_input_tokens * ic.price_cache_write_per_mtok + ic.max_output_tokens * ic.price_output_per_mtok) / 1_000_000


def spend_reason(config: Config, state: State, now: datetime) -> str | None:
    """Why spending is capped now (input tokens, output tokens, or daily_usd over a rolling 24 hours), or None."""
    ic = config.investigator
    if ic is None:
        return None
    day_ago = now - timedelta(hours=24)
    tin, tout = state.usage_totals(PURPOSE, day_ago)
    if tin >= ic.daily_input_tokens:
        return f"the daily input token cap is reached ({tin} of {ic.daily_input_tokens} tokens in the last 24 hours)"
    if tout >= ic.daily_output_tokens:
        return f"the daily output token cap is reached ({tout} of {ic.daily_output_tokens} tokens in the last 24 hours)"
    spent = state.spend_usd(PURPOSE, day_ago)
    worst = worst_case_run_usd(ic)
    if spent + worst > ic.daily_usd + 1e-9:
        return (f"daily_usd would be exceeded (${spent:.2f} spent in the last 24 hours plus ${worst:.2f} "
                f"worst case for one run is over ${ic.daily_usd:.2f})")
    return None


def budget_reason(config: Config, state: State, now: datetime) -> str | None:
    """Why no investigation may start now: a spend cap, or max_per_day. None when one may."""
    over = spend_reason(config, state, now)
    if over is not None:
        return over
    ic = config.investigator
    if ic is None:
        return None
    started = state.started_since(now - timedelta(hours=24))
    if started >= ic.max_per_day:
        return f"max_per_day is reached ({started} of {ic.max_per_day} investigations started in the last 24 hours)"
    return None
