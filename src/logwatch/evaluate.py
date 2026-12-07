"""The live eval: replay the investigator fixtures against the real model and score the verdicts.

Never run from CI or tests with a real client. The CLI refuses without --live and --max-usd, and run_live stops
before any run whose worst case would pass the cap. Spend is the sum of the runs' own cost_usd, plus the Tier 2
calls, priced with the investigator's prices.
"""
from __future__ import annotations

import json
import tempfile
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path

from .config import Config
from .controls import call_cost_usd, worst_case_run_usd
from .llm import LLMClient, ToolClient, classify
from .replay import replay_investigation
from .report import _plain
from .worker import _write_private

NOT_CONFIGURED = "Tier 2 not configured"


@dataclass
class FixtureScore:
    name: str
    runs: int  # replays executed
    cause_correct: int
    evidence_valid: int
    evidence_total: int
    tool_calls: list[int]
    input_tokens: int
    output_tokens: int
    cost_usd: float
    passed: int  # replays with no problems
    investigator_categories: list[str]  # one per scored run
    tier2_categories: list[str]  # one per remainder cluster, or [NOT_CONFIGURED]
    cause_total: int = -1  # runs with an expected category; -1 means every scored run
    notes: list[str] = field(default_factory=list)


def _ratio(num: int, den: int) -> str:
    return f"{num}/{den} ({100 * num / den:.0f}%)" if den else "n/a"


def _scored(s: FixtureScore) -> int:
    return len(s.investigator_categories)


def render_scorecard(scores: list[FixtureScore], spent: float, max_usd: float, stopped_early: bool) -> str:
    out = ["# Live eval scorecard", "",
           f"Spent ${spent:.4f} of the ${max_usd:.2f} cap.",
           f"Status: {'stopped early: the next run could have passed the cap, or a run failed' if stopped_early else 'complete'}.",
           "", "## Per fixture", "",
           "| Fixture | Runs | Cause accuracy | Evidence validity | Mean tool calls | Tokens in/out | Cost | Pass |",
           "|---|---|---|---|---|---|---|---|"]
    for s in scores:
        mean = f"{sum(s.tool_calls) / len(s.tool_calls):.1f}" if s.tool_calls else "n/a"
        den = s.cause_total if s.cause_total >= 0 else _scored(s)
        out.append(f"| {_plain(s.name)} | {s.runs} | {_ratio(s.cause_correct, den)} | "
                   f"{_ratio(s.evidence_valid, s.evidence_total)} | {mean} | {s.input_tokens}/{s.output_tokens} | "
                   f"${s.cost_usd:.4f} | {_ratio(s.passed, s.runs)} |")
    out += ["", "## Investigator and Tier 2 side by side", "",
            "| Fixture | Investigator (per run) | Tier 2 digest (per cluster) |", "|---|---|---|"]
    for s in scores:
        inv = ", ".join(_plain(c, 40) for c in s.investigator_categories) or "none"
        t2 = ", ".join(_plain(c, 60) for c in s.tier2_categories) or "no remainder clusters"
        out.append(f"| {_plain(s.name)} | {inv} | {t2} |")
    notes = [(s.name, n) for s in scores for n in s.notes]
    if notes:
        out += ["", "## Notes", ""] + [f"- {_plain(name)}: {_plain(n, 400)}" for name, n in notes]
    return "\n".join(out) + "\n"


def _tier2(clusters, tier2: LLMClient | None, ic, spent_ok: bool) -> tuple[list[str], float]:
    """The Tier 2 categories for a fixture's remainder clusters and what the calls cost."""
    if tier2 is None:
        return [NOT_CONFIGURED], 0.0
    if not clusters:
        return [], 0.0
    if not spent_ok:
        return ["skipped: cap reached"], 0.0
    usage: list = []
    with tempfile.TemporaryDirectory(prefix="logwatch-eval-audit-") as tmp:
        try:
            result = classify(clusters, tier2, Path(tmp), usage)
        except Exception as e:  # a failed Tier 2 call must not cost the investigator scores
            return [f"error: {type(e).__name__}"], 0.0
    take = getattr(tier2, "take_usage", None)
    cost = sum(call_cost_usd(ic, u) for u, _ in usage)
    if not usage and callable(take):
        cost = sum(call_cost_usd(ic, u) for u in take())
    if result is None:
        return ["unavailable"], cost
    by_id = {c.cluster_id: c.category for c in result}
    return [by_id.get(c.id, "unclassified") for c in clusters], cost


def run_live(config: Config, fixtures: Path, rules: Path, runs: int, max_usd: float,
             client: ToolClient, tier2: LLMClient | None, out_dir: Path, only: str | None = None) -> Path:
    """Replay each fixture `runs` times against `client`. Returns the scorecard.md path; scorecard.json is beside it."""
    ic = config.investigator
    assert ic is not None
    worst = worst_case_run_usd(ic)
    spent = 0.0
    stopped = False
    scores: list[FixtureScore] = []
    for fx in sorted(Path(fixtures).glob("*/investigator.json")):
        name = fx.parent.name
        if only is not None and name != only:
            continue
        spec = json.loads(fx.read_text()).get("expect", {})
        expects = [spec] if isinstance(spec, dict) else list(spec)
        s = FixtureScore(name, 0, 0, 0, 0, [], 0, 0, 0.0, 0, [], [], cause_total=0)
        scores.append(s)
        tier2_done = False
        for _ in range(runs):
            if spent + worst * max(1, len(expects)) > max_usd + 1e-9:
                stopped = True
                break
            try:
                rep = replay_investigation(fx.parent, rules, client=client, investigator=ic)
            except Exception as e:  # keep the scores so far
                s.notes.append(f"replay failed: {type(e).__name__}")
                stopped = True
                break
            s.runs += 1
            s.passed += 0 if rep.problems else 1
            s.notes += rep.problems
            for i, r in enumerate(rep.results):
                spent += r.cost_usd
                s.cost_usd += r.cost_usd
                s.input_tokens += r.input_tokens
                s.output_tokens += r.output_tokens
                s.tool_calls.append(len(r.calls))
                cat = (r.verdict or {}).get("cause_category") or "none"
                s.investigator_categories.append(cat)
                want = (expects[min(i, len(expects) - 1)] if expects else {}).get("cause_category")
                if want is not None:
                    s.cause_total += 1
                    s.cause_correct += 1 if cat == want else 0
                sub = rep.evidence_submitted[i] if i < len(rep.evidence_submitted) else 0
                s.evidence_total += sub
                s.evidence_valid += len((r.verdict or {}).get("evidence", [])) if sub else 0
            if not tier2_done:
                tier2_done = True
                s.tier2_categories, extra = _tier2(rep.clusters, tier2, ic, spent < max_usd)
                spent += extra
                s.cost_usd += extra
        if stopped:
            break
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    target = Path(out_dir) / stamp
    md = target / "scorecard.md"
    _write_private(md, render_scorecard(scores, spent, max_usd, stopped))
    _write_private(target / "scorecard.json", json.dumps(
        {"spent_usd": spent, "max_usd": max_usd, "stopped_early": stopped, "runs": runs,
         "fixtures": [asdict(s) for s in scores]}, indent=1))
    return md
