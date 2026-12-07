"""The live eval: replay the investigator fixtures against the real model and score the verdicts.

Never run from CI or tests with a real client. The CLI refuses without --live and --max-usd, and run_live stops
before any run whose worst case would pass the cap. Spend is the sum of the runs' own cost_usd, plus the Tier 2
calls, priced with the investigator's prices.
"""
from __future__ import annotations

import json
import math
import os
import tempfile
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path

from .config import Config
from .controls import worst_case_run_usd
from .llm import BATCH_SIZE, MAX_TOKENS, LLMClient, ToolClient, build_request, classify
from .replay import replay_investigation
from .report import _plain
from .worker import _write_private

NOT_CONFIGURED = "Tier 2 not configured"
TIER2_PRICE_IN = 0.10  # USD per million tokens: the published Claude Haiku 5.5 rates
TIER2_PRICE_OUT = 0.50
SKIPPED = "skipped: cap reached"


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
    cause_total: int | None = None  # results with an expected category; None means every scored result
    notes: list[str] = field(default_factory=list)
    run_rows: list[dict] = field(default_factory=list)  # one per scored result, for the per-run table
    upper_bound: bool = False  # a replay failed and was charged its worst case


def _ratio(num: int, den: int) -> str:
    return f"{num}/{den} ({100 * num / den:.0f}%)" if den else "n/a"


def _scored(s: FixtureScore) -> int:
    return len(s.investigator_categories)


def render_scorecard(scores: list[FixtureScore], spent: float, max_usd: float, stopped_early: bool,
                     tier2_prices: tuple[float, float] | None = None) -> str:
    out = ["# Live eval scorecard", "",
           f"Spent ${spent:.4f} of the ${max_usd:.2f} cap"
           + (" (an upper bound: a failed replay was charged its worst case)." if any(s.upper_bound for s in scores) else "."),
           f"Status: {'stopped early: the next run could have passed the cap, or a run failed' if stopped_early else 'complete'}.",
           *([f"Tier 2 cost is an estimate at ${tier2_prices[0]:g}/${tier2_prices[1]:g} per MTok (input/output)."]
             if tier2_prices else []),
           "", "## Per fixture", "",
           "| Fixture | Runs | Cause accuracy | Evidence validity | Mean tool calls | Tokens in/out | Cost | Pass (per replay) |",
           "|---|---|---|---|---|---|---|---|"]
    for s in scores:
        mean = f"{sum(s.tool_calls) / len(s.tool_calls):.1f}" if s.tool_calls else "n/a"
        den = s.cause_total if s.cause_total is not None else _scored(s)
        out.append(f"| {_plain(s.name)} | {s.runs} | {_ratio(s.cause_correct, den)} | "
                   f"{_ratio(s.evidence_valid, s.evidence_total)} | {mean} | {s.input_tokens}/{s.output_tokens} | "
                   f"${s.cost_usd:.4f} | {_ratio(s.passed, s.runs)} |")
    out += ["", "## Investigator and Tier 2 side by side", "",
            "| Fixture | Investigator (per run) | Tier 2 digest (per cluster) |", "|---|---|---|"]
    for s in scores:
        inv = ", ".join(_plain(c, 40) for c in s.investigator_categories) or "none"
        t2 = ", ".join(_plain(c, 60) for c in s.tier2_categories) or "no remainder clusters"
        out.append(f"| {_plain(s.name)} | {inv} | {t2} |")
    for s in scores:
        if len(s.run_rows) > 1:
            out += ["", f"### Runs: {_plain(s.name)}", "",
                    "| Run | Category | Correct | Evidence validated/submitted | Tool calls | Tokens in/out | Cost | Pass |",
                    "|---|---|---|---|---|---|---|---|"]
            for r in s.run_rows:
                ok = {True: "yes", False: "no", None: "n/a"}[r["correct"]]
                out.append(f"| {r['run']} | {_plain(r['category'], 40)} | {ok} | {r['evidence_valid']}/{r['evidence_submitted']} | "
                           f"{r['tool_calls']} | {r['input_tokens']}/{r['output_tokens']} | ${r['cost_usd']:.4f} | "
                           f"{'yes' if r['passed'] else 'no'} |")
    notes = [(s.name, n) for s in scores for n in s.notes]
    if notes:
        out += ["", "## Notes", ""] + [f"- {_plain(name)}: {_plain(n, 400)}" for name, n in notes]
    return "\n".join(out) + "\n"


def _tier2_reservation(clusters, prices: tuple[float, float]) -> float:
    """Worst case for classifying these clusters: per batch, the request (estimated at 3 bytes a token) plus the
    full reply, doubled because a transport error is retried once."""
    total = 0.0
    for i in range(0, len(clusters), BATCH_SIZE):
        system, user = build_request(clusters[i : i + BATCH_SIZE])
        est_in = math.ceil(len(system.encode()) / 3) + math.ceil(len(user.encode()) / 3)
        total += 2 * (est_in * prices[0] + MAX_TOKENS * prices[1]) / 1_000_000
    return total


def _usage_cost(usage: list, prices: tuple[float, float]) -> float:
    def n(u: dict, key: str) -> int:
        v = u.get(key, 0) if isinstance(u, dict) else 0
        return v if isinstance(v, int) and not isinstance(v, bool) and v > 0 else 0

    return sum((n(u, "input_tokens") + n(u, "cache_creation_input_tokens") + n(u, "cache_read_input_tokens")) * prices[0]
               + n(u, "output_tokens") * prices[1] for u, _ in usage) / 1_000_000


def _tier2(clusters, tier2: LLMClient | None, prices: tuple[float, float], room: float) -> tuple[list[str], float]:
    """The Tier 2 categories for a fixture's remainder clusters and what the calls cost.

    `room` is what is left under the cap: Tier 2 runs only when its worst case fits in it.
    """
    if tier2 is None:
        return [NOT_CONFIGURED], 0.0
    if not clusters:
        return [], 0.0
    if _tier2_reservation(clusters, prices) > room + 1e-9:
        return [SKIPPED], 0.0
    usage: list = []
    result = None
    err = None
    with tempfile.TemporaryDirectory(prefix="logwatch-eval-audit-") as tmp:
        try:
            result = classify(clusters, tier2, Path(tmp), usage)
        except Exception as e:  # a failed Tier 2 call must not cost the investigator scores
            err = type(e).__name__
    cost = _usage_cost(usage, prices)  # usage is filled in place, so completed batches are charged even on error
    if err:
        return [f"error: {err}"], cost
    if result is None:
        return ["unavailable"], cost
    by_id = {c.cluster_id: c.category for c in result}
    return [by_id.get(c.id, "unclassified") for c in clusters], cost


def run_live(config: Config, fixtures: Path, rules: Path, runs: int, max_usd: float,
             client: ToolClient, tier2: LLMClient | None, out_dir: Path, only: str | None = None,
             tier2_prices: tuple[float, float] = (TIER2_PRICE_IN, TIER2_PRICE_OUT)) -> Path:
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
                charge = worst * max(1, len(expects))  # its spend is unknown: assume the worst
                spent += charge
                s.cost_usd += charge
                s.upper_bound = True
                s.notes.append(f"replay failed: {type(e).__name__}; charged its worst case ${charge:.4f}")
                stopped = True
                break
            s.runs += 1
            ok_run = not rep.problems
            s.passed += 1 if ok_run else 0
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
                valid = len((r.verdict or {}).get("evidence", [])) if sub else 0
                s.evidence_total += sub
                s.evidence_valid += valid
                s.run_rows.append({"run": len(s.run_rows) + 1, "category": cat,
                                   "correct": None if want is None else cat == want,
                                   "evidence_valid": valid, "evidence_submitted": sub, "tool_calls": len(r.calls),
                                   "input_tokens": r.input_tokens, "output_tokens": r.output_tokens,
                                   "cost_usd": r.cost_usd, "passed": ok_run})
            if not tier2_done:
                tier2_done = True
                s.tier2_categories, extra = _tier2(rep.clusters, tier2, tier2_prices, max_usd - spent)
                spent += extra
                s.cost_usd += extra
        if stopped:
            break
    upper = any(s.upper_bound for s in scores)
    base = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    Path(out_dir).mkdir(parents=True, exist_ok=True)
    for attempt in range(100):
        target = Path(out_dir) / (base if attempt == 0 else f"{base}-{os.urandom(2).hex()}")
        try:
            target.mkdir(exist_ok=False)
            break
        except FileExistsError:
            continue
    else:
        raise OSError("could not create a unique scorecard directory")
    md = target / "scorecard.md"
    _write_private(md, render_scorecard(scores, spent, max_usd, stopped, tier2_prices if tier2 is not None else None))
    _write_private(target / "scorecard.json", json.dumps(
        {"spent_usd": spent, "spent_is_upper_bound": upper, "max_usd": max_usd, "stopped_early": stopped, "runs": runs,
         "tier2_price_per_mtok": {"input": tier2_prices[0], "output": tier2_prices[1]},
         "fixtures": [asdict(s) for s in scores]}, indent=1))
    return md
