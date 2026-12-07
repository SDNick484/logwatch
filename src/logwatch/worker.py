"""The investigate-worker: one claimed investigation, fenced by its run token and bounded by its budgets.

`logwatch investigate-worker <config> <id> <run_token>` loads the config, opens the database, confirms the
row is `running` with this token, runs the tool loop, and finishes with a compare-and-set. If the
compare-and-set matches nothing, the row was taken away while the worker ran (recovered, timed out, or
killed): the transcript is written and marked superseded, and nothing is sent or remembered. That is what
makes "never notify twice" hold across a service crash.

The worker needs only the investigator's model key. It never reads the notification or Cloudflare tokens,
and the key lives only in the HTTP header: it is never written to a report, a transcript, or the database.
"""
from __future__ import annotations

import json
import os
import secrets
import sqlite3
import sys
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, TextIO

from .config import Config, ConfigError, load_config
from .controls import PURPOSE, budget_reason, call_cost_usd, kill_switch_set, spend_reason
from .investigate import MAX_QUESTION, SYSTEM_PROMPT, InvestigatorDeps, enabled, first_message, flags
from .llm import AnthropicToolClient, LoopLimits, LoopOutcome, run_tool_loop
from .notify import enqueue
from .rules import RuleSet
from .services import OpenRCProbe
from .state import Investigation, State
from .tools import REGISTRY, Outbound, ToolContext, ToolResult
from .verdict import CallRecord, memory_row, render_notification, render_report, schema_errors, validate_verdict

STALE_AFTER = timedelta(minutes=30)
TRANSCRIPT_MODE = 0o640
BUDGET_REASONS = ("tool_budget", "input_cap", "output_cap", "max_turns", "max_seconds", "deadline")


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


@dataclass
class RunResult:
    status: str  # done or failed; empty when fenced before the run began
    reason: str
    outcome: str  # complete, budget_exhausted, kill_switch, fallback; empty unless done
    verdict: dict | None
    report_path: str
    transcript_path: str
    input_tokens: int
    output_tokens: int
    cost_usd: float
    calls: list[CallRecord] = field(default_factory=list)
    fenced: bool = False  # the finish matched no row: nothing was sent or remembered


def outcome_of(reason: str) -> str:
    """The done outcome for why the loop ended (reason "note" with a valid verdict is complete)."""
    if reason == "note":
        return "complete"
    if reason in BUDGET_REASONS:
        return "budget_exhausted"
    if reason == "kill_switch":
        return "kill_switch"
    return "fallback"  # invalid_verdict, malformed_response, model_mismatch, end_turn, stop:*, error:*


def _write_private(path: Path, text: str) -> None:
    """Write a file readable by the owner and group only, whatever the umask."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, TRANSCRIPT_MODE)
    try:
        os.fchmod(fd, TRANSCRIPT_MODE)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            fd = -1
            f.write(text)
    finally:
        if fd != -1:
            os.close(fd)


def _fenced() -> RunResult:
    return RunResult("", "fenced", "", None, "", "", 0, 0, 0.0, [], True)


def _finish(state: State, inv: Investigation, run_token: str, **kw: Any) -> bool:
    """The compare-and-set. A database error counts as not finished: nothing is sent for a row we could not close."""
    try:
        return state.finish(inv.id, run_token, **kw)
    except sqlite3.Error as e:
        print(f"logwatch: investigation {inv.id}: could not record the outcome: {type(e).__name__}: {e}", file=sys.stderr)
        return False


def execute(config: Config, state: State, deps: InvestigatorDeps, inv_id: int, run_token: str, *,
            question: str | None = None, now: Callable[[], datetime] = utcnow) -> RunResult:
    """Run one claimed investigation to its end. Never raises (KeyboardInterrupt aside).

    question: the owner's words for a manual request. Never stored: it is redacted and escaped into the
    first message and so appears, in that form only, in the transcript.

    Any unexpected error fails the row with error:<Type> through the compare-and-set, so a row this worker
    holds is never left running.
    """
    try:
        return _execute(config, state, deps, inv_id, run_token, question, now)
    except Exception as e:  # noqa: BLE001 - the last line of defence for the queue
        print(f"logwatch: investigation {inv_id} failed: {type(e).__name__}: {e}", file=sys.stderr)
        return fail_own(state, inv_id, run_token, f"error:{type(e).__name__}")


def fail_own(state: State, inv_id: int, run_token: str, reason: str) -> RunResult:
    """Fail a row this worker holds (compare-and-set). Fenced when it no longer holds it."""
    try:
        ok = state.finish(inv_id, run_token, status="failed", reason=reason, outcome="", now=utcnow())
    except sqlite3.Error as e:
        print(f"logwatch: investigation {inv_id}: could not record the failure: {type(e).__name__}: {e}", file=sys.stderr)
        ok = False
    if not ok:
        return _fenced()
    return RunResult("failed", reason, "", None, "", "", 0, 0, 0.0)


def _execute(config: Config, state: State, deps: InvestigatorDeps, inv_id: int, run_token: str,
             question: str | None, now: Callable[[], datetime]) -> RunResult:
    inv = state.get_investigation(inv_id)
    if inv is None or inv.status != "running" or inv.run_token != run_token or not run_token:
        return _fenced()
    ic = config.investigator
    start = now()
    if ic is None or deps.client is None:
        reason = "disabled" if ic is None else "no-key"
        _finish(state, inv, run_token, status="failed", reason=reason, outcome="", now=start)
        return RunResult("failed", reason, "", None, "", "", 0, 0, 0.0)

    transcript_path = Path(config.state_dir) / "audit" / "investigations" / f"inv-{inv.id}.json"
    report_path = Path(config.report_dir) / "investigations" / f"{start.date().isoformat()}-inv-{inv.id}.md"
    outbound = Outbound(ic.max_tool_result_chars, flags(deps.rules))
    known = {}
    is_cluster = inv.kind == "cluster" or (inv.kind == "retry" and inv.payload.get("alert_kind") == "cluster")
    if is_cluster and isinstance(inv.payload.get("cluster_id"), str):
        known[inv.payload["cluster_id"]] = (inv.source, str(inv.payload.get("template", "")))
    ctx = ToolContext(config, state, deps.probe, start, outbound, known, ic.context_bytes, deps.windows, inv.alert_id)
    records: list[CallRecord] = []
    raw_calls: list[dict] = []
    usage_log: list[dict] = []

    def run_tool(name: str, args: Any) -> ToolResult:
        res = REGISTRY.call(ctx, name, args)
        n = len(records) + 1
        # A refused call's arguments never reach a report; the transcript keeps them as the model sent them.
        records.append(CallRecord(n, name, None if res.is_error else args, res))
        raw_calls.append({"call": n, "name": name, "args": args, "is_error": res.is_error, "result": res.text})
        return ToolResult(f"call {n}\n{res.text}", res.plain, res.data, res.is_error)

    def on_usage(usage: dict) -> None:
        cost = call_cost_usd(ic, usage)
        usage_log.append({"usage": usage, "cost_usd": cost})
        try:
            state.add_usage(now(), PURPOSE, ic.model, usage, str(transcript_path), cost_usd=cost)
        except sqlite3.Error as e:
            print(f"logwatch: investigation {inv.id}: could not record usage: {type(e).__name__}: {e}", file=sys.stderr)

    def should_stop() -> str | None:
        if kill_switch_set(config):
            return "kill_switch"
        if inv.deadline is not None and now() >= inv.deadline:
            return "deadline"
        try:
            row = state.get_investigation(inv.id)
        except sqlite3.Error:
            return None  # a busy database is not a reason to stop; the finish decides
        if row is None or row.status != "running" or row.run_token != run_token:
            return "fenced"  # taken away (recovered, timed out, killed): stop spending
        return None

    first = first_message(config, inv, outbound, question)
    try:
        loop = run_tool_loop(
            deps.client,
            model=ic.model,
            effort=ic.effort,
            system=SYSTEM_PROMPT,
            tools=REGISTRY.definitions(),
            first_message=first,
            execute=run_tool,
            limits=LoopLimits(ic.max_turns, ic.max_seconds, ic.max_input_tokens, ic.max_output_tokens, ic.max_tool_calls),
            on_usage=on_usage,
            clock=deps.clock,
            should_stop=should_stop,
            validate=schema_errors,
            prompt_cache=ic.prompt_cache,
        )
    except Exception as e:  # noqa: BLE001 - a broken run is a fallback report, never a crash
        print(f"logwatch: investigation {inv.id} failed: {type(e).__name__}: {e}", file=sys.stderr)
        loop = LoopOutcome(note=None, reason=f"error:{type(e).__name__}")

    verdict = validate_verdict(loop.note, records, outbound.flagged) if loop.reason == "note" else None
    outcome = outcome_of(loop.reason) if loop.reason != "note" or verdict is not None else "fallback"
    reason = "" if outcome == "complete" else (loop.reason if loop.reason != "note" else "invalid_verdict")
    cost = sum(u["cost_usd"] for u in usage_log)
    tokens = (loop.input_tokens, loop.output_tokens)
    # The title can carry a finding's subject (an address, an email): reports and messages get it cleaned,
    # with the same stand-ins the model saw.
    shown = replace(inv, title=outbound.clean(inv.title))

    status, report = "done", ""
    if loop.reason == "fenced":
        ok = False  # the row is no longer ours: no report, no finish, nothing sent
        status, outcome = "", ""
    else:
        try:
            report_path.parent.mkdir(parents=True, exist_ok=True)
            report_path.write_text(render_report(shown, verdict, outcome, records, tokens, cost), encoding="utf-8")
            report = str(report_path)
        except OSError as e:
            print(f"logwatch: investigation {inv.id}: could not write the report: {e}", file=sys.stderr)
            status, reason, outcome = "failed", "error:report_write", ""
        except Exception as e:  # noqa: BLE001 - a rendering bug fails the row, never strands it
            print(f"logwatch: investigation {inv.id}: could not render the report: {type(e).__name__}: {e}", file=sys.stderr)
            status, reason, outcome = "failed", f"error:{type(e).__name__}", ""
    finished = now()
    if loop.reason != "fenced":
        ok = _finish(state, inv, run_token, status=status, reason=reason, outcome=outcome, now=finished,
                     verdict=verdict if status == "done" else None, report_path=report,
                     transcript_path=str(transcript_path), input_tokens=tokens[0], output_tokens=tokens[1], cost_usd=cost)
    if not ok and report:
        try:
            report_path.unlink()  # a superseded run leaves no report that nothing points to
        except OSError:
            pass

    transcript = {
        "investigation": inv.id,
        "run_token": run_token,
        "kind": inv.kind,
        "source": inv.source,
        "signature": outbound.clean(inv.signature),  # a finding's subject can be an address
        "model": ic.model,
        "started": start.isoformat(),
        "finished": finished.isoformat(),
        "superseded": not ok,
        "status": status,
        "reason": reason,
        "outcome": outcome,
        "loop_reason": loop.reason,
        "exchanges": loop.exchanges,
        "calls": raw_calls,
        "tool_calls": loop.tool_calls,
        "rejected_calls": loop.rejected_calls,
        "repairs": loop.repairs,
        "refusal_category": loop.refusal_category,
        "flagged": outbound.flagged,
        "usage": usage_log,
        "input_tokens": tokens[0],
        "output_tokens": tokens[1],
        "cost_usd": cost,
        "submitted": loop.note,
        "verdict": verdict,
        "report_path": report,
    }
    try:
        _write_private(transcript_path, json.dumps(transcript, indent=1, default=str))
    except OSError as e:
        print(f"logwatch: investigation {inv.id}: could not write the transcript: {e}", file=sys.stderr)

    result = RunResult(status, reason, outcome, verdict if status == "done" else None, report, str(transcript_path),
                       tokens[0], tokens[1], cost, records, not ok)
    if not ok or status != "done":
        return result
    # The row is finished: from here a failure costs only what failed. Memory and the message are independent.
    try:
        rule_names = deps.rules.names() if deps.rules is not None else set()
        row = memory_row(inv, verdict, outcome, rule_names, {s.name for s in config.sources}, start.date().isoformat(),
                         flagged=outbound.flagged)
        if row is not None:
            state.add_memory(*row)
    except Exception as e:  # noqa: BLE001
        print(f"logwatch: investigation {inv.id}: could not record memory: {type(e).__name__}: {e}", file=sys.stderr)
    if outcome != "kill_switch":  # the owner stopped it; the report is on disk
        try:
            title, body = render_notification(shown, verdict, outcome, report)
            enqueue(state, title, body, "low")
        except Exception as e:  # noqa: BLE001
            print(f"logwatch: investigation {inv.id}: could not queue the notification: {type(e).__name__}: {e}", file=sys.stderr)
    return result


def claim(state: State, inv: Investigation, owner: str, max_seconds: int, now: datetime) -> str | None:
    """Claim a queued row with a fresh run token; None when another row is running or it is no longer queued."""
    token = secrets.token_hex(16)
    if state.claim(inv.id, token, owner, now + timedelta(seconds=max_seconds), now):
        return token
    return None


def next_queued(config: Config, state: State, now: datetime) -> Investigation | None:
    """The oldest queued row that may start now. Shared by the supervisor and run_next_in_process.

    On the way, queued rows older than 30 minutes become skipped/stale, and rows the budget no longer
    allows become skipped/budget or skipped/max_per_day (checked before claiming: a row is claimed only
    when one more run fits). The caller checks the kill switch first, so a set switch keeps the queue.
    """
    for inv in state.queued():
        if now - inv.requested > STALE_AFTER:
            state.set_status(inv.id, "skipped", "stale", now)
            continue
        if budget_reason(config, state, now) is not None:
            why = "budget" if spend_reason(config, state, now) is not None else "max_per_day"
            state.set_status(inv.id, "skipped", why, now)
            continue
        return inv
    return None


def run_next_in_process(config: Config, state: State, deps: InvestigatorDeps | None, now: datetime,
                        utcnow: Callable[[], datetime] | None = None) -> RunResult | None:
    """Claim the oldest queued row (owner "service") and run it in this process.

    The service and `logwatch once investigate` run workers as child processes through the supervisor;
    this in-process path remains for tests of the conversation, with the same queue rules (next_queued).
    Nothing is claimed while another row runs or while the kill switch is set.
    """
    if deps is None or not enabled(config) or kill_switch_set(config) or state.running():
        return None
    ic = config.investigator
    assert ic is not None
    inv = next_queued(config, state, now)
    if inv is None:
        return None
    token = claim(state, inv, "service", ic.max_seconds, now)
    if token is None:
        return None
    return execute(config, state, deps, inv.id, token, now=utcnow or (lambda: now))


def main(argv: list[str], env: Mapping[str, str] = os.environ, stdin: TextIO | None = sys.stdin) -> int:
    """`investigate-worker <config> <id> <run_token>`. 0 when the run finished done, 1 otherwise, 2 on usage errors.

    An optional owner question is read from stdin (at most 500 characters) when stdin is not a terminal.
    """
    if len(argv) != 3:
        print("usage: logwatch investigate-worker <config> <id> <run_token>", file=sys.stderr)
        return 2
    config_path, raw_id, token = argv
    try:
        inv_id = int(raw_id)
        config = load_config(Path(config_path))
    except (ValueError, ConfigError, OSError) as e:
        print(f"logwatch: investigate-worker: {e}", file=sys.stderr)
        return 2
    question: str | None = None
    try:
        if stdin is not None and not stdin.isatty():
            question = stdin.read(MAX_QUESTION + 1)
    except (OSError, ValueError):
        question = None
    # From here the database is reachable: every exit fails the row this token holds, so none is stranded.
    state = State(Path(config.state_dir) / "logwatch.db", busy_timeout_s=10.0)
    try:
        inv = state.get_investigation(inv_id)
        if inv is None or inv.status != "running" or inv.run_token != token:
            print(f"logwatch: investigate-worker: investigation {inv_id} is not running under this token", file=sys.stderr)
            return 1
        ic = config.investigator
        if ic is None or not ic.enabled:
            fail_own(state, inv_id, token, "error:disabled")
            print("logwatch: investigate-worker: the investigator is not enabled", file=sys.stderr)
            return 2
        if question is not None and len(question) > MAX_QUESTION:
            fail_own(state, inv_id, token, "error:question")
            print(f"logwatch: investigate-worker: the question is longer than {MAX_QUESTION} characters", file=sys.stderr)
            return 1
        if question is not None and not question.strip():
            question = None
        key = env.get(ic.api_key_env) or ""
        try:
            deps = InvestigatorDeps(
                client=AnthropicToolClient(ic.base_url, key) if key else None,
                probe=OpenRCProbe(docker_api_url=config.docker_api_url),
                rules=RuleSet.load(Path(config.rules_path)),
            )
        except Exception as e:  # noqa: BLE001 - a broken rules file fails this run, not the queue
            fail_own(state, inv_id, token, f"error:{type(e).__name__}")
            print(f"logwatch: investigate-worker: {type(e).__name__}: {e}", file=sys.stderr)
            return 2
        result = execute(config, state, deps, inv_id, token, question=question)
    finally:
        state.close()
    return 0 if result.status == "done" and not result.fenced else 1

