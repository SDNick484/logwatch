"""Command line entrypoint."""
from __future__ import annotations

import argparse
import os
import json
import math
import shlex
import signal
import sqlite3
import subprocess
import sys
import time
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .approvals import HELPER
from .config import Config, ConfigError, load_config, misplaced_keys
from .notify import flush
from .publish import publish_pending
from .evaluate import run_live
from .health import health_port
from .llm import AnthropicClient, AnthropicToolClient
from .replay import replay, replay_investigation
from .rules import RuleSet
from .controls import budget_reason
from .intake import manual_trigger, trigger
from .investigate import (
    MAX_QUESTION, ManualError, _tty, alert_request, check_question, check_target, enabled as investigator_enabled,
    manual_request, render_cli, render_skipped,
)
from .release import command
from .report import NOTE_WARNING
from .verdict import MAX_CAUSE, MAX_QUOTE, MAX_STEP, CallRecord
from .runner import build_runtime, collect_cycle, digest_cycle, run_forever
from .services import tier1_cycle
from .state import Investigation, State
from .suggest import render_config, suggest_sources
from .update import run_update
from .supervisor import run_queue, scrubbed_env, worker_argv
from .worker import RunResult, claim, existing_transcript
from .worker import main as worker_main

POLL_S = 0.1


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="logwatch", description="Read-only service and log watcher.")
    sub = p.add_subparsers(dest="command", required=True)
    c = sub.add_parser("check-config", help="validate a config file and its rules")
    c.add_argument("config")
    r = sub.add_parser("run", help="run the service loop")
    r.add_argument("config")
    o = sub.add_parser("once", help="run one cycle and deliver pending notifications")
    o.add_argument("cycle", choices=["tier1", "collect", "digest", "investigate"])
    o.add_argument("config")
    y = sub.add_parser("replay", help="replay a synthetic incident fixture")
    y.add_argument("fixture")
    y.add_argument("--rules", default="rules/default.yaml")
    yi = sub.add_parser("replay-investigation", help="replay a fixture's investigator.json against the scripted model")
    yi.add_argument("fixture")
    yi.add_argument("--rules", default="rules/default.yaml")
    ev = sub.add_parser("eval", help="live eval: replay the investigator fixtures against the real model (never in CI)")
    ev.add_argument("config")
    ev.add_argument("--live", action="store_true", help="required: this calls the real model and costs money")
    ev.add_argument("--runs", type=int, default=1, metavar="N")
    ev.add_argument("--max-usd", type=float, default=None, metavar="X", help="required: the eval's own dollar cap")
    ev.add_argument("--fixtures", default="fixtures")
    ev.add_argument("--only", metavar="NAME", help="one fixture directory name")
    ev.add_argument("--tier2-price-in", type=float, default=0.10, metavar="USD",
                    help="Tier 2 input price, USD per million tokens (default 0.10, Claude Haiku 5.5)")
    ev.add_argument("--tier2-price-out", type=float, default=0.50, metavar="USD",
                    help="Tier 2 output price, USD per million tokens (default 0.50, Claude Haiku 5.5)")
    ev.add_argument("--rules", default=None, help="rules file (default: the config's)")
    g = sub.add_parser("suggest-config", help="print a draft config from the running OpenRC services")
    g.add_argument("--all", action="store_true", help="include system services (sshd, crond, ...)")
    g.add_argument("--run-dir", default="/run/openrc")
    g.add_argument("--initd-dir", default="/etc/init.d")
    l = sub.add_parser("list-logs", help="print every log path declared in a config, one per line")
    l.add_argument("config")
    u = sub.add_parser("update-config", help="add running services and new log files to a config, asking first")
    u.add_argument("config")
    u.add_argument("--dry-run", action="store_true", help="list what is not watched; ask nothing, write nothing")
    u.add_argument("--added-logs", metavar="FILE", help="write the log paths that were added to FILE, one per line")
    u.add_argument("--run-dir", default="/run/openrc")
    u.add_argument("--initd-dir", default="/etc/init.d")
    i = sub.add_parser(
        "investigate",
        help="investigate a source or a cluster now and print the verdict (run as the logwatch user)",
    )
    i.add_argument("config")
    target = i.add_mutually_exclusive_group(required=True)
    target.add_argument("--alert", metavar="ID", type=int, help="an alert id: \"Alert: #N\" in `investigations show`, or the alert log")
    target.add_argument("--source", metavar="NAME", help="a source name from the config")
    target.add_argument("--cluster", metavar="ID", help="a cluster id from a digest, like c0123abcd")
    i.add_argument("--question", metavar="TEXT", help=f"what you want to know, at most {MAX_QUESTION} characters")
    n = sub.add_parser("investigations", help="list or show recorded investigations")
    nsub = n.add_subparsers(dest="action", required=True)
    nl = nsub.add_parser("list", help="one line per investigation")
    nl.add_argument("config")
    nl.add_argument("--status", choices=["queued", "running", "done", "failed", "skipped"])
    nl.add_argument("--days", type=int, default=7, help="how far back to look (default 7)")
    ns = nsub.add_parser("show", help="one investigation in full")
    ns.add_argument("config")
    ns.add_argument("id", type=int)
    w = sub.add_parser("investigate-worker", help="internal: run one claimed investigation (started by the service or the CLI)")
    w.add_argument("config")
    w.add_argument("id")
    w.add_argument("run_token")
    return p


def _check_config(path: str) -> int:
    config = load_config(Path(path))
    try:
        RuleSet.load(Path(config.rules_path))
    except (OSError, ValueError) as e:
        print(f"logwatch: rules file {config.rules_path}: {e}", file=sys.stderr)
        return 2
    print(f"ok: {len(config.sources)} sources, rules loaded from {config.rules_path}")
    for problem in misplaced_keys(Path(path)):
        print(f"warning: {problem} (ignored)")
    for src in config.sources:
        for lf in src.logs:
            if not os.path.lexists(lf.path) and os.access(os.path.dirname(lf.path), os.X_OK):
                print(f"note: {lf.path} does not exist yet (source {src.name})")
            elif not os.access(lf.path, os.R_OK):
                print(f"warning: cannot read {lf.path} as this user (source {src.name})")
    if config.approvals is not None and not os.path.exists(HELPER):
        print(f"warning: approvals: is set but {HELPER} is not installed; run install.sh --approvals")
    wanted = [config.notify.token_env]
    if config.notify.reports is not None:
        wanted.append(config.notify.reports.webhook_env)
    if config.llm.enabled:
        wanted.append(config.llm.api_key_env)
    if config.cloudflare:
        wanted += [config.cloudflare.account_id_env, config.cloudflare.token_env]
    if config.investigator is not None and config.investigator.enabled:
        wanted.append(config.investigator.api_key_env)
    for name in wanted:
        if not os.environ.get(name):
            print(f"warning: environment variable {name} is not set")
    try:
        health_port(os.environ)
    except ValueError as e:
        print(f"warning: {e}; the health listener would stay off")
    return 0


def _once(cycle: str, path: str) -> int:
    config = load_config(Path(path))
    rt = build_runtime(config)
    state = State(Path(config.state_dir) / "logwatch.db")
    now = datetime.now(timezone.utc)
    if cycle == "tier1":
        tier1_cycle(config, state, rt.probe, now)
    elif cycle == "collect":
        remainder = collect_cycle(config, state, rt.rules, now, rt.cf_fetch)
        print(f"collected; {len(remainder)} unmatched lines held for the digest")
    elif cycle == "digest":
        print(f"digest written to {digest_cycle(config, state, rt.client, datetime.now().astimezone(), rt.scan, rt.investigator)}")
    else:
        flush(state, rt.notifier)  # alerts first, as in the service loop
        ran: list[int] = []
        if not investigator_enabled(config):
            print("investigator is not enabled in this config")
        else:
            ran = run_queue(config, path, state)  # each in its own worker process, as the service runs them
        for inv_id in ran:
            row = state.get_investigation(inv_id)
            if row is not None:
                print(f"investigation: {row.status}" + (f"/{row.outcome}" if row.outcome else f": {row.reason}"))
        print(f"{len(ran)} queued investigations run")
    # Before flush, as in the service loop: a notification links to its report, so the report goes first.
    publish_pending(config, state)
    delivered = flush(state, rt.notifier)
    print(f"{delivered} notifications delivered, {len(state.outbox_pending())} still queued, {len(state.open_alerts())} alerts open")
    state.close()
    return 0


def _refuse_root(inner: list[str], what: str = "investigate") -> int:
    # Before anything is opened: root would create the database's -wal and -shm files as root
    # (the service then cannot open them) and would read logs with more rights than the service has.
    print(
        f"logwatch: refusing to run {what} as root. Run it as the logwatch user with the service's "
        "environment (the run_as_logwatch helper in deploy/install.md):\n"
        f"  ( set -a; . /etc/conf.d/logwatch; set +a; su logwatch -s /bin/sh -c {shlex.quote(shlex.join(inner))} )",
        file=sys.stderr,
    )
    return 2


def _eval(args: argparse.Namespace) -> int:
    """Exit 2 with a fixed message and nothing written unless every guard passes."""
    if os.environ.get("CI"):
        print("logwatch: eval --live refuses to run when CI is set", file=sys.stderr)
        return 2
    if not args.live:
        print("logwatch: eval needs --live (it calls the real model and costs money)", file=sys.stderr)
        return 2
    if args.max_usd is None or not math.isfinite(args.max_usd) or args.max_usd <= 0 or args.runs < 1:
        print("logwatch: eval needs --max-usd set to a positive dollar amount and --runs of at least 1", file=sys.stderr)
        return 2
    if os.geteuid() == 0:
        return _refuse_root([command(), "eval", args.config, "--live",
                             "--runs", str(args.runs), "--max-usd", str(args.max_usd)], "eval")
    prices = (args.tier2_price_in, args.tier2_price_out)
    if not all(math.isfinite(p) and p >= 0 for p in prices):
        print("logwatch: eval --tier2-price-in and --tier2-price-out must be finite and not negative", file=sys.stderr)
        return 2
    found = sorted(p.parent.name for p in Path(args.fixtures).glob("*/investigator.json"))
    if args.only is not None:
        found = [n for n in found if n == args.only]
    if not found:
        print("logwatch: eval found no investigator fixtures to run (check --fixtures and --only)", file=sys.stderr)
        return 2
    config = load_config(Path(args.config))
    ic = config.investigator
    if ic is None or not ic.base_url or not ic.api_key_env:
        print("logwatch: eval needs an investigator: block with base_url and api_key_env in the config", file=sys.stderr)
        return 2
    key = os.environ.get(ic.api_key_env)
    if not key:
        print(f"logwatch: environment variable {ic.api_key_env} is not set (investigator key)", file=sys.stderr)
        return 2
    tier2 = None
    t2key = os.environ.get(config.llm.api_key_env) if config.llm.enabled else None
    if t2key:
        tier2 = AnthropicClient(config.llm.base_url, t2key, config.llm.model)
    md = run_live(config, Path(args.fixtures), Path(args.rules or config.rules_path), args.runs, args.max_usd,
                  AnthropicToolClient(ic.base_url, key), tier2, Path(config.report_dir) / "eval", only=args.only,
                  tier2_prices=prices)
    print(f"scorecard: {md}")
    return 0


def _spawn_child(argv: list[str], env: dict[str, str]) -> subprocess.Popen:
    return subprocess.Popen(argv, env=env, stdin=subprocess.PIPE, close_fds=True)


def _stop_child(proc: subprocess.Popen, grace_s: float) -> None:
    """SIGTERM, wait the grace period, SIGKILL. A second Ctrl-C while stopping is ignored."""
    try:
        previous = signal.signal(signal.SIGINT, signal.SIG_IGN)
    except ValueError:  # not the main thread
        previous = None
    try:
        if proc.poll() is None:
            proc.terminate()
            end = time.monotonic() + grace_s
            while proc.poll() is None and time.monotonic() < end:
                time.sleep(POLL_S)
    finally:
        if proc.poll() is None:
            proc.kill()
            for _ in range(100):
                if proc.poll() is not None:
                    break
                time.sleep(POLL_S)
        if previous is not None:
            signal.signal(signal.SIGINT, previous)


def _run_child(config: Config, config_path: str, state: State, inv: Investigation, token: str, question: str | None) -> None:
    """Run the worker for a claimed row as a child process and wait for it, enforcing the deadline here.

    A drip-fed model response never times out inside the worker, so the CLI waits until the row's deadline
    plus worker_grace_s, then stops the child and fails the row as timeout unless the worker finished it.
    Ctrl-C stops the child the same way and re-raises.
    """
    ic = config.investigator
    assert ic is not None
    grace = float(ic.worker_grace_s)
    row = state.get_investigation(inv.id)
    deadline = row.deadline if row is not None and row.deadline is not None else datetime.now(timezone.utc) + timedelta(seconds=ic.max_seconds)
    # One wall-clock reading, then a monotonic stop point: a clock step cannot shorten or stretch the wait.
    stop_at = time.monotonic() + max(0.0, (deadline - datetime.now(timezone.utc)).total_seconds()) + grace
    try:
        proc = _spawn_child(worker_argv(config_path, inv.id, token), scrubbed_env(os.environ, ic.api_key_env))
    except OSError as e:
        state.fail(inv.id, f"error:{type(e).__name__}", datetime.now(timezone.utc))
        return
    try:
        try:
            state.set_pid(inv.id, token, proc.pid)
        except sqlite3.Error as e:
            try:
                state.fail(inv.id, f"error:{type(e).__name__}", datetime.now(timezone.utc))
            except sqlite3.Error:
                pass
            raise
        try:
            if proc.stdin is not None:
                if question:
                    proc.stdin.write(question.encode("utf-8"))
                proc.stdin.close()
        except OSError:
            pass  # the worker already exited; its row says why
        while proc.poll() is None:
            if time.monotonic() >= stop_at:
                _stop_child(proc, grace)
                state.fail(inv.id, "timeout", datetime.now(timezone.utc), existing_transcript(config, inv.id))
                return
            time.sleep(POLL_S)
        # A worker that died without finishing its row (killed from outside) leaves it running.
        state.fail(inv.id, "interrupted", datetime.now(timezone.utc), existing_transcript(config, inv.id))
    except BaseException:
        _stop_child(proc, grace)
        raise


def _result_of(inv: Investigation) -> RunResult:
    """What render_cli prints, rebuilt from the finished row and (for call details) its transcript."""
    calls: list[CallRecord] = []
    if inv.transcript_path:
        try:
            raw = json.loads(Path(inv.transcript_path).read_text()).get("calls") or []
            calls = [CallRecord(int(c["call"]), str(c["name"]), c.get("args"), None)  # type: ignore[arg-type]
                     for c in raw if isinstance(c, dict) and isinstance(c.get("call"), int)]
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            calls = []
    return RunResult(inv.status, inv.reason, inv.outcome, inv.verdict, inv.report_path, inv.transcript_path,
                     inv.input_tokens, inv.output_tokens, inv.cost_usd, calls)


def _investigate(args: argparse.Namespace) -> int:
    """Exit 0 when the run ended done/complete (or the request was queued), 1 for any other outcome, 2 on usage or config errors.

    The request goes through intake as a manual trigger and is claimed as owner "cli". The worker then runs as a
    child process, with the question on its stdin only: it is never stored.
    """
    if os.geteuid() == 0:
        target = ["--alert", str(args.alert)] if args.alert is not None else (
            ["--source", args.source] if args.source else ["--cluster", args.cluster])
        return _refuse_root([command(), "investigate", args.config, *target])
    state = None
    inv_id = None
    try:
        check_question(args.question)
        config = load_config(Path(args.config))
        if not investigator_enabled(config):
            print("logwatch: the investigator is not enabled: add an investigator: block with enabled: true to the config", file=sys.stderr)
            return 2
        ic = config.investigator
        assert ic is not None
        if not os.environ.get(ic.api_key_env):
            print(f"logwatch: environment variable {ic.api_key_env} is not set (investigator key)", file=sys.stderr)
            return 2
        if args.alert is None:
            check_target(config, args.source, args.cluster)
        # A longer busy timeout than the service's: it may be writing while this runs. Every State
        # call is its own short transaction, and none is open while the child runs.
        state = State(Path(config.state_dir) / "logwatch.db", busy_timeout_s=10.0)
        now = datetime.now(timezone.utc)
        suspicious = False
        if args.alert is not None:
            signature, source, title, payload = alert_request(state, args.alert)
        else:
            signature, source, title, payload, suspicious = manual_request(config, state, now, source=args.source, cluster=args.cluster)
        if args.question and state.running():
            # A queued row could only carry the question by storing it.
            print("logwatch: another investigation is running; try again", file=sys.stderr)
            return 2
        t = replace(manual_trigger(signature, source, title, payload), suspicious=suspicious, alert_id=args.alert)
        res = trigger(config, state, t, now)
        if res.id is None:
            print(f"logwatch: could not record the request ({res.reason})", file=sys.stderr)
            return 1
        inv = state.get_investigation(res.id)
        assert inv is not None
        if res.status != "queued":
            detail = budget_reason(config, state, now) if res.reason in ("budget", "max_per_day") else ""
            print(render_skipped(inv, detail or ""))
            return 1
        token = claim(state, inv, "cli", ic.max_seconds, now)
        if token is None:
            if args.question:
                state.set_status(inv.id, "skipped", "busy", now)
                print("logwatch: another investigation is running; try again", file=sys.stderr)
                return 2
            print(f"Investigation queued as #{inv.id}; the service will run it.")
            return 0
        inv_id = inv.id
        _run_child(config, args.config, state, inv, token, args.question)
        inv = state.get_investigation(inv.id) or inv
    except ManualError as e:
        print(f"logwatch: {e}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        recorded = "not recorded"
        if state is not None and inv_id is not None:
            try:
                state.fail(inv_id, "interrupted", datetime.now(timezone.utc),  # only while it is still running
                           existing_transcript(config, inv_id))
                row = state.get_investigation(inv_id)
                if row is not None:
                    recorded = f"recorded as {_tty(row.status, 20)}: {_tty(row.reason or row.outcome, 60)}"
            except sqlite3.Error:
                pass
        print(f"logwatch: interrupted; the request is {recorded}", file=sys.stderr)
        return 1
    except sqlite3.Error as e:
        print(f"logwatch: state database: {type(e).__name__}: {e}", file=sys.stderr)
        return 1
    finally:
        if state is not None:
            state.close()
    result = _result_of(inv)
    print(render_cli(inv, result))
    return 0 if (inv.status, inv.outcome) == ("done", "complete") else 1


def _open_state(args: argparse.Namespace) -> tuple[Config, State]:
    config = load_config(Path(args.config))
    return config, State(Path(config.state_dir) / "logwatch.db", busy_timeout_s=10.0)


def _investigations(args: argparse.Namespace) -> int:
    """`investigations list|show`: read-only views of the audit trail. Every stored text goes through _tty."""
    if os.geteuid() == 0:
        tail = [args.config] + (["--status", args.status] if getattr(args, "status", None) else []) \
            + (["--days", str(args.days)] if getattr(args, "days", None) is not None and args.action == "list" else []) \
            + ([str(args.id)] if args.action == "show" else [])
        return _refuse_root([command(), "investigations", args.action, *tail], f"investigations {args.action}")
    state = None
    try:
        _, state = _open_state(args)
        return _investigations_body(args, state)
    except sqlite3.Error:
        print("logwatch: state database error", file=sys.stderr)
        return 1
    finally:
        if state is not None:
            state.close()


def _investigations_body(args: argparse.Namespace, state: State) -> int:
    if args.action == "list":
        try:
            since = datetime.now(timezone.utc) - timedelta(days=args.days)
            if args.days < 0:
                raise OverflowError
        except OverflowError:
            print("logwatch: --days is out of range", file=sys.stderr)
            return 2
        rows = state.list_investigations(since, args.status)
        for r in rows:
            v = r.verdict or {}
            print("  ".join([
                f"#{r.id}", r.requested.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%MZ"), _tty(r.kind, 12),
                _tty(r.source or "-", 40), _tty(r.status, 10), _tty(r.reason or r.outcome or "-", 60),
                _tty(v.get("cause_category") or "-", 24), _tty(v.get("confidence") or "-", 8),
            ]))
        if not rows:
            print("no investigations")
        return 0
    row = state.get_investigation(args.id)
    if row is None:
        print(f"logwatch: unknown investigation {args.id}", file=sys.stderr)
        return 2
    print(_show(row))
    return 0


def _show(r: Investigation) -> str:
    out = [
        f"Investigation #{r.id}: {_tty(r.title, 120)}",
        f"Kind: {_tty(r.kind, 12)}. Source: {_tty(r.source or '-', 60)}. Signature: {_tty(r.signature, 120)}",
        f"Requested: {r.requested.astimezone(timezone.utc).isoformat(timespec='seconds')}. Owner: {_tty(r.owner or '-', 20)}."
        + (f" Alert: #{r.alert_id}." if r.alert_id is not None else "") + (f" Retry of: #{r.retry_of}." if r.retry_of is not None else ""),
        f"Status: {_tty(r.status, 10)}" + (f", reason: {_tty(r.reason, 60)}" if r.reason else "")
        + (f", outcome: {_tty(r.outcome, 30)}" if r.outcome else ""),
        f"Tokens: {r.input_tokens} in, {r.output_tokens} out. Estimated cost: ${r.cost_usd:.4f}.",
    ]
    v = r.verdict
    if v:
        out.append(f"Category: {_tty(v.get('cause_category'), 30)}. Confidence: {_tty(v.get('confidence'), 10)}."
                   + (f" Warning: {NOTE_WARNING}." if v.get("suspicious_content") else ""))
        out.append(f"Cause: {_tty(v.get('cause'), MAX_CAUSE)}")
        for e in v.get("evidence") or []:
            if isinstance(e, dict):
                out.append(f"  Evidence, call {_tty(e.get('call'), 6)}: \"{_tty(e.get('quote'), MAX_QUOTE)}\"")
        for s in v.get("suggested_next_steps") or []:
            out.append(f"  Next step: {_tty(s, MAX_STEP)}")
    out.append(f"Report: {_tty(r.report_path or '-', 400)}")
    out.append(f"Transcript: {_tty(r.transcript_path or '-', 400)}")
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    try:
        args = _parser().parse_args(argv)
    except SystemExit as e:
        return int(e.code or 0)
    try:
        if args.command == "check-config":
            return _check_config(args.config)
        if args.command == "run":
            run_forever(load_config(Path(args.config)), args.config)
            return 0
        if args.command == "investigate":
            return _investigate(args)
        if args.command == "eval":
            return _eval(args)
        if args.command == "investigations":
            return _investigations(args)
        if args.command == "investigate-worker":
            return worker_main([args.config, args.id, args.run_token])
        if args.command == "once":
            return _once(args.cycle, args.config)
        if args.command == "suggest-config":
            print(render_config(suggest_sources(Path(args.run_dir), Path(args.initd_dir), args.all)), end="")
            return 0
        if args.command == "update-config":
            return run_update(
                Path(args.config),
                dry_run=args.dry_run,
                added_logs=Path(args.added_logs) if args.added_logs else None,
                run_dir=Path(args.run_dir),
                initd_dir=Path(args.initd_dir),
            )
        if args.command == "list-logs":
            for src in load_config(Path(args.config)).sources:
                for lf in src.logs:
                    print(lf.path)
            return 0
        if args.command == "replay-investigation":
            problems = replay_investigation(Path(args.fixture), Path(args.rules)).problems
        else:
            problems = replay(Path(args.fixture), Path(args.rules))
        for line in problems:
            print(line)
        print("ok" if not problems else f"{len(problems)} mismatches")
        return 1 if problems else 0
    except ConfigError as e:
        print(f"logwatch: {e}", file=sys.stderr)
        return 2
    except (OSError, ValueError) as e:
        print(f"logwatch: {type(e).__name__}: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
