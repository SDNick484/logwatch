"""Command line entrypoint."""
from __future__ import annotations

import argparse
import os
import shlex
import sqlite3
import sys
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path

from .config import Config, ConfigError, load_config
from .notify import flush
from .replay import replay
from .rules import RuleSet
from .controls import budget_reason
from .intake import manual_trigger, trigger
from .investigate import (
    MAX_QUESTION, InvestigatorDeps, ManualError, check_question, check_target, enabled as investigator_enabled,
    manual_request, render_cli, render_skipped,
)
from .llm import AnthropicToolClient
from .runner import build_runtime, collect_cycle, digest_cycle, run_forever
from .services import OpenRCProbe, tier1_cycle
from .state import State
from .suggest import render_config, suggest_sources
from .update import run_update
from .supervisor import run_queue
from .worker import claim, execute
from .worker import main as worker_main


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
    target.add_argument("--source", metavar="NAME", help="a source name from the config")
    target.add_argument("--cluster", metavar="ID", help="a cluster id from a digest, like c0123abcd")
    i.add_argument("--question", metavar="TEXT", help=f"what you want to know, at most {MAX_QUESTION} characters")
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
    for src in config.sources:
        for lf in src.logs:
            if not os.path.lexists(lf.path) and os.access(os.path.dirname(lf.path), os.X_OK):
                print(f"note: {lf.path} does not exist yet (source {src.name})")
            elif not os.access(lf.path, os.R_OK):
                print(f"warning: cannot read {lf.path} as this user (source {src.name})")
    wanted = [config.notify.token_env]
    if config.llm.enabled:
        wanted.append(config.llm.api_key_env)
    if config.cloudflare:
        wanted += [config.cloudflare.account_id_env, config.cloudflare.token_env]
    if config.investigator is not None and config.investigator.enabled:
        wanted.append(config.investigator.api_key_env)
    for name in wanted:
        if not os.environ.get(name):
            print(f"warning: environment variable {name} is not set")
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
    delivered = flush(state, rt.notifier)
    print(f"{delivered} notifications delivered, {len(state.outbox_pending())} still queued, {len(state.open_alerts())} alerts open")
    state.close()
    return 0


def build_manual_deps(config: Config, api_key: str) -> InvestigatorDeps:
    """The investigator's dependencies for a hand-run request. The run queues its own notification in the outbox."""
    assert config.investigator is not None
    return InvestigatorDeps(
        client=AnthropicToolClient(config.investigator.base_url, api_key),
        probe=OpenRCProbe(docker_api_url=config.docker_api_url),
        rules=RuleSet.load(Path(config.rules_path)),
    )


def _investigate(args: argparse.Namespace) -> int:
    """Exit 0 when a verdict was produced (or the request was queued), 1 when the run ended without one, 2 on a usage or config error.

    Until the CLI starts a worker process (Task 12) the run happens here: the request goes through intake as a
    manual trigger, is claimed as owner "cli", and runs in this process. The question is passed in memory only.
    """
    if os.geteuid() == 0:
        # Before anything is opened: root would create the database's -wal and -shm files as root
        # (the service then cannot open them) and would read logs with more rights than the service has.
        inner = shlex.join(["/opt/logwatch/venv/bin/logwatch", "investigate", args.config,
                            *(["--source", args.source] if args.source else ["--cluster", args.cluster])])
        print(
            "logwatch: refusing to run investigate as root. Run it as the logwatch user with the service's "
            "environment (the run_as_logwatch helper in deploy/install.md):\n"
            f"  ( set -a; . /etc/conf.d/logwatch; set +a; su logwatch -s /bin/sh -c {shlex.quote(inner)} )",
            file=sys.stderr,
        )
        return 2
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
        key = os.environ.get(ic.api_key_env)
        if not key:
            print(f"logwatch: environment variable {ic.api_key_env} is not set (investigator key)", file=sys.stderr)
            return 2
        check_target(config, args.source, args.cluster)
        deps = build_manual_deps(config, key)
        # A longer busy timeout than the service's: it may be writing while this runs. Every State
        # call is its own short transaction, and none is open during the model call.
        state = State(Path(config.state_dir) / "logwatch.db", busy_timeout_s=10.0)
        now = datetime.now(timezone.utc)
        signature, source, title, payload, suspicious = manual_request(config, state, now, source=args.source, cluster=args.cluster)
        if args.question and state.running():
            # A queued row could only carry the question by storing it.
            print("logwatch: another investigation is running; try again", file=sys.stderr)
            return 2
        res = trigger(config, state, replace(manual_trigger(signature, source, title, payload), suspicious=suspicious), now)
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
        result = execute(config, state, deps, inv.id, token, question=args.question)
        inv = state.get_investigation(inv.id) or inv
    except ManualError as e:
        print(f"logwatch: {e}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        recorded = "not recorded"
        if state is not None and inv_id is not None:
            try:
                state.fail(inv_id, "interrupted", datetime.now(timezone.utc))  # only while it is still running
                row = state.get_investigation(inv_id)
                if row is not None:
                    recorded = f"recorded as {row.status}: {row.reason or row.outcome}"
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
    print(render_cli(inv, result))
    return 0 if result.outcome == "complete" else 1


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
