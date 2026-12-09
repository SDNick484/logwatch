"""Publish the latest reports to Home Assistant, so tapping a notification can open them.

Writing a report only records it (`mark_report`). The service posts whatever is recorded and not yet
published (`publish_pending`) on each tick, so a Home Assistant that is down costs a retry and nothing else.
The investigator's worker records and never publishes: it has no network credential for Home Assistant.

The webhook id is the only credential. It is read from the environment on every call, goes into the request
URL and nowhere else: no log line, no exception text, no database row. That is why failures are described by
a status code or an exception class, never by `str(e)`, which for httpx carries the URL.
"""
from __future__ import annotations

import json
import os
import re
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Mapping

import httpx

from .config import Config
from .state import State

KINDS = ("digest", "investigation")
TIMEOUT_S = 5.0
RETRY_S = 60.0  # the service calls publish_pending on every pass; a failed report waits this long
_WEBHOOK_ID = re.compile(r"[A-Za-z0-9_-]+")


def report_url(config: Config) -> str | None:
    """Where a report notification should lead when tapped; None when publishing is not configured."""
    return config.notify.reports.url if config.notify.reports is not None else None


def mark_report(state: State, kind: str, path: str, generated: datetime, severity: str) -> None:
    """Record that this is now the latest report of its kind. Cheap, local, and safe to call when unconfigured."""
    if kind not in KINDS:
        raise ValueError(f"unknown report kind {kind!r}")
    state.set_kv(f"report:pending:{kind}", json.dumps(
        {"path": path, "generated": generated.isoformat(), "severity": severity}, sort_keys=True))


def cap_markdown(markdown: str, max_bytes: int, path: str) -> str:
    """Whole lines of the report that fit in max_bytes of UTF-8, then a line saying where the rest is."""
    if len(markdown.encode("utf-8")) <= max_bytes:
        return markdown
    trailer = f"\n\nTruncated. Full report: `{path}`\n"
    room = max_bytes - len(trailer.encode("utf-8"))
    kept: list[str] = []
    for line in markdown.splitlines(keepends=True):
        room -= len(line.encode("utf-8"))
        if room < 0:
            break
        kept.append(line)
    return "".join(kept) + trailer


def _shown_time(generated: str) -> str:
    """The report's time as the card shows it: this host's local time, to the minute, with its zone.

    The digest records local time and the investigator records UTC; the reader should not have to convert.
    """
    try:
        return datetime.fromisoformat(generated).astimezone().strftime("%Y-%m-%d %H:%M %Z")
    except ValueError:
        return generated


def _send(config: Config, kind: str, pending: str, webhook: str | None, http: httpx.Client) -> str | None:
    """Post one report. Returns None on success, else a short reason that is safe to print."""
    reports = config.notify.reports
    assert reports is not None
    if not webhook:
        return f"environment variable {reports.webhook_env} is not set"
    if not _WEBHOOK_ID.fullmatch(webhook):
        return f"the value of {reports.webhook_env} has characters that cannot go in a webhook id"
    try:
        meta = json.loads(pending)
        path = str(meta["path"])
        markdown = Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError as e:
        return f"cannot read the report: {e.strerror}"
    except (ValueError, KeyError, TypeError):
        return "the recorded report is not readable"
    body = {"kind": kind, "generated": _shown_time(str(meta.get("generated", ""))), "severity": str(meta.get("severity", "low")),
            "markdown": cap_markdown(markdown, reports.max_bytes, path)}
    try:
        resp = http.post(f"{config.notify.base_url}/api/webhook/{webhook}-{kind}", json=body, timeout=TIMEOUT_S)
    except httpx.HTTPError as e:
        return type(e).__name__  # never str(e): it holds the URL, and the URL holds the webhook id
    return None if resp.status_code < 300 else f"HTTP {resp.status_code}"


def publish_pending(config: Config, state: State, env: Mapping[str, str] = os.environ,
                    http_client: httpx.Client | None = None, now: float | None = None) -> int:
    """Post every recorded report that Home Assistant does not have yet. Returns how many went. Never raises.

    `now` is seconds on any clock (default time.time()); it only spaces out retries of a report that failed.
    """
    reports = config.notify.reports
    if reports is None:
        return 0
    published = 0
    now = time.time() if now is None else now
    http = http_client
    for kind in KINDS:
        try:
            pending = state.get_kv(f"report:pending:{kind}")
            if pending is None or pending == state.get_kv(f"report:published:{kind}"):
                continue
            failed_before = state.get_kv(f"report:failed:{kind}") == pending
            if failed_before and 0 <= now - float(state.get_kv(f"report:failed_at:{kind}") or 0) < RETRY_S:
                continue
            if http is None:
                http = httpx.Client(timeout=TIMEOUT_S)
            why = _send(config, kind, pending, env.get(reports.webhook_env), http)
            if why is None:
                state.set_kv(f"report:published:{kind}", pending)
                published += 1
                continue
            state.set_kv(f"report:failed_at:{kind}", repr(now))
            if not failed_before:  # one line per report, however many retries
                state.set_kv(f"report:failed:{kind}", pending)
                print(f"logwatch: could not publish the {kind} report to Home Assistant: {why}; "
                      "it will be retried", file=sys.stderr)
        except Exception as e:  # noqa: BLE001 - publishing is a convenience; it never costs a cycle
            print(f"logwatch: publishing the {kind} report failed: {type(e).__name__}", file=sys.stderr)
    if http is not None and http_client is None:
        http.close()
    return published
