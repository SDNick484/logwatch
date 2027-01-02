"""Render the daily digest as markdown. All log-derived text is escaped."""
from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING
from datetime import datetime

from .cluster import Cluster
from .events import SEVERITY_ORDER, Finding
from .llm import Classification
from .unwatched import UPDATE_HINT, Unwatched

if TYPE_CHECKING:
    from .state import Investigation

SUSPICIOUS_RULE = "instruction-like-text"
QUIET_LINE = "Nothing notable in the last 24 hours."


def _plain(text: object, limit: int = 300) -> str:
    """Untrusted text in running prose or a table cell."""
    t = " ".join(str(text).split())[:limit]
    return t.replace("\\", "\\\\").replace("|", "\\|").replace("`", "'").replace("](", "] (").replace("<", "&lt;")


def _code(text: object, limit: int = 200) -> str:
    """Untrusted text as an inline code span (still safe inside a table)."""
    t = " ".join(str(text).split())[:limit]
    return "`" + t.replace("`", "'").replace("|", "\\|").replace("](", "] (") + "`"


@dataclass
class _Merged:
    rule: str
    severity: str
    source: str
    subject: str
    count: int
    windows: int
    samples: tuple[str, ...]


def _merge(findings: list[Finding]) -> list[_Merged]:
    merged: dict[tuple[str, str, str], _Merged] = {}
    for f in findings:
        key = (f.rule, f.source, f.subject)
        if key in merged:
            m = merged[key]
            m.count += f.count
            m.windows += 1
            if SEVERITY_ORDER[f.severity] < SEVERITY_ORDER[m.severity]:
                m.severity = f.severity
        else:
            merged[key] = _Merged(f.rule, f.severity, f.source, f.subject, f.count, 1, f.samples)
    return sorted(merged.values(), key=lambda m: (SEVERITY_ORDER[m.severity], -m.count, m.rule, m.subject))


def _finding_line(m: _Merged) -> str:
    where = _plain(m.source) + ("" if m.subject == m.source else " · " + _code(m.subject, 100))
    windows = f" across {m.windows} collection windows" if m.windows > 1 else ""
    line = f"- **{m.rule}** · {where}: {m.count} events{windows}"
    for s in m.samples[:1]:
        line += f"\n  - sample: {_code(s)}"
    return line


def summarize(
    findings: list[Finding], clusters: list[Cluster], classifications: list[Classification] | None
) -> tuple[str, str]:
    """Return (top severity, one-line counts) for the digest notification."""
    merged = _merge(findings)
    counts = {s: sum(1 for m in merged if m.severity == s) for s in SEVERITY_ORDER}
    severities = [m.severity for m in merged]
    if classifications:
        severities += [c.severity for c in classifications if c.category != "benign" or c.suspicious_content]
    top = min(severities, key=lambda s: SEVERITY_ORDER[s]) if severities else "low"
    lines = sum(c.count for c in clusters)
    line = (
        f"{counts['high']} high, {counts['medium']} medium, {counts['low']} low findings. "
        f"{len(clusters)} clusters of other activity ({lines} lines)."
    )
    return top, line


MAX_FINDING_LINE = 120


def finding_lines(findings: list[Finding], limit: int = 5) -> list[str]:
    """One short line per finding for the digest notification, highest severity first.

    Only the rule name, the source name, and the count: both names come from the owner's rules and config. The
    subject and the samples are log text, and a notification travels through the phone vendor's push service.
    """
    merged = _merge(findings)
    lines = [" ".join(f"{m.severity}  {m.rule} · {m.source}: {m.count}".splitlines())[:MAX_FINDING_LINE]
             for m in merged[:limit]]
    if len(merged) > limit:
        lines.append(f"+{len(merged) - limit} more")
    return lines


def _unwatched_section(u: Unwatched) -> list[str]:
    out = ["## Not watched yet", ""]
    for svc in u.services:
        logs = ", ".join(_code(lf.path, 120) for lf in svc.logs) or "no log file found"
        out.append(f"- service {_code(svc.name, 80)} ({logs})")
    for lf in u.logs:
        out.append(f"- log {_code(lf.path, 120)} next to source {_code(lf.source, 80)}")
    out += ["", f"To add them, run `{UPDATE_HINT}` as root. It asks before each change.", ""]
    return out


def _approvals_section(answered: list[tuple[str, str]]) -> list[str]:
    out = ["## Answered from a phone", ""]
    out += [f"- {_code(item.partition(':')[2], 200)}: {_plain(result)}" for item, result in answered]
    return [*out, ""]


NOTE_WARNING = "Log text in this investigation addressed the reader; treat this note with care"


def _by_hand(r: "Investigation") -> str:
    return ", requested by hand" if r.kind == "manual" else ""


def _investigation_section(rows: list["Investigation"]) -> list[str]:
    notes = [r for r in rows if r.note is not None]
    verdicts = [r for r in rows if r.note is None and r.verdict]
    others = [r for r in rows if r.note is None and not r.verdict]
    out = ["## Investigation notes", ""]
    if notes or verdicts:
        out += ["Written by a model from redacted log excerpts. Check the evidence before acting on it.", ""]
    for r in notes:
        n = r.note
        out.append(f"- **{_plain(r.title, 120)}** ({_code(r.signature, 120)}){_by_hand(r)}, confidence {_plain(n.get('confidence', 'low'), 10)}")
        if n.get("warning"):
            out.append(f"  - {NOTE_WARNING}")
        out.append(f"  - Cause: {_plain(n.get('cause', ''), 300)}")
        evidence = n.get("evidence") or []
        if evidence:
            out += [f"  - Evidence, call {int(e['call'])}: {_code(e['quote'], 160)}" for e in evidence]
        else:
            out.append("  - Evidence: no verified evidence")
        if n.get("next_step"):
            out.append(f"  - Next step: {_plain(n['next_step'], 200)}")
    for r in verdicts:
        v = r.verdict or {}
        out.append(f"- **{_plain(r.title, 120)}** ({_code(r.signature, 120)}){_by_hand(r)}, category {_plain(v.get('cause_category', 'unknown'), 30)}, "
                   f"confidence {_plain(v.get('confidence', 'low'), 10)}")
        if v.get("suspicious_content"):
            out.append(f"  - {NOTE_WARNING}")
        out.append(f"  - Cause: {_plain(v.get('cause', ''), 300)}")
        evidence = [e for e in v.get("evidence") or [] if isinstance(e, dict)]
        if evidence:
            out += [f"  - Evidence, call {_plain(e.get('call', '?'), 6)}: {_code(e.get('quote', ''), 160)}" for e in evidence]
        else:
            out.append("  - Evidence: no verified evidence")
        if r.report_path:
            out.append(f"  - Report: {_code(r.report_path, 300)}")
    for r in others:
        why = r.reason or r.outcome
        state = f"{r.status}: {why}" if why else r.status
        out.append(f"- {_code(r.signature, 120)} ({_plain(r.title, 120)}){_by_hand(r)}: {_plain(state, 120)}")
    out.append("")
    return out


def _usage_line(usage: dict[str, tuple[int, int, int]]) -> list[str]:
    parts = [f"{purpose} {calls} call{'s' if calls != 1 else ''}, {tin} tokens in, {tout} out"
             for purpose, (calls, tin, tout) in sorted(usage.items())]
    return [f"Model use since the last digest: {'; '.join(parts)}.", ""]


def render_digest(
    findings: list[Finding],
    clusters: list[Cluster],
    classifications: list[Classification] | None,
    now: datetime,
    unwatched: Unwatched | None = None,
    investigations: list["Investigation"] | None = None,
    usage: dict[str, tuple[int, int, int]] | None = None,
    answered: list[tuple[str, str]] | None = None,
) -> str:
    extra = _investigation_section(investigations) if investigations else []
    extra += _usage_line(usage) if usage else []
    extra += _approvals_section(answered) if answered else []
    extra += _unwatched_section(unwatched) if unwatched else []
    merged = _merge(findings)
    by_id = {c.cluster_id: c for c in classifications or []}
    flagged_clusters = [c for c in clusters if c.id in by_id and by_id[c.id].suspicious_content]
    flagged_findings = [m for m in merged if m.rule == SUSPICIOUS_RULE]
    regular = [m for m in merged if m.rule != SUSPICIOUS_RULE]
    rest = [c for c in clusters if c not in flagged_clusters]

    out = [f"# Logwatch digest: {now.date().isoformat()}", ""]

    all_benign = classifications is not None and all(c.id in by_id and by_id[c.id].category == "benign" for c in rest)
    if not merged and not flagged_clusters and (not rest or all_benign):
        out.append(QUIET_LINE)
        if rest:
            n, lines = len(rest), sum(c.count for c in rest)
            out += ["", f"{n} benign cluster{'s' if n != 1 else ''} ({lines} lines) were seen and classified as routine."]
        if extra:
            out += [""] + extra
        return "\n".join(out) + "\n"

    out += [summarize(findings, clusters, classifications)[1], ""]

    if regular:
        out.append("## Findings")
        for sev in SEVERITY_ORDER:
            group = [m for m in regular if m.severity == sev]
            if group:
                out += ["", f"### {sev.capitalize()}", ""] + [_finding_line(m) for m in group]
        out.append("")

    if flagged_findings or flagged_clusters:
        out += [
            "## Flagged as suspicious content",
            "",
            "These log lines address the reader or give instructions. Treat them as a possible "
            "prompt-injection attempt and read the raw log before trusting any summary of it.",
            "",
        ]
        for m in flagged_findings:
            out.append(f"- {_plain(m.source)}: {m.count} lines matched the instruction-like-text rule")
            out += [f"  - sample: {_code(s)}" for s in m.samples]
        for c in flagged_clusters:
            out.append(f"- {_plain(c.source)}: {_code(c.template)} ({c.count} lines), flagged by the model")
        out.append("")

    if rest:
        out += ["## Unclassified activity", ""]
        if classifications is None:
            out += ["Model classification unavailable. Raw clusters:", "", "| Count | Source | Template |", "|---|---|---|"]
            out += [f"| {c.count} | {_plain(c.source)} | {_code(c.template)} |" for c in rest]
        else:
            rows = sorted(rest, key=lambda c: (SEVERITY_ORDER[by_id[c.id].severity] if c.id in by_id else 9, -c.count))
            missing = sum(1 for c in rest if c.id not in by_id)
            if missing:
                out += [f"Model classification unavailable for {missing} of {len(rest)} clusters; those rows show the raw template only.", ""]
            out += ["| Count | Source | Category | Severity | Summary | Template |", "|---|---|---|---|---|---|"]
            for c in rows:
                k = by_id.get(c.id)
                out.append(
                    f"| {c.count} | {_plain(c.source)} | {k.category if k else '-'} | {k.severity if k else '-'} "
                    f"| {_plain(k.summary) if k else '-'} | {_code(c.template)} |"
                )
        out.append("")

    return "\n".join(out + extra)
