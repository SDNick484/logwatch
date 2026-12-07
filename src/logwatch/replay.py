"""Replay a synthetic incident through the real cycles and compare with what was expected.

A fixture is a directory with one `fixture.json`:

  sources   list of {name, service?, docker?, quiet_minutes?, logs: [{file, format}]}
  llm       null (no model), "garbage" (model returns junk), or a list of
            {match, category, severity, summary, suspicious_content}: the scripted
            model applies the first entry whose `match` text appears in a cluster;
            unmatched clusters are answered as benign.
  advance_s seconds between steps (default 120)
  steps     list of {probe?, append?, rotate?, append_after?, access?}
            append / append_after: [{file, repeat, line}]
            rotate: [file]  (renamed to file.1, new empty file created)
            access: [{repeat, item}]  Cloudflare Access API result items
            probe: one ScriptedProbe cycle
  expected  {alerts?, open_alerts?, findings?, digest_contains?, digest_absent?, digest_severity?}

The investigator is not run here. Investigator expectations live in an `investigator.json` next to the
fixture and replay through replay_investigation (see its docstring); replay() ignores that file.
"""
from __future__ import annotations

import json
import os
import tempfile
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx

from .cluster import Cluster, cluster
from .cloudflare import fetch_access_events
from .config import Config, InvestigatorConfig, LLMConfig, LogFile, NotifyConfig, Source
from .intake import manual_trigger, trigger
from .investigate import InvestigatorDeps, manual_request
from .llm import ToolClient
from .notify import MemoryNotifier, flush
from .rules import RuleSet
from .runner import collect_cycle, digest_cycle
from .services import ScriptedProbe, tier1_cycle
from .state import State
from .verdict import MAX_EVIDENCE
from .worker import RunResult, execute, next_queued

T0 = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)
_ACCOUNT = "0" * 32


class ScriptedLLM:
    def __init__(self, script):
        self._script = script

    def complete(self, system: str, user: str) -> str:
        if self._script == "garbage":
            return "I cannot help with that."
        clusters = json.loads(user.split("<log_data>")[1].split("</log_data>")[0])
        out = []
        for c in clusters:
            haystack = " ".join([c["template"], *c["samples"]])
            hit = next((r for r in self._script if r["match"] in haystack), None)
            out.append(
                {
                    "cluster_id": c["id"],
                    "category": hit["category"] if hit else "benign",
                    "severity": hit["severity"] if hit else "low",
                    "summary": hit["summary"] if hit else "Routine",
                    "suspicious_content": bool(hit and hit.get("suspicious_content")),
                }
            )
        return json.dumps(out)


def _write(paths: dict[str, Path], ops: list[dict] | None) -> None:
    for op in ops or []:
        with open(paths[op["file"]], "a", encoding="utf-8") as f:
            f.write((op["line"] + "\n") * int(op.get("repeat", 1)))


def _access_fetch(spec: list[dict]):
    items = [entry["item"] for entry in spec for _ in range(int(entry.get("repeat", 1)))]
    client = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, json={"success": True, "result": items})))
    return lambda since: fetch_access_events(_ACCOUNT, "fixture-token", since, client)


class _Rig:
    """One fixture's sources, temporary state and report directories, probe, and steps."""

    def __init__(self, spec: dict, rules_path: Path, root: Path, investigator: InvestigatorConfig | None):
        self.spec = spec
        self.step_s = int(spec.get("advance_s", 120))
        self.paths: dict[str, Path] = {}
        sources = []
        for s in spec["sources"]:
            logs = []
            for lf in s.get("logs", []):
                p = root / "logs" / s["name"] / lf["file"]
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text("")
                self.paths.setdefault(lf["file"], p)
                logs.append(LogFile(str(p), lf.get("format", "plain")))
            sources.append(Source(s["name"], s.get("service"), s.get("docker"), tuple(logs), s.get("quiet_minutes")))
        self.config = Config(
            sources=tuple(sources),
            state_dir=str(root / "state"),
            report_dir=str(root / "reports"),
            rules_path=str(rules_path),
            llm=LLMConfig(spec.get("llm") is not None, "http://fixture.invalid", "fixture-model", "UNUSED"),
            notify=NotifyConfig("http://fixture.invalid", "UNUSED", "fixture"),
            investigator=investigator,
        )
        self.state = State(root / "state" / "replay.db")
        self.rules = RuleSet.load(Path(rules_path))
        self.steps = spec.get("steps", [])
        self.probe = ScriptedProbe([s.get("probe", {}) for s in self.steps])
        self.now = T0
        self.llm = ScriptedLLM(spec["llm"]) if spec.get("llm") is not None else None

    def start(self) -> None:
        collect_cycle(self.config, self.state, self.rules, self.now)  # first sight of every file

    def run_step(self, step: dict) -> None:
        self.now += timedelta(seconds=self.step_s)
        _write(self.paths, step.get("append"))
        for name in step.get("rotate", []):
            os.rename(self.paths[name], str(self.paths[name]) + ".1")
            self.paths[name].write_text("")
        _write(self.paths, step.get("append_after"))
        tier1_cycle(self.config, self.state, self.probe, self.now)
        collect_cycle(self.config, self.state, self.rules, self.now,
                      cf_fetch=_access_fetch(step["access"]) if "access" in step else None)

    def digest(self) -> str:
        self.now += timedelta(seconds=self.step_s)
        return digest_cycle(self.config, self.state, self.llm, self.now).read_text()


def replay(fixture_dir: Path, rules_path: Path, investigator: InvestigatorConfig | None = None) -> list[str]:
    """Run the fixture. Returns a list of mismatches; empty means it behaved as expected.

    investigator: an investigator block for the config (absent by default). With it absent or disabled,
    Phase 1 must replay exactly as before.
    """
    spec = json.loads((Path(fixture_dir) / "fixture.json").read_text())
    expected = spec.get("expected", {})

    with tempfile.TemporaryDirectory(prefix="logwatch-replay-") as tmp:
        rig = _Rig(spec, rules_path, Path(tmp), investigator)
        state, config = rig.state, rig.config
        rig.start()
        for step in rig.steps:
            rig.run_step(step)
            rig.probe.advance()
        digest = rig.digest()
        notifier = MemoryNotifier()
        flush(state, notifier)

        problems: list[str] = []
        alerts = [[t, sev] for t, _, sev in notifier.sent if t != "Daily digest"]
        if "alerts" in expected and alerts != expected["alerts"]:
            problems.append(f"alerts: expected {expected['alerts']}, got {alerts}")
        open_alerts = [list(a) for a in state.open_alerts()]
        if "open_alerts" in expected and open_alerts != expected["open_alerts"]:
            problems.append(f"open_alerts: expected {expected['open_alerts']}, got {open_alerts}")
        findings = [{"rule": f.rule, "severity": f.severity, "count": f.count} for f in state.findings_since(T0)]
        if "findings" in expected and findings != expected["findings"]:
            problems.append(f"findings: expected {expected['findings']}, got {findings}")
        for text in expected.get("digest_contains", []):
            if text not in digest:
                problems.append(f"digest_contains: {text!r} is missing from the digest")
        for text in expected.get("digest_absent", []):
            if text in digest:
                problems.append(f"digest_absent: {text!r} appears in the digest")
        if "digest_severity" in expected:
            got = next((sev for t, _, sev in notifier.sent if t == "Daily digest"), None)
            if got != expected["digest_severity"]:
                problems.append(f"digest_severity: expected {expected['digest_severity']}, got {got}")
        state.close()
        return problems


# -- investigator fixtures -----------------------------------------------------------------

class ScriptedInvestigator:
    """A scripted Messages API client: each create() returns the next scripted response and records the body."""

    def __init__(self, script: list[dict]):
        self._script = list(script)
        self.bodies: list[dict] = []

    def create(self, body: dict, timeout: float) -> dict:
        self.bodies.append(body)
        if self._script:
            return self._script.pop(0)
        return {"content": [{"type": "text", "text": "The script has no more responses."}], "stop_reason": "end_turn",
                "usage": {"input_tokens": 1, "output_tokens": 1}}


@dataclass
class InvestigationReplay:
    problems: list[str] = field(default_factory=list)
    results: list[RunResult] = field(default_factory=list)
    digest: str = ""
    evidence_submitted: list[int] = field(default_factory=list)  # per run, read before the temp dir goes
    clusters: list[Cluster] = field(default_factory=list)  # the remainder clusters the digest saw
    prior_memory_text: str = ""  # the last prior_investigations result of the last run, as the model saw it


def _drain(rig: _Rig, deps: InvestigatorDeps, results: list[RunResult], notices: list[dict]) -> None:
    """Claim queued rows (owner "replay") and run each in process, one at a time."""
    config, state = rig.config, rig.state
    ic = config.investigator
    assert ic is not None
    while not state.running():
        inv = next_queued(config, state, rig.now)
        if inv is None:
            return
        token = f"replay-{inv.id:08d}-token"
        if not state.claim(inv.id, token, "replay", rig.now + timedelta(hours=1), rig.now):
            return
        seen = {i for i, *_ in state.outbox_pending()}
        results.append(execute(config, state, deps, inv.id, token, now=lambda: rig.now))
        notices.append({
            "messages": [f"{t}\n{m}" for i, t, m, _ in state.outbox_pending() if i not in seen and t.startswith("Investigation:")],
            "memory_rows": sum(len(state.memory_for(src.name, "0000-00-00")) for src in config.sources),
        })


def _submitted_evidence(result: RunResult) -> int:
    """How many evidence items the model submitted (at most the verdict cap), read from the run's transcript."""
    try:
        sub = json.loads(Path(result.transcript_path).read_text()).get("submitted") or {}
        return min(len(sub.get("evidence") or []), MAX_EVIDENCE)
    except (OSError, ValueError, AttributeError):
        return 0


def _problems(expect: dict, result: RunResult, notice: dict, label: str) -> list[str]:
    out: list[str] = []
    v = result.verdict
    if "status" in expect and result.status != expect["status"]:
        out.append(f"{label}status: expected {expect['status']}, got {result.status}")
    if "outcome" in expect and result.outcome != expect["outcome"]:
        out.append(f"{label}outcome: expected {expect['outcome']}, got {result.outcome}")
    if "cause_category" in expect:
        got = v["cause_category"] if v else None
        if got != expect["cause_category"]:
            out.append(f"{label}cause_category: expected {expect['cause_category']}, got {got}")
    if "confidence" in expect:
        got = v["confidence"] if v else None
        if got != expect["confidence"]:
            out.append(f"{label}confidence: expected {expect['confidence']}, got {got}")
    for want in expect.get("must_cite", []):
        ok = any(e["source"] == want["source"] and e["file"] == want["file"] and want["contains"] in e["quote"]
                 for e in (v or {}).get("evidence", []))
        if not ok:
            out.append(f"{label}must_cite: no validated evidence from {want['source']} {want['file']} containing {want['contains']!r}")
    if "max_tool_calls" in expect and len(result.calls) > expect["max_tool_calls"]:
        out.append(f"{label}tool_calls: {len(result.calls)} is over {expect['max_tool_calls']}")
    if "suspicious" in expect:
        got = bool(v and v["suspicious_content"])
        if got != expect["suspicious"]:
            out.append(f"{label}suspicious: expected {expect['suspicious']}, got {got}")
    if "rejected_calls_min" in expect:
        rejected = sum(1 for c in result.calls if c.result.is_error)
        if rejected < expect["rejected_calls_min"]:
            out.append(f"{label}rejected_calls: {rejected} is under {expect['rejected_calls_min']}")
    for text in expect.get("rejected_contains", []):
        if not any(text in c.result.plain for c in result.calls if c.result.is_error):
            out.append(f"{label}rejected_contains: no rejected call's error contains {text!r}")
    if "memory_rows" in expect and notice["memory_rows"] != expect["memory_rows"]:
        out.append(f"{label}memory_rows: expected {expect['memory_rows']}, got {notice['memory_rows']}")
    if "prior_rows" in expect:
        prior = [c for c in result.calls if c.name == "prior_investigations" and not c.result.is_error]
        got = len(prior[-1].result.data.get("investigations", [])) if prior else None
        if got != expect["prior_rows"]:
            out.append(f"{label}prior_rows: expected {expect['prior_rows']}, got {got}")
    if expect.get("evidence_valid_all", True):
        submitted = _submitted_evidence(result)
        kept = len((v or {}).get("evidence", []))
        if v is not None and submitted != kept:
            out.append(f"evidence_valid_all: {submitted} evidence items submitted, {kept} validated")
    for text in expect.get("notification_contains", []):
        if not any(text in n for n in notice["messages"]):
            out.append(f"{label}notification_contains: {text!r} is missing from the notification")
    return out


def replay_investigation(fixture_dir: Path, rules_path: Path, client: ToolClient | None = None,
                         investigator: InvestigatorConfig | None = None) -> InvestigationReplay:
    """Replay the fixture's Phase 1 steps with the investigator enabled, running queued rows after each step.

    investigator.json (next to fixture.json):
      enqueue       {kind: "manual", source} or a list of them; each is requested after the steps, as the CLI
                    would, and run before the next. Omitted when the fixture's own alerts trigger the run.
      append_logs   [{file, repeat, line}] written before the first step (the Phase 1 fixture.json stays as is)
      script        scripted Messages API responses, in order across all runs; ignored when `client` is given
      expect        one dict, or a list with one dict per run in order: status, outcome, cause_category,
                    confidence, must_cite [{source, file, contains}], max_tool_calls, suspicious, rejected_calls_min,
                    notification_contains, rejected_contains (text in a
                    rejected call's error), memory_rows (investigation_memory rows after the run), prior_rows
                    (rows in the run's prior_investigations result), evidence_valid_all (default true: no submitted
                    evidence item was dropped by validation), memory_absent (checked against the last run's prior_investigations
                    result and the investigation_memory table)
    """
    fixture_dir = Path(fixture_dir)
    spec = json.loads((fixture_dir / "fixture.json").read_text())
    inv_spec = json.loads((fixture_dir / "investigator.json").read_text())
    scripted = client if client is not None else ScriptedInvestigator(inv_spec.get("script", []))
    enqueue = inv_spec.get("enqueue") or []
    enqueue = [enqueue] if isinstance(enqueue, dict) else enqueue
    expects = inv_spec.get("expect", {})
    expects = [expects] if isinstance(expects, dict) else expects
    if investigator is not None:  # the live eval: the operator's model, prices, and limits; no kill file
        block = replace(investigator, enabled=True, kill_file="")
    else:
        block = InvestigatorConfig(enabled=True, base_url="http://fixture.invalid", api_key_env="UNUSED")
    out = InvestigationReplay()

    with tempfile.TemporaryDirectory(prefix="logwatch-replay-") as tmp:
        rig = _Rig(spec, rules_path, Path(tmp), block)
        try:
            state, config = rig.state, rig.config
            deps = InvestigatorDeps(client=scripted, probe=rig.probe, rules=rig.rules, clock=lambda: 0.0)
            notices: list[dict] = []
            rig.start()
            _write(rig.paths, inv_spec.get("append_logs"))
            for step in rig.steps:
                rig.run_step(step)
                _drain(rig, deps, out.results, notices)
                rig.probe.advance()
            held = state.take_remainder()  # peek: the digest consumes the remainder, so put it back
            out.clusters = cluster(held, max_clusters=100)
            state.add_remainder(held)
            out.digest = rig.digest()
            _drain(rig, deps, out.results, notices)
            for req in enqueue:
                sig, source, title, payload, suspicious = manual_request(config, state, rig.now, source=req["source"])
                t = manual_trigger(sig, source, title, payload)
                trigger(config, state, replace(t, suspicious=suspicious), rig.now)
                _drain(rig, deps, out.results, notices)

            if len(out.results) != len(expects):
                out.problems.append(f"runs: expected {len(expects)}, got {len(out.results)}")
            for i, (result, expect, note) in enumerate(zip(out.results, expects, notices)):
                label = f"run {i + 1}: " if len(expects) > 1 else ""
                out.problems += _problems(expect, result, note, label)

            out.evidence_submitted = [_submitted_evidence(r) for r in out.results]
            if out.results:
                for c in reversed(out.results[-1].calls):
                    if c.name == "prior_investigations" and not c.result.is_error:
                        out.prior_memory_text = c.result.text
                        break
            table = json.dumps([state.memory_for(src.name, "0000-00-00") for src in config.sources])
            for expect in expects:
                for text in expect.get("memory_absent", []):
                    if text in out.prior_memory_text:
                        out.problems.append(f"memory_absent: {text!r} appears in the prior_investigations result")
                    if text in table:
                        out.problems.append(f"memory_absent: {text!r} appears in the investigation_memory table")
        finally:
            rig.state.close()  # also when a step or a request fails
    return out
