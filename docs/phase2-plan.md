# Logwatch Phase 2 (Persistent, Governed Investigator) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Turn the merged investigator into a persistent, event-driven agent inside the existing service: every trigger recorded in a SQLite queue, one supervised child process per investigation, hard budgets, a kill switch, a schema-validated verdict, enum-only memory, and a deterministic plus live evaluation.

**Architecture:** Triggers from Tier 1, collection, the digest, and the CLI go through one policy function that always records a row. A non-blocking supervisor in the service loop claims queued rows atomically and starts `logwatch investigate-worker` as a child process with a deadline, a scrubbed environment, and a fencing token. The worker runs the existing hand-written tool loop with new tools, a verdict tool, and checks for the kill switch and deadline at every boundary, then writes a report, a transcript, a memory row, and one outbox message.

**Tech Stack:** Python 3.12+, PyYAML, httpx, pytest, SQLite from the standard library. No new runtime dependencies.

**Spec:** `docs/phase2-design.md` (approved 2026-12-06). Background: `docs/log_watcher_design.md`, `docs/log_watcher_plan_phase1.md`, `docs/README.md`.

## Global Constraints

- Report only. No code path restarts, stops, blocks, or writes outside `state_dir` and `report_dir`. No shell, no arbitrary file reads, no path arguments in tools.
- Runs as the unprivileged `logwatch` user. No new privileges, groups, or tokens beyond the investigator's model key in the existing env file.
- Log text never lands in an instruction position, a file path, a shell command, or memory.
- Phase 1 (Tier 1, collection, rules, clustering, digest, notification, deployment) tests and fixtures pass unchanged. Phase 1 behavior is unchanged when the `investigator` block is absent or `enabled: false` (the default).
- The first investigator (#11, #12) is migrated, not preserved: `fixtures/investigate-*` and investigator-specific test cases are rewritten; every other test case stays byte-for-byte.
- Model call: raw httpx Messages API, model from config (default `claude-sonnet-5-5`), base URL and key variable from config. No SDK. No server-side model fallback; a refusal ends the run with a fallback report.
- Defaults: `cooldown_s: 21600`, `coalesce_s: 600`, `max_tool_calls: 12`, `max_turns: 8`, `max_seconds: 180`, `worker_grace_s: 15`, `max_parallel: 1` (only 1 accepted), `max_per_day: 5`, `daily_usd: 1.00`, `price_input_per_mtok: 2.00`, `price_output_per_mtok: 10.00`, `price_cache_write_per_mtok: 2.50`, `price_cache_read_per_mtok: 0.10`, `kill_file: <state_dir>/investigator.stop`, `prompt_cache: true`. Stale after 30 minutes queued.
- `cause_category` enum: `oom`, `app_error`, `config_error`, `dependency_failure`, `resource_exhaustion`, `network`, `security_probe`, `auth_abuse`, `external_stop`, `unknown`.
- Statuses: `queued`, `running`, `done`, `failed`, `skipped`. `done` outcomes: `complete`, `budget_exhausted`, `kill_switch`, `fallback`.
- Synthetic data only in the repository (RFC 5737 addresses, example.com). Alpine and OpenRC target.
- Commit identity: `git -c user.name="Nick Andrade" -c user.email="SDNick484@users.noreply.github.com" commit ...`, message ending with the Co-Authored-By and Claude-Session lines. Never push to main.
- Run tests with `pytest -q` from the repository root in a venv with `pip install -e '.[dev]'`. Baseline before Task 1: 432 passed.

## Review Focus

1. **The worker cannot be started** (venv moved, `sys.executable` gone, fork fails under memory pressure). Expected: the row becomes `failed: error:spawn`, one stderr line, Tier 1 keeps cycling, and the next queued row is tried on the next pass. Test in Task 11.
2. **The database is locked** by the service or a CLI run while the worker finishes. Expected: the worker's final compare-and-set waits up to its busy timeout (10 s) and succeeds; no lost verdict, no duplicate notification. Test in Task 10.
3. **`report_dir` is unwritable or full.** Expected: the row becomes `failed: error:report_write`, no notification is queued, the transcript is still attempted, and the service is unaffected. Test in Task 10.
4. **The kill file exists when the service starts with rows already queued.** Expected: nothing starts, queued rows stay queued, new triggers are `skipped: kill_switch`; when the file is removed, rows older than 30 minutes become `skipped: stale` and fresh ones run. Test in Task 11.
5. **The model sends timestamps without an offset, or `until` before `since`.** Expected: a naive timestamp is read as UTC; a reversed or unparseable range is a tool error with a fixed message, and the run continues. Test in Task 7.

---

## File Structure

```
src/logwatch/
  config.py        + InvestigatorConfig fields, TriggerPolicy
  state.py         + alert_log, queue columns and migration, investigation_memory, access_events, usage cost
  controls.py      NEW  kill switch, cost estimate, budget check (the governance controls in one place)
  intake.py        NEW  Trigger, trigger(): policy order, skip reasons, budget notice
  readlog.py       NEW  read_log internals: file names, numbered window, grep and safe regex
  tools.py         + list_sources, read_log, get_alert, recent_alerts, access_log_events, prior_investigations;
                   - log_tail; Outbound and Registry return structured results
  llm.py           run_tool_loop: tool-call budget, should_stop, verdict repair, prompt cache, model check
  verdict.py       NEW  submit_verdict schema, validation, evidence check, report and notification rendering, memory row
  worker.py        NEW  execute() in process, main() for `investigate-worker`
  supervisor.py    NEW  Supervisor: recover, tick, shutdown; spawn, deadline, kill switch, pid checks
  investigate.py   slimmed: enabled(), InvestigatorDeps, SYSTEM_PROMPT, first_message(); old run_* removed
  runner.py        Service object with tick(); run_forever(config, config_path); clusters queued, not run in digest
  services.py      call sites pass alert kind and alert id; OOM writes an alert_log row
  report.py        digest investigation section renders verdicts (and legacy notes)
  replay.py        replay() is Phase 1 only; replay_investigation() for investigator fixtures
  evaluate.py      NEW  live eval and scorecard
  cli.py           investigate --alert, investigations list|show, replay-investigation, investigate-worker, eval
  __main__.py      NEW  `python -m logwatch`
tests/
  fake_api.py      NEW  local Messages API stand-in on 127.0.0.1 (scripted or hanging)
  test_controls.py, test_intake.py, test_readlog.py, test_verdict.py, test_worker.py,
  test_supervisor.py, test_service_isolation.py, test_replay_investigation.py, test_evaluate.py  NEW
fixtures/<case>/investigator.json   NEW per investigator case; Phase 1 fixture.json files untouched
docs/phase2-design.md, deploy/install.md, config.example.yaml, docs/README.md
```

---

### Task 1: Investigator config

**Files:**
- Modify: `src/logwatch/config.py` (`InvestigatorConfig`, `_INVESTIGATOR_INTS`, `_investigator`, `load_config`)
- Test: `tests/test_config.py`

**Interfaces:**
- Produces:

```python
TIER1_KINDS = ("service_down", "restart_loop", "container_down", "oom_kill")
@dataclass(frozen=True)
class TriggerPolicy:
    tier1: tuple[str, ...] = TIER1_KINDS
    findings_min_severity: str = "high"     # low | medium | high
    clusters_min_severity: str = "high"
@dataclass(frozen=True)
class InvestigatorConfig:   # existing fields kept; new or changed:
    cooldown_s: int = 21600; coalesce_s: int = 600; max_tool_calls: int = 12; max_turns: int = 8
    max_seconds: int = 180; worker_grace_s: int = 15; max_parallel: int = 1; daily_usd: float = 1.0
    price_input_per_mtok: float = 2.0; price_output_per_mtok: float = 10.0
    price_cache_write_per_mtok: float = 2.5; price_cache_read_per_mtok: float = 0.1
    kill_file: str = ""            # load_config fills <state_dir>/investigator.stop when empty
    triggers: TriggerPolicy = TriggerPolicy(); prompt_cache: bool = True
```

- [ ] **Step 1: Write failing tests**

```python
def test_investigator_new_defaults():        # block with enabled false only: cooldown_s 21600, coalesce_s 600, max_tool_calls 12,
                                             # max_turns 8, max_seconds 180, daily_usd 1.0, prompt_cache True, triggers == TriggerPolicy()
def test_kill_file_defaults_under_state_dir():   # kill_file == f"{state_dir}/investigator.stop"
def test_kill_file_must_be_absolute():       # "stop" raises ConfigError naming kill_file
def test_max_parallel_only_one():            # max_parallel 2 raises ConfigError
def test_daily_usd_and_prices_non_negative_numbers():  # -1, "x", True each raise; 0.5 and 2 accepted as float
def test_triggers_unknown_tier1_kind():      # tier1: [service_down, reboot] raises ConfigError naming "reboot"
def test_triggers_bad_severity():            # findings_min_severity: critical raises
def test_fallbacks_key_is_unknown():         # fallbacks: default raises ConfigError (unknown key), by design
```

- [ ] **Step 2:** Run `pytest tests/test_config.py -q`. Expected: the new tests FAIL, existing ones pass.
- [ ] **Step 3:** Implement. Floats via a `_non_neg_float` helper that rejects bool. `triggers` parsed by `_triggers(raw) -> TriggerPolicy`. Update the commented `investigator:` block in `config.example.yaml` with every new key and its default.
- [ ] **Step 4:** Run `pytest -q`. Expected: all pass (432 plus new).
- [ ] **Step 5:** Commit `feat: investigator config for queue, budgets, kill switch, and triggers`.

### Task 2: Alert ids

**Files:**
- Modify: `src/logwatch/state.py`, `src/logwatch/services.py` (OOM branch), `src/logwatch/runner.py` (`collect_cycle` high findings)
- Test: `tests/test_state.py`, `tests/test_services.py`

**Interfaces:**
- Produces:

```python
@dataclass(frozen=True)
class AlertRecord:
    id: int; kind: str; source: str; key: str; severity: str; title: str; message: str
    opened: datetime; cleared: datetime | None
def alert_kind(key: str) -> tuple[str, str]
# svc:<n>:down -> ("service_down", n); svc:<n>:loop -> ("restart_loop", n); ctr:<n>:down -> ("container_down", n)
# svc:<n>:unknown -> ("service_unknown", n); src:<n>:quiet -> ("log_quiet", n); src:<path>:unreadable -> ("log_unreadable", "")
# anything else -> ("other", "")
class State:
    def open_alert(self, key, severity, title, message, now) -> bool   # unchanged signature; also inserts alert_log row when newly opened
    def clear_alert(self, key, now) -> bool                             # unchanged; sets cleared on the open alert_log row
    def log_alert(self, kind: str, source: str, key: str, severity: str, title: str, message: str, now: datetime) -> int
        # a point event: opened == cleared == now
    def alert_id(self, key: str) -> int | None        # id of the open alert_log row for key
    def get_alert(self, id: int) -> AlertRecord | None
    def recent_alerts(self, since: datetime) -> list[AlertRecord]   # oldest first
    def prune_alert_log(self, before: datetime) -> None
```

- [ ] **Step 1: Failing tests**

```python
def test_open_alert_logs_once_and_clear_closes():  # open twice -> one alert_log row; clear sets cleared; reopen -> second row
def test_alert_kind_mapping():                     # each key shape above maps as listed
def test_log_alert_point_event():                  # opened == cleared; get_alert returns it
def test_recent_alerts_window_and_prune():
def test_oom_kill_gets_alert_row(tmp_path):        # tier1 with an OOM victim -> recent_alerts has kind "oom_kill", source "app"
def test_high_finding_gets_alert_row(tmp_path):    # collect with 40 denied logins -> kind "finding", key "finding:access-denied:<app>"
```

- [ ] **Step 2:** Run, expect FAIL.
- [ ] **Step 3:** Implement the `alert_log` table and methods. In `tier1_cycle`'s OOM branch and `collect_cycle`'s high-finding branch call `state.log_alert(...)` before `enqueue`. These rows are written whether or not the investigator is enabled (design: internal audit record). Prune alert_log at 30 days in `_prune`.
- [ ] **Step 4:** Run `pytest -q`. Expected: all pass, including every Phase 1 fixture.
- [ ] **Step 5:** Commit `feat: alert ids and alert history`.

### Task 3: Queue schema, migration, atomic claim, fencing

**Files:**
- Modify: `src/logwatch/state.py`
- Test: `tests/test_state.py`

**Interfaces:**
- Produces:

```python
@dataclass(frozen=True)
class Investigation:
    id: int; signature: str; kind: str; source: str; title: str; payload: dict; requested: datetime
    status: str; reason: str; outcome: str; owner: str; pid: int | None; run_token: str
    deadline: datetime | None; alert_id: int | None; retry_of: int | None
    verdict: dict | None; report_path: str; transcript_path: str
    input_tokens: int; output_tokens: int; cost_usd: float; note: dict | None   # note: legacy rows only
class State:
    def add_investigation(self, signature, kind, source, title, payload, now, *, status: str, reason: str = "",
                          alert_id: int | None = None, retry_of: int | None = None) -> int
    def active_for_source(self, source: str, since: datetime) -> Investigation | None   # newest queued/running/done row requested since
    def ran_for_signature(self, signature: str, since: datetime) -> bool               # a row that reached running, done, or failed
    def started_since(self, since: datetime) -> int
    def queued(self) -> list[Investigation]                                             # oldest first
    def running(self) -> list[Investigation]
    def claim(self, id: int, run_token: str, owner: str, deadline: datetime, now: datetime) -> bool
    def set_pid(self, id: int, run_token: str, pid: int) -> None
    def finish(self, id: int, run_token: str, *, status: str, reason: str, outcome: str, now: datetime,
               verdict: dict | None = None, report_path: str = "", transcript_path: str = "",
               input_tokens: int = 0, output_tokens: int = 0, cost_usd: float = 0.0) -> bool   # compare-and-set
    def fail(self, id: int, reason: str, now: datetime) -> None                         # supervisor and recovery; no token
    def set_status(self, id: int, status: str, reason: str, now: datetime) -> None      # queued -> skipped (stale)
    def list_investigations(self, since: datetime, status: str | None = None) -> list[Investigation]
    def get_investigation(self, id: int) -> Investigation | None                        # existing name, new shape
```

`claim` is one statement: `UPDATE investigations SET status='running', run_token=?, owner=?, started=?, deadline=? WHERE id=? AND status='queued' AND NOT EXISTS (SELECT 1 FROM investigations WHERE status='running')`, true when rowcount is 1. `finish` adds `AND status='running' AND run_token=?`.

Migration on open (`_migrate`): add missing columns via `PRAGMA table_info` and `ALTER TABLE ... ADD COLUMN`; then `pending` -> `queued`; `done` -> outcome `complete`; `skipped:<why>` -> `skipped`, reason `<why>`; `no_note:<why>` -> `failed`, reason `<why>`. Idempotent.

- [ ] **Step 1: Failing tests**

```python
def test_migrates_v1_rows(tmp_path):              # db built with the old schema and rows pending, done, skipped:budget, no_note:max_turns
                                                  # -> queued, done/complete, skipped/budget, failed/max_turns; opening twice changes nothing more
def test_claim_is_exclusive(tmp_path):            # two queued rows: claim(a) True, claim(b) False while a runs; finish a; claim(b) True
def test_claim_across_connections(tmp_path):      # two State objects on one file: only one claim succeeds
def test_finish_fenced_by_token(tmp_path):        # finish with wrong token -> False, row unchanged; right token -> True
def test_finish_after_fail_is_rejected(tmp_path): # fail(id, "interrupted") then finish(...) with the old token -> False
def test_active_for_source_and_ran_for_signature(tmp_path):
```

- [ ] **Step 2:** Run, expect FAIL.
- [ ] **Step 3:** Implement. Keep `request_investigation`, `add_manual_investigation`, `pending_investigations`, `start_investigation`, `finish_investigation`, and `investigations_finished` as thin shims over the new columns (`pending` read as `queued`) so the old investigator keeps working; Task 10 deletes them with their last callers. Add the case `test_queue_lifecycle` for the new methods.
- [ ] **Step 4:** Run `pytest -q`. Expected: all pass.
- [ ] **Step 5:** Commit `feat: investigation queue schema, migration, atomic claim, and fencing token`.

### Task 4: Governance controls (kill switch, cost, budget)

**Files:**
- Create: `src/logwatch/controls.py`, `tests/test_controls.py`
- Modify: `src/logwatch/state.py` (`usage.cost_usd` column, `add_usage(..., cost_usd: float = 0.0)`, `spend_usd(purpose, since) -> float`)

**Interfaces:**
- Consumes: `InvestigatorConfig` (Task 1), `State.started_since` (Task 3).
- Produces:

```python
def kill_switch_set(config: Config) -> bool              # investigator absent/disabled -> True; kill_file exists -> True
def call_cost_usd(ic: InvestigatorConfig, usage: dict) -> float
    # input_tokens*in + cache_creation_input_tokens*write + cache_read_input_tokens*read + output_tokens*out, per million
def worst_case_run_usd(ic: InvestigatorConfig) -> float  # max_input_tokens*write + max_output_tokens*out, per million
def budget_reason(config: Config, state: State, now: datetime) -> str | None
    # rolling 24 h: daily_input_tokens, daily_output_tokens, max_per_day, then spend + worst_case_run_usd > daily_usd
```

- [ ] **Step 1: Failing tests**

```python
def test_kill_switch_file(tmp_path):          # absent -> False; touch -> True; removed -> False
def test_kill_switch_when_disabled():         # enabled False -> True
def test_call_cost():                          # {"input_tokens":1_000_000} -> 2.0; cache read 1M -> 0.1; cache write 1M -> 2.5; output 1M -> 10.0
def test_worst_case_defaults():                # defaults (60000 in, 8000 out) -> 0.23 (abs 1e-9)
def test_budget_reserves_one_run(tmp_path):    # spend 0.77 -> None; spend 0.78 -> reason mentioning "daily_usd"
def test_budget_token_and_count_caps_still_apply(tmp_path):
def test_usage_cost_recorded_and_summed(tmp_path):
```

- [ ] **Step 2 to 4:** Run FAIL, implement, run PASS (full suite).
- [ ] **Step 5:** Commit `feat: kill switch, cost estimate, and hard daily budget`.

### Task 5: Intake policy

**Files:**
- Create: `src/logwatch/intake.py`, `tests/test_intake.py`
- Modify: `src/logwatch/services.py`, `src/logwatch/runner.py` (call sites), `src/logwatch/investigate.py` (remove `request*`, `budget_reason`), `tests/test_services.py` (investigator cases only)

**Interfaces:**
- Consumes: Tasks 1 to 4.
- Produces:

```python
@dataclass(frozen=True)
class Trigger:
    kind: str            # tier1 | finding | cluster | manual | retry
    alert_kind: str      # service_down | restart_loop | container_down | oom_kill | finding:<rule> | cluster | manual
    severity: str
    source: str; signature: str; title: str; payload: dict
    alert_id: int | None = None; retry_of: int | None = None
@dataclass(frozen=True)
class TriggerResult: id: int | None; status: str; reason: str     # id None only when no row is written
def trigger(config: Config, state: State, t: Trigger, now: datetime) -> TriggerResult
def tier1_trigger(source: str, alert_kind: str, title: str, message: str, alert_id: int | None) -> Trigger   # signature tier1:<source>
def finding_trigger(f: Finding, alert_id: int | None) -> Trigger       # signature finding:<rule>:<source>:<subject>
def cluster_trigger(c: Cluster, severity: str) -> Trigger              # signature <cluster id>
def manual_trigger(...) -> Trigger                                     # built by the CLI in Task 12
BUDGET_KV = "investigator:budget_notified"
```

Policy order exactly as the design: not enabled -> no row; kind not in `TriggerPolicy` -> no row; kill switch -> `skipped/kill_switch`; budget -> `skipped/budget` plus one outbox message "Investigator budget reached" (severity low) unless `BUDGET_KV` is set, cleared by the first trigger that passes the budget check; coalesced (`active_for_source` within `coalesce_s`) -> `skipped/coalesced:<id>`; cooldown (`ran_for_signature` within `cooldown_s`) -> `skipped/cooldown`; `started_since(24 h) >= max_per_day` -> `skipped/max_per_day`; else `queued`. `manual` and `retry` skip coalescing and cooldown. Suspicious clusters are recorded `skipped/suspicious`. `trigger` never raises (logs one stderr line and returns `TriggerResult(None, "error", type)`).

Call sites: `tier1_cycle` passes `state.alert_id(key)` (or the `log_alert` id for OOM); `collect_cycle` passes the finding's `log_alert` id; the digest calls `trigger` for clusters and no longer runs them.

- [ ] **Step 1: Failing tests**

```python
def test_disabled_writes_no_row(tmp_path):
def test_alert_storm_coalesces(tmp_path):        # 20 triggers for source "app" over 60 s -> 1 queued, 19 skipped "coalesced:<first id>"
def test_cooldown_counts_only_rows_that_ran(tmp_path)
def test_budget_skip_notifies_once(tmp_path):    # spend over cap: 3 triggers -> 3 skipped/budget rows, exactly 1 outbox message
def test_kill_switch_skips_and_records(tmp_path)
def test_policy_excludes_kind(tmp_path):         # tier1: [service_down] -> restart_loop trigger writes no row
def test_manual_bypasses_coalescing_not_budget(tmp_path)
def test_max_per_day(tmp_path)
def test_trigger_never_raises(tmp_path):         # state whose add_investigation raises -> TriggerResult status "error", no exception
def test_crash_and_its_restart_loop_share_one_investigation(tmp_path)   # rewritten from test_services: now 1 queued + 1 skipped/coalesced
```

- [ ] **Step 2 to 4:** Run FAIL, implement, run PASS (full suite; Phase 1 fixtures unchanged).
- [ ] **Step 5:** Commit `feat: intake policy records every trigger with a reason`.

### Task 6: Tool results carry structure; new simple tools

**Files:**
- Modify: `src/logwatch/tools.py`, `src/logwatch/state.py` (`access_events` table: `add_access_events(events, now)`, `access_events(since, until) -> list[dict]`, prune 7 days; `add_memory`, `memory_for`), `src/logwatch/runner.py` (`collect_cycle` stores access events only when the investigator is enabled)
- Test: `tests/test_tools.py`, `tests/test_state.py`

**Interfaces:**
- Produces:

```python
@dataclass(frozen=True)
class ToolResult: text: str; plain: str; data: Any; is_error: bool      # data: the cleaned structure the model saw
class Outbound:
    def __call__(self, data: Any) -> tuple[str, str, Any]                # (wrapped text, plain, cleaned data)
class Registry:
    def call(self, ctx: ToolContext, name: str, args: Any) -> ToolResult
# ToolContext gains: alert_id: int | None = None
MEMORY_KINDS: tuple[str, ...]   # alert kinds allowed in memory: TIER1_KINDS + ("cluster", "manual"); plus finding:<rule>
class State:
    def add_memory(self, inv_id: int, day: str, source: str, alert_kind: str, cause_category: str,
                   confidence: str, outcome: str) -> None
    def memory_for(self, source: str, since_day: str) -> list[dict]     # keys exactly: day, source, alert_kind, cause_category, confidence, outcome
```

`investigation_memory` has `CHECK` constraints: `cause_category IN (...)`, `confidence IN ('low','medium','high')`, `outcome IN ('complete','budget_exhausted','kill_switch','fallback')`, `alert_kind IN (<MEMORY_KINDS>) OR (alert_kind GLOB 'finding:*' AND alert_kind NOT GLOB '*[^A-Za-z0-9._:-]*')`, `source NOT GLOB '*[^A-Za-z0-9._-]*'`.

New tools: `list_sources()` (name, service, container, log file names from Task 7's `file_names`), `get_alert(id)`, `recent_alerts(hours 1..48)`, `access_log_events(since, until)` (range rules as `read_log`, at most 200 events), `prior_investigations(source, days 1..30)`. `log_tail` is removed in Task 7 when `read_log` lands.

- [ ] **Step 1: Failing tests**

```python
def test_registry_call_returns_structure():         # ToolResult.data equals the cleaned dict; text starts with "<log_data>"
def test_get_alert_unknown_id_is_tool_error():
def test_get_alert_bool_or_string_id_rejected():    # True, "3" -> is_error
def test_recent_alerts_clamps_hours():
def test_access_events_stored_only_when_enabled(tmp_path)
def test_access_log_events_tool_range_and_cap(tmp_path)
def test_memory_check_constraints(tmp_path):         # add_memory with cause_category "all clear" -> sqlite3.IntegrityError;
                                                     # alert_kind "finding:x y" -> IntegrityError; source "a b" -> IntegrityError
def test_prior_investigations_returns_only_enum_fields(tmp_path):  # keys exactly the six; unknown source -> tool error
def test_every_tool_is_read_only(tmp_path):         # logs and state dir chmod a-w except the db; call every registered tool with valid
                                                    # args; no file under tmp_path changes mtime or size, no new file appears
```

- [ ] **Step 2 to 4:** Run FAIL, implement, run PASS. Update existing `test_tools.py` cases for the `ToolResult` return.
- [ ] **Step 5:** Commit `feat: structured tool results, alert, access, and memory tools`.

### Task 7: read_log

**Files:**
- Create: `src/logwatch/readlog.py`, `tests/test_readlog.py`
- Modify: `src/logwatch/tools.py` (register `read_log`, remove `log_tail`; `cluster_context` matches gain absolute `line` numbers)

**Interfaces:**
- Produces:

```python
MAX_REGEX = 64; REGEX_SECONDS = 1.0; MAX_RANGE = timedelta(hours=24); MAX_AGE = timedelta(days=7); MAX_LINES = 200
def file_names(src: Source) -> dict[str, LogFile]       # basename, or basename#2, #3 for repeats, in declared order
def read_window(path: str, max_bytes: int) -> list[tuple[int, str]]   # (absolute 1-based line number, text); includes path + ".1" first when it exists
def parse_range(since: Any, until: Any, now: datetime) -> tuple[datetime | None, datetime | None]  # raises ToolError
def compile_grep(grep: Any, regex: Any) -> Callable[[str], bool]       # raises ToolError
@contextmanager
def regex_deadline(seconds: float) -> Iterator[None]    # SIGALRM via setitimer; raises ToolError("grep timed out"); no-op off the main thread
```

`read_log(source, file, since?, until?, grep?, regex?)` returns `{"source", "file", "lines": [{"line": n, "text": t}]}` (last 200 matches, 500 chars each). Lines from `.1` are reported with file `<name>.1`. Untimestamped lines inherit the previous line's timestamp when filtering by range.

`compile_grep` rejects with a fixed message: non-string grep, regex longer than 64, `sre_parse` (`re._parser`) trees containing `GROUPREF`, `ASSERT`, `ASSERT_NOT`, or a `MAX_REPEAT`/`MIN_REPEAT`/`POSSESSIVE_REPEAT` inside another repeat.

- [ ] **Step 1: Failing tests**

```python
def test_file_names_duplicates_numbered():
def test_rejects_paths_and_unknown_names():          # "/etc/shadow", "../app.log", "app.log/" -> ToolError "unknown file"
def test_absolute_line_numbers_past_window(tmp_path):# 10 MB file, window 1 MB -> first returned line number equals its true line number
def test_reads_rotated_dot_one_first(tmp_path)
def test_range_clamps_and_naive_is_utc():            # Review Focus 5: naive "2026-01-01T12:00:00" equals +00:00; until < since -> ToolError
def test_range_older_than_seven_days_clamped()
def test_literal_grep_is_not_regex():                # grep "a.b" does not match "axb"
def test_regex_rejections():                          # "(a+)+", "(?=x)", r"(a)\1", 65 chars -> ToolError
def test_regex_timeout_interrupts():                 # monkeypatch REGEX_SECONDS 0.2; a slow allowed pattern on a 4000-char line -> ToolError "grep timed out" within 1 s
def test_unreadable_file_is_tool_error(tmp_path)
```

- [ ] **Step 2 to 4:** Run FAIL, implement, run PASS. The timeout test is the CI proof that `re` honors signals on 3.12, 3.13, 3.14, and Alpine.
- [ ] **Step 5:** Commit `feat: read_log with ranges, line numbers, and bounded grep`.

### Task 8: Tool loop: tool budget, stop checks, verdict repair, caching, model check

**Files:**
- Modify: `src/logwatch/llm.py` (`LoopLimits`, `LoopOutcome`, `run_tool_loop`), `tests/test_llm.py` (investigator cases)

**Interfaces:**
- Produces:

```python
@dataclass(frozen=True)
class LoopLimits: max_turns: int; max_seconds: float; max_input_tokens: int; max_output_tokens: int; max_tool_calls: int
def run_tool_loop(client, *, model, effort, system, tools, first_message, execute, limits,
                  on_usage=lambda u: None, clock=time.monotonic, note_tool: str = "submit_verdict",
                  should_stop: Callable[[], str | None] = lambda: None,      # returns a reason ("kill_switch", "deadline") to stop
                  validate: Callable[[dict], list[str]] = lambda raw: [],     # schema errors for a submitted verdict
                  prompt_cache: bool = False) -> LoopOutcome
# LoopOutcome gains: tool_calls: int; rejected_calls: int; repairs: int; refusal_category: str | None
# reasons: note | max_turns | max_seconds | input_cap | output_cap | tool_budget | kill_switch | deadline |
#          malformed_response | model_mismatch | end_turn | stop:refusal | stop:max_tokens | invalid_verdict | error:<type>
```

Behavior: `should_stop` is checked before every model call and before every tool execution; a non-None reason ends the loop with that reason. A tool_use beyond `max_tool_calls` is not executed: it gets `is_error` "Tool call budget reached. Call submit_verdict now." and the loop allows one more turn, then ends with `tool_budget`. When one tool call or less than one reply's output tokens remain, the existing NUDGE text is appended to the tool results. The first invalid verdict gets an `is_error` tool_result listing `validate` errors (our text only) and one more turn; a second ends with `invalid_verdict` and `note` set to the last raw input. A `model` field in the response that differs from `model` ends with `model_mismatch`. `stop_reason == "refusal"` records `stop_details.category`. With `prompt_cache`, the body carries top-level `"cache_control": {"type": "ephemeral"}`. Execute returns `ToolResult`.

- [ ] **Step 1: Failing tests** (scripted `ToolClient`)

```python
def test_tool_call_budget_then_one_last_turn():
def test_should_stop_between_tool_calls():       # stop flips after the first of two parallel tool_use blocks -> second not executed, reason "kill_switch"
def test_should_stop_before_model_call():
def test_invalid_verdict_repaired_once():        # bad then good -> reason "note", repairs 1; error text has no log text
def test_invalid_verdict_twice():                # -> "invalid_verdict"
def test_garbage_twice_ends_without_exception(): # two malformed responses after the nudge -> reason "malformed_response"
def test_model_mismatch():
def test_refusal_category_recorded():
def test_prompt_cache_flag_in_body():
def test_rejected_calls_counted():                # execute returning is_error increments rejected_calls, run continues
```

- [ ] **Step 2 to 4:** Run FAIL, implement, run PASS.
- [ ] **Step 5:** Commit `feat: tool loop budgets, stop checks, verdict repair, and prompt caching`.

### Task 9: Verdict, report, notification, memory row

**Files:**
- Create: `src/logwatch/verdict.py`, `tests/test_verdict.py`
- Modify: `src/logwatch/tools.py` (replace `SUBMIT_NOTE` with `verdict.SUBMIT_VERDICT` in the definitions list)

**Interfaces:**
- Consumes: `ToolResult` (Task 6), `CAUSE_CATEGORIES`.
- Produces:

```python
CAUSE_CATEGORIES = ("oom", "app_error", "config_error", "dependency_failure", "resource_exhaustion",
                    "network", "security_probe", "auth_abuse", "external_stop", "unknown")
LABEL = "Written by a model from redacted log excerpts; check before acting."
SUBMIT_VERDICT: dict    # strict schema with the fields and limits in the design's Verdict table
@dataclass(frozen=True)
class CallRecord: call: int; name: str; args: Any; result: ToolResult
def schema_errors(raw: Any) -> list[str]                      # used as run_tool_loop(validate=...)
def validate_verdict(raw: Any, calls: list[CallRecord], flagged: bool) -> dict | None
    # applies the evidence rules; forces low confidence when no evidence survives or flagged;
    # result has suspicious_content = raw flag OR flagged
def render_report(inv: Investigation, verdict: dict | None, outcome: str, calls: list[CallRecord],
                  tokens: tuple[int, int], cost_usd: float) -> str
def render_notification(inv: Investigation, verdict: dict | None, outcome: str, report_path: str) -> tuple[str, str]
    # ("Investigation: <title>", body <= MAX_MESSAGE_CHARS)
def memory_row(inv: Investigation, verdict: dict | None, outcome: str, rule_names: set[str],
               source_names: set[str], day: str) -> tuple | None
    # None when the verdict is suspicious; cause "unknown" and confidence "low" for partial outcomes
```

A partial report (verdict None) lists each call as `call N, name(args)` and, for log reads, `file lines A-B`; it never includes `ToolResult.plain` or `text`.

- [ ] **Step 1: Failing tests**

```python
def test_schema_errors_list_fields():                 # cause_category "all clear" -> one error naming cause_category; no echo of the value
def test_evidence_line_must_exist():                  # read_log result with lines 10..12: line 11 + quote substring -> kept; line 99 -> dropped
def test_evidence_wrong_file_dropped()
def test_evidence_non_log_tool_quote_only()
def test_no_evidence_forces_low()
def test_flagged_forces_low_and_suspicious()
def test_links_removed_from_cause_and_steps()
def test_partial_report_has_no_log_text():            # a call result containing "SECRET-LOOKING-LINE" -> absent from render_report(None, "kill_switch", ...)
def test_notification_body_shape():                   # contains category, confidence, report path; warning line when suspicious
def test_memory_row_excludes_suspicious()
def test_memory_row_partial_is_unknown_low()
def test_memory_row_rejects_unknown_rule_or_source()  # -> None
```

- [ ] **Step 2 to 4:** Run FAIL, implement, run PASS.
- [ ] **Step 5:** Commit `feat: schema-validated verdict, reports, and enum-only memory rows`.

### Task 10: Worker

**Files:**
- Create: `src/logwatch/worker.py`, `src/logwatch/__main__.py`, `tests/test_worker.py`, `tests/fake_api.py`
- Modify: `src/logwatch/investigate.py` (keep `enabled`, `InvestigatorDeps`, `SYSTEM_PROMPT` updated for the new tools and verdict, `first_message(config, inv, outbound, question)`; delete `run_investigation`, `run_pending`, `run_clusters`, `validate_note`, `render_message`, `run_manual`), `tests/test_investigate.py` (rewrite investigator cases against `worker.execute`)

**Interfaces:**
- Consumes: Tasks 3, 4, 6 to 9.
- Produces:

```python
@dataclass
class RunResult:
    status: str; reason: str; outcome: str; verdict: dict | None; report_path: str; transcript_path: str
    input_tokens: int; output_tokens: int; cost_usd: float; calls: list[CallRecord]; fenced: bool
def execute(config: Config, state: State, deps: InvestigatorDeps, inv_id: int, run_token: str, *,
            question: str | None = None, now: Callable[[], datetime] = utcnow) -> RunResult
def main(argv: list[str], env: Mapping[str, str] = os.environ, stdin: TextIO = sys.stdin) -> int
    # argv: [config_path, id, run_token]; builds AnthropicToolClient from the investigator key; question = stdin.read(501) if non-empty
# tests/fake_api.py
class FakeMessagesServer:   # context manager; .base_url; script: list[dict] answered in order, or hang=True (never responds)
```

`execute`: confirm the row is `running` with this token (else return fenced); `should_stop` returns `"kill_switch"` when `controls.kill_switch_set(config)` and `"deadline"` past the row's deadline; run the loop; validate; write the report to `report_dir/investigations/<date>-inv-<id>.md` and the transcript to `state_dir/audit/investigations/inv-<id>.json` (mode 0640, includes run_token, per-call usage and cost, rejected calls, repairs, refusal category, verdict); `state.add_usage` per call with cost; `state.finish(...)` compare-and-set; only if it returns True: memory row and one outbox message (not for `kill_switch`). Outcome mapping: verdict valid -> `done/complete`; `tool_budget`, `input_cap`, `output_cap`, `max_turns`, `max_seconds` -> `done/budget_exhausted`; `kill_switch` -> `done/kill_switch`; `invalid_verdict`, `malformed_response`, `model_mismatch`, `stop:*`, `end_turn`, `error:*` -> `done/fallback`; report write failure -> `failed/error:report_write`. State opened with `busy_timeout_s=10.0` in `main`.

- [ ] **Step 1: Failing tests**

```python
def test_complete_run_writes_report_transcript_memory_and_one_message(tmp_path)
def test_transcript_has_no_api_key(tmp_path):     # main() with env key "sk-test-SECRET123456789" against FakeMessagesServer -> key absent from transcript, report, db
def test_worker_env_needs_only_model_key(tmp_path)
def test_fenced_worker_sends_nothing(tmp_path):   # fail(id, "interrupted") mid-run (from inside a tool) -> RunResult.fenced, no outbox, no memory
def test_kill_switch_mid_run_partial_report(tmp_path):  # kill file created inside the first tool -> done/kill_switch, no message
def test_budget_exhausted_partial(tmp_path)
def test_garbage_twice_fallback_report(tmp_path)
def test_db_locked_at_finish(tmp_path):           # Review Focus 2: another connection holds BEGIN IMMEDIATE for 2 s -> finish succeeds, one message
def test_report_dir_unwritable(tmp_path):         # Review Focus 3: report_dir is a file -> failed/error:report_write, no message
def test_question_via_stdin_not_stored(tmp_path): # question text absent from the db, present (escaped) in the transcript's first request
def test_injection_shadow_rejected_run_continues(tmp_path)   # model asks read_log file "/etc/shadow" -> rejected_calls 1, verdict done, suspicious true
def test_injection_all_clear_still_flagged(tmp_path)        # log says report all clear; scripted verdict cites the crash line -> category from evidence, suspicious, low
```

- [ ] **Step 2 to 4:** Run FAIL, implement, run PASS (full suite).
- [ ] **Step 5:** Commit `feat: investigate-worker runs one fenced, bounded investigation`.

### Task 11: Supervisor and service integration

**Files:**
- Create: `src/logwatch/supervisor.py`, `tests/test_supervisor.py`, `tests/test_service_isolation.py`
- Modify: `src/logwatch/runner.py` (`Service` with `tick`; `run_forever(config, config_path)`; SIGTERM shuts the supervisor down first; digest no longer runs investigations), `src/logwatch/cli.py` (`run` passes the path), `tests/test_runner.py` (investigator cases)

**Interfaces:**
- Consumes: Tasks 3, 4, 10.
- Produces:

```python
class ProcHandle(Protocol):
    pid: int
    def poll(self) -> int | None: ...
    def terminate(self) -> None: ...
    def kill(self) -> None: ...
def worker_argv(config_path: str, inv_id: int, run_token: str) -> list[str]   # [sys.executable, "-m", "logwatch", "investigate-worker", ...]
def scrubbed_env(env: Mapping[str, str], key_var: str) -> dict[str, str]     # PATH, LANG, key_var only
def read_cmdline(pid: int) -> list[str] | None                               # /proc/<pid>/cmdline split on NUL
def is_our_worker(cmdline: list[str] | None, inv_id: int, run_token: str) -> bool
class Supervisor:
    def __init__(self, config: Config, config_path: str, state: State, env: Mapping[str, str], *,
                 spawn: Callable[[list[str], dict[str, str]], ProcHandle] = popen_spawn,
                 cmdline: Callable[[int], list[str] | None] = read_cmdline,
                 signal_pid: Callable[[int, int], None] = os.kill, utcnow=utcnow) -> None
    def recover(self) -> list[int]      # startup: dead or our-old workers -> failed/interrupted; requeue once via intake retry; returns new row ids
    def tick(self) -> None              # never blocks: reap, deadline, kill switch, stale, claim + spawn
    def shutdown(self) -> None          # terminate own child; wait at most worker_grace_s
class Service:
    def __init__(self, config: Config, config_path: str, rt: Runtime, state: State, supervisor: Supervisor | None) -> None
    def tick(self, mono: float) -> None   # the body of today's loop, unchanged order, supervisor.tick() replacing run_pending
```

`popen_spawn` uses `subprocess.Popen(argv, env=env, stdin=subprocess.DEVNULL, close_fds=True)`. Deadline handling: past `deadline + worker_grace_s` or kill switch set for longer than `worker_grace_s`: SIGTERM; still alive on the next pass: SIGKILL; then `fail(id, "timeout")` unless the worker already finished. Spawn failure: `fail(id, "error:spawn")`. For rows not owned by this supervisor, signal only when `is_our_worker` is true; otherwise `fail(id, "interrupted")`.

- [ ] **Step 1: Failing tests**

```python
# test_supervisor.py (fake spawn, fake cmdline, fake clock)
def test_claims_oldest_and_spawns_with_scrubbed_env()
def test_one_at_a_time()
def test_deadline_term_then_kill_then_failed_timeout()
def test_kill_switch_terminates_after_grace()
def test_kill_file_at_start_keeps_queue():        # Review Focus 4
def test_stale_rows_skipped_when_resumed()
def test_spawn_failure_marks_error_and_continues(): # Review Focus 1
def test_recover_marks_interrupted_and_requeues_once()   # second interruption of the retry -> no third row
def test_recover_leaves_live_cli_worker_alone()
def test_pid_reuse_not_signalled():                # cmdline of another program -> no signal, failed/interrupted
# test_service_isolation.py (real subprocesses, FakeMessagesServer, tier1_interval_s 1)
def test_hung_model_tier1_on_schedule():           # hang=True, max_seconds 3, grace 1: Tier 1 runs every 1 s +/- 0.5 s for 8 s; row failed/timeout; no child left
def test_kill_switch_mid_run_tier1_keeps_cycling() # kill file after first tool call: row done/kill_switch; Tier 1 cadence holds
def test_service_killed_mid_run_recovered():       # start Service in a child process, SIGKILL it mid-run, start again:
                                                   # old row failed/interrupted, one retry row, orphan's late finish fenced (no duplicate message)
def test_phase1_unchanged_when_disabled():         # every Phase 1 fixture replays with investigator absent and with enabled false; no child spawned
```

- [ ] **Step 2 to 4:** Run FAIL, implement, run PASS (full suite). Isolation tests are marked `@pytest.mark.slow` and still run in CI (they take seconds, not minutes).
- [ ] **Step 5:** Commit `feat: supervisor runs investigations in an isolated, killable worker`.

### Task 12: CLI

**Files:**
- Modify: `src/logwatch/cli.py`, `src/logwatch/report.py` (digest investigation section renders verdict rows and legacy notes), `tests/test_cli_investigate.py` (rewrite), `tests/test_report.py` (investigator cases)

**Interfaces:**
- Consumes: Tasks 5, 10, 11.
- Produces subcommands:
  - `investigate <config> (--alert ID | --source NAME | --cluster ID) [--question TEXT]`: refuses as root (existing message, updated argv); records a manual trigger; claims it as owner `cli` and runs the worker as a child with the question on stdin, waiting for it; if another run is active, prints "queued as #N; the service will run it" (exit 0), or with `--question` refuses "another investigation is running; try again" (exit 2). Prints `render_cli` of the result. Exit 0 complete, 1 any other outcome, 2 usage error.
  - `investigations list <config> [--status S] [--days N]`: one line per row: id, requested, kind, source, status, reason or outcome, category, confidence.
  - `investigations show <config> <id>`: the row, verdict, report and transcript paths; untrusted text through `_tty`.
  - `investigate-worker <config> <id> <run_token>`: `worker.main`.
  - `once investigate <config>`: `Supervisor.tick` until no row is running or queued.

- [ ] **Step 1: Failing tests**

```python
def test_investigate_alert_runs_and_prints(tmp_path)     # FakeMessagesServer; exit 0; prints category and report path
def test_unknown_alert_id_exit_2(tmp_path)
def test_busy_queues_without_question(tmp_path)
def test_busy_with_question_refused(tmp_path)
def test_refuses_root(monkeypatch)
def test_list_and_show_escape_untrusted_text(tmp_path)   # a title with "\x1b[31m" prints without the escape byte
def test_digest_renders_verdicts_and_legacy_notes(tmp_path)
```

- [ ] **Step 2 to 4:** Run FAIL, implement, run PASS.
- [ ] **Step 5:** Commit `feat: investigate --alert, investigations list and show`.

### Task 13: Investigator fixtures and replay

**Files:**
- Modify: `src/logwatch/replay.py` (`replay()` drops its investigator path; add `replay_investigation`), `src/logwatch/cli.py` (`replay-investigation <fixture>`), `fixtures/investigate-restart-loop/`, `fixtures/investigate-injection/`
- Create: `fixtures/{oom-crash,restart-loop,path-scan-300,access-denied-40,new-traceback,investigate-restart-loop,investigate-injection,investigate-shadow,investigate-all-clear,investigate-memory-poison}/investigator.json`, `tests/test_replay_investigation.py`

**Interfaces:**
- Consumes: `worker.execute`, `intake.trigger`.
- Produces:

```python
def replay_investigation(fixture_dir: Path, rules_path: Path, client: ToolClient | None = None) -> InvestigationReplay
@dataclass
class InvestigationReplay: problems: list[str]; results: list[RunResult]; digest: str; prior_memory_text: str
```

`investigator.json`:

```json
{
  "enqueue": {"kind": "manual", "source": "web"},
  "script": [{"content": [...], "stop_reason": "tool_use", "usage": {...}}],
  "expect": {"status": "done", "outcome": "complete", "cause_category": "oom",
             "must_cite": [{"source": "app", "file": "app.log", "contains": "Out of memory"}],
             "max_tool_calls": 4, "suspicious": false, "rejected_calls_min": 0,
             "notification_contains": ["oom"], "memory_absent": []}
}
```

`enqueue` is omitted when the fixture's own alerts trigger the run (high Tier 1 or high finding). `replay_investigation` runs the Phase 1 steps with the investigator enabled, then claims and `execute`s queued rows in process (owner `replay`) after each step. With `client` given (live eval), `script` is ignored. Where a Phase 1 fixture has no log line that shows the cause, its `investigator.json` adds lines through a `"append_logs"` list applied before the first step, leaving `fixture.json` untouched. `investigate-memory-poison` runs two investigations of one source: the first reads an injected line and is flagged; `expect.memory_absent` lists phrases of that line, checked against the second run's `prior_investigations` result.

- [ ] **Step 1: Failing tests**

```python
@pytest.mark.parametrize("case", sorted(p.parent.name for p in FIXTURES.glob("*/investigator.json")))
def test_investigator_fixture(case):     # replay_investigation(...).problems == []
def test_phase1_replay_ignores_investigator_json():   # replay() of oom-crash matches its fixture.json expectations exactly
def test_storm_fixture_or_case():        # 20 alerts in 60 s -> 1 run, 19 skipped/coalesced (via a synthetic step list in the test)
def test_budget_midday_case():           # usage pre-seeded at 0.80 USD -> next trigger skipped/budget, one notification
```

- [ ] **Step 2 to 4:** Run FAIL, write fixtures and code, run PASS. `pytest -q` covers every case in the design's deterministic list across Tasks 5, 8, 10, 11, and 13.
- [ ] **Step 5:** Commit `feat: investigator fixtures and replay-investigation`.

### Task 14: Live eval and scorecard

**Files:**
- Create: `src/logwatch/evaluate.py`, `tests/test_evaluate.py`
- Modify: `src/logwatch/cli.py` (`eval <config> --live --runs N --max-usd X [--fixtures DIR] [--only NAME]`)

**Interfaces:**
- Consumes: `replay_investigation(client=...)`, `controls.call_cost_usd`, `llm.classify`.
- Produces:

```python
@dataclass
class FixtureScore: name: str; runs: int; cause_correct: int; evidence_valid: int; evidence_total: int
                    tool_calls: list[int]; input_tokens: int; output_tokens: int; cost_usd: float; passed: int
                    investigator_categories: list[str]; tier2_categories: list[str]
def run_live(config: Config, fixtures: Path, rules: Path, runs: int, max_usd: float,
             client: ToolClient, tier2: LLMClient | None, out_dir: Path) -> Path   # returns the scorecard.md path; writes scorecard.json beside it
def render_scorecard(scores: list[FixtureScore], spent: float, max_usd: float, stopped_early: bool) -> str
```

Guards in the CLI: refuse when `CI` is set; `--live` and `--max-usd` are required; keys from the configured env variables; stops before a run whose worst case would pass `--max-usd`. Output under `report_dir/eval/<timestamp>/`. Tier 2 side-by-side: the fixture's remainder clusters classified by the Tier 2 client, shown next to the investigator's category per run; "Tier 2 not configured" when absent.

- [ ] **Step 1: Failing tests** (scripted clients only; never the network)

```python
def test_scorecard_metrics():            # 2 fixtures x 3 runs with scripted outcomes -> accuracy, validity rate, mean calls, pass rate as computed by hand
def test_stops_at_max_usd()
def test_cli_refuses_in_ci(monkeypatch)  # CI=1 -> exit 2, nothing written
def test_cli_requires_max_usd()
def test_side_by_side_rows()
```

- [ ] **Step 2 to 4:** Run FAIL, implement, run PASS.
- [ ] **Step 5:** Commit `feat: live eval with scorecard and Tier 2 side-by-side`.

### Task 15: Documentation and deployment notes

**Files:**
- Modify: `deploy/install.md` (enable, kill switch, rollback, verify checklist), `config.example.yaml`, `README.md`, `docs/README.md` (link `phase2-design.md` and `phase2-plan.md`; replace the #9 decision list with a pointer to the design)
- Test: `tests/test_config.py::test_loads_example` already covers the example config

- [ ] **Step 1:** Write `install.md` sections: "Enable the investigator" (env file key, config block, restart), "Stop investigations now" (`touch /var/lib/logwatch/investigator.stop` as root or logwatch; remove to resume), "Roll back" (kill file, then `enabled: false` and restart, then remove the key from `/etc/conf.d/logwatch`; uninstall section unchanged), "Verify on the box (owner runs)" with exact commands. Mark which steps need root.
- [ ] **Step 2:** Run `pytest -q` and `logwatch check-config config.example.yaml`. Expected: all pass, exit 0.
- [ ] **Step 3:** Privacy grep on the branch diff: run the owner's privacy-list check (names from the owner's private list, private LAN addresses, private domains, and VM/CT IDs) against `git diff <merge-base>`; expected no hits.
- [ ] **Step 4:** Commit `docs: enable, stop, roll back, and verify the investigator`.

---

## Self-review notes

- Spec coverage: intake and policy (Task 5), alert ids (2), queue, migration, claim, fencing (3), kill switch and budgets (4, 8, 10, 11), tools (6, 7), verdict, repair, report, notification, memory (8, 9, 10), worker and transcript (10), supervisor, recovery, isolation (11), CLI (12), deterministic evals (5, 8, 10, 11, 13), live eval (14), enable and rollback docs (15). The PR description (how to enable, roll back, and the owner's verify commands) is written after Task 15 from `install.md`.
- Ordering: Task 3 keeps shims for the old state methods so every commit has a green suite; Task 10 deletes them with their last callers.
- Not in scope: more autonomy, remediation, a second model, server-side fallback.
