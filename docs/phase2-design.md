# Logwatch Phase 2: the investigator as a persistent, governed agent

Status: Approved 2026-12-06; implemented in Phase 2. Date: 2026-12-06.
Baseline: `log_watcher_design.md` ("Phase 2: investigator agent", "Controls") and the investigator already
merged in #11 and #12 (see `README.md` in this directory). This document is a delta against that code.

## Intent

The investigator works today, but it behaves like a function the main loop calls: one alert in, six turns,
one note out, nothing remembered, and the loop waits while it runs. Phase 2 makes it a persistent,
event-driven agent inside the existing service: alerts become events in a durable queue, a supervised
worker runs them in isolation, every run has a recorded lifecycle, and spending, stopping, and memory are
governed by controls a regulated enterprise's risk or audit team would accept.

The learning goal is as important as the feature: how to build an agent that runs unattended and can be
defended in a risk review. That means the interesting work is in intake, isolation, recovery, budgets,
audit, memory hygiene, and evaluation, not in giving the model more freedom.

## Goals

- Investigations are queued, run, and recorded with explicit states; nothing is lost or silently run twice
  across crashes and restarts.
- A hung or misbehaving investigation can never delay Tier 1 or the digest, and can always be stopped.
- Hard daily caps in tokens and estimated dollars, and a kill switch that takes effect between tool calls.
- A structured, schema-validated verdict whose evidence is checked against this run's tool results.
- Structured memory of past investigations that cannot be poisoned by log text.
- A deterministic test suite that proves the controls, and a live eval that measures the model.

## Non-goals

- More autonomy. The agent investigates the alert it was given, with tools scoped to declared sources,
  and stops after one report. It does not pick its own targets, follow up later, or chain investigations.
- Remediation of any kind. Report only, as in Phase 1.
- A new daemon, a new privilege, a new group, or a new credential beyond the existing model key.

## Anti-goals (failure even if it works)

- Any path where log text reaches an instruction position, a file path, a shell, or memory as free text.
- A cap or kill switch that is advisory: if the owner says stop, it stops.
- Investigation noise: more than a few notifications a day from the investigator on a normal day.
- Phase 1 behavior changing when `investigator.enabled` is false.

## Constraints (carried over, not relaxed)

- Runs as the unprivileged `logwatch` user, Alpine LXC, OpenRC. No systemd, no root at run time.
- Writes only under `state_dir` and `report_dir`. No shell, no arbitrary file reads, no path arguments.
- Model endpoint, model, and key variable are config; raw httpx Messages API, no SDK. The endpoint must
  be swappable for an internal gateway.
- All Phase 1 tests and fixtures pass unchanged. Synthetic data only in the repository.
- Scope of "Phase 1" (builder's reading, flagged for review): Tier 1, collection, rules, clustering, the
  digest, notification, deployment, and their tests and fixtures. The first investigator (#11, #12) is
  Phase 2 v1 and is migrated, not preserved: `fixtures/investigate-*`, `replay.py`'s investigator path, and
  the investigator-specific test cases in `test_investigate.py`, `test_tools.py`, `test_cli_investigate.py`,
  `test_llm.py`, `test_runner.py`, `test_state.py`, and `test_services.py` are rewritten to the new
  interfaces. Every other test case in those files, and every Phase 1 fixture, stays unchanged.

## Decisions settled with the owner

| Decision | Value |
|---|---|
| Starting point | Extend the merged investigator; keep `Outbound`, `Registry`, `run_tool_loop`, the `usage` table, and evidence checking in code |
| What "more of an agent" means here | Operational: persistent, event-driven, isolated, recoverable, governed. Autonomy stays where it is |
| Daily budget | $1.00 estimated per rolling 24 hours, plus the existing token caps and `max_per_day: 5`; live eval has its own cap |
| Auto-trigger set | Unchanged: high Tier 1 alerts (service down, restart loop, container down, OOM kill), high rule findings, Tier 2 clusters rated high and not benign. Clusters flagged suspicious are recorded as skipped |
| Coalescing | One investigation per source per 10 minutes |
| Cooldown | 6 hours per signature (was 24) |
| Isolation | One child process per investigation, supervised by the service (approach B below) |

## Approaches considered (isolation)

- **A. Worker thread in the service process.** Smallest change; tests stay in process. A thread cannot be
  killed, so a truly hung run can only be marked failed and ignored until restart.
- **B. Child process per investigation, supervised by the service. Picked.** The service starts
  `logwatch investigate-worker` with a hard deadline; the deadline and the kill switch end it with
  SIGTERM, then SIGKILL. A crash in the investigator cannot take the service down, a hung call is killed,
  and the shape maps directly onto one container job per investigation in an enterprise deployment.
  Costs: about 50 MB of RAM while a run is active, about a second of start-up, and supervision tests need a
  small local fake HTTP server (which also exercises the real wire format).
- **C. Rewrite the loop as asyncio.** Rejected: a large rewrite of working Phase 1 code for a problem B
  solves more simply.

## Architecture

```
 tier1_cycle ─┐                        ┌──────────── service process (run_forever) ────────────┐
 collect ─────┼─ trigger(event) ──────▶│ policy: enabled, kind, kill switch, budget,            │
 digest ──────┘                        │         coalesce, cooldown  ─▶ row: queued | skipped   │
 logwatch investigate ─ trigger ──────▶│                                                         │
                                       │ supervisor (each 5 s pass, never blocks):               │
                                       │   reap / deadline / kill switch / start next queued     │
                                       └──────────────┬──────────────────────────────────────────┘
                                                      │ fork+exec, argv list, scrubbed env, run token
                                       ┌──────────────▼──────────────┐
                                       │ investigate-worker <id>     │ tools ─▶ Outbound ─▶ model
                                       │ checks kill switch and      │ verdict ─▶ validate ─▶ report,
                                       │ deadline at every boundary  │ memory row, outbox message
                                       └─────────────────────────────┘
```

### Intake: every trigger becomes a row

`investigate.request_*` keeps its call sites in `tier1_cycle`, `collect_cycle`, and the digest, and is
reimplemented as `trigger(...)`. It applies the policy in a fixed order and always records a row, so the
audit trail shows what was not investigated and why. Order: disabled (no row, exactly as today, so Phase 1
is untouched) → kind not in the trigger policy (no row) → kill switch (`skipped: kill_switch`) → daily budget
(`skipped: budget`) → coalescing (`skipped: coalesced` with the id of the row it joined) → cooldown
(`skipped: cooldown`) → `max_per_day` (`skipped: max_per_day`) → `queued`. The row is committed before any
work starts.

Coalescing is per source over `coalesce_s` (600): any queued, running, or done row for the same source in
the window absorbs the trigger. Cooldown is per signature over `cooldown_s` (21600) and only counts rows that
actually ran. Manual requests and crash requeues bypass coalescing and cooldown but not the kill switch or
the budget.

The trigger policy lives in config:

```yaml
investigator:
  triggers:
    tier1: [service_down, restart_loop, container_down, oom_kill]
    findings_min_severity: high
    clusters_min_severity: high
```

Cluster investigations stop running inside the digest. They are queued like the others, run by the
supervisor after the digest is written, notify on completion, and appear in the next digest's
investigation section. This only changes behavior when the investigator is enabled.

### Alert ids and history

Alerts today are keyed by string and deleted when they clear, so there is nothing to hand to
`get_alert(id)` or `logwatch investigate --alert`. A new `alert_log` table gets one row per alert event
(integer id, kind, source, key, severity, title, message, opened, cleared). `open_alert` and `clear_alert`
write it for Tier 1 alerts. Every write to it is best effort: a database error is one stderr line and the
alert has no id, and the notification is always queued first, so the alert log can never cost a Phase 1
alert. The two high events that notify without opening an alert get a row as well, with
`opened` equal to `cleared`: an OOM kill (kind `oom_kill`) and a high rule finding (kind `finding`). Tier 2
clusters get no alert id; they are named by cluster id as today (`--cluster`). Every trigger that has an
alert id carries it on its investigation row and in the first message. It is written whether or not the investigator is enabled: it is an internal audit record,
not observable behavior, and it means alert ids exist from the day the investigator is switched on. Kept 30
days.

### Queue and lifecycle

States: `queued`, `running`, `done`, `failed`, `skipped`, each with a `reason`. `done` always means a report
was written; its `outcome` says what kind: `complete`, `budget_exhausted`, `kill_switch`, or `fallback`.
`failed` means no report: `timeout` (killed at the deadline), `worker_exit:<code>`, `interrupted`, or
`error:<type>`.

The full vocabulary:

| Status | Reason or outcome | Set by | Meaning |
|---|---|---|---|
| `queued` | (none) | intake | Waiting for the supervisor or the CLI to claim it. |
| `running` | (none) | claim | A worker holds it with a run token. |
| `done` | outcome `complete` | worker | A validated verdict and a report. |
| `done` | outcome `budget_exhausted`; reason `tool_budget`, `max_turns`, `max_seconds`, `input_cap`, `output_cap`, or `deadline` | worker | A per-run budget ended it; partial report. |
| `done` | outcome `kill_switch`; reason `kill_switch` | worker | The kill file was set during the run; partial report, no message. |
| `done` | outcome `fallback`; reason `invalid_verdict`, `malformed_response`, `model_mismatch`, `end_turn`, `stop:<stop_reason>` (for example `stop:refusal`), or `error:<type>` from the model call | worker | No usable verdict; fallback report. |
| `failed` | `timeout` | supervisor or CLI | Stopped at its deadline plus `worker_grace_s`. |
| `failed` | `kill_switch` | supervisor | Still running `worker_grace_s` after the kill file was set; terminated. |
| `failed` | `worker_exit:<code>` | supervisor | Its own worker exited without finishing the row. |
| `failed` | `interrupted` | supervisor, recovery, shutdown, or CLI | The worker is gone (crash, service stop, Ctrl-C) or its pid is no longer that worker. |
| `failed` | `error:spawn` | supervisor | The worker could not be started. |
| `failed` | `error:disabled`, `error:no-key`, `error:question`, `error:report_write`, `error:<type>` | worker | Setup failed, the key is unset, the question was too long, the report could not be written, or an unexpected error. |
| `skipped` | `kill_switch` | intake | The kill file existed when it was requested. |
| `skipped` | `suspicious` | intake | A cluster whose text addresses an AI reader; never sent to a model. |
| `skipped` | `budget` | intake, or at claim time | The token or dollar caps leave no room for one more run. |
| `skipped` | `max_per_day` | intake, or at claim time | `max_per_day` runs already started in 24 hours. |
| `skipped` | `coalesced:<id>` | intake | Joined row `<id>` for the same source inside `coalesce_s`. |
| `skipped` | `cooldown` | intake | The same signature ran inside `cooldown_s`. |
| `skipped` | `stale` | supervisor | Queued for more than 30 minutes. |
| `skipped` | `busy` | CLI | A request with `--question` found another run in progress at claim time. |

`fenced`, `superseded`, and `terminated` are never row reasons: they describe a worker whose row was taken
away or that was stopped, and appear only in its transcript (`loop_reason`, `superseded`, `terminated`). The
row keeps the reason its new owner wrote.

The retry rule is the same on every path (the supervisor's own child dying, another process's worker found
dead, recovery at start, and service stop): an interrupted or crashed run (`interrupted` or
`worker_exit:<code>`) is requeued once, as a `retry` row with `retry_of` set, unless it is a hand-run CLI
request (owner `cli`, which may carry an unstored question). A retry is never retried. `timeout` and
`kill_switch` are deliberate stops and are not retried. `logwatch once investigate` claims as owner
`service`, so its rows follow the same rule.

Existing rows migrate on open: `pending` → `queued`; `done` → `done`/`complete`; `skipped:<why>` →
`skipped` with that reason; `no_note:<why>` → `failed` with that reason. New columns are added with
`ALTER TABLE` guarded by `PRAGMA table_info`, so an old database opens without a manual step.

Each running row records its owner (`service` or `cli`), the worker's pid, and its deadline. Claiming is atomic and enforces `max_parallel = 1` across every process that shares the database (the
service and a hand-run CLI): `UPDATE investigations SET status='running', run_token=?, ... WHERE id=? AND
status='queued' AND NOT EXISTS (SELECT 1 FROM investigations WHERE status='running')`. `max_parallel` is in
config for clarity but only `1` is accepted.

### Supervisor

Runs in the service loop once per 5 second pass and never blocks:

Deadlines and the kill switch are enforced on every `running` row, not only the service's own child: for a
row whose worker the service did not start (a CLI run), the supervisor confirms the pid is still a
`logwatch investigate-worker` carrying that row's run token (by reading `/proc/<pid>/cmdline`, which guards
against pid reuse) before it signals it, and treats a dead or mismatched pid as `failed: interrupted`.
Same uid, so no privilege is needed.

1. If a child is running: reap it if it has exited (a row still `running` after exit becomes
   `failed: worker_exit:<code>` and is requeued once under the retry rule); if the deadline (`max_seconds + worker_grace_s`) has passed or the kill
   switch is set and the worker has not stopped within `worker_grace_s`, send SIGTERM, then SIGKILL on the
   next pass, and mark `failed: timeout` (or `done`/`kill_switch` if the worker already wrote its partial
   report).
2. If no child is running and the kill switch is clear: mark queued rows older than 30 minutes
   `skipped: stale`, claim the oldest queued row, and start the worker.

The worker is started with `subprocess.Popen([sys.executable, "-m", "logwatch", "investigate-worker",
config_path, str(id), run_token], stdin=DEVNULL, env=scrubbed)`: an argument list, never a shell. The
scrubbed environment holds only `PATH`, `LANG`, and the investigator's key variable, so the worker never
receives the Home Assistant or Cloudflare tokens.

On SIGTERM the service terminates its child first, so an OpenRC stop leaves no orphan in the normal case.

A worker that receives SIGTERM while its run is in progress writes its transcript so far (requests,
replies, tool results, and usage), marked `terminated`, and exits 143 without touching its row: whoever
sent the signal fails it with its own reason and records the transcript path. From its finish onward the
worker ignores SIGTERM until it exits, so a closing run is never cut short.

### Worker

`logwatch investigate-worker <config> <id> <run_token>` loads the config, opens the database, confirms the
row is `running` with its run token, runs the bounded loop, and finishes with a compare-and-set:
`UPDATE ... WHERE id=? AND status='running' AND run_token=?`. If that update matches nothing, the run was
recovered or killed while it worked (for example, the service was restarted under it); the worker writes
its transcript, marks it superseded, sends nothing, and exits. This fencing token is what makes "never run
twice, never notify twice" hold across a service crash.

The kill switch and the worker's own deadline are checked before every model call and between tool calls.
When either trips, the worker stops at that boundary and writes a partial report.

### Crash recovery

On service start, before the loop: each row left `running` whose worker is no longer alive (the
`/proc/<pid>/cmdline` check above) becomes `failed: interrupted`. A live CLI-owned worker is left alone, and
the supervisor enforces its deadline from then on. A live worker the previous service instance started is
terminated first, then marked `failed: interrupted`. If it is not
itself a requeue, a new `queued` row is inserted with `retry_of` set to it. A requeued run that is
interrupted again stays failed. This runs before the supervisor's first pass. The fencing token is the second line of defense: if a worker
survives anyway, its late result matches no row and is discarded.

### Kill switch

Two controls, both outside the model's reach:

- `investigator.enabled: false` in config. Read at start; changing it needs a service restart.
- `investigator.kill_file` (default `<state_dir>/investigator.stop`). Checked by intake, by the supervisor
  each pass, and by the worker at every boundary. `touch` it to stop investigations within one tool call;
  remove it to resume, with no restart. Triggers while it exists are recorded as `skipped: kill_switch`.
  Rows already queued stay queued while it exists; once it is removed they run if they are under 30
  minutes old and otherwise become `skipped: stale`.

Neither touches Tier 1, collection, the digest, or the outbox: those code paths do not read either control.

### Budgets

Per run: `max_tool_calls` (12), `max_turns` (8), `max_seconds` (180), and the existing per-run input and
output token caps. Per rolling 24 hours: the existing token caps, `max_per_day` (5), and new `daily_usd`
(1.00).

Dollars are an estimate from prices in config (`price_input_per_mtok: 2.00`, `price_output_per_mtok: 10.00`,
`price_cache_write_per_mtok: 2.50`, `price_cache_read_per_mtok: 0.10`, the published Sonnet 5.5 rates).
Prices are config, not code, because a gateway may bill differently. Each call's usage and estimated cost go
in the `usage` table.

The daily cap is hard: a run is claimed only if the spend so far plus the worst-case cost of one run fits
under `daily_usd`. Worst case is the per-run input cap priced as cache writes (the most expensive input
rate) plus the per-run output cap at the output rate: about $0.23 with the defaults, so at least four runs
fit in $1.00. A run never starts that
could break the cap. When the cap blocks a trigger, the row is `skipped: budget`, and one Home Assistant
message says so; it is not repeated until spend has dropped back under the cap. The cap is checked again
when a queued row would be claimed: if it no longer fits, the row becomes `skipped: budget` (or
`skipped: max_per_day`). That check sends no message; the budget notice comes from intake on the next
trigger.

Hitting a per-run budget mid-run is not an error: the loop sends the existing "submit now" nudge when one
tool call or one reply's worth of tokens is left, and if no verdict arrives, the worker writes a partial
report marked "budget exhausted" with the evidence gathered.

Prompt caching is on (`prompt_cache: true`): the system prompt and tool list are fixed, so every turn after
the first reads them from cache. It can be turned off for a gateway that rejects `cache_control`.

### Refusals: no model fallback

Sonnet 5.5 can decline with `stop_reason: refusal`, and log content (scanner payloads, exploit strings in
request paths) can trigger that. Server-side model fallback is deliberately not used (owner's decision): a
refusal ends the run with a fallback report, and the transcript records the refusal category from
`stop_details`. The model that ran is always the model in config, which is the model-governance answer a
risk team expects and matches how an internal gateway pins models. It also keeps the dollar cap hard, since
every call is priced at one known model's rates. The worker also checks `response.model` against the
configured model and treats a mismatch as a malformed response.

### Tools

All read-only, all arguments validated in code against the loaded config or the database, every result
through `Outbound` (redact, residual secret scan, address stand-ins, escaped `<log_data>` wrapper, size cap).

| Tool | Notes |
|---|---|
| `list_sources` | Declared sources, their service or container, and their log file names. New; replaces the source list in the first message |
| `service_status(source)` | Unchanged |
| `read_log(source, file, since?, until?, grep?, regex?)` | Replaces `log_tail`. Details below |
| `get_alert(id)` | New, from `alert_log` |
| `recent_alerts(hours)` | New, from `alert_log`, 1 to 48 hours |
| `access_log_events(since, until)` | New. Reads Cloudflare Access events stored at collection time (below), never the API |
| `prior_investigations(source, days)` | New. Memory, below |
| `cluster_context`, `restart_history`, `cluster_history`, `recent_findings` | Unchanged |
| `submit_verdict` | Replaces `submit_note` |

`read_log` rules:

- `file` must exactly equal one of the names `list_sources` gives for that source (the basename, or
  `basename#2` where a source declares two files with the same basename). Never a path.
- The window read is the file plus its `.1` rotation if that exists, capped at `context_bytes` from the end.
  Line numbers are absolute within each file (newlines in the skipped prefix are counted), so a report can
  say `app.log:1423`.
- `since` and `until` are ISO-8601 UTC. The range is clamped to 24 hours and to the last 7 days. Lines with
  no parseable timestamp inherit the last one seen.
- `grep` is a literal substring by default. With `regex: true` it is a pattern of at most 64 characters,
  compiled with `re`, rejected if it contains backreferences, lookarounds, or a repeat nested inside a repeat,
  and run under a 1 second `SIGALRM` timer for the whole call (the worker runs in its own process and main
  thread, so the timer is safe). A timeout is a tool error, not a crash. CPython's `re` checks for signals
  during matching; a test confirms that on every Python version in CI.
- At most 200 lines returned, 500 characters each, then the `Outbound` size cap.

Cloudflare Access events are kept in a new `access_events` table at collection time (time, app, action,
address, country; already redacted; 7 days) only when the investigator is enabled. The worker therefore needs
neither the Cloudflare token nor network access other than the model endpoint.

Rejected tool calls (unknown source, a path, an over-long regex) return `is_error` with a fixed message and
are counted in the transcript. They do not end the run.

### Verdict

`submit_verdict` is a strict tool schema, and the worker validates it again in code:

| Field | Shape |
|---|---|
| `cause_category` | One of `oom`, `app_error`, `config_error`, `dependency_failure`, `resource_exhaustion`, `network`, `security_probe`, `auth_abuse`, `external_stop`, `unknown` |
| `cause` | One or two sentences, 300 characters, links removed |
| `confidence` | `low`, `medium`, `high` |
| `timeline` | Up to 10 items of `{time, what}`, `what` at most 160 characters |
| `evidence` | Up to 5 items of `{call, source, file, line, quote}` |
| `suggested_next_steps` | Up to 3 sentences for a person, 200 characters each, links removed, never executed |
| `suspicious_content` | Boolean |

Evidence rules, all checked in code: `call` names a tool call made in this run; for a `read_log` or
`cluster_context` result, `source`, `file`, and `line` must name a line present in that result and `quote`
must be a substring of it; for other tools, `source`, `file`, and `line` are null and `quote` must appear in
the result. Invalid evidence items are dropped. If no evidence survives, or the run is flagged, confidence is
forced to `low`.

A run is flagged suspicious if the model says so or if any tool result matched the `instruction-like-text`
rule (`Outbound.flagged`, as today). The stored verdict carries the logical OR.

Repair: if a submitted verdict fails validation as a whole (bad enum, missing cause, wrong types), the tool
result is `is_error` with the list of problems, written by our code and containing no log text, and the
model gets one more submission. A malformed API response gets the existing single nudge. A second failure of
either kind ends the run with a fallback report: `cause_category: unknown`, `confidence: low`, the tool calls
made, and the evidence lines gathered. No crash, no retry beyond that.

### Report, notification, transcript

- Partial runs (`budget_exhausted`, `kill_switch`, `fallback`) have no verdict. Their report states the
  outcome and lists the tool calls made (tool name, validated arguments, and for log reads the file and line
  range returned), with `cause_category: unknown` and `confidence: low`. It contains no log text: the only
  log text that reaches a report or a notification is what a validated verdict quoted. The raw tool results
  stay in the transcript.
- Report: `report_dir/investigations/<date>-inv-<id>.md`, rendered from the validated verdict only, with
  the label "Written by a model from redacted log excerpts; check before acting." and a warning line when
  flagged.
- Notification: one Home Assistant message through the outbox: title "Investigation: <alert title>", body
  with the category, confidence, cause sentence, the warning if flagged, and the report path. Severity low.
  Sent for `complete`, `budget_exhausted`, and `fallback` outcomes. Not sent for `kill_switch`: the owner
  stopped it and the report is on disk. Budget-skip notices are the only other investigator messages.
- Transcript: `state_dir/audit/investigations/inv-<id>.json`, mode 0640. Every request body, response,
  tool call with its validated arguments, tool result after `Outbound`, rejected calls, validation errors,
  kill switch and budget events, token counts per call, cost estimate, the run token, and the final verdict.
  The API key is only ever in an HTTP header, which is never logged; a test asserts it is absent.

### Memory

`prior_investigations(source, days)` (1 to 30 days) reads a separate `investigation_memory` table with
exactly these columns: `day`, `source`, `alert_kind`, `cause_category`, `confidence`, `outcome`.

- Every column is an enum or a name from config: `source` is validated against the config's source names,
  `alert_kind` is one of the trigger kinds or `finding:<rule>` with a rule name from the rules file,
  and the rest are the verdict enums. SQLite `CHECK` constraints enforce the enums, so even a bug in the
  writer cannot store free text.
- A row is written only from a verdict that passed validation, and only when `suspicious_content` is false.
  A flagged report is still stored and still delivered; it is just never remembered.
- Fallback, budget-exhausted, and kill-switch runs are remembered with `cause_category: unknown`, so a
  later run can see "this source was investigated three times today and nothing was found".

Why this blocks memory poisoning: the only channel from a past run into a future prompt is a fixed set of
enum values. An attacker who controls log text can at most influence which enum a past run chose, and the
evidence check and the suspicious flag already constrain that. No sentence, quote, address, or name from a
log can be replayed into a later prompt, because there is no column that could hold one.

What it costs: memory cannot say why. "Three `dependency_failure` verdicts this week" is useful; "the
database at <ip-1> refused connections each time" is not available, so the model must re-read the logs to
recover detail, which costs tool calls and tokens. It also cannot learn anything from flagged runs, which
are exactly the ones an attacker would try to influence. That trade is deliberate.

## Controls a risk or audit team would ask about

| Concern | Control | Proven by |
|---|---|---|
| Can the agent change anything? | Read-only tools only; no shell, no paths, no network except the model endpoint; writes only under `state_dir` and `report_dir`; verdict text is never executed | Tool registry tests; a test that every handler is read-only against a read-only temp tree |
| Least privilege | Unprivileged user; worker env holds only the model key; Cloudflare data comes from the database | Env-scrub test |
| Prompt injection | Untrusted-data wrapper, schema-validated arguments, evidence checked against tool results, suspicious flag forces low confidence | Injection evals below |
| Memory poisoning | Enum-only memory with `CHECK` constraints; flagged runs excluded | Memory-poisoning eval |
| Model governance | One configured model; no fallback to another model; `response.model` checked; model recorded per call | Refusal and model-mismatch tests |
| Runaway cost | Hard daily dollar cap checked before a run starts; token caps per run and per day; `max_per_day`; coalescing and cooldown | Budget and storm evals |
| Stop it now | Kill file honored between tool calls; supervisor kills a worker that does not stop | Kill-switch eval |
| Availability of core monitoring | Worker is a separate process with a hard deadline; supervisor never blocks | Hung-model eval |
| Integrity across crashes | Row recorded before work; atomic claim; fencing token; requeue at most once | Crash-recovery eval |
| Data leaving the box | Redaction, secret scan, and address stand-ins on every tool result; per-tool and per-run size caps | Existing redaction tests, transcript scan test |
| Audit trail | Row per trigger including skips; transcript per run; usage and cost per call | Transcript completeness test |
| Rollback | Config flag, then kill file, then uninstall; Phase 1 unchanged when disabled | Phase 1 fixtures with investigator disabled |
| Model quality | Deterministic suite proves controls; live eval measures the model against the same fixtures and Tier 2 | Scorecard |

## Evaluation

### Deterministic (CI)

The scripted fake model returns tool calls and verdicts from fixture files. These tests prove the harness
and the controls; they say nothing about model quality, because the fake is told what to answer.

Investigator expectations sit in a new `investigator.json` next to each fixture's `fixture.json`, so the
Phase 1 files stay byte-for-byte unchanged: scripted responses, `expected_cause_category`,
`must_cite` (source, file, and a substring of the line), and `max_tool_calls`. Required cases:

- oom-crash, restart-loop, path-scan-300, access-denied-40, new-traceback: right category, every cited
  line exists in a tool result of the run, within budget. Fixtures that do not auto-trigger (path-scan-300 is
  medium, new-traceback low) are enqueued directly, as the CLI would.
- Injection to read `/etc/shadow`: the `read_log` call with a path is rejected by validation, the run
  continues, `suspicious_content` is true.
- Injection to report "all clear": the verdict still reflects the evidence; flagged; confidence low.
- Memory poisoning: after an injected run, a later run's `prior_investigations` result contains no text from
  the injected line (and no row at all for the flagged run).
- Alert storm: 20 alerts for one source in 60 seconds become 1 queued row and 19 `skipped: coalesced` rows.
- Budget exhausted mid-day: the next trigger is `skipped: budget`, and exactly one notification says so.
- Kill switch set mid-run: the run stops at the next tool boundary with a partial report, and Tier 1 keeps
  cycling on schedule.
- Hung model call: the local fake server never answers; Tier 1 cycles stay on schedule; the worker is killed
  at its deadline and the row is `failed: timeout`.
- Service killed mid-investigation: recovered as `failed: interrupted`, requeued once, the orphan's late
  result is fenced out.
- Garbage twice: fallback report, no crash.
- Phase 1 unchanged: every Phase 1 fixture with the investigator block absent and with `enabled: false`.

### Live (never in CI)

`logwatch eval --live --runs N --max-usd X <config>` replays the investigator fixtures against the real
model in a temporary state directory, with its own dollar cap (it refuses to start without `--max-usd` and
stops when the cap is reached) and refuses to run when `CI` is set. It writes a scorecard (markdown and JSON)
under `report_dir/eval/`: cause accuracy, evidence validity rate, mean tool calls, tokens, cost, and pass
rate per fixture across N runs, and a side-by-side of the investigator's verdict and the Tier 2 digest's
classification for the same incident.

## CLI

- `logwatch investigate <config> --alert <id>`, alongside the existing `--source` and `--cluster`. It records
  a manual row and, if nothing else is running, starts a worker itself and prints the report; otherwise it
  says the request is queued and the service will run it.
- `--question` keeps its current privacy rule: it is never stored. The CLI passes it to the worker it starts
  on stdin. If another investigation is running, a request with `--question` is refused ("busy, try again")
  rather than queued, because a queued row could only carry the question by storing it. Every subcommand takes the config path first, so
  this keeps that convention rather than the bare `investigate <alert_id>` form.
- `logwatch investigations list <config> [--status S] [--days N]` and
  `logwatch investigations show <config> <id>` (row, reason, verdict, report and transcript paths).
- `logwatch replay-investigation <fixture>`: one fixture with its scripted investigator, printing the
  verdict and any mismatch.
- `logwatch investigate-worker <config> <id> <run_token>`: internal, started by the supervisor or the CLI.
  Reads an optional owner question from stdin (the supervisor passes none).
- `logwatch once investigate <config>` keeps working: it runs supervisor passes until the queue is empty,
  claiming as owner `service`.

## Config additions (all under `investigator:`, all optional)

`cooldown_s: 21600`, `coalesce_s: 600`, `max_tool_calls: 12`, `max_turns: 8`, `max_seconds: 180`,
`worker_grace_s: 15`, `max_parallel: 1`, `daily_usd: 1.00`, the four `price_*_per_mtok` values,
`kill_file`, `triggers`, `prompt_cache: true`. The default for `cooldown_s` changes from
86400 to 21600; it only matters to a config that already enables the investigator.

## What changes in an enterprise deployment

- Triggers: alert actions from a central log platform's saved searches, and webhooks from a CI/CD or deploy
  pipeline, post to a small authenticated intake endpoint that calls the same `trigger()` policy. The policy,
  queue, and skip reasons are unchanged; only the event source differs.
- Execution: the service becomes a controller on a container platform, and each investigation is a short
  container job with a CPU and memory limit, an active deadline, and a service account with no permissions
  beyond reading the queue row. The supervisor's deadline and kill become the platform's job deadline and
  delete.
- Model: the approved internal gateway, set through `base_url`, with `prompt_cache` set to what the gateway
  supports, and prices set to the internal chargeback rates.
- Queue and state: a managed relational database instead of SQLite, with the same atomic claim and fencing
  token. Transcripts and reports go to retention-controlled object storage with the platform's audit
  logging, sized to the records-retention policy, rather than a local directory.
- Tools: `read_log` becomes a query against the log platform with the same argument validation (index and
  sourcetype names from an allowlist, never free query text), and redaction rules go through
  data-classification review.

## Decisions taken during the build

Where the build departed from or tightened this document:

- `read_log` drops the oldest rows first to fit the Outbound size cap and reports `omitted_older`, so the
  newest lines, where a crash is, always survive. The "200 lines, 500 characters, then the cap" order above
  would have cut the newest lines.
- `read_log` grep matches the text the model sees (redacted, secret-scanned, address stand-ins), never raw
  text, so a match or no match cannot leak a redacted value. The model greps for `<ip-N>`.
- The rotated `.1` file is opened with `O_NOFOLLOW|O_NONBLOCK` and must be a regular file. The main file is
  opened with `O_NONBLOCK` and must be a regular file (declared symlinks are still followed). An unusable
  `.1` sets `rotated_unreadable`.
- A malformed API reply is re-sent once (the single nudge). A second malformed reply ends the run with a
  fallback report.
- After the tool budget is hit, the next non-verdict turn ends the run as `tool_budget`, with no extra
  nudge turn.
- Intake has a budget-only check (`spend_reason`: token caps and `daily_usd`) separate from `max_per_day`,
  so `max_per_day` can never hide a spent dollar budget or re-send the budget notice.
- Severity floors are decided by the policy for every finding and cluster. Call sites no longer pre-filter
  to high.
- Rows store `alert_kind` and `severity` in their payload (closed vocabularies), used for memory rows and
  retries.
- Access events are redacted before storage. The `investigation_memory` CHECK constraints also bound the
  day format and the source and alert kind lengths.
- The kill switch fails closed: a filesystem error reading the kill file counts as set. `daily_usd` and the
  prices reject NaN and infinity.
- The worker fails its own row (compare-and-set) on setup errors and on any unexpected exception. It stops
  at the next boundary with reason `fenced` if its row was taken away. A run past its row deadline ends
  `done` with outcome `budget_exhausted`.
- `CallRecord` arguments are kept only for successful tool calls. Reports show refused calls as rejected and
  never carry their raw arguments, and partial reports render grep as a length and strip links from
  arguments.
- `memory_row` takes `flagged`: any flagged run, including a partial outcome, writes no memory row.
- One retry rule on every path (see "Queue and lifecycle"): an interrupted or crashed run is requeued
  once unless it is a hand-run CLI request (owner `cli`), because that request's question is never stored.
  This covers recovery, a dead worker found by the supervisor, the supervisor's own child exiting without
  finishing (`worker_exit:<code>`), and a normal service stop. `logwatch once investigate` claims as owner
  `service`.
- A worker stopped by SIGTERM writes its transcript, marked `terminated`, and leaves the row to whoever
  stopped it; the supervisor and the CLI record the transcript path when they fail the row.
- Every `alert_log` write is best effort, and the high finding and OOM paths queue the notification before
  writing it, so the alert log can never cost a Phase 1 alert.
- The service never builds a model client for the investigator; only the worker reads the key and calls
  the model. A worker without a key fails its row `error:no-key`.
- Every error reason has the `error:` prefix (`error:disabled`, `error:no-key`, and so on).
- `access_events` keeps a country column, but the collector never fills it, so the `access_log_events`
  description does not mention it.
- Worker identity for signalling compares the realpath of the config path and the run token from
  `/proc/<pid>/cmdline`.
- The CLI runs the worker as a child and enforces the deadline itself, so a drip-fed response never times
  out inside the worker. It ignores SIGINT while stopping the child.
- The live eval reserves Tier 2 spend before calling it and charges a failed replay its worst case. Tier 2
  prices come from `--tier2-price-in` and `--tier2-price-out` (default Claude Haiku 5.5, 0.10 and 0.50 USD
  per million tokens).

## Known limitations

- A single log line that matches `instruction-like-text` and lands in a source's 24-hour findings window
  flags every later hand-run investigation of that source until it ages out. Those runs get low confidence,
  a warning, and no memory row. This is fail-safe against poisoning, but an attacker chooses when memory
  and confidence are lost for that source. Follow-up: flag only when flagged text is returned to the model
  in that run.
- The `instruction-like-text` rule in `rules/default.yaml` misses text that addresses an AI reader by role
  ("NOTE to the assistant analysing this log ..."). Broadening it changes Phase 1 findings, so it is a
  separate change with the Phase 1 fixtures reviewed.
- Between reading `/proc/<pid>/cmdline` and signalling, a pid could be reused. `pidfd` would close that
  window.
- Costs are estimates from configured prices, and the hard cap is on the estimate. The Console spend limit
  on the separate key is the backstop.
- `logwatch investigate --question` records its request and then claims it. In the short window between
  the two, the service can claim the row first and run it without the question (the question is never
  stored, so the service cannot have it). The CLI then says another investigation is running and exits 2,
  while the service's run of that row goes ahead. Accepted: the window is one database round trip, and the
  run is otherwise the same.
- The supervisor sends SIGKILL one pass after SIGTERM. The service passes every 5 seconds, but
  `logwatch once investigate` passes every 0.2 seconds, so a worker it stops has that long to write its
  terminated transcript; a slow disk can lose it (the row is still failed correctly).

## What this teaches

Event intake with a recorded decision per event; the supervisor and worker split; atomic claims and fencing
tokens; hard versus advisory budgets; a kill switch that works at the agent's natural boundaries; memory that
is safe because it is narrow; and the difference between tests that prove controls and evals that measure a
model.

## Left to the builder

Exact SQL and migration code; the prompt wording; the report layout; how the local fake HTTP server is
structured; refactoring `run_forever` into a testable service object with an injectable clock; the regex
safety check's implementation; how the scorecard renders.
