# HA Report View Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Tapping a digest or investigation notification opens the rendered report in the Home Assistant app, and the digest notification names its findings.

**Architecture:** Writing a report records it in the state database (`kv`). The service, each tick and before flushing the outbox, posts any unpublished report to an HA webhook; a trigger-based template sensor in HA keeps the markdown and a Markdown card shows it. Notifications carry a tap target stored in a new outbox column.

**Tech Stack:** Python 3, httpx, SQLite (`State`), pytest. Home Assistant `template:` YAML and one storage dashboard.

**Spec:** `docs/superpowers/specs/2026-12-08-ha-report-view-design.md`

## Global Constraints

- Opt-in: with no `notify.reports` block, behavior and every existing test stay unchanged.
- logwatch stays outbound-only. No listening socket.
- The investigator worker never talks to HA and its scrubbed environment (`supervisor.scrubbed_env`) is not widened.
- A publish failure never raises into a cycle and never delays or drops a notification.
- The webhook id is a secret: it comes only from the environment and never appears in a log line, an exception message, a report, or the database.
- Notification text carries rule names, source names, and counts only. No subject, no sample.
- `max_bytes` default is `14000`. Webhook path is `/api/webhook/<id>-<kind>`, kind in `digest`, `investigation`.
- Entities: `sensor.logwatch_digest`, `sensor.logwatch_investigation`. Dashboard url path: `logwatch-reports`.
- Tracked files use generic values only (`homeassistant.example`, `dinner-app`). Before each commit, run the owner's privacy check on the staged diff (names, private-range addresses, the LAN domain).
- Branch `claude/ha-report-view` from `main`. Commit as `Nick Andrade <SDNick484@users.noreply.github.com>`. No push, no PR, until the owner asks.
- Run tests with `.venv/bin/pytest`.

## Review Focus

1. HA is down or slow when a report is written: the digest notification is still queued and sent, and the report is published on a later tick (Task 3, Task 4).
2. An HTTP error whose text contains the request URL: nothing printed contains the webhook id (Task 3).
3. A report larger than `max_bytes` with multi-byte characters and a wide table: the result is valid UTF-8, ends on a whole line plus the truncation line, and is at most `max_bytes` (Task 3).
4. An existing schema 3 database with undelivered outbox rows: they survive the migration and deliver with no tap target (Task 2).
5. `notify.reports` is configured but the webhook variable is unset: the service starts, notifications flow, nothing is published, one line says why (Task 3).

## File Structure

- `src/logwatch/config.py`: `ReportsConfig`, parsed under `notify.reports`.
- `src/logwatch/state.py`: outbox `url` column, schema version 4.
- `src/logwatch/notify.py`: tap target through `enqueue`, `flush`, and `HomeAssistantNotifier`.
- `src/logwatch/publish.py` (new): record a report, cap it, post unpublished reports. The only code that knows the webhook.
- `src/logwatch/report.py`: `finding_lines`.
- `src/logwatch/runner.py`, `src/logwatch/worker.py`, `src/logwatch/cli.py`: call sites.
- `deploy/install.md`, `config.example.yaml`, `deploy/logwatch.confd.example`, `docs/README.md`: setup.

---

### Task 1: Config

**Files:**
- Modify: `src/logwatch/config.py` (`NotifyConfig` at 104, parsing at 284)
- Test: `tests/test_config.py`

**Interfaces:**
- Produces: `ReportsConfig(url: str, webhook_env: str, max_bytes: int = 14000)` (frozen dataclass); `NotifyConfig.reports: ReportsConfig | None = None`.

- [ ] **Step 1: Write the failing tests** in `tests/test_config.py`, using that file's existing loader helper:
  - `test_reports_absent_is_none`: the example config gives `config.notify.reports is None`.
  - `test_reports_parsed`: `reports: {url: /logwatch-reports, webhook_env: LOGWATCH_HA_REPORT_WEBHOOK}` gives `ReportsConfig("/logwatch-reports", "LOGWATCH_HA_REPORT_WEBHOOK", 14000)`.
  - `test_reports_url_must_be_a_path`: `url: https://evil.example/x` and `url: //evil.example` each raise `ConfigError`.
  - `test_reports_max_bytes_bounds`: `999` and `60001` raise `ConfigError`; `1000` and `60000` load.
  - `test_reports_needs_webhook_env`: a block without `webhook_env` raises `ConfigError`.
- [ ] **Step 2: Run** `.venv/bin/pytest tests/test_config.py -k reports -v`. Expected: FAIL (no `reports` attribute).
- [ ] **Step 3: Implement.** `url` must start with `/` and not with `//`. Validate `webhook_env` the way `token_env` is read. Error messages name the key as `notify.reports.<key>`.
- [ ] **Step 4: Run** `.venv/bin/pytest tests/test_config.py -v`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(config): optional notify.reports block`.

### Task 2: Tap target in the outbox and the notifier

**Files:**
- Modify: `src/logwatch/state.py` (`_SCHEMA` outbox at 23, `_SCHEMA_VERSION` at 153, outbox methods at 387, `_migrate` at 427), `src/logwatch/notify.py`
- Test: `tests/test_state.py`, `tests/test_notify.py`

**Interfaces:**
- Produces:
  - `State.outbox_put(title, message, severity, url: str | None = None) -> int`
  - `State.outbox_url(id: int) -> str | None`
  - `State.outbox_pending()` keeps returning 4-tuples `(id, title, message, severity)`. Twenty existing tests unpack it; do not change its shape.
  - `enqueue(state, title, message, severity, url: str | None = None) -> None`
  - `Notifier.send(title, message, severity, url: str | None = None) -> bool`
  - `MemoryNotifier.urls: list[str | None]`, parallel to `sent`; `sent` stays 3-tuples.

- [ ] **Step 1: Write the failing tests.**
  - `tests/test_state.py::test_outbox_url_round_trip`: `outbox_put("t","m","low","/v")` then `outbox_url(id) == "/v"`; a row put without url gives `None`.
  - `tests/test_state.py::test_schema_3_outbox_migrates`: build a database with the schema 3 outbox DDL (no `url`), `PRAGMA user_version=3`, and one pending row; open it with `State`; assert `PRAGMA user_version` is 4, the row is still in `outbox_pending()`, and `outbox_url(id) is None`.
  - `tests/test_notify.py::test_ha_payload_has_tap_target`: with `httpx.MockTransport`, `send("t","m","low", url="/logwatch-reports")` posts JSON `{"title": "[low] t", "message": "m", "data": {"url": "/logwatch-reports", "clickAction": "/logwatch-reports"}}`.
  - `tests/test_notify.py::test_ha_payload_without_url_is_unchanged`: `send("t","m","low")` posts exactly `{"title": "[low] t", "message": "m"}`.
  - `tests/test_notify.py::test_flush_passes_url_and_tolerates_three_arg_notifiers`: enqueue one row with url and one without; a `MemoryNotifier` records `urls == ["/v", None]`; a notifier class whose `send` takes only `(title, message, severity)` still delivers a row that has no url.
- [ ] **Step 2: Run** `.venv/bin/pytest tests/test_state.py tests/test_notify.py -v`. Expected: the new tests FAIL.
- [ ] **Step 3: Implement.** Outbox DDL gains `url TEXT`. `_SCHEMA_VERSION = 4`; the `ver < 4` step adds the column only if `PRAGMA table_info(outbox)` lacks it (a fresh database already has it), following the `ver < 2` pattern. `flush` calls `notifier.send(title, message, severity)` when the row's url is `None` and `notifier.send(title, message, severity, url=url)` otherwise.
- [ ] **Step 4: Run** `.venv/bin/pytest`. Expected: PASS, including every untouched test.
- [ ] **Step 5: Commit** `feat(notify): optional tap target on queued notifications`.

### Task 3: Publish module

**Files:**
- Create: `src/logwatch/publish.py`
- Test: `tests/test_publish.py`

**Interfaces:**
- Consumes: `ReportsConfig` (Task 1); `State.get_kv`, `State.set_kv`.
- Produces:
  - `KINDS = ("digest", "investigation")`
  - `mark_report(state: State, kind: str, path: str, generated: datetime, severity: str) -> None`: sets `kv["report:pending:<kind>"]` to JSON `{"path", "generated" (ISO), "severity"}`.
  - `cap_markdown(markdown: str, max_bytes: int, path: str) -> str`
  - `publish_pending(config: Config, state: State, env: Mapping[str, str] = os.environ, http_client: httpx.Client | None = None) -> int`: number published this call. Never raises.
  - `report_url(config: Config) -> str | None`: `config.notify.reports.url`, or `None` when the block is absent.

- [ ] **Step 1: Write the failing tests** in `tests/test_publish.py` (`httpx.MockTransport` for HA; build `Config` the way `tests/test_runner.py:25` does, plus `reports`).
  - `test_cap_short_text_is_unchanged`.
  - `test_cap_cuts_on_a_line_and_stays_under_the_limit`: input of 400 lines of `"| 12 | dinner-app | é漢字 ` + "x" * 60 + ` |"`, `max_bytes=2000`, path `/r/d.md`. Assert `len(out.encode()) <= 2000`, `out.encode().decode()` round-trips, `out.endswith("\n\nTruncated. Full report: `/r/d.md`\n")`, and every line before the trailer is a complete input line.
  - `test_publish_posts_json_to_the_kind_webhook`: after `mark_report(state, "digest", path, t, "low")` with a file at `path`, one request goes to `http://x/api/webhook/SECRET-digest`, method POST, no `Authorization` header, JSON `{"kind": "digest", "generated": t.isoformat(), "severity": "low", "markdown": <file text>}`; returns 1; a second call sends nothing and returns 0.
  - `test_new_report_replaces_the_old_one`: mark, publish, mark a newer path, publish: two requests, the second with the newer text.
  - `test_failure_is_retried_and_logged_once`: transport returns 500 twice then 200. Three calls return 0, 0, 1; `capsys` stderr has exactly one line about the failure.
  - `test_nothing_printed_contains_the_webhook_id`: transport raises `httpx.ConnectError("boom", request=request)` and, in a second case, returns 404; assert `"SECRET"` is in neither stdout nor stderr.
  - `test_reports_absent_is_a_no_op`: `reports=None`, a pending mark: no request, returns 0, nothing printed.
  - `test_unset_webhook_env_is_a_no_op_with_one_line`: `reports` set, env empty: no request, returns 0 on each of two calls, stderr has one line naming the variable (`webhook_env`), not a value.
  - `test_missing_report_file_does_not_raise`: mark a path that does not exist: returns 0, no request.
  - `test_investigation_kind_uses_its_own_webhook`: path ends `SECRET-investigation`.
- [ ] **Step 2: Run** `.venv/bin/pytest tests/test_publish.py -v`. Expected: FAIL (no module).
- [ ] **Step 3: Implement.** For each kind: if `report:pending:<kind>` differs from `report:published:<kind>`, read the file, cap it, POST with a 5 second timeout, and on a status below 300 copy pending to published. On failure, print one line holding the kind, and the status code or the exception's class name only (never `str(e)`), and remember it in `kv["report:failed:<kind>"]` (the pending value) so the same report does not print again. The "variable is unset" line is printed once per process. Wrap each kind in `except Exception`.

  `cap_markdown`: if the UTF-8 length fits, return the text. Otherwise keep whole lines while `kept + trailer` fits in `max_bytes`, where the trailer is exactly ``"\n\nTruncated. Full report: `<path>`\n"``.
- [ ] **Step 4: Run** `.venv/bin/pytest tests/test_publish.py -v`. Expected: PASS.
- [ ] **Step 5: Commit** `feat: publish the latest reports to a Home Assistant webhook`.

### Task 4: Wire it in

**Files:**
- Modify: `src/logwatch/report.py`, `src/logwatch/runner.py` (`digest_cycle` at 155-193, service tick at 294), `src/logwatch/worker.py` (351-357), `src/logwatch/cli.py` (124)
- Test: `tests/test_report.py`, `tests/test_runner.py`, `tests/test_worker.py`

**Interfaces:**
- Consumes: `mark_report`, `publish_pending`, `report_url` (Task 3); `enqueue(..., url=)` (Task 2).
- Produces: `report.finding_lines(findings: list[Finding], limit: int = 5) -> list[str]`.

- [ ] **Step 1: Write the failing tests.**
  - `tests/test_report.py::test_finding_lines`: three findings (one high `oom` on `dinner-app` count 2, two low) give `["high  oom · dinner-app: 2", ...]`, highest severity first, in `_merge` order. Seven distinct findings with `limit=5` give five lines plus `"+2 more"`. A finding whose `subject` and `samples` hold `"SUBJ"` and `"SAMPLE"` yields lines containing neither. Each line is at most 120 characters. No findings gives `[]`.
  - `tests/test_runner.py::test_digest_message_lists_findings_and_marks_the_report`: after `digest_cycle` with two low findings, the queued message has the counts sentence, then the two finding lines, then `Report: <path>` as its last line, and `kv["report:pending:digest"]` names the digest path.
  - `tests/test_runner.py::test_digest_message_without_findings_is_unchanged`: quiet day message equals today's format, `f"{counts} Report: {path}"`.
  - `tests/test_runner.py::test_digest_notification_has_url_only_when_configured`: `outbox_url(id)` is `"/logwatch-reports"` with `reports` set and `None` without.
  - `tests/test_runner.py::test_digest_ships_when_ha_is_down`: with `reports` set and no reachable HA, `digest_cycle` returns the path and the notification is queued.
  - Extend `tests/test_runner.py::test_service_tick_keeps_the_cycle_order_and_runs_the_supervisor_last` (360): monkeypatch `runner.publish_pending` to append `"publish"`; expect `"publish"` immediately before every `"notify"`.
  - `tests/test_worker.py::test_finished_investigation_marks_its_report_and_links_the_view`: after a completed run, `kv["report:pending:investigation"]` names the report path, and the investigation notification's `outbox_url` equals `report_url(config)`. With outcome `kill_switch`, the report is still marked and no notification is queued (unchanged).
- [ ] **Step 2: Run** `.venv/bin/pytest tests/test_report.py tests/test_runner.py tests/test_worker.py -v`. Expected: the new tests FAIL.
- [ ] **Step 3: Implement.**
  - `finding_lines`: from `_merge(findings)`, format `f"{m.severity}  {m.rule} · {m.source}: {m.count}"`, cut to 120 characters.
  - `digest_cycle`: after `path.write_text(...)`, call `_guard("recording the report", lambda: mark_report(state, "digest", str(path), now, severity))`. Message: when `finding_lines` is non-empty, `"\n".join([f"{counts}{note}", *lines, f"Report: {path}"])`; otherwise the current string. Pass `url=report_url(config)` to `enqueue`.
  - Service tick: `_safe("publish", lambda: publish_pending(config, state))` on the line before `_safe("notify", ...)`.
  - `worker.py`: where the report path is known and the row is finished (`ok and status == "done"`), call `mark_report(state, "investigation", report, start, "low")` in its own `try`, printing the same style of line as its neighbors on failure; pass `url=report_url(config)` to the `enqueue` at 355. Do not import httpx or read the environment here.
  - `cli.py` 124: when `config.notify.reports` is set, append its `webhook_env` to `wanted`.
- [ ] **Step 4: Run** `.venv/bin/pytest`. Expected: PASS.
- [ ] **Step 5: Commit** `feat: link notifications to the report view and list findings in the digest message`.

### Task 5: Setup documentation

**Files:**
- Modify: `config.example.yaml`, `deploy/logwatch.confd.example`, `deploy/install.md`, `docs/README.md`, `README.md`

- [ ] **Step 1:** `config.example.yaml`: under `notify:`, add the commented block from the spec (`url`, `webhook_env`, `max_bytes`). `deploy/logwatch.confd.example`: add `export LOGWATCH_HA_REPORT_WEBHOOK=""` with a one-line comment: a long random string, for example from `openssl rand -hex 32`.
- [ ] **Step 2:** `deploy/install.md`: new section "Read reports in Home Assistant" with, in order: what it does and that it is optional; the trade-off (the webhook is unauthenticated on the LAN, `local_only` keeps it off any tunnel, the notifier's HA user needs no extra rights); the two `secrets.yaml` entries (`logwatch_report_webhook_digest: "<id>-digest"`, `logwatch_report_webhook_investigation: "<id>-investigation"`); the `template:` YAML below; the dashboard cards below; the logwatch config block; a restart; how to check (`logwatch check-config`, then wait for the next digest or run an investigation by hand).

  ```yaml
  template:
    - triggers:
        - trigger: webhook
          webhook_id: !secret logwatch_report_webhook_digest
          allowed_methods: [POST]
          local_only: true
      sensor:
        - name: Logwatch digest
          unique_id: logwatch_digest
          state: "{{ trigger.json.generated }}"
          attributes:
            markdown: "{{ trigger.json.markdown }}"
            severity: "{{ trigger.json.severity }}"
    # the same block again for the investigation: secret
    # logwatch_report_webhook_investigation, name "Logwatch investigation",
    # unique_id logwatch_investigation
  ```

  ```yaml
  # dashboard "logwatch-reports", admin only, one view
  - type: markdown
    title: "Daily digest · {{ states('sensor.logwatch_digest') }}"
    content: "{{ state_attr('sensor.logwatch_digest', 'markdown') }}"
  - type: markdown
    title: "Latest investigation · {{ states('sensor.logwatch_investigation') }}"
    content: "{{ state_attr('sensor.logwatch_investigation', 'markdown') }}"
  ```

  State that the entity ids must come out as `sensor.logwatch_digest` and `sensor.logwatch_investigation`, and that the card title template is to be checked in Task 6 (fall back to a plain title plus a first line in `content` if titles do not render templates).
- [ ] **Step 3:** `docs/README.md`: index the spec and this plan. `README.md`: one sentence in the Tier 2 bullet that the digest can be read in Home Assistant, pointing at `deploy/install.md`.
- [ ] **Step 4: Run** `.venv/bin/pytest` (the install-script tests read these files). Expected: PASS.
- [ ] **Step 5: Commit** `docs: reading reports in Home Assistant`.

### Task 6: Home Assistant rollout and acceptance (owner present)

Changes a live Home Assistant and needs the owner's phone. Do each step only with the owner's go-ahead in that session; do not start it from an unattended run.

- [x] **Step 1:** Read the HA best-practices references `yaml-only-integrations` and `dashboard-guide`. Generate the webhook id on the owner's machine; it goes into HA's `secrets.yaml` and the host's `/etc/conf.d/logwatch` only, never into the repo, a commit, or a chat message.
- [x] **Step 2:** Add the `template:` block through managed YAML editing (backup, config check, template reload). Confirm both entities exist with the expected ids.
- [x] **Step 3:** Create the `logwatch-reports` dashboard (storage mode, admin only) with the two cards.
- [x] **Step 4: Hostile-input test.** From the LAN, POST to the digest webhook a `markdown` value holding: a report rendered from `fixtures/injection-line` and `fixtures/investigate-injection`, plus the lines `{{ 1 + 1 }}`, `{% for x in range(3) %}x{% endfor %}`, `<script>alert(1)</script>`, `<img src=x onerror=alert(1)>`, `<ha-alert alert-type="error">x</ha-alert>`, `[x](javascript:alert(1))`, each once in prose as the report renderer would emit it (through `report._plain`) and once in a code span (`report._code`). Pass: every one shows as literal text, nothing is evaluated, no alert box, no live link. Fail: fix the escaping in `report.py` and `verdict.py` with a unit test first, then repeat. Also confirm the sensor's `markdown` attribute is a string, not a parsed list or number.
- [x] **Step 5:** Check HA's log for a recorder warning about attribute size after a 14000 byte publish. If there is one, lower the default in `config.py` and the docs, or exclude the two entities from the recorder, and say which.
- [x] **Step 6:** Deploy logwatch with the config block and the variable set. Restart HA once and confirm both cards still show their reports.
- [x] **Step 7:** On the phone, at home and away: tap a digest notification and an investigation notification. Each opens the Logwatch view in the HA app with the matching report time in the card title.
- [x] **Step 8:** Record what was verified, and any default that changed, in the spec's "My calls" section. Commit.
