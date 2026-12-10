# logwatch

A small, read-only log watcher for a single Linux host or container.

- **Tier 1 (no AI):** every 2 minutes, checks that declared services are up and alerts on crashes, restart loops, OOM kills, and silent logs.
- **Tier 2 (digest):** hourly, tails declared log files, redacts secrets, applies YAML rules, clusters whatever is left, and asks a tool-less LLM to classify the clusters. One digest per day; high-severity findings alert immediately. Optionally, the latest digest and investigation report can be read in Home Assistant by tapping the notification (`deploy/install.md`).
- **Investigator (optional, off by default):** a persistent, governed agent. High alerts, high findings, and high clusters become rows in a durable queue; a supervised worker investigates one at a time with read-only tools, within per-run and daily budgets and behind a kill-switch file. It writes a report under `report_dir/investigations`, keeps a full transcript under `state_dir/audit/investigations`, and sends one low notification with the report path. The alert never waits for it, and its memory holds enum values only.
- **Ask by hand:** `logwatch investigate CONFIG --alert ID | --source NAME | --cluster ID [--question TEXT]` runs one investigation now and prints the result. `logwatch investigations list|show` reads the audit trail, `logwatch replay-investigation FIXTURE` replays a fixture against a scripted model, and `logwatch eval CONFIG --live --max-usd X` measures the real model (costs money, never in CI). The commands that touch state refuse to run as root; see `deploy/install.md`.

It never restarts, blocks, or edits anything, and neither does the investigator: its tools only read files and tables the config declares. Log text is treated as untrusted data, and nothing reaches a model before redaction.

## Quick start (development)

```sh
python3 -m venv .venv
.venv/bin/pip install -e '.[dev]'
.venv/bin/pytest
.venv/bin/logwatch replay fixtures/path-scan-300
```

## Layout

- `src/logwatch/` the package, one module per responsibility
- `rules/default.yaml` noise allowlist and known-bad rules
- `fixtures/` synthetic incidents replayed by the test suite
- `deploy/` OpenRC init script and install notes

Install on Alpine/OpenRC: `sh deploy/install.sh --dry-run`, then `sh deploy/install.sh` (details in `deploy/install.md`). New apps show up in the daily digest; add them with `sh deploy/update-sources.sh`. What is unverified about the service probe: `deploy/probe-notes.md`.

Design and build plan: see `docs/README.md`.
