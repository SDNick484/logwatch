# logwatch

A small, read-only log watcher for a single Linux host or container.

- **Tier 1 (no AI):** every 2 minutes, checks that declared services are up and alerts on crashes, restart loops, OOM kills, and silent logs.
- **Tier 2 (digest):** hourly, tails declared log files, redacts secrets, applies YAML rules, clusters whatever is left, and asks a tool-less LLM to classify the clusters. One digest per day; high-severity findings alert immediately.
- **Investigator (optional, off by default):** on a high alert, a second model with seven read-only tools (the tail of a declared log, service state, restart history, earlier findings and digests) writes a short root-cause note. The note follows the alert as a second, low notification and appears in the next digest. The alert never waits for it, and token caps bound what it can spend.
- **Ask by hand:** `logwatch investigate CONFIG --source NAME` (or `--cluster ID`, with an optional `--question`) runs the same investigator once and prints the note to your terminal. It counts against the daily caps, sends no notification, and refuses to run as root; see `deploy/install.md`.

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
