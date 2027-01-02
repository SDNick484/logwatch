# logwatch

A small, read-only log watcher for a single Linux host or container.

- **Tier 1 (no AI):** every 2 minutes, checks that declared services are up and alerts on crashes, restart loops, OOM kills, and silent logs.
- **Tier 2 (digest):** hourly, tails declared log files, redacts secrets, applies YAML rules, clusters whatever is left, and asks a tool-less LLM to classify the clusters. One digest per day; high-severity findings alert immediately. Optionally, the latest digest and investigation report can be read in Home Assistant by tapping the notification (`deploy/install.md`).
- **Investigator (optional, off by default):** a persistent, governed agent. High alerts, high findings, and high clusters become rows in a durable queue; a supervised worker investigates one at a time with read-only tools, within per-run and daily budgets and behind a kill-switch file. It writes a report under `report_dir/investigations`, keeps a full transcript under `state_dir/audit/investigations`, and sends one low notification with the report path. The alert never waits for it, and its memory holds enum values only.
- **Ask by hand:** `logwatch investigate CONFIG --alert ID | --source NAME | --cluster ID [--question TEXT]` runs one investigation now and prints the result. `logwatch investigations list|show` reads the audit trail, `logwatch replay-investigation FIXTURE` replays a fixture against a scripted model, and `logwatch eval CONFIG --live --max-usd X` measures the real model (costs money, never in CI). The commands that touch state refuse to run as root; see `deploy/install.md`.

logwatch only reads. It never restarts, blocks, or edits anything, and neither does the investigator: its tools only read files and tables the config declares. Log text is treated as untrusted data, and nothing reaches a model before redaction.

**The one thing that writes is separate, and off by default.** With `approvals:` in the config and `install.sh --approvals` run by hand, the "Not watched yet" notification carries Watch and Ignore. A tap makes logwatch ask `logwatch-root`, a small root-owned helper, through two fixed doas rules. The helper trusts nothing but its own scan: it adds that one entry to `/etc/logwatch/config.yaml` (or to `not_watched:`), keeps a backup, runs `check-config` (a guard against mistakes), puts the backup back if that fails, and restarts logwatch. It applies at most 5 changes in 24 hours, never grants file access, and never runs a shell. Setup, limits, and the off switch: `deploy/install.md`, "Answer from the notification".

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
- `deploy/` OpenRC init script, installer, install notes, and the root helper's launcher and doas rules; `app.toml` and `release/` for ha-deploy

Install on Alpine/OpenRC: `sh deploy/install.sh --dry-run`, then `sh deploy/install.sh` (details in `deploy/install.md`). New apps show up in the daily digest (or minutes after ha-deploy adopts them, with `deploy_status_dir`); add them with `sh deploy/update-sources.sh`. What is unverified about the service probe: `deploy/probe-notes.md`.

## Continuous deployment

[ha-deploy](https://github.com/SDNick484/ha-deploy)'s release mode can build, deploy, verify, and roll back every green merge to `main` on the host. This repo meets its contract (`docs/contract.md` there):

- **`deploy/app.toml`**, the manifest: the `logwatch` user and service, its init script, the `python3` package, the data directory `/var/lib/logwatch` (snapshotted before each deploy, without the model transcripts in `audit/`, which only ever grow), and the build command. The database migrates when the service starts. If your `state_dir` or `report_dir` is outside `/var/lib/logwatch`, a rollback does not restore it.
- **`deploy/release/build.sh`**, the build: run unprivileged from a read-only export of the commit, it makes a relocatable venv, plus the two helper scripts below and the default rules. ha-deploy installs it as `/opt/logwatch/releases/<sha>` with a `COMMIT` file and points `/opt/logwatch/current` at the running one.
- **One init script for both layouts**: it runs `/opt/logwatch/current/venv/bin/python -m logwatch` when there is one, and the installer's `/opt/logwatch/venv` otherwise.
- **`GET /healthz` on `127.0.0.1`**, off unless `LOGWATCH_HEALTH_PORT` is set in `/etc/conf.d/logwatch`. It answers the status and the running commit, and nothing else (`deploy/install.md`, step 4).
- **CI rehearses it**: the `release` job runs `deploy/release/rehearse.sh`, a real adopt, deploy, and rollback with ha-deploy pinned to a commit, over a plain `deploy/install.sh` install.

A deploy never touches the approvals helper (`/usr/local/sbin/logwatch-root` and `/usr/local/lib/logwatch-root`): what root runs on a tap changes only when you run `sh /srv/apps/logwatch/deploy/install.sh --approvals`.

A deploy never writes `/etc/logwatch/` or `/etc/conf.d/logwatch`. New default rules therefore do not reach your rules by themselves: compare with `diff /etc/logwatch/rules.yaml /opt/logwatch/current/rules/default.yaml`.

**Log access stays a hand step, as root.** The grants are ACLs on other apps' files, not on anything a deploy replaces, so an upgrade does not lose them. After adding an app, run `sh /opt/logwatch/current/deploy/update-sources.sh`, which offers the grants it needs. For one file by hand:

```sh
( run() { "$@"; }; note() { echo "$*"; }
  . /opt/logwatch/current/deploy/log-access.sh
  grant_read /var/log/example-app/app.log )
```

The grant follows no symbolic link, in any part of the path: give it, and the config, the real path of the log.

The registry line on the host (`/etc/ha-deploy/projects.conf`), with `<owner>` the GitHub owner and `<port>` the host's own choice, the same as `LOGWATCH_HEALTH_PORT`:

```
logwatch name="Logwatch" mode=release repo=<owner>/logwatch src=/srv/apps/logwatch dest=/opt/logwatch service=logwatch user=logwatch health=http://127.0.0.1:<port>/healthz checks="release,alpine"
```

Adopting a host that runs a plain install, once:

1. Merge, and wait for CI on `main` (`release` and `alpine` among the checks).
2. On the host as `deploy`, clone the repo: `su -s /bin/sh deploy -c 'git clone https://github.com/<owner>/logwatch /srv/apps/logwatch'` (or `git -C /srv/apps/logwatch pull --ff-only` if it is there).
3. As root, pick a free port (`ss -ltnp`) and add `export LOGWATCH_HEALTH_PORT="<port>"` to `/etc/conf.d/logwatch` (`vim /etc/conf.d/logwatch`). Without it the new release has no `/healthz`, and the adoption stops at its last step. No restart is needed: the adoption does one.
4. As root, add the line above to `/etc/ha-deploy/projects.conf` (`vim /etc/ha-deploy/projects.conf`), with the health URL on that port.
5. Check it and reload: `su -s /bin/sh deploy -c 'ha-deploy manifest-check /srv/apps/logwatch/deploy/app.toml --project logwatch'`, then `rc-service ha-deploy reload`.
6. Adopt, watching each step: `su -s /bin/sh deploy -c 'ha-deploy adopt logwatch --sha "$(git -C /srv/apps/logwatch rev-parse HEAD)"'`. The commit must be one that has `deploy/app.toml`, since adopt builds the first release from it, so it is `main` as merged in step 1 and not the older commit that is installed now.
7. Confirm the commit with `curl -s http://127.0.0.1:<port>/healthz`, and that `rc-update show default` lists `logwatch` (if not: `rc-update add logwatch default`).
8. Later, once it has run from `current` for a while, remove what the old install left beside `releases/` and `current`: `rm -rf /opt/logwatch/venv /opt/logwatch/src /opt/logwatch/COMMIT`.

Re-running `deploy/install.sh` on an adopted host leaves the program, the init script, and the running service alone.

Design and build plan: see `docs/README.md`.
