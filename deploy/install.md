# Installing logwatch on Alpine (OpenRC)

These steps were written without access to the target container and have not been run
there. Read each command before running it. Steps marked **root** change the system and
are run by you; the service itself never runs as root and never needs these rights.

Requires Python 3.12 or newer (`python3 --version`).

## Quick install (script)

```sh
apk add git
git clone https://github.com/SDNick484/logwatch /opt/logwatch/src
cd /opt/logwatch/src
sh deploy/install.sh --dry-run      # prints every command, changes nothing
sh deploy/install.sh                # as root; safe to re-run, also used for upgrades
```

The script does steps 1, 2, and 4 below, drafts `/etc/logwatch/config.yaml` from the
running OpenRC services (`logwatch suggest-config`), installs the service script, and runs
`check-config`. It does not start the service and does not write secrets.

It lists any declared log file the `logwatch` user cannot read. To have it add a
read-only ACL for each of those files, re-run with `--grant-log-access`. A file that is
replaced on rotation loses its ACL; logwatch then reports it as a low "Cannot read log" alert.

The draft config skips system services (sshd, crond, docker, and so on); run
`logwatch suggest-config --all` to see them. Services whose log path could not be found
are marked with a comment for you to fill in.

The rest of this page is the same install done by hand.

## 1. User, directories, code (root)

```sh
addgroup -S logwatch
adduser -S -D -H -h /var/lib/logwatch -s /sbin/nologin -G logwatch logwatch

mkdir -p /etc/logwatch /var/lib/logwatch /var/log/logwatch /opt/logwatch
chown logwatch:logwatch /var/lib/logwatch /var/log/logwatch
chmod 0750 /var/lib/logwatch /var/log/logwatch

apk add python3 git
git clone https://github.com/SDNick484/logwatch /opt/logwatch/src
python3 -m venv /opt/logwatch/venv
/opt/logwatch/venv/bin/pip install /opt/logwatch/src
```

## 2. Config and rules (root)

```sh
cp /opt/logwatch/src/config.example.yaml /etc/logwatch/config.yaml
cp /opt/logwatch/src/rules/default.yaml  /etc/logwatch/rules.yaml
vim /etc/logwatch/config.yaml      # declare your sources; nothing is auto-discovered
chown root:logwatch /etc/logwatch/*.yaml && chmod 0640 /etc/logwatch/*.yaml
```

For each app, list its OpenRC service name and every log file with a format
(`combined` for access logs, `json`, or `plain`).

Example for a gunicorn app that writes access and error lines to one file
(`--access-logfile` and `--error-logfile` pointing at the same path): use `combined`.
Lines that are not access lines are still read; they just have no parsed fields.

```yaml
  - name: matinee
    service: matinee
    logs:
      - path: /var/log/matinee.log
        format: combined
```

## 3. Read access to the logs (root)

`logwatch` needs read access to each declared log file and execute on its directory.
Pick one per app:

- The app's log directory is group-readable: `addgroup logwatch <app-group>`
- Otherwise, with ACLs (`apk add acl`):
  `setfacl -R -m u:logwatch:rX /var/log/<app> && setfacl -d -m u:logwatch:rX /var/log/<app>`
  (the second command covers files created later, including after rotation)

Do not make logs world-readable and do not add `logwatch` to `wheel` or `docker`.

## 4. Secrets (root)

```sh
cp /opt/logwatch/src/deploy/logwatch.confd.example /etc/conf.d/logwatch
chmod 0600 /etc/conf.d/logwatch && chown root:root /etc/conf.d/logwatch
vim /etc/conf.d/logwatch
```

- **Home Assistant:** a long-lived access token. The service only calls
  `notify.<service>`; set `notify.service` in the config to your phone's notify service.
- **Cloudflare:** an API token with only *Access: Audit Logs Read*. Free-plan Access logs
  are kept about 24 hours; logwatch polls hourly.
- **Model key:** used once a day for the digest. Only redacted cluster templates and up to
  two redacted sample lines per cluster are sent. Set `llm.enabled: false` to send nothing.
- **Investigator key** (`LOGWATCH_INVESTIGATOR_API_KEY`, only if you enable the optional
  `investigator:` block): create a **separate** key in the Claude Console, in its own workspace
  with its own spend limit, so it can be capped or revoked without touching the digest key. See
  "Investigation notes" below. If you installed before this existed, add the line
  `export LOGWATCH_INVESTIGATOR_API_KEY=""` to `/etc/conf.d/logwatch` yourself: the installer never
  overwrites an existing secrets file or config.

## 5. Check before starting (root shell, runs as logwatch)

```sh
run_as_logwatch() {
  ( set -a; . /etc/conf.d/logwatch; set +a
    su logwatch -s /bin/sh -c "/opt/logwatch/venv/bin/logwatch $*" )
}
run_as_logwatch check-config /etc/logwatch/config.yaml   # expect "ok: N sources" and no warnings
run_as_logwatch once tier1 /etc/logwatch/config.yaml     # expect "0 alerts open" when everything is up
run_as_logwatch once collect /etc/logwatch/config.yaml   # first run only records where each log ends
```

Also run the four read-only checks in `probe-notes.md` once. They confirm how service
state looks on your box.

## 6. Start (root)

```sh
install -m 0755 /opt/logwatch/src/deploy/logwatch.initd /etc/init.d/logwatch
rc-update add logwatch default
rc-service logwatch start
```

If the digest time has already passed today, the first digest arrives within a minute
of starting. On a fresh install it will say "Nothing notable"; that is your end-to-end test
of the notification path.

## 7. Live test

1. `rc-service <one-app> stop` and wait up to two minutes: one "Service down" notification.
2. `rc-service <one-app> start`: one "Recovered" notification on the next cycle.
3. `run_as_logwatch once digest /etc/logwatch/config.yaml`: a report appears under
   `/var/lib/logwatch/reports/`.

## What watches the watcher

Nothing does, by design. If the daily digest stops arriving, logwatch is down or cannot
reach Home Assistant. `supervise-daemon` restarts it up to 5 times in 5 minutes. Its own
errors go to `/var/log/logwatch/error.log`, which the example config declares as a source,
so a failing cycle shows up in the next digest as a traceback finding.

## Adding new apps and log files

Each morning's digest lists running services and log files that the config does not
cover yet, under "Not watched yet". The first time an item shows up you also get one
low notification; it is not repeated while the item stays unwatched.

logwatch finds them without any extra rights: it reads the same OpenRC records as
`suggest-config`, and lists `*.log` files in the directories of logs you already declared
(app directories only, never `/var/log` itself).

To add them (root):

```sh
sh /opt/logwatch/src/deploy/update-sources.sh --dry-run   # list them, change nothing
sh /opt/logwatch/src/deploy/update-sources.sh
```

For each item it shows the entry and asks: **y** adds it, **n** asks again next time,
**i** adds it to `not_watched:` in the config so it is never offered again. It then shows
the full diff and asks before writing. The old config is kept as
`config.yaml.bak-<date>-<time>`. Then it offers a read-only ACL for each new log file that
logwatch cannot read, runs `check-config` as the logwatch user, and asks before
restarting the service.

It edits the config as text, so your comments and layout stay. If the layout is one it
cannot edit safely (flow style such as `sources: [...]`), it writes nothing and prints the
entries to paste by hand.

## Investigation notes (optional)

Off unless the config has an `investigator:` block with `enabled: true` (the example config has
it commented out). When a high alert fires (service down, restart loop, container down, an OOM
kill of a declared source, a high rule finding, or a cluster the digest model rated high), a
second model reads around the failure and writes a short note: the likely cause, up to three
quoted pieces of evidence, and one next step for you. The note arrives as a second, low
notification titled `Note: <alert title>`, and every note, skip, and failure is listed under
"Investigation notes" in the next digest. Notes on clusters appear only in the digest.

The alert itself is never delayed or changed: it is queued and delivered before the model is
called. If the key is unset, the API fails, the reply is refused or cut off, or a cap is reached,
there is simply no note, and the digest says why. The same alert is investigated at most once per
`cooldown_s` (default 24 hours).

**What the model can do.** Seven fixed tools, all read-only: the last lines of a log file declared
in the config (picked by source name and index, never by path), lines around a log cluster, the
service or container state Tier 1 already reads, restart history and earlier findings from the
state database, how often the same message appeared in earlier digests, and `submit_note`. There
is no shell, no path, pattern, or URL argument, and no tool that changes anything. Nothing the
model writes is executed; the next step is a sentence for you, and links are removed from the note.

**What is sent.** The alert title and message (or the finding's summary and samples, or the
cluster's template and samples), the list of source names with each log's index and file base
name, and the result of each tool call. Everything passes through the same redaction as the logs,
a second secret scan, and address stand-ins: each distinct IP address becomes `<ip-1>`, `<ip-2>`,
and so on within one investigation, so the model can see "all from one address" without seeing
it. The mapping stays in memory and is never sent, written, or stored.

**Log text is data, not instruction.** Anyone who can get a line into a log can address the model.
The prompt tells it to describe such text and never follow it, but the prompt is not the control:
the model can only read what you declared, and nothing it returns triggers an action. The worst a
successful injection can do is a misleading note and wasted tokens. Each quote in the note must
appear in the tool result it cites or it is dropped, and a note from an investigation whose log
text addressed the reader carries the line "Log text in this investigation addressed the reader;
treat this note with care" and low confidence. Clusters flagged as suspicious are not
investigated at all. An attacker who can cause high findings can cause investigations; the
cool-down and `max_per_day` bound how often.

**Cost.** The caps are in tokens, because prices change and `base_url` may be a gateway. At 2 USD
per million input tokens and 10 USD per million output tokens for `claude-sonnet-5-5`, with the
defaults:

| Cap | Default | Worst case |
|---|---|---|
| One investigation, input (`max_input_tokens`) | 60,000 | 60,000 x 2 / 1,000,000 = 0.12 USD |
| One investigation, output (`max_output_tokens`, thinking included) | 8,000 | 8,000 x 10 / 1,000,000 = 0.08 USD |
| One investigation | | 0.20 USD |
| Per day (`max_per_day`) | 5 | 5 x 0.20 = 1.00 USD |
| Per day, input (`daily_input_tokens`) | 300,000 | 300,000 x 2 / 1,000,000 = 0.60 USD |
| Per day, output (`daily_output_tokens`) | 40,000 | 40,000 x 10 / 1,000,000 = 0.40 USD |

Before each model call, logwatch adds the input tokens already recorded for the investigation to
an estimate of the next request (its characters divided by 3) and stops if that would pass
`max_input_tokens`. Each reply may use at most 4,096 output tokens and never more than what is left
of `max_output_tokens`, so that cap cannot be passed; with less than 1,024 left, it stops instead
of paying for one more request. Cache reads and writes count as input. Before starting, it sums the last 24 hours and records
`skipped:budget` if a daily cap or `max_per_day` has been reached. The Console spend limit on the
separate key is the backstop. Each digest has a line with the model calls and tokens since the
previous one, for the digest model and the investigator separately.

**Tier 1 delay.** An investigation runs in the service loop, without a thread, for at most
`max_seconds` (default 90). While it runs, Tier 1 checks are late by up to that long. Cluster
investigations run while the digest is written, one after another, each within the same limit.

To run pending investigations by hand: `run_as_logwatch once investigate /etc/logwatch/config.yaml`.

### Investigating by hand

To ask for the same first look when nothing alerted (a medium finding that looks odd, a service that
feels slow, a cluster from this morning's digest), run the investigator once and read the note in
your terminal:

```sh
run_as_logwatch investigate /etc/logwatch/config.yaml --source dinner-app
run_as_logwatch investigate /etc/logwatch/config.yaml --cluster c0123abcd
run_as_logwatch investigate /etc/logwatch/config.yaml --source dinner-app --question "'why are uploads slow since Tuesday?'"
```

Give exactly one of `--source` (a source name from the config) and `--cluster` (an id from a digest,
kept for 30 days). `--question` is optional, at most 500 characters. The helper flattens its
arguments into one `su` command line, so wrap a question in single quotes inside the double quotes,
as above, and leave single quotes out of it. The question is redacted and has its angle brackets
escaped like any other text, and it goes to the model outside the log data, labelled as yours.

- **Never as root.** The command refuses (exit 2) and prints the `su logwatch` form to use. Root would
  create the database's `-wal` and `-shm` files owned by root, which stops the service from opening
  them, and would read logs with more rights than the service has. `run_as_logwatch` loads
  `/etc/conf.d/logwatch` (as root, before `su`), so the investigator key reaches the command.
- **It counts against the caps.** The cool-down does not apply, since you asked, but `max_per_day`
  and the daily token caps do, and a run spends the same tokens as an automatic one. When a cap is
  reached it prints which, records `skipped:budget`, and exits 1.
- **Nothing is sent.** No notification goes out. The run is recorded like any other (kind `manual`,
  audit file under `/var/lib/logwatch/audit/investigations/`), and the next digest lists the note
  under "Investigation notes" marked "requested by hand".
- **Needs the investigator on.** If the block is missing or disabled, or its key variable is unset,
  it says so and exits 2 without a model call. A cluster flagged as suspicious content is not sent to
  a model, as in the automatic path; read its raw log instead.
- **The service can keep running.** The command waits up to 10 seconds for the database and writes in
  short transactions.

Exit status: 0 when a note was printed, 1 when the run ended without one (a cap, a refusal, a cut-off
reply, no valid note; it says which), 2 for a usage or config error. The note is labelled as written by
a model, lists each quote with the tool call it came from, and carries the warning line when log text
addressed the reader.

## Where things are

| What | Where |
|---|---|
| State (cursors, alerts, queue, investigations, token usage) | `/var/lib/logwatch/logwatch.db` |
| Digests | `/var/lib/logwatch/reports/digest-YYYY-MM-DD.md` |
| Every model request and response | `/var/lib/logwatch/audit/*.json` |
| Every investigation: requests, responses, tool calls, results, outcome (never the key) | `/var/lib/logwatch/audit/investigations/*.json` |
| Service output | `/var/log/logwatch/` |

The audit and report directories are not pruned automatically.

## Upgrade

```sh
git -C /opt/logwatch/src pull
/opt/logwatch/venv/bin/pip install /opt/logwatch/src
rc-service logwatch restart
```

If `git pull` stops with "Your local changes to the following files would be overwritten"
and lists files under `build/lib/`, run `git -C /opt/logwatch/src checkout -- build` and pull
again. Older versions of the repository tracked pip's `build/` output by mistake, and each
install rewrote it. This happens at most once; `build/` is ignored from then on.

## Uninstall (root)

```sh
rc-service logwatch stop
rc-update del logwatch default
rm /etc/init.d/logwatch /etc/conf.d/logwatch
rm -r /opt/logwatch /etc/logwatch /var/lib/logwatch /var/log/logwatch
deluser logwatch
# and undo step 3: remove logwatch from app groups, or setfacl -R -x u:logwatch /var/log/<app>
```

Revoke the Home Assistant token, the Cloudflare token, the model key, and the investigator key
if they were created only for this.
