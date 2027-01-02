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

The ACL goes only to an ordinary file with one name that really is at the declared path. If any part
of the path is a symbolic link (say `/var/log/app` leads to `/data/log/app`), or the file has a second
hard link, the script says so and grants nothing. Declare the real path instead: find it with
`readlink -f /var/log/app/app.log`, check that it is the file you mean, and put it in the config
(`vim /etc/logwatch/config.yaml`). A linked path that logwatch can already read goes on working.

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
# the commit /healthz reports, if you turn it on in step 4
{ git -C /opt/logwatch/src rev-parse HEAD; echo SDNick484/logwatch; } > /opt/logwatch/COMMIT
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

- The app's log directory is group-readable: `addgroup logwatch <app-group>`. If the group can also write
  to the directory, logwatch then can too: use an ACL instead, or take that away (`chmod g-w /var/log/<app>`).
- Otherwise, with ACLs (`apk add acl`):
  `setfacl -R -P -m u:logwatch:rX /var/log/<app> && setfacl -P -d -m u:logwatch:rX /var/log/<app>`
  (`-P` follows no symbolic link; the second command covers files created later, including after rotation)

Do not make logs world-readable and do not add `logwatch` to `wheel` or `docker`.

## 4. Secrets (root)

```sh
cp /opt/logwatch/src/deploy/logwatch.confd.example /etc/conf.d/logwatch
chmod 0600 /etc/conf.d/logwatch && chown root:root /etc/conf.d/logwatch
vim /etc/conf.d/logwatch
```

- **Home Assistant:** a long-lived access token. The service only calls
  `notify.<service>`, and with `approvals:` set it reads that one sensor; set `notify.service` in the config to your phone's notify service.
- **Cloudflare:** an API token with only *Access: Audit Logs Read*. Free-plan Access logs
  are kept about 24 hours; logwatch polls hourly.
- **Model key:** used once a day for the digest. Only redacted cluster templates and up to
  two redacted sample lines per cluster are sent. Set `llm.enabled: false` to send nothing.
- **Investigator key** (`LOGWATCH_INVESTIGATOR_API_KEY`, only if you enable the optional
  `investigator:` block): create a **separate** key in the Claude Console, in its own workspace
  with its own spend limit, so it can be capped or revoked without touching the digest key. See
  "Enable the investigator" below. If you installed before this existed, add the line
  `export LOGWATCH_INVESTIGATOR_API_KEY=""` to `/etc/conf.d/logwatch` yourself: the installer never
  overwrites an existing secrets file or config.
- **Health port** (`LOGWATCH_HEALTH_PORT`, optional, not a secret): a free port on this host. With it
  set, the service answers `GET /healthz` on `127.0.0.1` only, with `{"status": "ok", "commit": "<sha>"}`,
  or a 503 with `"status": "stale"` when the watch loop has not finished a pass within three
  `tier1_interval_s` (at least a minute). It says nothing about what is watched or what was seen. If the
  port is taken or not a number, the service says so in its error log and keeps watching without it.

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
(app directories only, never `/var/log` itself). For an app that is already declared, a log behind a
symbolic link is not listed, whether the file or a directory above it is the link. A log that you declared
through a link is still read and watched. To hear about the others beside it, declare its real path.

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

It also offers the ACL for any log that is already in the config and that logwatch cannot read. For a path
with a symbolic link in it there is no offer, only a note that says which part is the link: declare
the real path, as under "Quick install".

It edits the config as text, so your comments and layout stay. If the layout is one it
cannot edit safely (flow style such as `sources: [...]`), it writes nothing and prints the
entries to paste by hand.

## Hear about a new app when it is deployed

If [ha-deploy](https://github.com/SDNick484/ha-deploy) runs on this host, logwatch can look for
unwatched services and logs when an app is added or adopted, and not only at the next digest. Add
this to `/etc/logwatch/config.yaml` (as root, `vim /etc/logwatch/config.yaml`; the path is
ha-deploy's default status directory), then `rc-service logwatch restart`:

```yaml
deploy_status_dir: /var/lib/ha-deploy-status
```

The logwatch user must be able to enter that directory and read `registry.json`. Check it as root:

```sh
su -s /bin/sh logwatch -c 'cat /var/lib/ha-deploy-status/registry.json'
```

Every `tier1_interval_s` logwatch reads that file and remembers only the project ids and whether
each is adopted. A new id, or one that becomes adopted, runs the scan once and sends the usual
first-seen notice for anything new; the digest still lists it. The first read after you set the key
only records what is there. ha-deploy rewrites the file when its listener starts or reloads and on
each poll run (every 5 minutes by default), so the notice follows an adoption by a few minutes.

A file that is missing, unreadable, larger than 256 KiB, or not in the expected shape counts as
no change, with one line in `/var/log/logwatch/error.log`. logwatch writes nothing there.

## Answer from the notification (optional)

Off unless you do all of this section. With it on, a new service or log gets a notification of its own with
two buttons, **Watch** and **Ignore**, and a tap applies that one decision without a terminal.

How it travels: each button carries a verb and a random single-use token, nothing else. Home Assistant
keeps the last 20 taps in one sensor. Every `tier1_interval_s` (2 minutes by default), while a
notification is unanswered, logwatch reads that sensor with the token it already has. It opens no port. For a
token it knows, it runs `doas logwatch-root watch` or `ignore`, and a second notification says what
happened. The next digest lists the answers under "Answered from a phone".

What the helper does, as root, and what it refuses:

- It makes its own scan of OpenRC's records and of the directories of logs you already declared, and acts only
  on an item that scan finds unwatched right now. A service needs an init script and must be running. A log must be a
  real `*.log` file beside a log already in the config. Symbolic links anywhere in the path,
  `/var/log` itself and other system directories, and directories that anyone can write to, or that the logwatch user
  can (as owner, through a group, or through an ACL), are refused. A service's pid file is not looked for through
  symbolic links either, apart from `/var/run`.
- **Watch** adds the entry, **Ignore** adds it to `not_watched:`, with the same editor as `update-sources.sh`, so
  comments and layout stay. A layout that cannot be edited safely is left alone and needs a terminal.
- For a service, Watch also adds the logs that OpenRC's records name for it, if each passes the same
  checks (apart from being beside a declared log). Any others are counted in the answer and left for `update-sources.sh`.
- It keeps `config.yaml.bak-<date>-<time>`, runs `check-config` as the logwatch user, and restarts logwatch.
  If the check fails, or does not finish in 30 seconds, the old config goes back, nothing is restarted, and the
  answer says why. The check runs as the logwatch user and is there to catch mistakes. What may be changed at all
  is decided by the rules above.
- The config and its backup keep their owner, mode, and access ACL.
- It sets its own timers, signal handling, resource limits, CPU affinity, and nice value (0), and the logwatch that
  it restarts starts with those. A hard limit that is higher than it needs stays, and a raised `oom_score_adj` goes
  back to 0. The I/O priority and the scheduling policy stay as they were. In an unprivileged
  container root can neither raise a hard limit nor lower a nice value, so one that is off in that direction stays.
  If a hard limit that it needs is too low (from `rc_ulimit`, say), the answer names it and nothing is changed.
- It never grants file access. If logwatch cannot read a new log, the answer says so; run
  `update-sources.sh` at a terminal, which offers the ACL.
- **At most 5 changes in any 24 hours**, a failed check included. Past that the answer is to use the terminal. The
  count is in `/var/lib/logwatch-root/ledger.json`, which only root can read or change, with the time, the verb, and
  the item of every change.

A notification can be answered for `answer_days` (7 by default), once. One scan sends at most 5 notifications with buttons;
further items share one plain notification, as before. Items that were announced before you turned this on get no buttons.

What a taken-over logwatch could do with it: watch or ignore something the helper's scan really offers, 5
times a day, and restart itself. It cannot name a path, a file, or a command of its own. The restart runs
`/etc/init.d/logwatch`, which is as trustworthy as whoever installs it: you, or ha-deploy.

### 1. Home Assistant: the sensor

In `configuration.yaml` (a trigger-based template sensor with attributes has no UI form). Keep a copy of the
file first, check the configuration, then reload template entities. If you already have a `template:` list, add
the item to it. Replace the user id with your own (Settings, People, Users, your user, the ID shown there; advanced
mode may be needed to see it), so that only taps from your own phone count:

```yaml
template:
  - triggers:
      - trigger: event
        event_type: mobile_app_notification_action
    conditions:
      - condition: template
        value_template: >-
          {{ trigger.event.context.user_id == '0123456789abcdef0123456789abcdef'
             and (trigger.event.data.action | default('') | string)
                 is match('LOGWATCH_(WATCH|IGNORE)_[0-9a-f]{32}$') }}
    sensor:
      - name: Logwatch taps
        unique_id: logwatch_taps
        state: "{{ now().isoformat() }}"
        attributes:
          taps: >-
            {{ ((state_attr('sensor.logwatch_taps', 'taps') or []) + [trigger.event.data.action])[-20:] }}
```

The entity id must come out as `sensor.logwatch_taps`; the template reads its own earlier value by that name.

### 2. Home Assistant: the automation (optional)

logwatch answers within a few minutes. To be told at once that the tap arrived, add an automation (Settings,
Automations, Create, Edit in YAML), with your phone's own notify action:

```yaml
alias: Logwatch tap received
triggers:
  - trigger: state
    entity_id: sensor.logwatch_taps
    not_from: [unknown, unavailable]
    not_to: [unknown, unavailable]
conditions: []
actions:
  - action: notify.mobile_app_phone
    data:
      title: Logwatch
      message: Tap received. The result follows in a few minutes.
mode: queued
```

`not_from` keeps it quiet when Home Assistant restores the sensor at startup, and for the very first tap.

### 3. The root helper (root)

From a checkout: `/opt/logwatch/src`, or `/srv/apps/logwatch` on a host that ha-deploy deploys to.

```sh
cd /srv/apps/logwatch
sh deploy/install.sh --dry-run --approvals     # prints every command and the two doas rules
sh deploy/install.sh --approvals
```

It installs `/usr/local/sbin/logwatch-root`, its own copy of the few modules it needs in
`/usr/local/lib/logwatch-root`, `/var/lib/logwatch-root`, and `/etc/doas.d/logwatch.conf`, all owned by root. They are
deliberately not part of a release: a deploy changes `/opt/logwatch/current` on every merge, and that must not change
what root runs on a tap. Re-run the same command to update the helper; a plain `install.sh` says when it
differs from the checkout, and leaves it alone.

Check what the logwatch user may run. This changes nothing, since no token is given. The first two lines must be
the helper's answer, `"reason": "the token is unknown"`, and the rest a refusal by doas (`Operation not permitted`):

```sh
for args in watch ignore "" "watch x" check-config; do
  printf "%-16s" "'$args'"
  su -s /bin/sh logwatch -c "doas -n /usr/local/sbin/logwatch-root $args" </dev/null 2>&1
done
su -s /bin/sh logwatch -c 'doas -n /bin/true' </dev/null    # refused too
```

### 4. logwatch (root)

```sh
vim /etc/logwatch/config.yaml      # add the block below, at the top level
```

```yaml
approvals:
  entity: sensor.logwatch_taps
  # answer_days: 7
```

```sh
run_as_logwatch check-config /etc/logwatch/config.yaml   # the helper function from step 5 above; expect no warnings
rc-service logwatch restart
```

Leave `rc_cgroup_cleanup` in `/etc/rc.conf` at its default, `NO`. The helper restarts logwatch from a process that logwatch's own
service started, and with `YES` OpenRC would kill that process halfway, leaving logwatch stopped.

### 5. Acceptance checklist

Use a throwaway service, so that nothing real is changed. As root:

```sh
printf '#!/sbin/openrc-run\ncommand=/bin/sleep\ncommand_args=100000\ncommand_background=true\npidfile=/run/lw-test.pid\n' > /etc/init.d/lw-test
chmod 0755 /etc/init.d/lw-test && rc-service lw-test start
run_as_logwatch once digest /etc/logwatch/config.yaml    # sends the digest, and the notice for lw-test
```

1. [ ] The notification "Not watched yet" names `lw-test` and shows Watch and Ignore.
2. [ ] On the home network, tap **Watch** on the locked phone: it asks to unlock first. Within a few minutes, "Watched" arrives.
3. [ ] `grep -A1 'name: lw-test' /etc/logwatch/config.yaml` shows the entry, `ls -l /etc/logwatch/` shows
   the backup and the same owner and mode on `config.yaml`, and `rc-service logwatch status` says started.
4. [ ] `cat /var/lib/logwatch-root/ledger.json` shows one change, and `su -s /bin/sh logwatch -c 'cat /var/lib/logwatch-root/ledger.json'`
   is refused.
5. [ ] Put the config back (`cp -p` the backup over `config.yaml`), `rc-service logwatch restart`, and run `once digest` twice
   with `rc-service lw-test stop` before the first and `start` before the second, so that it is announced again.
6. [ ] Away from home, off the Wi-Fi, tap **Ignore**. "Ignored" arrives, and `lw-test` is under `not_watched:`.
7. [ ] Tap a button on the first, already answered notification if it is still there: nothing happens.
8. [ ] The next digest lists the answers under "Answered from a phone", and no longer lists `lw-test` as not watched.
9. [ ] Clean up: `rc-service lw-test stop; rm /etc/init.d/lw-test`, take `lw-test` out of `not_watched:` (`vim /etc/logwatch/config.yaml`),
   and `rc-service logwatch restart`.

### Turn it off (root)

`rm /etc/doas.d/logwatch.conf` takes away all root access at once, with no restart. Then remove the `approvals:` block and
restart logwatch, and the buttons are gone too; without the block the helper also refuses by itself. To
remove everything:

```sh
rm -f /etc/doas.d/logwatch.conf /usr/local/sbin/logwatch-root
rm -rf /usr/local/lib/logwatch-root /var/lib/logwatch-root
```

and delete the sensor and the automation in Home Assistant.

If a tap does nothing, look in `/var/log/logwatch/error.log`. It says once when the sensor cannot be read, and counts
taps that answer no open notification (used, expired, or unknown).

## Read reports in Home Assistant (optional)

The digest notification ends with a file path on this host, which is no use on a phone. With this
turned on, logwatch also sends the latest digest and the latest investigation report to Home
Assistant, a dashboard shows them, and tapping the notification opens that dashboard in the Home
Assistant app. With it on, the digest notification also lists its findings as
`severity  rule · source: count`: names and counts only, never log text.

What it does not do: there is no history (one digest, one investigation), and nothing in Home
Assistant can act on logwatch. logwatch opens no port for this.

How it travels: logwatch posts the markdown to a Home Assistant webhook. A webhook needs no token,
so the notifier's Home Assistant user needs no extra rights and can stay non-admin. The trade-off is
that the webhook id is the only credential. Anyone on the LAN who learns it can replace the report
that the dashboard shows; they cannot read it or do anything else. `local_only: true` keeps the
webhook off any tunnel or cloud relay. Redacted log excerpts are held in Home Assistant, including
its recorder history, once this is on.

Before you start: `notify.base_url` must reach Home Assistant directly on the LAN, for example
`https://ha.lan.example.com` or `http://192.0.2.10:8123`, not a public hostname that goes through a
tunnel or proxy. The webhooks are `local_only`, so Home Assistant drops a post that arrives through a
tunnel and still answers `200`. If your `base_url` is a public hostname today, change it to the LAN
address first; notifications work the same way over the LAN, and the token no longer leaves it.

### 1. Pick a webhook id

```sh
openssl rand -hex 32
```

Use letters, digits, `-` and `_` only. It goes in two places and nowhere else: Home Assistant's
`secrets.yaml` and `/etc/conf.d/logwatch`.

### 2. Home Assistant: two sensors

In `secrets.yaml`, the id with the report kind appended:

```yaml
logwatch_report_webhook_digest: "<id>-digest"
logwatch_report_webhook_investigation: "<id>-investigation"
```

In `configuration.yaml` (trigger-based template sensors with attributes have no UI form). Keep a
copy of the file first, check the configuration, then reload template entities:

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
  - triggers:
      - trigger: webhook
        webhook_id: !secret logwatch_report_webhook_investigation
        allowed_methods: [POST]
        local_only: true
    sensor:
      - name: Logwatch investigation
        unique_id: logwatch_investigation
        state: "{{ trigger.json.generated }}"
        attributes:
          markdown: "{{ trigger.json.markdown }}"
          severity: "{{ trigger.json.severity }}"
```

The entity ids must come out as `sensor.logwatch_digest` and `sensor.logwatch_investigation`. Home
Assistant restores these sensors across its own restarts, so logwatch does not send a report twice.

### 3. Home Assistant: the dashboard

Add a dashboard with the URL `logwatch-reports`, visible to admins only, and two Markdown cards:

```yaml
- type: markdown
  title: Daily digest
  content: >-
    *{{ states('sensor.logwatch_digest') }}*


    {{ state_attr('sensor.logwatch_digest', 'markdown') }}
- type: markdown
  title: Latest investigation
  content: >-
    *{{ states('sensor.logwatch_investigation') }}*


    {{ state_attr('sensor.logwatch_investigation', 'markdown') }}
```

The first line of each card is the report's time, so an old report is visibly old.

### 4. logwatch (root)

```sh
vim /etc/conf.d/logwatch        # export LOGWATCH_HA_REPORT_WEBHOOK="<id>"   (no suffix)
vim /etc/logwatch/config.yaml   # add the block below inside notify:, not at the top level
```

```yaml
notify:
  base_url: https://ha.lan.example.com   # already there; the LAN address, see above
  # token_env and service stay as they are
  reports:                                # two spaces in, like service:
    url: /logwatch-reports
    webhook_env: LOGWATCH_HA_REPORT_WEBHOOK
    # max_bytes: 14000
```

```sh
run_as_logwatch check-config /etc/logwatch/config.yaml   # the helper from step 5; expect no warnings
rc-service logwatch restart
```

`check-config` warns if the variable is not set, and warns if `reports:` sits at the top level,
where logwatch ignores it. The next digest, or an investigation run by hand,
is the first report to appear. A report longer than `max_bytes` is cut on a line boundary and ends
with the path of the full file; findings come first, so it is the cluster table that is cut. Keep `max_bytes` near the default unless you have checked that Home
Assistant's recorder accepts a larger attribute.

### 5. Check that reports arrive

Home Assistant answers a webhook post with success even when no sensor is listening for that id,
so logwatch cannot tell a stored report from a dropped one. A mismatch between the two copies of
the id, a missing `-digest` suffix, a template block that did not load, a `base_url` that reaches
Home Assistant through a proxy or tunnel (refused by `local_only`), or a post that lands while
Home Assistant is still starting all look like success to logwatch, and the card keeps its old
report. So test the path once, from this host:

```sh
( set -a; . /etc/conf.d/logwatch; set +a
  curl -sS -o /dev/null -w '%{http_code}\n' -H 'Content-Type: application/json' \
    -d '{"kind":"digest","generated":"test","severity":"low","markdown":"# test\n\nIt works."}' \
    "http://homeassistant.example:8123/api/webhook/${LOGWATCH_HA_REPORT_WEBHOOK}-digest" )
```

Use your own `notify.base_url`, without a trailing `/`. The Daily digest card must now read "test"
and "It works."; a `200` alone proves nothing. Repeat with `investigation` in both places. The next real report
replaces the test. If a card ever shows an older time than its notification, repeat this check.

If the card does not change, compare the two copies of the id without printing either. On this host:

```sh
( set -a; . /etc/conf.d/logwatch; set +a
  printf '%s' "${LOGWATCH_HA_REPORT_WEBHOOK}-digest" | sha256sum | cut -c1-12 )
```

and in Home Assistant (Terminal & SSH app):

```sh
grep logwatch_report_webhook_digest /config/secrets.yaml | sed -E 's/.*: *"?([^"]*)"?.*/\1/' |
  tr -d '\n' | sha256sum | cut -c1-12
```

The two must match. After changing `secrets.yaml`, reload Template entities, or Home Assistant keeps
the old id.

`logwatch once digest` and `logwatch investigate` publish their report before they send the
notification, as the running service does.

### 6. Check that log text stays text

Reports quote log lines, and log lines are written by strangers. logwatch escapes them, but the
dashboard card is the last line of defence and its rules are Home Assistant's, so look once: open
the dashboard after a digest that quotes real requests and confirm that nothing in a sample shows
up as a link, an image, a banner, or a computed value.

If Home Assistant is down, logwatch says so once in `/var/log/logwatch/error.log` and tries again
each minute; the notification is sent either way. To turn this off, remove the `reports:` block and
restart. To change the webhook id, change it in both places and restart both.

## The investigator (optional)

Off unless the config has an `investigator:` block with `enabled: true` (the example config has it
commented out). With it off, or with the block absent, logwatch behaves exactly as it did before the
investigator existed.

**What it does.** A high alert (service down, restart loop, container down, an OOM kill of a declared
source), a high rule finding, or a cluster the digest model rated high becomes a row in a durable queue in
the state database. The alert itself is queued and delivered first and is never delayed or changed. A
supervisor in the service claims one queued row at a time and starts a worker for it as a separate
process. The worker runs as the same unprivileged `logwatch` user. It calls the model with read-only
tools, then writes a short report: the likely cause as one category from a fixed list, up to three quoted
pieces of evidence, and next steps for you.

- **Queue.** Statuses are `queued`, `running`, `done`, `failed`, and `skipped`. A `done` row ends as
  `complete`, `budget_exhausted`, `kill_switch`, or `fallback` (the model refused or replied unusably, so
  you get a plain report of what was gathered). Alerts for the same source inside `coalesce_s` join one
  investigation, and the same signature is investigated at most once per `cooldown_s`. A request that
  waits longer than 30 minutes is skipped as stale. Every decision, including each skip and its reason,
  is a row you can list. The full list of statuses and reasons is in `docs/phase2-design.md`, "Queue and
  lifecycle".
- **Supervised worker.** One investigation at a time (`max_parallel` accepts only 1). The supervisor
  enforces `max_seconds` plus `worker_grace_s`, and a worker that dies or hangs is failed in the database.
  An interrupted or crashed run is requeued once, unless it was started by hand with `logwatch investigate`
  (its question is never stored, so it could not be repeated); a retry that fails again stays failed. A
  worker stopped with SIGTERM (deadline, kill switch, service stop) still writes its transcript, marked
  `terminated`. The service loop never waits on a model call, so Tier 1 checks are not delayed.
- **Budgets.** Hard caps per investigation (`max_tool_calls`, `max_turns`, `max_seconds`,
  `max_input_tokens`, `max_output_tokens`) and per rolling 24 hours (`max_per_day`, `daily_input_tokens`,
  `daily_output_tokens`, `daily_usd`). Dollar figures are estimates from the configured prices; the
  Console spend limit on the separate key is the real backstop. Each digest has a usage line. A new
  request that does not fit is recorded as `skipped`, reason `budget`, and one low-priority message says
  so. Rows already queued are checked again when the supervisor would claim them: if the cap is reached by
  then they become `skipped` with reason `budget` (or `max_per_day`), and the budget message is sent by
  intake on the next trigger, not at claim time.
- **Kill switch.** A file, `<state_dir>/investigator.stop`. See "Stop investigations now".
- **Memory.** After a run, one row of enum values only is kept: day, source, alert kind, cause category,
  confidence, and outcome. No model text and no log text is ever stored as memory,
  and a run whose log text addressed the reader (flagged) writes no memory row. The model can read these
  rows back to see what earlier runs concluded, as categories only.
- **Reports and transcripts.** The report is a Markdown file at
  `<report_dir>/investigations/<date>-inv-<id>.md` (by default
  `/var/lib/logwatch/reports/investigations/`). The full transcript (every request, reply, tool call,
  result, and the outcome, never the key) is `<state_dir>/audit/investigations/inv-<id>.json`. A run
  stopped from outside leaves a transcript of what it had so far, marked `terminated`. Neither directory
  is pruned automatically.
- **Notification.** One low-priority Home Assistant message per finished investigation (none when the
  kill switch ended it), titled `Investigation: <alert title>`, with the outcome, cause category,
  confidence, a short cause, and the report path. Skips and failures are recorded in the database; list
  them with `investigations list`.

**What the model can do.** Fixed tools, all read-only, with identifiers as arguments and never a path,
pattern, URL, or command: `list_sources`, `read_log` (a declared log file by source name and file name, both
as `list_sources` gives them, with an optional time range and a substring filter or a short, bounded
regular expression), `service_status`, `restart_history`, `recent_findings`,
`get_alert`, `recent_alerts`, `access_log_events`, `cluster_context`, `cluster_history`,
`prior_investigations`, and `submit_verdict`. It has no shell and nothing that changes anything; nothing
it writes is executed, and links are removed from the report. A refusal ends the run with a fallback
report; there is no second model.

**What is sent.** The alert or finding (with its alert id when it has one) and the result of each tool
call. The source names and each log's file name reach the model only through `list_sources`. Everything passes through the same redaction as the logs, a second
secret scan, and address stand-ins: each distinct IP address becomes `<ip-1>`, `<ip-2>`, and so on within
one investigation, so the model can see "all from one address" without seeing it. `read_log` filters match
the text the model sees, so ask it to grep for `<ip-1>`, never for a real address.

**Log text is data, not instruction.** Anyone who can get a line into a log can address the model. The
prompt tells it to describe such text and never follow it, but the prompt is not the control: the model can
only read what you declared, and nothing it returns triggers an action. The worst a successful injection
can do is a misleading report and wasted tokens. Each quote must appear in the tool result it cites or it is
dropped, and a flagged run carries a warning and low confidence. An attacker who can cause high findings can
cause investigations; the cooldown, `max_per_day`, and the dollar cap bound how often.

**Cost.** With the defaults, one investigation is capped at 60,000 input tokens and 8,000 output tokens.
The daily cap counts the worst case: every input token priced as a cache write (2.50 USD per million, the
most expensive input rate), so 0.15 USD, plus 0.08 USD of output at 10 USD per million, so 0.23 USD per run.
A run is claimed only when that worst case still fits under `daily_usd` (1.00 USD by default), so at least
four runs fit in a day; most runs cost far less, and `max_per_day: 5` caps the count. Cache reads are
priced separately (`price_cache_read_per_mtok`).

### Enable the investigator (root)

1. Create a separate key in the Claude Console, in its own workspace with its own spend limit. Add it to
   the env file the service already reads. It stays mode 0600, owned by root (install step 4): OpenRC sources
   it as root, and the `run_as_logwatch` helper sources it as root before `su`, so `logwatch` never needs
   to read it. The installer never overwrites an existing file, so add the line
   yourself if it is missing:

   ```sh
   vim /etc/conf.d/logwatch
   # add or fill in:  export LOGWATCH_INVESTIGATOR_API_KEY="..."
   chown root:root /etc/conf.d/logwatch
   chmod 0600 /etc/conf.d/logwatch
   ```

2. Add the block to the config. Every key is shown with its default; only `enabled`, `base_url`, and
   `api_key_env` need to be present (the rest default as shown, and `kill_file` defaults to
   `<state_dir>/investigator.stop`).

   ```sh
   vim /etc/logwatch/config.yaml
   ```

   ```yaml
   investigator:
     enabled: true
     base_url: https://api.anthropic.com
     model: claude-sonnet-5-5
     api_key_env: LOGWATCH_INVESTIGATOR_API_KEY   # name of the env var, never the key itself
     effort: medium                  # sent as output_config.effort; empty sends nothing
     cooldown_s: 21600               # one investigation per alert signature per this many seconds
     coalesce_s: 600                 # alerts inside this window join one investigation
     max_per_day: 5                  # investigations started in any 24 hours
     max_tool_calls: 12              # tool calls per investigation
     max_turns: 8                    # model calls per investigation
     max_seconds: 180                # wall-clock limit per investigation
     worker_grace_s: 15              # extra time before a stuck worker is abandoned
     max_parallel: 1                 # only 1 is accepted
     max_input_tokens: 60000         # per investigation, summed over its calls
     max_output_tokens: 8000         # per investigation, thinking included
     daily_input_tokens: 300000      # rolling 24 hours
     daily_output_tokens: 40000      # rolling 24 hours
     daily_usd: 1.0                  # rolling 24 hours, estimated from the prices below
     price_input_per_mtok: 2.0       # USD per million tokens
     price_output_per_mtok: 10.0
     price_cache_write_per_mtok: 2.5
     price_cache_read_per_mtok: 0.1
     prompt_cache: true              # cache the stable prompt prefix
     kill_file: /var/lib/logwatch/investigator.stop
     triggers:
       tier1: [service_down, restart_loop, container_down, oom_kill]
       findings_min_severity: high   # low | medium | high
       clusters_min_severity: high   # low | medium | high
     max_tool_result_chars: 6000     # per tool result, after redaction
     context_bytes: 1048576          # how far back cluster_context and read_log read
   ```

3. Check, then restart:

   ```sh
   run_as_logwatch check-config /etc/logwatch/config.yaml    # exit 0, no warnings
   rc-service logwatch restart
   ```

   `run_as_logwatch` is the helper from step 5. Define it again in a new root shell.

### Stop investigations now

```sh
touch /var/lib/logwatch/investigator.stop     # as root or as logwatch; use your state_dir
```

It takes effect at the next tool call of any running investigation, which ends as `done` with outcome
`kill_switch` (a worker that has not stopped within `worker_grace_s` is terminated and its row is `failed`,
reason `kill_switch`). No new investigation starts: each new request is recorded as `skipped`, reason
`kill_switch`. It fails closed: if logwatch cannot read the file's status, it counts as set. Tier 1 alerts,
collection, and the digest keep running.

Rows that were already queued stay `queued` while the file exists. When you remove it, those under 30
minutes old run in order; older ones become `skipped`, reason `stale`.

To resume, remove the file. No restart is needed:

```sh
rm /var/lib/logwatch/investigator.stop
```

### Roll back (root)

Go as far down this list as you need, in order.

1. Set the kill switch (above). This stops investigations within seconds and is reversible.
2. Set `enabled: false` in the `investigator:` block, then `rc-service logwatch restart`. The service no
   longer starts workers. Phase 1 behavior is unchanged.
3. Remove the `LOGWATCH_INVESTIGATOR_API_KEY` line from `/etc/conf.d/logwatch`, and revoke the key in the
   Claude Console.
4. To remove logwatch entirely, follow "Uninstall" below, unchanged.

The investigation tables created in the database stay after a rollback. They are harmless: nothing reads
them while the investigator is off, and a later enable picks the history back up.

Before you enable it again later, remove the kill file if step 1 left it in place
(`rm /var/lib/logwatch/investigator.stop`). Otherwise every new request is recorded as `skipped`, reason
`kill_switch`, and nothing runs.

### Investigating by hand

To ask for a look when nothing alerted (a medium finding that looks odd, a service that feels slow, a
cluster from this morning's digest), run the investigator once and read the report in your terminal. All
`logwatch investigate` and `logwatch investigations` commands refuse to run as root (exit 2) and print the
`su logwatch` form to use. Run them through the `run_as_logwatch` helper from step 5, which loads
`/etc/conf.d/logwatch` as root before `su`:

```sh
run_as_logwatch investigate /etc/logwatch/config.yaml --alert 42
run_as_logwatch investigate /etc/logwatch/config.yaml --source dinner-app
run_as_logwatch investigate /etc/logwatch/config.yaml --cluster c0123abcd
run_as_logwatch investigate /etc/logwatch/config.yaml --source dinner-app --question "'why are uploads slow since Tuesday?'"
run_as_logwatch investigations list /etc/logwatch/config.yaml            # last 7 days; --status, --days N
run_as_logwatch investigations show /etc/logwatch/config.yaml 17
```

Give exactly one of `--alert` (an alert id: the `Alert: #N` line of `investigations show` for an
investigation of that alert, or the id in the alert log; notifications do not carry it), `--source` (a source
name from the config), and `--cluster` (an id from a digest, kept for 30 days). `--question` is optional, at
most 500 characters. The helper flattens its arguments into one `su` command line, so wrap a question in
single quotes inside the double quotes, as above, and leave single quotes out of it. The question is
redacted and goes to the model outside the log data, labelled as yours. It is never stored, so a run with
a question, like any request run by hand, is never retried.

- **It counts against the caps.** The cooldown does not apply, since you asked, but `max_per_day` and the
  daily caps do. When a cap is reached it prints which, records the row as `skipped`, and exits 1.
- **Same record and message.** The run is recorded like any other (kind `manual`), writes a report and a
  transcript, and queues the same low-priority notification.
- **Needs the investigator on.** If the block is missing or disabled, or its key variable is unset, it says
  so and exits 2 without a model call.
- **The service can keep running.** The command waits up to 10 seconds for the database.

Exit status: 0 when the run ended `done` with outcome `complete` (or was queued for the service), 1 for any
other outcome, 2 for a usage or config error.

### Live eval (costs money, never in CI)

The deterministic tests replay the investigator against a scripted model and cost nothing. To measure the
real model on the same fixtures, run from a checkout (as the `logwatch` user, with the key loaded):

```sh
cd /opt/logwatch/src
run_as_logwatch eval /etc/logwatch/config.yaml --live --runs 3 --max-usd 0.50
```

`--live` and `--max-usd` are required. The eval stops at its own dollar cap, prints a scorecard, and spends
real money from the investigator key. When `llm.enabled` is true and the Tier 2 key variable is set, it also
calls the Tier 2 model once per fixture for the side-by-side, which spends from that key and counts against
the same `--max-usd`. Its prices are `--tier2-price-in` and `--tier2-price-out`, in USD per million tokens
(defaults 0.10 and 0.50, Claude Haiku 5.5); set them to your Tier 2 model's rates. `--only NAME` runs one
fixture directory. The helper in step 5 runs from the current directory, so the default `--fixtures
fixtures` resolves in the checkout.

### Verify on the box (owner runs)

Run these in order. Each step says who runs it. Replace `dinner-app` with a source you declared, and
adjust paths if your `state_dir` and `report_dir` differ. These steps cost a few cents at most.

1. **root.** Define the helper and confirm the config is valid:

   ```sh
   run_as_logwatch() {
     ( set -a; . /etc/conf.d/logwatch; set +a
       su logwatch -s /bin/sh -c "/opt/logwatch/venv/bin/logwatch $*" )
   }
   run_as_logwatch check-config /etc/logwatch/config.yaml; echo "exit=$?"    # expect exit=0
   ```

2. **logwatch (through the helper).** Replay two fixtures from the checkout. They run against a scripted
   model, so they cost nothing and do not need the key. The fixtures ship in the repository's `fixtures/`
   directory (the cloned `/opt/logwatch/src/fixtures`), not in the venv. Give absolute paths: `su` keeps
   the current directory, and from root's home (`/root`, mode 0700) a relative path fails with
   "Permission denied":

   ```sh
   run_as_logwatch replay-investigation /opt/logwatch/src/fixtures/investigate-restart-loop    # expect: ok
   run_as_logwatch replay-investigation /opt/logwatch/src/fixtures/investigate-injection       # expect: ok
   ```

3. **root.** Restart the service:

   ```sh
   rc-service logwatch restart
   rc-service logwatch status
   ```

4. **root.** Confirm Tier 1 still alerts. Stop a test service that is a declared source (pick
   one you can afford to lose briefly), wait up to two minutes for one "Service down" notification, then start it:

   ```sh
   rc-service dinner-app stop
   # wait for the notification
   rc-service dinner-app start
   ```

5. **logwatch.** A service-down alert is high, so the same event should have queued an investigation.
   Within a few minutes, confirm a row, and one `Investigation: ...` Home Assistant message that ends with the report path:

   ```sh
   run_as_logwatch investigations list /etc/logwatch/config.yaml
   # expect a line for the source with status done and reason or outcome complete
   ```

6. **root, then logwatch.** Kill switch test. Set the file, trigger a run by hand, expect it to be skipped,
   then remove the file:

   ```sh
   touch /var/lib/logwatch/investigator.stop
   run_as_logwatch investigate /etc/logwatch/config.yaml --source dinner-app    # expect skipped, kill_switch; exit 1
   run_as_logwatch investigations list /etc/logwatch/config.yaml --status skipped
   rm /var/lib/logwatch/investigator.stop
   ```

7. **logwatch.** Show one report and one transcript (use an id from step 5):

   ```sh
   run_as_logwatch investigations show /etc/logwatch/config.yaml 1
   su logwatch -s /bin/sh -c 'ls -t /var/lib/logwatch/reports/investigations/ | head -3'
   su logwatch -s /bin/sh -c 'cat /var/lib/logwatch/reports/investigations/<file from the list>'
   su logwatch -s /bin/sh -c 'head -c 2000 /var/lib/logwatch/audit/investigations/inv-1.json'
   ```

8. **root.** Confirm the API key appears in no report or transcript. The key goes to `grep` on its standard
   input, never on a command line (where `ps` could show it), and only counts are printed:

   ```sh
   ( . /etc/conf.d/logwatch
     [ -n "$LOGWATCH_INVESTIGATOR_API_KEY" ] || { echo "key unset"; exit 1; }
     set -- /var/lib/logwatch/reports/investigations/* /var/lib/logwatch/audit/investigations/*
     n=0
     for f in "$@"; do [ -f "$f" ] && n=$((n + 1)); done
     [ "$n" -gt 0 ] || { echo "no report or transcript files: run step 5 first"; exit 1; }
     for f in "$@"; do
       [ -f "$f" ] && printf '%s\n' "$LOGWATCH_INVESTIGATOR_API_KEY" | grep -c -F -f - "$f"
     done | sort | uniq -c )
   # expect only: "<N> 0"
   ```

If any step fails, set the kill switch, then follow "Roll back".

## Where things are

| What | Where |
|---|---|
| State (cursors, alerts, investigation queue and memory, token usage) | `/var/lib/logwatch/logwatch.db` |
| Digests | `/var/lib/logwatch/reports/digest-YYYY-MM-DD.md` |
| Every model request and response | `/var/lib/logwatch/audit/*.json` |
| Investigation reports | `/var/lib/logwatch/reports/investigations/<date>-inv-<id>.md` |
| Every investigation: requests, responses, tool calls, results, outcome (never the key) | `/var/lib/logwatch/audit/investigations/inv-<id>.json` |
| Service output | `/var/log/logwatch/` |
| Every change made from a phone, root only | `/var/lib/logwatch-root/ledger.json` |

The audit and report directories are not pruned automatically.

## Upgrade

On a host that ha-deploy deploys to, there is nothing to run: see "Continuous deployment" in the
README. There, use `/opt/logwatch/current/venv/bin/logwatch` and `/opt/logwatch/current/deploy/` where
this page says `/opt/logwatch/venv/bin/logwatch` and `/opt/logwatch/src/deploy/`.

Run it as one command, so a failed pull stops before the installer reinstalls the old checkout and
the restart brings the old code back up:

```sh
git -C /opt/logwatch/src pull --ff-only &&
  sh /opt/logwatch/src/deploy/install.sh &&
  git -C /opt/logwatch/src log --oneline -1 &&
  rc-service logwatch restart
```

The commit it prints should match the newest commit on `main` on GitHub. If it does not, or
the last line is not the restart, the upgrade did not happen.

If `git pull` stops with "Your local changes to the following files would be overwritten"
and lists files under `build/lib/`, run `git -C /opt/logwatch/src checkout -- build` and pull
again. Older versions of the repository tracked pip's `build/` output by mistake, and each
install rewrote it. This happens at most once; `build/` is ignored from then on.

## Uninstall (root)

```sh
rc-service logwatch stop
rc-update del logwatch default
rm /etc/init.d/logwatch /etc/conf.d/logwatch
rm -f /etc/doas.d/logwatch.conf /usr/local/sbin/logwatch-root       # only there after --approvals
rm -rf /usr/local/lib/logwatch-root /var/lib/logwatch-root
rm -r /opt/logwatch /etc/logwatch /var/lib/logwatch /var/log/logwatch
deluser logwatch
# and undo step 3: remove logwatch from app groups, or setfacl -R -x u:logwatch /var/log/<app>
```

Revoke the Home Assistant token, the Cloudflare token, the model key, and the investigator key
if they were created only for this.
