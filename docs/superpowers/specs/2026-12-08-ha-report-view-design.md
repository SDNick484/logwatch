# Reading reports from the Home Assistant notification

Status: draft, awaiting approval. Date: 2026-12-08.

## Intent

The digest notification says "2 low findings" and ends with a file path on the host. On a phone
that path is useless, so the owner cannot tell whether the findings need action. Tapping the
notification should open the report itself, inside the Home Assistant app.

## Goals

- Tapping a digest or investigation notification opens the matching report, rendered, in the HA app.
- With the feature on, the digest notification names its findings (rule, source, count), so many
  days need no tap.
- Nothing changes for an install that does not opt in.

## Non-goals

- History. The view shows the latest digest and the latest investigation only.
- Search, filtering, acknowledging, or any action from HA back to logwatch.
- A listening socket in logwatch. It stays outbound-only.

## Anti-goals

- A slow or failing HA push delays or loses an alert.
- Log text renders as markup, a link, or a template in HA.
- Log excerpts travel through the phone vendor's push service.

## Approaches considered

| | What | Trade-off |
|---|---|---|
| **A (chosen)** | logwatch posts the report markdown to an HA webhook; a template sensor keeps it; a Markdown card shows it; the notification links to the view | No new service or login, works wherever the HA app works. Latest report only; excerpts are also held in HA. |
| B | Put finding details in the notification body | Tiny change, but no samples or evidence without sending excerpts through the push service. Its safe half (rule, source, count) is folded into A. |
| C | A separate read-only Flask viewer behind the tunnel and Access | Full history and exact links, at the cost of a new listening service and an HTML renderer facing untrusted text. |
| D | Write HTML into HA's `/local/` folder | Rejected: served without a login. |

Chosen: A, with the rule/source/count lines from B. It is the smallest change that answers
"should I act?", and it adds no attack surface on the host.

## Design

### What the owner sees

```
[low] Daily digest                         <- tap
0 high, 0 medium, 2 low findings. 3 clusters of other activity (41 lines).
low  auth-failure · dinner-app: 14
low  slow-response · dinner-app: 3
Report: /var/lib/logwatch/reports/digest-2026-12-08.md

        opens /logwatch-reports in the HA app

Logwatch
+- Daily digest · 2026-12-08 07:00 ------------------+
| # Logwatch digest: 2026-12-08                      |
| ### Low                                            |
| - auth-failure · dinner-app: 14 events             |
|   - sample: `POST /login 401 ...`                  |
+----------------------------------------------------+
+- Latest investigation · 2026-12-07 22:14 ----------+
| ...                                                |
+----------------------------------------------------+
```

### logwatch side

- **Config** (optional; absent means off and today's behavior):

  ```yaml
  notify:
    reports:
      url: /logwatch-reports                  # tap target, a path inside HA
      webhook_env: LOGWATCH_HA_REPORT_WEBHOOK  # name of the env var holding the webhook id
      max_bytes: 14000                         # cap on the markdown sent to HA
  ```

- **Publish.** When a digest or an investigation report is written, its path, time, and severity
  are recorded in the state database. The service, on its next tick and before it flushes
  notifications, sends `POST <base_url>/api/webhook/<id>-<kind>` with JSON
  `{kind: digest|investigation, generated: <ISO time>, severity, markdown}` and records the
  success. A failure is retried once a minute until it succeeds, never raises into the cycle,
  and is logged once per report in logwatch's own error log, which the next digest reports.
  No token is sent: the webhook id is the credential, and it lives in `/etc/conf.d/logwatch`
  next to the other secrets. The investigator's worker process never talks to HA: it keeps its
  scrubbed environment and only records the report, as it already only queues its notification.
- **Cap.** Markdown over `max_bytes` is cut at a line boundary and ends with
  "Truncated. Full report: <path>". Findings come first in the digest, so the cluster table is
  what gets cut.
- **Tap target.** `Notifier.send` gains an optional `url`. When set, the HA payload adds
  `data: {url: ..., clickAction: ...}` (iOS and Android keys). The outbox gains a nullable `url`
  column (schema version 4). Digest and investigation notifications carry it; Tier 1 alerts do not.
- **Finding lines.** The digest message adds up to five lines, highest severity first:
  `<severity>  <rule> · <source>: <count>`. Rule and source are names from the config and the
  rules file. The subject and the samples are log-derived and stay out of the notification.

### Home Assistant side

- One trigger-based template sensor per report kind (`sensor.logwatch_digest`,
  `sensor.logwatch_investigation`), each triggered by its own webhook (`<id>-digest`,
  `<id>-investigation`; `local_only: true`, POST only). State is `generated`; attributes are
  `markdown` and `severity`. HA restores the state and attributes of trigger-based template
  entities across restarts, so logwatch does not need to re-send.
- This is `template:` YAML (trigger-based sensors with attributes have no UI flow), added through
  managed YAML editing with a backup and a config check.
- One storage dashboard, `logwatch-reports`, admin only, with two Markdown cards:
  `content: "{{ state_attr('sensor.logwatch_digest', 'markdown') }}"` and the same for the
  investigation. Each card title shows the entity's state (the report time), so a stale view is
  visible as stale.
- `deploy/install.md` gains a section with the template YAML, the card YAML, and the config
  block, in generic terms.

### Security

- The report renderers already escape `<` in prose and put log text in code spans. The Markdown
  card is known to render some HTML (`ha-alert`, tables) and documents no sanitizing rules, so
  this is verified, not assumed: see Acceptance.
- A template in `content` substitutes the attribute's value; the value is not expected to be
  evaluated again. Also verified in Acceptance.
- logwatch's HA user stays non-privileged. Writing entity states or firing events through the
  API is admin only, which is why the report goes through a webhook instead.
- The webhook is unauthenticated by design. Anyone on the LAN who learns the id can replace the
  displayed report; they cannot read it or do anything else in HA. `local_only` keeps it off the
  public tunnel.

## Acceptance

1. Unit tests: payload shape with and without `url`; publish failure does not block or drop the
   notification; cap and truncation line; the webhook id never appears in a log line or error; migration from
   schema 3; finding lines contain no subject or sample.
2. On the real HA, publish a report built from the injection fixtures plus a hand-made string
   holding `{{ 1 + 1 }}`, `<script>`, `<img onerror=...>`, `<ha-alert>`, and a `javascript:` link.
   Every one must show as plain text. If any renders, the fix goes into the report escaping
   before this ships.
3. On the phone: tapping a digest notification opens the view in the HA app, at home and away.

## My calls (not yet agreed)

- A webhook feeding a trigger-based template sensor, over making logwatch's HA user an admin
  (far too much power for a log watcher) and over `persistent_notification.create` (no stable
  link target, and not documented to survive a restart).
- One webhook id in logwatch's environment, with the report kind as a suffix, so each sensor has
  its own trigger and no template has to filter.
- The dashboard is admin only.
- `max_bytes` defaults to 14000. The recorder's limit on attribute size could not be confirmed
  from the documentation; the builder checks HA's log for a recorder warning during acceptance
  and lowers the cap or excludes the two entities from the recorder if one appears.
- Excerpts are left in HA's recorder history (purged on HA's normal schedule). Excluding the
  entities needs a `recorder:` YAML edit and can be added later.
- The `Report: <path>` line stays in the notification.

### Acceptance (2026-12-09, on the live Home Assistant)

- Delivery: both sensors filled from the webhook and kept their reports across a Home Assistant restart.
- Hostile input: the digest from `fixtures/injection-line` and the report from
  `fixtures/investigate-injection`, each with the six hostile lines in prose (`report._plain`) and in code
  spans (`report._code`), showed as literal text on desktop and in the phone app: no evaluated template,
  no alert, no banner, no image, no live link. The `markdown` attribute stayed a string. No escaping change.
- Size: a 13,915 byte report was stored with no recorder warning. `max_bytes` stays at 14000.
- Phone: tapping a digest and an investigation notification opened the dashboard at home and over
  cellular. The wide cluster table scrolls sideways once the dashboard has a single view.
- What acceptance found, fixed in the same branch:
  - `notify.base_url` must be the LAN address. Through a tunnel, `local_only` drops the post and Home
    Assistant still answers 200. The install guide now says so up front.
  - A `reports:` block at the top level loaded without complaint and left publishing off. `check-config`
    now warns about unknown keys at the top level and under `notify:`.
  - `logwatch once digest` sent the notification and left publishing to the service. The CLI now
    publishes before it notifies, as the service loop does.
  - The digest card showed local time and the investigation card UTC. Both now show the host's local
    time to the minute, with its zone.

## Left to the builder

Migration code, where publish hooks into `runner.py` and `worker.py`, the truncation helper,
test layout, entity ids as constants or config, and card styling.
