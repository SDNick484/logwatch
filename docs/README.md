# Design documents

- [`log_watcher_design.md`](log_watcher_design.md): the design (rev 2), with host and deployment details made generic.
- [`log_watcher_plan_phase1.md`](log_watcher_plan_phase1.md): the Phase 1 build plan.

Decisions taken after the design draft:

- Tier 2 model: `claude-haiku-5-5`. Phase 2 investigator model: `claude-sonnet-5-5`.
- Model endpoint, model name, and the name of the key's environment variable are config per tier.
- Phase 2 investigator (#9), built from the issue before the design document was copied into this repository:
  - Triggers: high Tier 1 alerts (service down, restart loop, container down, an OOM kill of a declared
    source), high rule findings, and clusters the Tier 2 model rated high and not benign. Medium and low
    alerts are never investigated. Clusters flagged as suspicious content are recorded as skipped.
  - De-duplication: one investigation per signature per `cooldown_s`, whatever the earlier row's status.
    Tier 1 signatures are `tier1:<source>`, so a crash, its restart loop, and its OOM kill share one.
  - Runs synchronously in the loop after `flush`, one per pass, so the alert is delivered first. No
    thread. Requests older than 30 minutes are skipped as stale. Cluster investigations run inside the
    digest, before it is rendered.
  - Seven fixed, read-only tools with id arguments only. Every result goes through one outbound function:
    redaction, the residual secret scan, per-investigation address stand-ins (`<ip-1>`, `<ip-2>`, ...),
    escaping, the `<log_data>` wrapper, and truncation.
  - Raw `httpx` and a hand-written tool-use loop, not the `anthropic` package or the Agent SDK: two
    dependencies, one HTTP stack, and no built-in file or shell tools to switch off.
  - The note is validated in code: quotes must appear in the tool result they cite, links are removed,
    and a note from an investigation whose log text addressed the reader carries a warning and low confidence.
  - Caps are in tokens, per investigation and per rolling 24 hours, plus `max_per_day`. Every model call,
    Tier 2 included, is recorded in a `usage` table and summed in the digest.
  - The investigator has its own API key variable, so it can be capped and revoked apart from Tier 2.
