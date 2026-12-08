# Design documents

- [`log_watcher_design.md`](log_watcher_design.md): the design (rev 2), with host and deployment details made generic.
- [`log_watcher_plan_phase1.md`](log_watcher_plan_phase1.md): the Phase 1 build plan.
- [`phase2-design.md`](phase2-design.md): the Phase 2 design, the persistent, governed investigator, with the decisions taken during the build and the known limitations.
- [`phase2-plan.md`](phase2-plan.md): the Phase 2 build plan.
- [`superpowers/specs/2026-12-08-ha-report-view-design.md`](superpowers/specs/2026-12-08-ha-report-view-design.md): reading the latest reports in Home Assistant from the notification.
- [`superpowers/plans/2026-12-08-ha-report-view.md`](superpowers/plans/2026-12-08-ha-report-view.md): its build plan.

Decisions taken after the design draft:

- Tier 2 model: `claude-haiku-5-5`. Phase 2 investigator model: `claude-sonnet-5-5`.
- Model endpoint, model name, and the name of the key's environment variable are config per tier.
- Phase 2 investigator (#9): the original decision list is superseded by `phase2-design.md`, which covers intake, the queue, isolation, budgets, the kill switch, memory, and evaluation.
