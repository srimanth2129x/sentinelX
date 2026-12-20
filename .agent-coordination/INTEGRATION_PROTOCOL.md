# Multi-Agent Integration & Handoff Protocol

1. **Canonical Task ID Convention:**
   - Every task uses `ST-<DOMAIN>-<NNN>` (e.g., `ST-COORD-003`, `ST-ALERT-001`, `ST-SENSOR-002`).
   - When linked to a GitHub Issue `#<issue>`, record `GH-#<issue>` in task notes and PR titles.
   - Task branches follow `<type>/<lowercase-task-id>-<short-slug>` (e.g., `feat/st-alert-001-rust-alerts`).

2. **Concord Registration & Delivery:**
   - Every Concord call must use full canonical agent IDs (`antigravity:0567425e`, `opencode:884730d5`, `kilo:sentineltwin-kilo-01`).
   - **Antigravity:** Registers via `start_work` / `concord inbox watch --agent antigravity:0567425e --provider antigravity --once`.
   - **OpenCode:** Starts via `concord adapters opencode` (for live steering) or registers via `concord inbox register --agent opencode:884730d5 --provider opencode`.
   - **Kilo Code:** Registers via `concord inbox register --agent kilo:sentineltwin-kilo-01 --provider kilo` / `start_work` and drains messages on check-in via `inspect_work (agent_id: "kilo:sentineltwin-kilo-01")` + `concord inbox drain --agent kilo:sentineltwin-kilo-01`.
   - **24h TTL Mitigation:** Because Concord prompts expire after 24h, every review request or handoff must also record a non-expiring `update_work (kind: "intent" | "finding")` on the task and update `.agent-coordination/TASK_BOARD.md`.

3. **Task Claim & Worktree Provisioning (`start_work`):**
   - Before editing any file, agents must call `start_work` with exact `task_id`, `title`, `kind`, `expected_files`, `branch`, and `worktree`, and run `concord check <files...>` to detect overlaps.
   - Each task runs in a dedicated isolated Git worktree (`D:\sentineltwin\wt-<lowercase-task-id>`).

4. **Ownership & Contract-First Boundary:**
   - `Antigravity`: architecture, API contracts, `apps/server/`, `crates/*`, `sensor-rs/`, `backend/`, `sensor/`.
   - `OpenCode`: `frontend/` implemented against Antigravity's approved contracts.
   - `Kilo Code`: independent review & QA reports under `.agent-coordination/reports/reviews/`.
   - Cross-boundary API changes require Antigravity contract sign-off in `docs/architecture/API_CONTRACT.md` first.

5. **Review Gate (`finish_work`) & Escalation:**
   - Implementation agents call `finish_work (outcome: "review_ready", expected_version, what_changed, changed_files, tests_run, needs_review_from: ["kilo:sentineltwin-kilo-01"])`.
   - Kilo Code records its verdict in `.agent-coordination/reports/reviews/<task-id>-kilo-review.md` and Concord. A blocking finding reopens the task (`transfer_work: reopen`).
   - **Orchestrator Unavailability Escalation:** If Antigravity is unresponsive >24h on a blocking issue, Kilo or OpenCode records `update_work (kind: "blocker")`, updates `TASK_BOARD.md`, and escalates directly to the **Project Owner**. Supporting agents cannot self-approve or merge to `main`.
