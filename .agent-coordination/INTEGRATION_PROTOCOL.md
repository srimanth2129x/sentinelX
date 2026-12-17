# Multi-Agent Integration & Handoff Protocol

1. **Task Assignment:** Antigravity records scoped tasks in `TASK_BOARD.md` and creates a handoff brief in `.agent-coordination/handoffs/<task-id>.md` specifying target files, invariants, and required tests.
2. **Ownership Respect:** Agents work strictly within their assigned boundaries (`Antigravity`: main orchestrator, backend architecture, API contracts, Rust/Python backend & sensor implementation; `OpenCode`: `frontend/` implementation against Antigravity's API contracts; `Cline`: independent code review, testing, and debugging; `OmniRoute`: connected model-routing gateway; `Project owner`: final approval authority). Cross-boundary contract changes require an API contract update in `docs/architecture/API_CONTRACT.md` by Antigravity first.
3. **Review Gate:** Completed changes are logged in `COMMUNICATION_LOG.md` and independently reviewed/tested by Cline in `.agent-coordination/reviews/<task-id>.md` before any merge or Git milestone is proposed to the Project owner.
4. **Verification Reports:** Milestone verification outputs and SonarQube summaries are archived in `.agent-coordination/reports/` or `docs/`.
