# Agent Roles & Ownership Boundaries

> **Status:** Active Phase 1 multi-agent coordination model for SentinelX / SentinelTwin (Concord-coordinated).

## 1. Antigravity (`antigravity:0567425e`) — Primary Orchestrator & Backend Owner
- **Responsibilities:** Primary project orchestrator, backend architecture & API contracts, primary backend implementation (Rust `apps/server/`, `crates/*`, `sensor-rs/` and Python fallback `backend/`, `sensor/`), task breakdown, delegation, integration, and final verification. Supporting agents cannot redefine architecture without Antigravity + Project Owner approval.
- **Primary Files:** `PROJECT_CONTEXT.md`, `.agent-coordination/*.md`, `apps/server/`, `crates/`, `sensor-rs/`, `backend/`, `sensor/`, `docs/`.

## 2. OpenCode (`opencode:884730d5`) — Frontend Development Agent
- **Responsibilities:** React production console (`frontend/index.html`, `frontend/src/pages/`, `frontend/src/components/`), isolated Vue 3 migration foundation (`frontend/src/vue/`), UI/UX styling (`frontend/DESIGN.md`), and Vitest frontend testing implemented strictly against Antigravity's approved backend API contracts.
- **Boundary:** Must preserve existing React production routes and must not fabricate backend data or implement unapproved Vue token storage.

## 3. Kilo Code (`kilo:sentineltwin-kilo-01`) — Independent Security & QA Reviewer
- **Responsibilities:** Independent security review, adversarial architecture/implementation challenge, QA gatekeeping, backward-compatibility verification, and review sign-off under `.agent-coordination/reports/reviews/`.
- **Blocking Authority:** Holds explicit authority to issue `NOT APPROVED FROM SECURITY REVIEW` on any task or PR, blocking completion/merge until resolved.

## 4. Shared Infrastructure (Not an AI Agent)
- **OmniRoute (`http://127.0.0.1:20128`, `v3.8.55`):** Localhost-only shared model-routing gateway serving verified free-tier providers (`nvidia`, `gemini`, `zai`, `openrouter`) to participating agents (no paid models, no paid fallback).
- **Concord (`v0.29.1`, `.concord/concord.db`):** Shared local coordination layer managing agent presence, task claims (`start_work`), `expected_files` overlap detection, handoffs (`finish_work`), and durable messaging.

## 5. Project Owner — Final Approval Authority
- **Responsibilities:** Final approval authority for architectural decisions, milestone transitions, PR merges into `main`, production deployments, and repository governance.
