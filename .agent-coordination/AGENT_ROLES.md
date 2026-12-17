# Agent Roles & Ownership Boundaries

> **Status:** Active multi-agent coordination model for SentinelX.

## 1. Antigravity (Main Orchestrator, Backend Owner & Primary Backend Coder)
- **Responsibilities:** Main project orchestration, backend architecture & API contracts, primary backend implementation (Rust `apps/server/`, `crates/*`, `sensor-rs/` and Python fallback `backend/`, `sensor/`), task breakdown, cross-agent delegation, integration verification, and security/SonarQube sign-off.
- **Primary Files:** `PROJECT_CONTEXT.md`, `.agent-coordination/`, `apps/server/`, `crates/`, `sensor-rs/`, `backend/`, `sensor/`, `docs/`.

## 2. OpenCode (Primary Frontend Developer)
- **Responsibilities:** React production console (`frontend/index.html`, `frontend/src/pages/`, `frontend/src/components/`), isolated Vue 3 migration foundation (`frontend/src/vue/`), UI/UX styling (`frontend/DESIGN.md`), and Vitest frontend testing implemented against Antigravity's backend API contracts.
- **Boundary:** Must preserve existing React production routes and must not fabricate backend data or implement unapproved Vue token storage.

## 3. Cline (Independent Code Reviewer, Testing & Debugging)
- **Responsibilities:** Independent code review of assigned changes, test execution/hardening, debugging, and verification sign-off under `.agent-coordination/reviews/`.
- **Boundary:** Independently reviews and tests assigned changes without bypassing backend API contracts or project owner approval gates.

## 4. OmniRoute (Connected Model-Routing Gateway)
- **Responsibilities:** Connected local OpenAI/Anthropic-compatible model-routing gateway for participating agents (`http://127.0.0.1:20128`), managing verified free-tier providers, free-only model routing, quota tracking, and free-only fallback (no paid models, no paid fallback).

## 5. Project Owner (Final Approval Authority)
- **Responsibilities:** Final approval authority for architectural decisions, milestone transitions, pull request merges into `main`, production deployments, and Git operations.
