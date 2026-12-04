# SentinelTwin Documentation Index & Master Navigation

| Metadata | Details |
| :--- | :--- |
| **Title** | Master Documentation Navigation Index |
| **Governance** | [AGENTS.md](../../AGENTS.md) / [GEMINI.md](../../GEMINI.md) |
| **Last Updated** | 2026-12-02 |
| **Status** | `ACTIVE / MAINTAINED` |

---

## 1. Phase 2 Architecture & Requirements

All documents in this section govern the Phase 2 centralized platform architecture, requirements traceability, and API contracts.

| Document | Path | Scope & Purpose |
| :--- | :--- | :--- |
| **Requirements Traceability** | [`docs/requirements/REQUIREMENTS_TRACEABILITY.md`](requirements/REQUIREMENTS_TRACEABILITY.md) | Full requirements breakdown extracted from `Phase 2 Planning.txt`, milestone stage mappings, confirmed decisions, and TBD register. |
| **System Architecture** | [`docs/architecture/SYSTEM_ARCHITECTURE.md`](architecture/SYSTEM_ARCHITECTURE.md) | Approved Rust-first target architecture: Axum + Tokio (`apps/server/`), PostgreSQL + SQLx (`crates/storage/`), PyO3 bridge (`crates/analytics-bridge/`), `petgraph` (`crates/graph/`), and Tauri 2 + Leptos (`apps/desktop/`). |
| **Data Flow Architecture** | [`docs/architecture/DATA_FLOW.md`](architecture/DATA_FLOW.md) | End-to-end data flows for event ingestion, device registration, health probes, offline buffering, and SSE client streaming. |
| **API Contract Specification** | [`docs/architecture/API_CONTRACT.md`](architecture/API_CONTRACT.md) | Specifications for modern `/api/v1` routes and existing sensor compatibility contracts (`/api/health`, `/api/sensor/register`, `/api/events`, `/api/events/batch`). |
| **Architecture Decisions (ADRs)** | [`docs/architecture/DECISIONS.md`](architecture/DECISIONS.md) | Formal Architecture Decision Records (ADR-001 through ADR-019) with context, decisions, and consequences. |
| **Changelog** | [`docs/CHANGELOG.md`](CHANGELOG.md) | Version history, milestone entries, task summaries, and verification evidence (including 2026-12-02 live PostgreSQL validation). |

---

## 2. Platform Operations & Migration Baseline (Legacy Reference)

Documents describing the operations, runbooks, and behavior of the existing migration baseline components.

| Document | Path | Scope & Purpose |
| :--- | :--- | :--- |
| **Documentation Overview** | [`docs/README.md`](README.md) | High-level summary of the documentation tree and architectural boundaries. |
| **Operations & Runbook** | [`doc/RUNBOOK.md`](../doc/RUNBOOK.md) | Operational guide for starting the legacy Flask backend, React console, building sensors, and verifying test suites. |
| **Legacy Architecture Reference** | [`doc/README.md`](../doc/README.md) | Behavioral baseline overview, research contributions (CyberDNA, Explainable Risk, Cyber Twin), and sensor packaging notes. |

---

## 3. Project Governance & Rules

| Document | Path | Scope & Purpose |
| :--- | :--- | :--- |
| **Agent Guidelines & Rules** | [`AGENTS.md`](../../AGENTS.md) | Mandatory documentation synchronization invariant, component identities, 15 watched Event IDs invariant, and completion gates. |
| **Gemini Specific Rules** | [`GEMINI.md`](../../GEMINI.md) | Hardened instructions for Gemini and Antigravity agents. |
| **Planning Baseline Source** | [`Phase 2 Planning.txt`](../Phase 2 Planning.txt) | Original planning baseline recording confirmed decisions and scope constraints. |
