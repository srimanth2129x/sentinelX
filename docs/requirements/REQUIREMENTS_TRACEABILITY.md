# Requirements Traceability Matrix — SentinelTwin Phase 2

| Metadata | Details |
| :--- | :--- |
| **Document** | Requirements Traceability & Scope Register |
| **Source Authority** | `Phase 2 Planning.txt` (D:\sentineltwin\sentineltwin\Phase 2 Planning.txt) |
| **Governance** | [AGENTS.md](../../../AGENTS.md) / [GEMINI.md](../../../GEMINI.md) |
| **Last Updated** | 2026-11-27 |
| **Lifecycle Status** | `PROPOSED` (Baseline Plan Recorded) |

---

## 1. Overview & Objectives

SentinelTwin Phase 2 establishes a centrally hosted cybersecurity monitoring platform, migrating the initial prototype into an enterprise-grade service while preserving existing sensor behavior and analytical capabilities.

### Core Objectives
1. **Centrally Hosted Service**: Establish SentinelTwin as a centrally hosted platform for multi-device network and telemetry monitoring.
2. **Modern Technology Stack**: Migrate toward a FastAPI/Python backend, PostgreSQL production data store, React + TypeScript + Vite frontend, and Tauri 2 + Rust desktop client.
3. **Sensor Preservation & Compatibility**: Preserve existing Python Windows sensor behavior (`sensor/windows_sensor.py`, `release/SentinelTwin-Sensor.exe`) and native Rust sensor (`sensor-rs/`) without claiming compatibility before verified by contract tests.
4. **Modular Capability Migration**: Incrementally migrate CyberDNA behavioral analytics, explainable risk scoring, signal correlation, and NetworkX Digital Twin simulation behind modular interfaces.
5. **Reviewable Baseline**: Maintain an explicit, reviewable record of confirmed decisions versus unresolved (TBD) specifications.

---

## 2. Requirements Traceability Matrix

The table below maps all functional and architectural requirements extracted from `Phase 2 Planning.txt` to implementation modules, target milestone stages, and lifecycle status.

| Req ID | Requirement Description | Source Section | Target Module / Path | Milestone Stage | Lifecycle Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **REQ-001** | Centrally hosted deployment platform with standard startup lifecycle | Sec 1, 2 | `apps/api/`, Infrastructure | Stage 1 | `PROPOSED` |
| **REQ-002** | FastAPI backend service foundation with lifespan management | Sec 2, 4 | `apps/api/app/main.py` | Stage 1 | `IMPLEMENTED` |
| **REQ-003** | PostgreSQL production database store (SQLite rejected for production) | Sec 2, 4 | `apps/api/app/database/`, PostgreSQL | Stage 1 | `PROPOSED` / `BLOCKED` (Env) |
| **REQ-004** | Async SQLAlchemy 2.x session lifecycle and connection pooling | Sec 2, 4 | `apps/api/app/database/session.py` | Stage 1 | `IMPLEMENTED` |
| **REQ-005** | Alembic schema migration environment configured for async SQLAlchemy | Sec 2, 4 | `apps/api/migrations/` | Stage 1 | `IMPLEMENTED` |
| **REQ-006** | Configuration & secrets management (pydantic-settings, fail-closed validation) | Sec 2, 4 | `apps/api/app/core/config.py` | Stage 1 | `IMPLEMENTED` |
| **REQ-007** | Structured JSON logging with unified format | Sec 2, 4 | `apps/api/app/core/logging.py` | Stage 1 | `IMPLEMENTED` |
| **REQ-008** | Centralized exception handling with RFC-compliant error envelopes | Sec 2, 4 | `apps/api/app/core/exceptions.py` | Stage 1 | `IMPLEMENTED` |
| **REQ-009** | Request correlation ID middleware (`X-Request-ID`) propagation | Sec 2, 4 | `apps/api/app/middleware/correlation.py` | Stage 1 | `IMPLEMENTED` |
| **REQ-010** | Liveness probe (`GET /api/v1/health/live`) | Sec 2, 4 | `apps/api/app/api/v1/health.py` | Stage 1 | `IMPLEMENTED` |
| **REQ-011** | Readiness probe with database health check (`GET /api/v1/health/ready`) | Sec 2, 4 | `apps/api/app/api/v1/health.py` | Stage 1 | `IMPLEMENTED` |
| **REQ-012** | Explicit CORS origin allowlisting for console communication | Sec 2, 4 | `apps/api/app/main.py` | Stage 1 | `IMPLEMENTED` |
| **REQ-013** | Dependency-overridden testing support for local runs without live PostgreSQL | Sec 7, 8 | `apps/api/tests/conftest.py` | Stage 1 | `IMPLEMENTED` |
| **REQ-014** | Compatibility contract: `GET /api/health` connectivity probe | Sec 2, 7 | `apps/api/app/api/compat.py` (planned) | Stage 2 | `PROPOSED` |
| **REQ-015** | Compatibility contract: `POST /api/sensor/register` device onboarding | Sec 2, 7 | `apps/api/app/api/compat.py` (planned) | Stage 2 | `PROPOSED` |
| **REQ-016** | Compatibility contract: `POST /api/events` telemetry ingestion | Sec 2, 7 | `apps/api/app/api/compat.py` (planned) | Stage 2 | `PROPOSED` |
| **REQ-017** | Compatibility contract: `POST /api/events/batch` offline drain | Sec 2, 7 | `apps/api/app/api/compat.py` (planned) | Stage 2 | `PROPOSED` |
| **REQ-018** | Fixed 15 Watched Windows Event IDs invariant (11 Security, 4 Sysmon; no 4738) | AGENTS.md | `sensor/`, `sensor-rs/`, Ingestion | Stage 2 | `PROPOSED` |
| **REQ-019** | Bounded ingestion queue with explicit capacity and backpressure | Sec 2, 4 | `apps/api/app/ingestion/queue.py` | Stage 2 | `PROPOSED` |
| **REQ-020** | Asynchronous background workers for queued event processing | Sec 2, 4 | `apps/api/app/ingestion/workers.py` | Stage 2 | `PROPOSED` |
| **REQ-021** | Web frontend application built with React, TypeScript, and Vite | Sec 2, 4 | `apps/web/` (planned) | Stage 3 | `PROPOSED` |
| **REQ-022** | Server-Sent Events (SSE) server-to-client streaming for live updates | Sec 2, 4 | `apps/api/app/api/v1/events/stream.py` | Stage 3 | `PROPOSED` |
| **REQ-023** | NetworkX server-side graph computation and Cytoscape.js client visualization | Sec 2, 4 | `apps/api/app/graph/`, `apps/web/` | Stage 3 | `PROPOSED` |
| **REQ-024** | Modular migration of CyberDNA personal + peer behavioral baselines | Sec 2, 4 | `packages/cyberdna/` (planned) | Stage 4 | `PROPOSED` |
| **REQ-025** | Modular migration of Explainable Risk Scoring Engine | Sec 2, 4 | `packages/risk/` (planned) | Stage 4 | `PROPOSED` |
| **REQ-026** | Modular migration of MITRE ATT&CK signal correlators | Sec 2, 4 | `packages/detection/` (planned) | Stage 4 | `PROPOSED` |
| **REQ-027** | Modular migration of Risk-Gated Digital Twin graph propagation | Sec 2, 4 | `packages/digital-twin/` (planned) | Stage 4 | `PROPOSED` |
| **REQ-028** | Multi-tenant and organization isolation scoping across data and API routes | Sec 2, 4 | `apps/api/app/models/`, Middleware | Stages 1–4 | `PROPOSED` |
| **REQ-029** | Role-Based Access Control (RBAC) readiness in auth layers | Sec 2, 4 | `apps/api/app/core/auth.py` (planned) | Stages 1–4 | `PROPOSED` |
| **REQ-030** | Native desktop client shell using Tauri 2 with Rust | Sec 2, 4 | `apps/desktop/` (planned) | Stage 5 | `PROPOSED` |
| **REQ-031** | Preservation of protected assets (`sensor-rs/`, baseline executables, data/) | Sec 6 | Entire repository | All Stages | `VERIFIED` |

---

## 3. Explicit Exclusion & Scope Gate: IoT Protection

> [!CRITICAL]
> **IoT Protection is explicitly ON HOLD.**
> In accordance with `Phase 2 Planning.txt` Section 2 & 3 and project boundaries:
> - Do **NOT** include IoT protection requirements in Phase 2 baseline.
> - Do **NOT** introduce IoT-specific models, protocols (MQTT, CoAP), or ingestion endpoints.
> - Do **NOT** allocate development milestones or sprint tasks to IoT monitoring.
> - Any architectural capability must be scoped strictly to enterprise Windows endpoints and corporate IT network telemetry.

---

## 4. Confirmed Decisions vs. TBD Register

### Confirmed Architectural Decisions
1. **Target Platform**: Centrally hosted service platform.
2. **Backend Framework**: Python with FastAPI.
3. **Production Database**: PostgreSQL (SQLite explicitly prohibited in production).
4. **ORM & Migrations**: Async SQLAlchemy 2.x and Alembic.
5. **Web Frontend**: React, TypeScript, and Vite.
6. **Desktop Shell**: Tauri 2 with Rust.
7. **Graph Pipeline**: NetworkX on the server initially; Cytoscape.js for initial client rendering.
8. **Ingestion Pattern**: Bounded in-memory or external queues with decoupled background workers.
9. **Streaming Protocol**: Server-Sent Events (SSE) for initial server-to-client telemetry.
10. **Service Hardening**: Structured JSON logging, Pydantic settings, health/readiness endpoints, correlation IDs, CORS allowlisting, RFC-compliant error responses.
11. **Security Foundations**: Organization/tenant data isolation and RBAC readiness.
12. **Sensor Preservation**: Existing Python Windows sensor supported via compatibility contracts.
13. **Watched Event IDs Invariant**: Exactly 15 IDs (11 Security, 4 Sysmon; Event ID 4738 rejected).
14. **Testing Contingency**: Dependency-overridden testing when PostgreSQL is unavailable locally; never substitute SQLite as production DB.

### Unresolved Items (TBD Register)
The following items are explicitly **TBD** pending architectural review and operator approval before implementation:

| TBD Item | Area | Description / Open Questions | Impacted Stage |
| :--- | :--- | :--- | :--- |
| **TBD-001** | Hosting & Topology | Cloud provider (AWS, Azure, GCP, bare metal), container topology (ECS, K8s, Docker Compose), compute sizing. | Stage 1 Deploy |
| **TBD-002** | Tenant Model | Schema-per-tenant vs. row-level security (`org_id` column); tenant provisioning workflow. | Stage 1 / Stage 2 |
| **TBD-003** | RBAC Policy | Granular role definitions (Admin, Analyst, Read-Only Viewer), permission matrix, token format (JWT claims vs opaque session). | Stage 1 / Stage 2 |
| **TBD-004** | Queue Technology | In-process bounded `asyncio.Queue` vs. external broker (Redis / RabbitMQ); backpressure and overflow drop policy. | Stage 2 |
| **TBD-005** | Delivery Guarantees | At-least-once vs at-most-once ingestion semantics; dead-letter queue (DLQ) retention and retry backoff. | Stage 2 |
| **TBD-006** | Sensor Versioning | Version format (`v1`, header-based vs URL path), sensor auto-update distribution, token rotation policies. | Stage 2 |
| **TBD-007** | SSE Replay & Reconnect | Event buffer size, `Last-Event-ID` reconnection replay guarantees, channel authorization scoping. | Stage 3 |
| **TBD-008** | Database Retention | Partitioning strategies for high-volume event tables, automated archival, WAL retention. | Stage 2 / Stage 4 |
| **TBD-009** | Capability Interfaces | Precise data contracts between FastAPI core and modular CyberDNA, Risk, and Digital Twin engines. | Stage 4 |
| **TBD-010** | Tauri Distribution | MSI / NSIS installer generation, code signing certificates, desktop auto-updater service. | Stage 5 |

---

## 5. Proposed Stages and Milestones

| Stage | Milestone Name | Primary Objectives | Acceptance Gate |
| :--- | :--- | :--- | :--- |
| **Stage 0** | Baseline & Preservation | Complete asset inventory; protect existing sensor binaries and databases; verify clean worktrees. | Assets intact; zero modified baselines; inventory reviewed. |
| **Stage 1** | Service & Database Foundation | Implement FastAPI app foundation, async SQLAlchemy 2.x, Alembic, structured logging, health probes, correlation middleware, and unit tests. | Isolated test suite passing; PG connectivity honestly reported; zero regressions. |
| **Stage 2** | Sensor API & Bounded Ingestion | Implement versioned sensor endpoints, compatibility contracts (`/api/health`, `/api/sensor/register`, `/api/events`), bounded queues, and worker pool. | Sensor contract tests passing against actual Python sensor expectations. |
| **Stage 3** | Web Application & Live Updates | Connect React + TS + Vite console; implement SSE streaming and Cytoscape.js network graph. | SSE stream and UI integration verified against contracts. |
| **Stage 4** | Modular Capability Migration | Migrate CyberDNA, explainable risk, and NetworkX Digital Twin behind clean modular packages. | Parity verified against baseline test fixtures and sample events. |
| **Stage 5** | Desktop Integration & Release | Integrate Tauri 2 + Rust shell with web frontend; establish automated build and release packaging. | Desktop application builds, launches, and communicates with central FastAPI backend. |

---

## 6. Preservation of Protected Assets

The following project assets must never be modified, deleted, moved, or overwritten:
- `sensor-rs/`: Native Rust sensor crate and build artifacts.
- `release/SentinelTwin-Sensor.exe`: Production-tested standalone sensor executable.
- `sensor/`: Existing Python Windows telemetry sensor.
- `backend/`: Existing Flask REST backend and analytical engines (migration baseline).
- `frontend/`: Existing React SOC dashboard (migration baseline).
- `data/sentineltwin.db`: Production/reference SQLite database in WAL mode.
