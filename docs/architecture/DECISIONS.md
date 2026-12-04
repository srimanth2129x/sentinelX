# Architecture Decision Records (ADRs) — SentinelTwin Phase 2

| Metadata | Details |
| :--- | :--- |
| **Document** | Architecture Decisions & Technical Rationale |
| **Source Authority** | `Phase 2 Planning.txt` (D:\sentineltwin\sentineltwin\Phase 2 Planning.txt, 29 November 2026) |
| **Governance** | [AGENTS.md](../../../AGENTS.md) / [GEMINI.md](../../../GEMINI.md) |
| **Last Updated** | 2026-11-29 |
| **Lifecycle Status** | `APPROVED WORKING BASELINE` (Rust-First) |

---

## 1. Decision Register

| ADR ID | Title | Status | Date |
| :--- | :--- | :--- | :--- |
| **ADR-001** | Central Server Deployment Platform | Accepted | 2026-11-27 |
| **ADR-002** | Python FastAPI Backend Architecture | **Superseded by ADR-014** | 2026-11-27 |
| **ADR-003** | PostgreSQL as Production Data Store (SQLite Prohibited) | Accepted | 2026-11-27 |
| **ADR-004** | Async SQLAlchemy 2.x ORM and Alembic Schema Migrations | **Superseded by ADR-015** | 2026-11-27 |
| **ADR-005** | React 19 + TypeScript + Vite Web Console | **Superseded by ADR-016** | 2026-11-27 |
| **ADR-006** | Tauri 2 + Rust Native Desktop Client Shell | Refined by ADR-016 | 2026-11-27 |
| **ADR-007** | Bounded Queues and Decoupled Background Ingestion Workers | Accepted (Rust `crates/ingestion/` per ADR-014) | 2026-11-27 |
| **ADR-008** | Server-Sent Events (SSE) for Real-Time Client Telemetry | Accepted | 2026-11-27 |
| **ADR-009** | NetworkX and Cytoscape.js for Initial Graph Intelligence | **Superseded by ADR-018** | 2026-11-27 |
| **ADR-010** | Preservation of Existing Sensor Compatibility & 15 Watched Event IDs | Accepted (Extended by ADR-019) | 2026-11-27 |
| **ADR-011** | IoT Protection Workstream Explicitly Marked ON HOLD | Accepted | 2026-11-27 |
| **ADR-012** | Multi-Tenancy Scoping & RBAC Readiness | Accepted | 2026-11-27 |
| **ADR-013** | PostgreSQL Availability Contingency & Dependency-Overridden Testing | Accepted | 2026-11-27 |
| **ADR-014** | Rust + Axum + Tokio Central Backend (`apps/server/`) | **Accepted** | 2026-11-29 |
| **ADR-015** | PostgreSQL + SQLx Async Storage & Migrations (`crates/storage/`) | **Accepted** | 2026-11-29 |
| **ADR-016** | Tauri 2 + Leptos Operator Desktop Client (`apps/desktop/`) | **Accepted** | 2026-11-29 |
| **ADR-017** | Controlled PyO3 Interoperability & Gradual Rust Migration | **Accepted** | 2026-11-29 |
| **ADR-018** | `petgraph` Graph Engine Candidate with NetworkX Parity Baseline | **Accepted** | 2026-11-29 |
| **ADR-019** | Enterprise-First Rust Windows Service Sensor & Policy-Driven Delivery | **Accepted** | 2026-11-29 |

---

## 2. Detailed Decision Records

### ADR-001: Central Server Deployment Platform
- **Context**: The existing prototype operated as a locally bound desktop daemon with single-machine assumptions. Multi-workstation corporate telemetry monitoring requires a central server accessible across network boundaries.
- **Decision**: Establish SentinelTwin as a centrally hosted platform. The service will manage all ingestion, behavioral baselines, risk calculation, and database persistence centrally.
- **Consequences**: Endpoint sensors stream telemetry over HTTP/HTTPS to the central server. Hosting provider, topology, and instance sizing remain TBD.

### ADR-002: Python FastAPI Backend Architecture
- **Context**: The initial migration baseline backend utilized Flask with synchronous WSGI threading (`backend/app.py`). High-frequency Windows event log streaming requires non-blocking asynchronous concurrency.
- **Decision**: Adopt Python FastAPI (`apps/api/`) as the production backend service.
- **Consequences**: Native `async`/`await` support allows high-throughput concurrent I/O, automatic OpenAPI schema generation, built-in validation via Pydantic, and async lifespan management.

### ADR-003: PostgreSQL as Production Data Store (SQLite Prohibited)
- **Context**: The prototype used SQLite (`data/sentineltwin.db`). Under multi-sensor concurrent ingestion, SQLite suffers from table/database write locks (`sqlite3.OperationalError: database is locked`), lack of granular indexing for JSON telemetry, and inability to scale out.
- **Decision**: Adopt PostgreSQL 16+ as the mandatory production database. SQLite is explicitly prohibited as an acceptable production database.
- **Consequences**: Eliminates write concurrency bottlenecks. Enables JSONB querying, time-series table partitioning, and enterprise replication.

### ADR-004: Async SQLAlchemy 2.x ORM and Alembic Schema Migrations
- **Context**: Database interactions require asynchronous execution matching FastAPI's event loop, along with versioned, reproducible schema evolution.
- **Decision**: Standardize on async SQLAlchemy 2.x using `asyncpg` and manage all schema migrations via Alembic.
- **Consequences**: Alembic's `env.py` is configured with an async engine runner (`run_migrations_online`). DB sessions are managed deterministically using scoped async generators (`get_db`).

### ADR-005: React 19 + TypeScript + Vite Web Console
- **Context**: Security operators require an intuitive, reactive interface to inspect real-time events, triage alerts, and examine behavioral anomalies.
- **Decision**: Standardize frontend development on React 19, TypeScript, and Vite.
- **Consequences**: Fast Hot Module Replacement (HMR), strong compile-time type safety for API models, and seamless integration with visualization libraries.

### ADR-006: Tauri 2 + Rust Native Desktop Client Shell
- **Context**: The initial individual-user prototype utilized Electron (`individual-user-app/`), which carried substantial memory footprint (~150MB+ idle) and a large attack surface. The Electron app was formally retired in PR #2.
- **Decision**: Standardize future desktop client development on Tauri 2 with Rust.
- **Consequences**: Substantially smaller binary distribution (<15MB vs ~80MB), reduced memory overhead (~30MB), OS-level security hardening, and native Windows API integration.

### ADR-007: Bounded Queues and Decoupled Background Ingestion Workers
- **Context**: Direct synchronous writes from HTTP ingestion routes to the database risk connection pool exhaustion and sensor timeouts during event bursts.
- **Decision**: Introduce bounded in-memory queues (`asyncio.Queue`) and background worker pools to decouple HTTP ingestion from normalization and database persistence.
- **Consequences**: API routes respond immediately upon queuing. Queue capacity limits prevent unbounded memory growth; overflow conditions trigger explicit backpressure (HTTP 429/503).

### ADR-008: Server-Sent Events (SSE) for Real-Time Client Telemetry
- **Context**: Dashboard operators require sub-second notification of newly detected incidents and live risk recalculations without polling.
- **Decision**: Adopt Server-Sent Events (SSE) as the initial real-time delivery protocol.
- **Consequences**: Simpler, unidirectional HTTP-based streaming that works natively with firewalls and reverse proxies without the framing complexity of WebSockets. Reconnection behavior and channel authorization remain TBD.

### ADR-009: NetworkX and Cytoscape.js for Initial Graph Intelligence
- **Context**: Modeling cyber attack propagation and visualizing lateral movement requires network graph computation and interactive rendering.
- **Decision**: Retain NetworkX on the server for initial graph algorithms and Cytoscape.js on the client for initial network graph visualization.
- **Consequences**: Preserves existing behavioral graph algorithms while providing rich interactive node inspection. Dedicated graph database engines (e.g. Neo4j/Memgraph) remain deferred until scale demands.

### ADR-010: Preservation of Existing Sensor Compatibility & 15 Watched Event IDs
- **Context**: Existing Windows endpoints already run `release/SentinelTwin-Sensor.exe` or `sensor/windows_sensor.py`. Re-deploying sensors immediately would break operations.
- **Decision**: The central API must preserve compatibility contracts for `GET /api/health`, `POST /api/sensor/register`, and `POST /api/events`. Furthermore, event log collection is strictly invariant at the 15 approved IDs:
  - Security (11 IDs): `4624`, `4625`, `4634`, `4648`, `4688`, `4689`, `4698`, `4720`, `4722`, `4726`, `4732`.
  - Sysmon (4 IDs): `1`, `3`, `11`, `22`.
  - *(Event ID 4738 is explicitly prohibited).*
- **Consequences**: Sensors operate uninterrupted. Compatibility is treated as an explicit expectation to be proven via contract tests in Stage 2 before claiming compatibility.

### ADR-011: IoT Protection Workstream Explicitly Marked ON HOLD
- **Context**: Previous speculative planning mentioned IoT device protection and specialized protocols.
- **Decision**: IoT Protection is explicitly placed ON HOLD. No IoT requirements, device models, or implementation scope are permitted in Phase 2.
- **Consequences**: Focus remains strictly on Windows workstation/server telemetry and enterprise network monitoring.

### ADR-012: Multi-Tenancy Scoping & RBAC Readiness
- **Context**: Enterprise deployments require isolating client organizations and restricting operational privileges.
- **Decision**: Design all database schemas and API boundaries with organization/tenant scoping (`org_id`) and structure auth handlers for Role-Based Access Control (RBAC).
- **Consequences**: Prevents costly architectural refactoring when multi-tenant support is activated. Exact roles and tenant provisioning workflows remain TBD.

### ADR-013: PostgreSQL Availability Contingency & Dependency-Overridden Testing
- **Context**: Local development environments may lack an active, accessible PostgreSQL service instance.
- **Decision**: Author unit tests with dependency overrides and isolated test fixtures that mock database sessions or use in-memory alternatives for unit verification, while explicitly keeping production configuration aimed at PostgreSQL.
- **Consequences**: Enables reproducible test suite execution in any developer environment. Live PostgreSQL checks are recorded separately as `BLOCKED — PostgreSQL unavailable` until an active PostgreSQL instance is configured.

---

### ADR-014: Rust + Axum + Tokio Central Backend (`apps/server/`) *(Supersedes ADR-002)*
- **Context**: `Phase 2 Planning.txt` (29 November 2026) establishes a Rust-first architecture for the central monitoring platform while retaining Python only as a controlled interoperability layer.
- **Decision**: Adopt **Rust + Axum + Tokio** (`apps/server/`) as the standalone central backend, with **Serde** for serialization and **`tracing`** for structured logs/spans. The earlier FastAPI scaffold (`apps/api/`) is superseded and left untouched for now.
- **Consequences**: Axum handlers remain short-lived and non-blocking; CPU-heavy or Python work is isolated from Tokio async runtime threads.

### ADR-015: PostgreSQL + SQLx Async Storage & Migrations (`crates/storage/`) *(Supersedes ADR-004)*
- **Context**: Moving the central backend from Python/FastAPI to Rust/Axum requires native asynchronous PostgreSQL access and versioned migrations in Rust.
- **Decision**: Standardize on **SQLx** with asynchronous PostgreSQL operations, managed connection pooling (per-operation/per-request connection or transaction acquisition), and versioned SQLx migrations.
- **Consequences**: Supersedes async SQLAlchemy 2.x + Alembic. Live PostgreSQL connectivity and migration execution remain `BLOCKED` until PostgreSQL is installed or a valid connection is provided.

### ADR-016: Tauri 2 + Leptos Operator Desktop Client (`apps/desktop/`) *(Supersedes ADR-005, Refines ADR-006)*
- **Context**: The updated Rust-first baseline consolidates the operator UI onto Rust rather than maintaining a separate React 19/Vite web stack.
- **Decision**: Build the operator desktop application with **Tauri 2 + Leptos** (`apps/desktop/`) as an independent client communicating with the central Axum server over authenticated `/api/v1` REST and SSE channels.
- **Consequences**: Supersedes ADR-005 (React 19 + Vite). The desktop app must never embed or replace the central Axum server.

### ADR-017: Controlled PyO3 Interoperability & Gradual Rust Migration (`crates/analytics-bridge/`)
- **Context**: Existing Python cybersecurity modules (CyberDNA, detection/signal correlation, risk scoring, MITRE ATT&CK mapping) contain valuable logic that should not be rewritten blindly before parity is proven.
- **Decision**: Use **PyO3** as a controlled bridge behind typed, serializable Rust/Python contracts, executed on bounded blocking workers away from Tokio async threads. Port modules to native Rust selectively after golden/parity tests and benchmarks justify migration.
- **Consequences**: Avoids a second Python web backend while preventing Python execution from blocking Axum async threads.

### ADR-018: `petgraph` Graph Engine Candidate with NetworkX Parity Baseline *(Supersedes ADR-009)*
- **Context**: Graph intelligence (topology analysis and risk-gated propagation simulation) is targeted for native Rust migration.
- **Decision**: Evaluate **`petgraph`** (`crates/graph/`) against captured NetworkX fixtures and simulation scenarios. Retain NetworkX as the behavioural reference until parity is tested; keep Cytoscape.js rendering integration via Leptos/JS interop as TBD pending benchmarks.
- **Consequences**: Prevents premature removal of NetworkX or unverified claims of graph parity.

### ADR-019: Enterprise-First Rust Windows Service Sensor & Policy-Driven Delivery *(Extends ADR-010)*
- **Context**: Phase 2 rollout is enterprise-first and defines operational requirements for the Rust Windows endpoint agent.
- **Decision**: The Rust Windows sensor runs as a `LocalSystem` Windows Service (start/stop/retry and status/error reported to the desktop app over a restricted local named pipe), queues events until backend ACK under centrally managed versioned policy, supports pause/resume hysteresis, encrypted bounded relay storage, and severity + age-threshold priority escalation.
- **Consequences**: Numeric policy constants (retry counts/intervals, queue/relay limits, retention, escalation thresholds) remain configurable TBD policy values and must not be hardcoded as fixed constants.
