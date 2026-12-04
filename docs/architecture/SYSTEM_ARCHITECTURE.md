# System Architecture — SentinelTwin Phase 2

| Metadata | Details |
| :--- | :--- |
| **Document** | System Architecture Specification |
| **Source Authority** | `Phase 2 Planning.txt` (D:\sentineltwin\sentineltwin\Phase 2 Planning.txt, 29 November 2026) |
| **Target Stack** | Rust (Axum + Tokio) · PostgreSQL (SQLx) · PyO3 (Controlled Interop) · Tauri 2 + Leptos |
| **Governance** | [AGENTS.md](../../../AGENTS.md) / [GEMINI.md](../../../GEMINI.md) |
| **Last Updated** | 2026-11-29 |
| **Lifecycle Status** | `APPROVED WORKING BASELINE` *(supersedes prior FastAPI/React architecture)* |

---

## 1. Architectural Vision & Scope

> [!NOTE]
> **Superseded Baseline Notice**: The earlier Phase 2 draft centered on Python/FastAPI (`apps/api/`), async SQLAlchemy/Alembic, and React 19/Vite is **superseded** by the approved Rust-first baseline in `Phase 2 Planning.txt` (29 November 2026). The untracked `apps/api/` scaffold is retained untouched in the workspace for now and is not part of the target Rust-first runtime.

SentinelTwin Phase 2 builds a startup-grade, central cybersecurity monitoring and behavioural-intelligence platform with a **Rust-first** architecture and controlled Python interoperability (`PyO3`) during gradual migration:
1. **Endpoint Tier**: Standalone Windows endpoint sensors (`sensor/` Python baseline and `sensor-rs/` Rust Windows Service running as `LocalSystem` in enterprise deployments).
2. **Central Application Service Tier (`apps/server/`)**: Independent **Rust + Axum + Tokio** server orchestrating versioned APIs (`/api/v1/*`), temporary legacy sensor compatibility routes (`/api/*`), bounded ingestion queues, worker pools, and SSE live updates.
3. **Data & Persistence Tier (`crates/storage/`)**: **PostgreSQL** accessed asynchronously via **SQLx** with versioned SQLx migrations and managed connection pooling.
4. **Presentation Tier (`apps/desktop/`)**: **Tauri 2 + Leptos** operator desktop application acting as a separate client of the central server (plus restricted local named-pipe control for the local Windows sensor service).

```mermaid
flowchart TD
    subgraph Endpoints ["Endpoint Tier"]
        SensorPy["Existing Windows Sensor<br/>(sensor/ & release/SentinelTwin-Sensor.exe)"]
        SensorRs["Native Rust Windows Sensor<br/>(sensor-rs/ · LocalSystem Service)"]
    end

    subgraph ServiceTier ["Central Service Tier (apps/server - Axum + Tokio)"]
        CompatAPI["Compatibility Adapters<br/>(/api/health, /api/sensor/register, /api/events, /api/events/batch)"]
        V1API["Canonical API v1<br/>(/api/v1/*)"]
        Queue["Bounded Ingestion Queue<br/>(crates/ingestion · Backpressure)"]
        WorkerPool["Controlled Worker Pool<br/>(Tokio Workers + Blocking Pool)"]
        SSEHub["Server-Sent Events (SSE) Hub<br/>(Live Telemetry & Alert Stream)"]
    end

    subgraph IntelligenceEngines ["Intelligence & Graph Crates"]
        PyO3Bridge["PyO3 Interop Bridge<br/>(crates/analytics-bridge · Bounded Blocking)"]
        PyModules["Existing Python Logic<br/>(CyberDNA, Detection, Risk, MITRE)"]
        RustEngines["Native Rust Ports (Gradual)<br/>(crates/detection, crates/risk)"]
        GraphEngine["Graph Engine<br/>(crates/graph · petgraph vs. NetworkX Parity)"]
    end

    subgraph StorageTier ["Data Tier (crates/storage)"]
        PostgreSQL[("PostgreSQL<br/>(SQLx Async Pool + SQLx Migrations)")]
    end

    subgraph PresentationTier ["Presentation Tier (apps/desktop)"]
        DesktopApp["Operator Desktop Client<br/>(Tauri 2 + Leptos · Cytoscape.js Interop TBD)"]
    end

    SensorPy -->|HTTP POST| CompatAPI
    SensorRs -->|HTTP POST / Relay| V1API
    CompatAPI --> Queue
    V1API --> Queue
    Queue --> WorkerPool
    WorkerPool --> PyO3Bridge
    PyO3Bridge --> PyModules
    WorkerPool --> RustEngines
    WorkerPool --> GraphEngine
    WorkerPool -->|SQLx Transactions| PostgreSQL
    WorkerPool --> SSEHub
    SSEHub -->|SSE Stream| DesktopApp
    DesktopApp -->|REST /api/v1| V1API
    DesktopApp -.->|Restricted Local Named Pipe| SensorRs
```

---

## 2. Tier Details & Responsibilities

### 2.1 Central Service Tier (`apps/server/`)
The central service is an independent **Rust** server built with **Axum** and **Tokio** (never embedded inside or owned by the Tauri desktop app):
- **Non-Blocking Request Handling**: Axum handlers validate requests, enforce authorization, coordinate services, and enqueue work; CPU-heavy or unbounded work never runs inline on request handlers.
- **Configuration & Fail-Closed Secrets**: Environment-based configuration for local development; production startup fails closed if mandatory secrets or configuration are absent or invalid.
- **Observability (`tracing` & Serde)**: Structured `tracing` logs/spans with correlation/request IDs across API handling and background workers, Serde serialization, and centralized error responses without leaking secrets or sensitive payloads.
- **Explicit CORS & API Versioning**: Canonical APIs under `/api/v1`, explicit CORS allowlists (no unrestricted wildcards with credentials), and liveness/readiness probes.

### 2.2 Data & Persistence Tier (`crates/storage/`)
- **Target Engine**: **PostgreSQL** via asynchronous **SQLx** and managed connection pooling (per-operation/per-request connection or transaction acquisition; never a single shared connection). SQLite is not an acceptable production database.
- **Migrations**: Versioned **SQLx migrations** (avoiding speculative domain tables before features are approved).
- **Local Environment Status**: Local PostgreSQL is currently unavailable; live PostgreSQL connectivity and migration execution remain **BLOCKED** until PostgreSQL is installed/configured.
- **Multi-Tenancy Readiness**: Data access and service boundaries are designed for organization/tenant isolation enforced in service/repository queries.

### 2.3 Ingestion Pipeline & Background Workers (`crates/ingestion/`)
- **Bounded Queues & Backpressure**: Explicit capacity limits prevent unbounded memory accumulation; overload/rejection conditions are reported explicitly.
- **Idempotency & Deduplication**: Preserve event/batch deduplication and failure handling so unacknowledged events are not silently discarded.
- **Controlled PyO3 Isolation**: Existing Python intelligence modules (CyberDNA, detection/signal correlation, risk scoring, MITRE ATT&CK) are invoked via **PyO3** (`crates/analytics-bridge/`) on bounded blocking workers away from Tokio async runtime threads.

### 2.4 Streaming & Live Telemetry Tier
- **Protocol**: **Server-Sent Events (SSE)** initially for one-way server-to-client operator updates; WebSockets are deferred unless a demonstrated bidirectional requirement emerges.

### 2.5 Presentation Tier (`apps/desktop/`)
- **Operator Desktop Application**: Built with **Tauri 2 + Leptos** as a separate client of the central Axum server.
- **Local Sensor Service Control**: Communicates with the enterprise Rust Windows sensor service (`LocalSystem`) over a restricted local named pipe for start/stop/retry and status/error reporting.
- **Graph Visualization**: Cytoscape.js may be retained via Leptos/JS interoperability if benchmarking confirms it as the best fit; final rendering integration is TBD.

---

## 3. Modular Capability Architecture

Analytical capabilities are reused via PyO3 initially and ported selectively to native Rust crates only after parity and performance benchmarks justify migration:

| Capability / Crate | Purpose & Analytical Mechanics | Baseline Reference |
| :--- | :--- | :--- |
| **PyO3 Bridge (`crates/analytics-bridge/`)** | Typed Rust/Python serializable contracts isolating Python execution on bounded blocking workers. | `backend/services/` |
| **CyberDNA Engine** | Online behavioral baselines (Welford-based calculations) and peer-group baselines / drift detection. | `backend/services/cyberdna/` |
| **Explainable Risk Engine (`crates/risk/`)** | Evidence-linked, deterministic risk scoring and severity triage/gating traceable to underlying events. | `backend/services/risk/` |
| **Detection & MITRE (`crates/detection/`)** | Multi-signal correlation and MITRE ATT&CK technique mapping supported by observable events. | `backend/services/detection/`, `backend/services/mitre_mapping.py` |
| **Graph / Digital Twin (`crates/graph/`)** | `petgraph` candidate for topology analysis and risk-gated propagation/impact simulation, validated against NetworkX fixtures. | `backend/services/digital_twin/`, `backend/services/cyber_twin/` |

---

## 4. Protected Assets & Repository Boundaries

To ensure stability throughout migration, the following components are strictly protected:

| Component | Path | Technology | Policy |
| :--- | :--- | :--- | :--- |
| **Rust Sensor** | `sensor-rs/` | Rust (2024 edition) | Recovered baseline (83 non-target files + `target/`). Do NOT modify, stage, or delete. |
| **Python Sensor Executable** | `release/SentinelTwin-Sensor.exe` | Compiled PyInstaller | **PROTECTED ASSET** — never delete or overwrite. |
| **Python Sensor Source** | `sensor/` | Python 3.14 | Existing baseline. Maintained as compatibility reference. |
| **Flask API & Engines** | `backend/` | Python 3.14 | Migration baseline and behavioral reference. |
| **Legacy React Console** | `frontend/` | React 18 | Reference UI. Kept intact during migration. |
| **SQLite Reference DB** | `data/sentineltwin.db` & `sentineltwin.db` | SQLite (WAL) | **PROTECTED ASSET** — never delete or overwrite. |
| **Superseded FastAPI Scaffold** | `apps/api/` | Python / FastAPI | **SUPERSEDED** by Rust-first baseline; left untouched in working tree for now. |
