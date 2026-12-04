# Data Flow Architecture — SentinelTwin Phase 2

| Metadata | Details |
| :--- | :--- |
| **Document** | End-to-End Data Flow Specification |
| **Source Authority** | `Phase 2 Planning.txt` (D:\sentineltwin\sentineltwin\Phase 2 Planning.txt) |
| **Components** | Sensors · Ingestion Pipeline · Intelligence Engines · Persistence · Client Streaming |
| **Governance** | [AGENTS.md](../../../AGENTS.md) / [GEMINI.md](../../../GEMINI.md) |
| **Last Updated** | 2026-11-27 |
| **Lifecycle Status** | `PROPOSED` (Targeted Architecture Design) |

---

## 1. Overview of Data Flows

SentinelTwin processes high-velocity endpoint telemetry and orchestrates live analytical updates across five primary data flows:
1. **Telemetry & Event Ingestion Flow**: Collection, transmission, queuing, normalization, and persistence of Windows Security and Sysmon logs.
2. **Device Registration & Security Authorization Flow**: Sensor onboarding, initial pending state gating, administrator authorization, and device-bound token binding.
3. **Health & Telemetry Diagnostics Flow**: Liveness probes, readiness checks with database dependency validation, and heartbeat telemetry.
4. **Offline Buffering & Crash-Safe Fallback Flow**: Local SQLite/file buffering when the server is unreachable, followed by chronological batch draining upon reconnection.
5. **Real-Time Client Streaming Flow**: Server-Sent Events (SSE) broadcasting live alerts, risk score recalculations, and graph modifications to web and desktop dashboards.

---

## 2. Telemetry & Event Ingestion Flow

The event ingestion pipeline is designed for bounded concurrency, non-blocking ingestion, and fault isolation:

```mermaid
sequenceDiagram
    autonumber
    participant Sensor as Endpoint Sensor (Python/Rust)
    participant API as FastAPI Ingestion Route (/api/events or /api/v1/events)
    participant Auth as Token Binding Guard (X-Sensor-Token)
    participant Queue as Bounded Ingestion Queue (asyncio.Queue)
    participant Worker as Background Ingestion Worker
    participant Engines as CyberDNA & Risk Engines
    participant DB as PostgreSQL (Async SQLAlchemy)
    participant SSE as SSE Hub

    Sensor->>API: HTTP POST /api/events (JSON payload + headers)
    API->>Auth: Validate device_id & X-Sensor-Token match
    alt Device Revoked or Pending
        Auth-->>API: 403 Forbidden
        API-->>Sensor: HTTP 403 Forbidden (telemetry rejected)
    else Token Valid & Device Authorized
        Auth-->>API: Authorized
        API->>Queue: Enqueue event envelope (bounded)
        alt Queue at Capacity
            Queue-->>API: QueueFull
            API-->>Sensor: HTTP 429 Too Many Requests (backpressure)
        else Space Available
            Queue-->>API: Enqueued
            API-->>Sensor: HTTP 200 OK / 201 Created (accepted)
        end
    end

    Note over Queue,Worker: Asynchronous Decoupled Processing
    Worker->>Queue: Dequeue event envelope
    Worker->>Worker: Validate event structure & normalize fields
    Worker->>Engines: Dispatch normalized event
    Engines->>Engines: Update Welford behavioral baselines (CyberDNA)
    Engines->>Engines: Evaluate MITRE rules & calculate explainable risk
    alt High-Confidence Detection
        Engines->>SSE: Emit Alert / Incident Event
        SSE-->>SSE: Broadcast to active SSE subscribers
    end
    Worker->>DB: Batch persist events, alerts, and risk updates
```

### Ingestion Stages
1. **Endpoint Event Capture**: Sensors monitor Windows Event Log channels for the 15 approved default Event IDs:
   - **Windows Security Log (11 IDs)**: `4624`, `4625`, `4634`, `4648`, `4688`, `4689`, `4698`, `4720`, `4722`, `4726`, `4732`.
   - **Sysmon Log (4 IDs)**: `1`, `3`, `11`, `22`.
   - *(Note: Event ID 4738 is explicitly prohibited per project invariant).*
2. **Transport Packaging**: The sensor enriches the record with `device_id`, hostname, timestamp, and sets security headers (`X-Sensor-Token`, `X-Device-Id`, `X-Transport-Mode`).
3. **API Ingestion & Fast Validation**: The FastAPI handler verifies that the token matches the registered hash for that device. If valid, the event is immediately pushed to the in-memory bounded queue and an HTTP 200/201 response is returned to avoid holding sensor connections open.
4. **Queue Worker Drain**: Dedicated background worker tasks pull events from the queue, execute normalization, check for duplicates (via unique record hashes or checkpoint timestamps), and pass events to the analytical engines.
5. **Analytical Evaluation**:
   - **CyberDNA**: Ingests user and process activity, updating Welford online running variance counters.
   - **Explainable Risk Engine**: Analyzes command-line strings, process creation chains, and logon patterns to compute point-based risk contributions.
   - **Digital Twin Simulation**: If risk exceeds critical thresholds, triggers propagation simulation across the network graph.
6. **Persistence**: Events, updated risk profiles, and generated incident records are committed to PostgreSQL using async SQLAlchemy batch inserts.

---

## 3. Device Registration & Authorization Flow

Zero-trust endpoint registration prevents rogue devices from polluting behavioral baselines or forging telemetry:

```mermaid
sequenceDiagram
    autonumber
    participant Sensor as Endpoint Sensor
    participant Server as Central FastAPI API
    participant Admin as SOC Operator (Console)
    participant DB as PostgreSQL Database

    Sensor->>Server: POST /api/sensor/register (device_id, hostname, OS, IP)
    Server->>DB: Check device record
    alt Device Unknown
        Server->>DB: Insert device with auth_status = "PENDING"
        Server-->>Sensor: 200 OK { status: "PENDING", registered: true }
        Note over Sensor: Sensor polls registration every 5s; logs PENDING state
    else Device Exists & Authorized
        Server-->>Sensor: 200 OK { status: "AUTHORIZED", token: "st-tok-..." }
    end

    Note over Admin,Server: Operator Interaction in SOC Dashboard
    Admin->>Server: POST /api/devices/{device_id}/authorize (Admin JWT)
    Server->>Server: Generate cryptographically secure token
    Server->>DB: Store SHA-256 hash of token; set status = "AUTHORIZED"
    Server-->>Admin: 200 OK { authorized: true }

    Sensor->>Server: POST /api/sensor/register (Next poll attempt)
    Server->>DB: Read status & issued token
    Server-->>Sensor: 200 OK { status: "AUTHORIZED", token: "st-tok-..." }
    Sensor->>Sensor: Securely store token locally (device_credentials.json)
    Note over Sensor: Sensor begins live event collection & streaming
```

---

## 4. Health & Diagnostics Flow

To ensure high availability and seamless container orchestration, the service provides multi-tier health endpoints:

```mermaid
flowchart LR
    Orchestrator["Container Orchestrator / Load Balancer"]
    Sensor["Endpoint Sensor"]
    
    subgraph HealthAPIs ["FastAPI Health Endpoints"]
        LiveProbe["/api/v1/health/live<br/>(Liveness Probe)"]
        ReadyProbe["/api/v1/health/ready<br/>(Readiness Probe)"]
        LegacyHealth["/api/health<br/>(Sensor Probe)"]
    end

    subgraph InternalChecks ["Subsystem Dependency Checks"]
        ProcessCheck["Process & Memory Allocation Check"]
        DBCheck["PostgreSQL Connectivity (SELECT 1)"]
    end

    Orchestrator -->|Every 10s| LiveProbe
    Orchestrator -->|Every 5s| ReadyProbe
    Sensor -->|Pre-flight probe| LegacyHealth

    LiveProbe --> ProcessCheck
    ReadyProbe --> DBCheck
    LegacyHealth --> ProcessCheck

    DBCheck -->|Connected| Ready200["HTTP 200 OK<br/>{status: 'ready', database: 'connected'}"]
    DBCheck -->|Unreachable| Ready503["HTTP 503 Service Unavailable<br/>{status: 'not_ready', database: 'disconnected'}"]
```

---

## 5. Offline Buffering & Crash-Safe Fallback Flow

When network connectivity between the sensor and central server drops:
1. **Local Disk Queueing**: The sensor diverts telemetry to an offline cache (local SQLite or structured `.json` spool directory).
2. **Crash-Safe Temporary Staging**: Staged records are written to atomic `.tmp` files before being committed to persistent spool storage, preventing corruption on sudden power loss.
3. **Reconnection Probing**: The sensor continuously attempts lightweight `GET /api/health` probes every 5–15 seconds.
4. **Chronological Batch Drain**: Once the server responds, the sensor flushes the buffered queue chronologically via `POST /api/events/batch` or sequential `POST /api/events` calls, including deduplication headers.
5. **State Checkpoint Persistence**: High-water mark record IDs are saved to disk only after successful HTTP confirmation from the server.

---

## 6. Real-Time Client Streaming Flow (Server-Sent Events)

```mermaid
sequenceDiagram
    autonumber
    participant Browser as React SOC Console / Tauri Client
    participant SSE as FastAPI SSE Hub (/api/v1/events/stream)
    participant Dispatcher as Intelligence Engine Dispatcher

    Browser->>SSE: GET /api/v1/events/stream (Accept: text/event-stream, Authorization Bearer)
    SSE->>Browser: HTTP 200 OK (Connection: keep-alive, Content-Type: text/event-stream)
    SSE-->>Browser: event: connected\ndata: {"client_id": "...", "timestamp": "..."}\n\n

    loop Periodic Heartbeat (every 15s)
        SSE-->>Browser: event: ping\ndata: {}\n\n
    end

    Note over Dispatcher,SSE: Incoming Event Triggers Alert
    Dispatcher->>SSE: Publish new incident payload
    SSE-->>Browser: event: alert\ndata: {"id": 101, "severity": "HIGH", "rule": "T1059", "risk": 78}\n\n
    Browser->>Browser: Update incident table & trigger audio/visual alert

    Note over Dispatcher,SSE: Risk Recalculation
    Dispatcher->>SSE: Publish updated node risk score
    SSE-->>Browser: event: node_risk_update\ndata: {"device_id": "WS-01", "risk_score": 64}\n\n
    Browser->>Browser: Re-render Cytoscape network node color (amber/red)
```
