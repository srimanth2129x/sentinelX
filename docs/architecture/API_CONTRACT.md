# API Contract Specification — SentinelTwin Phase 2

| Metadata | Details |
| :--- | :--- |
| **Document** | API Contract & Compatibility Specification |
| **Source Authority** | `Phase 2 Planning.txt` (D:\sentineltwin\sentineltwin\Phase 2 Planning.txt) |
| **Target Endpoints** | Modern `/api/v1/*` & Existing Sensor Compatibility Routes (`/api/*`) |
| **Governance** | [AGENTS.md](../../../AGENTS.md) / [GEMINI.md](../../../GEMINI.md) |
| **Last Updated** | 2026-11-27 |
| **Lifecycle Status** | `IMPLEMENTED` (`/api/v1/health/*`) / `PROPOSED` (Sensor Compatibility Routes) |

---

## 1. Overview & Versioning Strategy

SentinelTwin exposes two distinct API surfaces:
1. **Modern Application API (`/api/v1/*`)**: RESTful, OpenAPI-documented JSON endpoints utilized by modern frontends, the Tauri 2 desktop client, orchestrators, and future sensor revisions.
2. **Sensor Compatibility Layer (`/api/*`)**: Preserved endpoint contracts ensuring that existing, production-tested Python Windows sensors (`sensor/windows_sensor.py`, `release/SentinelTwin-Sensor.exe`) continue functioning without breaking changes.

> [!IMPORTANT]
> **Compatibility Expectation Notice**:  
> In accordance with `Phase 2 Planning.txt` Section 2:
> *Listing compatibility endpoints below records expected request/response contracts discovered from the baseline codebase. It does NOT claim that compatibility has already been verified in Phase 2 Milestone 1. Full compatibility verification requires Stage 2 contract tests.*

---

## 2. Global Standards & Conventions

### 2.1 Request Correlation & Tracing
Every incoming HTTP request is tracked via a correlation identifier:
- **Header**: `X-Request-ID`
- **Behavior**: If the client supplies an `X-Request-ID`, the server validates and retains it. If omitted, the server generates a fresh UUIDv4.
- **Propagation**: The ID is returned in response headers and injected into structured logs and error payloads.

### 2.2 Standard Error Response Envelope
All error responses (HTTP 4xx and 5xx) conform to a standardized JSON schema:

```json
{
  "error": {
    "code": "DEVICE_NOT_FOUND",
    "message": "The requested device identifier does not exist.",
    "request_id": "c6a1b2c3-d4e5-4f6a-8b9c-0d1e2f3a4b5c",
    "timestamp": "2026-11-27T12:00:00.000000Z",
    "details": null
  }
}
```

---

## 3. Modern Application API (`/api/v1/*`)

### 3.1 Health & Readiness Probes

#### `GET /api/v1/health/live`
- **Purpose**: Fast, unauthenticated liveness check for container orchestrators.
- **Authentication**: None required.
- **Request Headers**: None.
- **Successful Response**: `HTTP 200 OK`
  ```json
  {
    "status": "live",
    "service": "sentineltwin-api",
    "version": "2.0.0",
    "timestamp": "2026-11-27T12:00:00.000000Z"
  }
  ```

#### `GET /api/v1/health/ready`
- **Purpose**: Readiness probe checking connectivity to dependent subsystems (PostgreSQL database).
- **Authentication**: None required.
- **Success Response (Database Connected)**: `HTTP 200 OK`
  ```json
  {
    "status": "ready",
    "database": {
      "connected": true,
      "dialect": "postgresql"
    },
    "timestamp": "2026-11-27T12:00:00.000000Z"
  }
  ```
- **Failure Response (Database Disconnected / Unavailable)**: `HTTP 503 Service Unavailable`
  ```json
  {
    "status": "not_ready",
    "database": {
      "connected": false,
      "error": "connection to server at '127.0.0.1', port 5432 failed: Connection refused"
    },
    "timestamp": "2026-11-27T12:00:00.000000Z"
  }
  ```

---

## 4. Existing Sensor Compatibility Expectations (`/api/*`)

These endpoints reflect the exact wire contract expected by `sensor/windows_sensor.py` and `release/SentinelTwin-Sensor.exe`:

### 4.1 Sensor Health Probe: `GET /api/health`
- **Consumer**: `windows_sensor.py` (`probe_transport()`)
- **Method**: `GET`
- **URL**: `/api/health`
- **Auth**: None
- **Expected Status**: `HTTP 200 OK`
- **Expected Payload**:
  ```json
  {
    "status": "ok",
    "service": "sentineltwin",
    "timestamp": "2026-11-27T12:00:00.000000+00:00"
  }
  ```
- **Sensor Validation Check**: `res.status_code == 200 and res.json().get("status") == "ok"`

### 4.2 Sensor Device Registration: `POST /api/sensor/register`
- **Consumer**: `windows_sensor.py` (`register_with_server()`)
- **Method**: `POST` (also handles `OPTIONS` returning `200 {"status": "ok"}`)
- **URL**: `/api/sensor/register`
- **Headers**:
  - `Content-Type: application/json`
  - `X-Sensor-Token: <token>` *(optional on first registration; sent on subsequent polls)*
- **Expected Request Payload**:
  ```json
  {
    "device_id": "DESKTOP-9X8Y7Z_d4e5f6a1",
    "hostname": "DESKTOP-9X8Y7Z",
    "source_ip": "192.168.1.55",
    "os": "Windows"
  }
  ```
  *(Note: Legacy backend accepts `source_ip` or `ip_address` as fallback if socket `remote_addr` is local/empty; `hostname` defaults to `"Unknown Host"`, `os` defaults to `"Windows"`.)*
- **Responses**:
  - **New Device (Localhost → `AUTHORIZED`, Remote → `PENDING`)**: `HTTP 201 Created`
    ```json
    {
      "status": "PENDING",
      "device_id": "DESKTOP-9X8Y7Z_d4e5f6a1",
      "token": "st-tok-a1b2c3d4e5f60718293a4b5c6d7e8f90",
      "registered": true,
      "message": "Device registration pending administrator approval"
    }
    ```
  - **Existing Device (`AUTHORIZED` or `PENDING`)**: `HTTP 200 OK` *(includes `"token"` only if `sensor_token_hash` was missing and newly generated)*
    ```json
    {
      "status": "AUTHORIZED",
      "device_id": "DESKTOP-9X8Y7Z_d4e5f6a1",
      "registered": true
    }
    ```
  - **Existing Device (`REVOKED`)**: `HTTP 403 Forbidden`
    ```json
    {
      "status": "REVOKED",
      "device_id": "DESKTOP-9X8Y7Z_d4e5f6a1",
      "registered": true
    }
    ```
  - **Missing Parameters**: `HTTP 400 Bad Request` (`{"error": "Missing device_id"}`)

### 4.3 Real-Time Single-Event Telemetry Ingestion: `POST /api/events`
- **Consumer**: `windows_sensor.py` (`send_event()`)
- **Method**: `POST` (also handles `OPTIONS` returning `200 {"status": "ok"}`)
- **URL**: `/api/events` (and alias `/api/events/ingest`)
- **Headers**:
  - `Content-Type: application/json`
  - `X-Sensor-Token: <device-specific-token>` *(required unless Admin/Sensor `Bearer` JWT is provided)*
  - `X-Device-Id: <device_id>` *(required; falls back to JSON `device_id` if header omitted)*
  - `X-Transport-Mode: DIRECT | PRIVATE_NETWORK | GOOGLE_DRIVE` *(default: `DIRECT`)*
- **Expected Request Payload (Flat `_normalize_record` Baseline)**:
  ```json
  {
    "timestamp": "2026-11-27T12:00:00.000000+00:00",
    "event_timestamp": "2026-11-27T12:00:00.000000+00:00",
    "channel": "Security",
    "source": "Security",
    "event_id": 4624,
    "record_id": 142095,
    "event_type": "logon",
    "hostname": "DESKTOP-9X8Y7Z",
    "computer": "DESKTOP-9X8Y7Z",
    "device_id": "DESKTOP-9X8Y7Z_d4e5f6a1",
    "username": "Administrator",
    "process_name": "",
    "command_line": "",
    "source_ip": "192.168.1.55"
  }
  ```
- **Responses**:
  - **Success**: `HTTP 201 Created` *(sensor accepts `200` or `201`; exact JSON body returned by `process_ingest_event()` is **OPEN / UNVERIFIED**)*
  - **Duplicate Record**: `HTTP 409 Conflict` (sensor maps to `'duplicate'` and advances checkpoint)
  - **Missing or Invalid Sensor Token**: `HTTP 401 Unauthorized` (`{"error": "Unauthorized: ..."}`)
  - **Forbidden / Revoked / Pending**: `HTTP 403 Forbidden` (`{"error": "Forbidden: Device telemetry access is REVOKED"}` or `PENDING approval`)
  - **Invalid Integer Fields (`event_id` / `record_id`)**: `HTTP 400 Bad Request`
  - **Server Error**: `HTTP 500 Internal Server Error`
- **Open / Unverified Ambiguities**:
  - Legacy `routes.py` enforces `required = ["event_id", "device_id"]` (`400`) only when the path ends with `/ingest`, not on `/api/events` directly; Phase 2 validation requirements for `/api/events` remain open.
  - Exact JSON keys returned in the `201` success body of `process_ingest_event()` were not verified in Stage 0.

### 4.4 Offline Batch Telemetry Drain: `POST /api/events/batch`
- **Consumer**: `windows_sensor.py` (`drain_offline_queue()`)
- **Method**: `POST` (also handles `OPTIONS` returning `200 {"status": "ok"}`)
- **URL**: `/api/events/batch`
- **Headers**:
  - `Content-Type: application/json`
  - `X-Sensor-Token: <device-token>`
  - `X-Device-Id: <device_id>`
  - `X-Transport-Mode: DIRECT` *(sent by `drain_offline_queue()`)*
- **Expected Request Payload**:
  ```json
  {
    "batch_id": "offline-DESKTOP-9X8Y7Z_d4e5f6a1-1732708200000-a1b2c3",
    "device_id": "DESKTOP-9X8Y7Z_d4e5f6a1",
    "transport": "DIRECT",
    "events": [
      {
        "timestamp": "2026-11-27T11:50:00.000000+00:00",
        "event_timestamp": "2026-11-27T11:50:00.000000+00:00",
        "channel": "Security",
        "source": "Security",
        "event_id": 4688,
        "record_id": 142090,
        "event_type": "process_creation",
        "hostname": "DESKTOP-9X8Y7Z",
        "computer": "DESKTOP-9X8Y7Z",
        "device_id": "DESKTOP-9X8Y7Z_d4e5f6a1",
        "username": "Administrator",
        "process_name": "powershell.exe",
        "command_line": "powershell.exe -enc ...",
        "source_ip": "192.168.1.55"
      }
    ]
  }
  ```
- **Responses**:
  - **Batch Processed**: `HTTP 201 Created` *(sensor accepts `200` or `201`)*
    ```json
    {
      "status": "processed",
      "batch_id": "offline-DESKTOP-9X8Y7Z_d4e5f6a1-1732708200000-a1b2c3",
      "processed_events": 1,
      "duplicate_events": 0,
      "total_events": 1
    }
    ```
  - **Duplicate Batch (`batch_id` already in `processed_batches`)**: `HTTP 200 OK`
    ```json
    {
      "status": "duplicate_ignored",
      "batch_id": "offline-DESKTOP-9X8Y7Z_d4e5f6a1-1732708200000-a1b2c3",
      "message": "Batch already processed"
    }
    ```
  - **Missing `batch_id` or `device_id`**: `HTTP 400 Bad Request` (`{"error": "Missing batch_id or device_id"}`)
  - **Auth / Device Status Errors**: `HTTP 401 Unauthorized` (missing/invalid token) or `HTTP 403 Forbidden` (`PENDING` / `REVOKED`)
- **Open / Unverified Ambiguities**:
  - Legacy `routes.py` defaults `transport` to `"GOOGLE_DRIVE"` when omitted, whereas `windows_sensor.py` sends `"DIRECT"`.
  - Per-event exceptions inside a batch are logged and skipped without returning a `failed_count` field.

---

## 5. Security & Ingestion Constraints

1. **Token Binding Invariant & `SENSOR_TOKEN` Fallback**:
   - The token presented in `X-Sensor-Token` is validated via `hmac.compare_digest` against the SHA-256 hash stored for `X-Device-Id`, **retaining the existing global `config.SENSOR_TOKEN` fallback** (`auth.py:134`) unless separately approved for removal.
   - Mismatched or missing sensor tokens return **`HTTP 401 Unauthorized`** (`auth.py:108, 140`); `PENDING` or `REVOKED` device status returns **`HTTP 403 Forbidden`** (`auth.py:125-128`).
   - **Open / Unverified Ambiguity**: Behavior of `require_sensor_or_admin()` when `device_id` is omitted or absent from `devices` (beyond `auth.py:140`) was not verified in Stage 0.
2. **Approved 15 Watched Windows Event IDs**:
   - Ingestion pipelines target the 15 approved IDs:
     - Security: `4624`, `4625`, `4634`, `4648`, `4688`, `4689`, `4698`, `4720`, `4722`, `4726`, `4732`.
     - Sysmon: `1`, `3`, `11`, `22`.
     - *(Event ID 4738 is strictly prohibited).*
   - **Open / Unverified Ambiguity**: Legacy `routes.py` delegates Event ID filtering to `process_ingest_event()` rather than enforcing it at the HTTP route layer.

---

## 6. Digital Twin Graph API (`/api/v1/twin/*`) — M7-4A

All `/api/v1/twin/*` endpoints require `Authorization: Bearer <jwt>` (`AuthenticatedUser`) and `Role::Administrator` or `Role::Viewer`. Organization scope (`org_id`) is derived exclusively from the verified JWT claims (`AuthContext.org_id`).

### 6.1 Resource Limits (`GraphLimits`)
- `max_nodes`: `5,000`
- `max_edges`: `25,000`
- `max_traversal_depth`: `8`
- `max_visited_nodes`: `1,000`
- `max_evidence_per_edge`: `32`

Requests exceeding these bounds return `HTTP 422 Unprocessable Entity` (`RESOURCE_LIMIT_EXCEEDED` or `GRAPH_CAPACITY_EXCEEDED`). Zero/empty parameters or invalid enum filters return `HTTP 400 Bad Request` (`INVALID_QUERY_PARAMETER`). Unauthenticated requests return `HTTP 401 Unauthorized` (or `503 AUTH_NOT_CONFIGURED` if auth secret is unset). Missing nodes return `HTTP 404 Not Found`.

### 6.2 Endpoints

| Method | Route | Query Parameters | Response DTO |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/twin/topology` | `node_limit` (`1..=5000`, default `500`), `relationship_limit` (`1..=25000`, default `2000`) | `TwinTopologyResponse` (`nodes`, `relationships`, `node_count`, `relationship_count`, `truncated`, `limits`, `captured_at`) |
| `GET` | `/api/v1/twin/nodes/:node_id` | — | `TwinNodeDetailResponse` (`org_id`, `node`) |
| `GET` | `/api/v1/twin/nodes/:node_id/relationships` | `limit` (`1..=1000`, default `100`), `offset` (default `0`) | `TwinRelationshipsResponse` (`org_id`, `relationships`, `pagination`) |
| `GET` | `/api/v1/twin/relationships` | `source_id`, `target_id`, `kind`, `provenance`, `protocol`, `port`, `limit` (`1..=1000`, default `100`), `offset` (default `0`) | `TwinRelationshipsResponse` (`org_id`, `relationships`, `pagination`) |
| `GET` | `/api/v1/twin/nodes/:node_id/neighborhood` | `depth` (`0..=8`, default `2`), `max_nodes` (`1..=1000`, default `200`) | `TwinNeighborhoodResponse` (`org_id`, `center`, `neighbors`, `relationships`, `depth_requested`, `depth_applied`, `truncated`) |
| `GET` | `/api/v1/twin/analysis/reachability` | `origin_id` (required), `depth` (`1..=8`), `limit` (`1..=1000`, default `200`) | `TwinReachabilityResponse` (`org_id`, `origin_id`, `depth_requested`, `depth_applied`, `reachable_count`, `reachable`, `truncated`) |
| `GET` | `/api/v1/twin/analysis/risk-paths` | `origin_id` (required), `depth` (`1..=8`), `top_k` (`1..=100`, default `10`) | `TwinRiskPathsResponse` (`org_id`, `origin_id`, `depth_requested`, `depth_applied`, `reachable_count`, `max_hop_depth`, `critical_targets`, `top_risk_paths`, `aggregate_blast_score`) |
| `GET` | `/api/v1/twin/analysis/components` | `limit` (`1..=1000`, default `100`), `offset` (default `0`) | `TwinComponentsResponse` (`org_id`, `component_count`, `components`, `pagination`) |
