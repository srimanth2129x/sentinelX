# SentinelTwin Contracts & Data Schemas

This package defines shared contracts, Pydantic schemas, and API request/response specifications for SentinelTwin services and clients.

## Scope

1. **Sensor Compatibility Contract**:
   - Defines the exact payload expectations for the existing Python Windows Sensor:
     - `GET /api/health` -> Server status & heartbeat
     - `POST /api/sensor/register` -> Host registration & token assignment
     - `POST /api/events` -> Batch ingestion of normalized Windows Security & Sysmon events
2. **API v1 Standard Contracts**:
   - Standard Error Envelope (`error: {code, message, details, request_id}`)
   - Health Probe Responses (`/api/v1/health/live`, `/api/v1/health/ready`)
   - Correlation Header (`X-Request-ID`)
