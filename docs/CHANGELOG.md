# SentinelTwin — Changelog

All notable changes, architectural specifications, and milestone achievements for the SentinelTwin platform are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

---

## [Phase 2 — Milestones 1–5 & Live PostgreSQL Validation] — 2026-12-02

### Summary
Implemented the Rust-first Phase 2 foundation through Milestone 5 (`apps/server`, `crates/domain`, `crates/storage`, `crates/api-contracts`, `crates/ingestion`, `crates/analytics-bridge`) and validated migrations `0001`/`0002` and `Pg*Repository` behavior against a live `sentineltwin_test` PostgreSQL instance.

### Live PostgreSQL Validation Evidence (2026-12-02)
- **Command**: `cargo test --manifest-path .\crates\storage\Cargo.toml --test postgres_live_tests -- --ignored`
- **Result**: **5 passed, 0 failed, 0 ignored** (finished in `6.75s`):
  - `live_pg_migrations_and_schema_bookkeeping` — `ok` (migrations `0001` and `0002`, `_sqlx_migrations` bookkeeping, and schema table verification)
  - `live_pg_transaction_commit_and_rollback` — `ok`
  - `live_pg_identity_rbac_device_trust_and_audit_repositories` — `ok`
  - `live_pg_tenant_scoped_batch_idempotency_and_event_dedup` — `ok` (`(org_id, batch_id)` idempotency, `(device_id, channel, record_id)` deduplication, and `NULL` `record_id` partial-index behavior)
  - `live_pg_bounded_concurrent_ingestion` — `ok`

### Remaining Validation Gaps
- **Memory footprint profiling** (RSS/heap under sustained PyO3 calls) remains pending.
- **Sustained-load testing** for provisional ingestion limits (`1024`, `2`, `500`, `1048576`) and `PYO3_MAX_CONCURRENT_CALLS = 2` remains pending.
- **Blocking Python call timeout** in `crates/analytics-bridge/` remains deferred.

---

## [Phase 2 — Milestone 1: Architecture & Service Foundation] — 2026-11-27

### Summary
Established the Phase 2 centralized platform architectural documentation and backend foundation. Authored comprehensive requirements traceability, system architecture, data flow, API contract, and architecture decision specifications based strictly on `Phase 2 Planning.txt`.

### Added
- **Requirements Traceability**: Authored `docs/requirements/REQUIREMENTS_TRACEABILITY.md` extracting all functional and architectural requirements from `Phase 2 Planning.txt`, mapping them across Stages 0 through 5, explicitly placing IoT Protection ON HOLD, and recording confirmed decisions vs. the TBD register.
- **System Architecture**: Authored `docs/architecture/SYSTEM_ARCHITECTURE.md` establishing the 4-tier target architecture: FastAPI Central Service (`apps/api/`), PostgreSQL (async SQLAlchemy 2.x + Alembic), React 19 + TypeScript + Vite web console, and Tauri 2 + Rust desktop client.
- **Data Flow Architecture**: Authored `docs/architecture/DATA_FLOW.md` detailing end-to-end sequences for event ingestion, device registration with zero-trust token binding, health probes, crash-safe offline buffering, and SSE client streaming.
- **API Contract Specification**: Authored `docs/architecture/API_CONTRACT.md` detailing modern `/api/v1` contracts (`/api/v1/health/live`, `/api/v1/health/ready`, correlation ID headers, standard error envelopes) and documenting existing Python Windows sensor compatibility expectations (`/api/health`, `/api/sensor/register`, `/api/events`, `/api/events/batch`).
- **Architecture Decisions**: Authored `docs/architecture/DECISIONS.md` documenting ADR-001 through ADR-013 with context, decision rationale, and consequences.
- **Navigation & Index**: Authored `docs/DOCUMENTATION_INDEX.md` and `docs/README.md` providing master navigation across all platform documentation.

### Architectural Invariants Enforced
- **15 Watched Event IDs Invariant**: Re-affirmed exact watch list of 15 IDs (Security: `4624`, `4625`, `4634`, `4648`, `4688`, `4689`, `4698`, `4720`, `4722`, `4726`, `4732`; Sysmon: `1`, `3`, `11`, `22`). Rejection of Event ID `4738`.
- **IoT Protection ON HOLD**: Strictly excluded IoT protection features, models, and protocols.
- **Protected Assets Intact**: Verified `sensor-rs/`, `release/SentinelTwin-Sensor.exe`, `backend/`, `sensor/`, `frontend/`, and `data/sentineltwin.db` are 100% untouched.

### Verification Evidence
- Markdown files created under repository-relative `docs/` path.
- All internal relative links validated.
- Requirements and ADRs strictly aligned with `Phase 2 Planning.txt`.
