# Architectural Decisions Summary (Preserved Baseline)

Authoritative source: `docs/architecture/DECISIONS.md` (ADR-001 through ADR-019). Do not silently override these decisions.

1. **Rust-First Long-Term Architecture (`ADR-014`–`ADR-019`):** All new platform capabilities (`apps/server/`, `crates/*`, `sensor-rs/`) are developed in Rust with Tokio, Axum, SQLx + PostgreSQL (`sentineltwin_test` / prod PG), and controlled `PyO3` interop (`crates/analytics-bridge/`).
2. **Phase 1 Preservation:** Flask + Waitress (`backend/`), SQLite (`data/sentineltwin.db`), Python Windows sensor (`sensor/` + `release/SentinelTwin-Sensor/`), and React production console (`frontend/index.html`) remain operational as fallback/compatibility until controlled migration sign-off.
3. **No FastAPI Migration (`ADR-014`):** `apps/api/` (FastAPI scaffold) is superseded and retained untouched; Flask is not migrated to FastAPI.
4. **PostgreSQL Required for Phase 2 Central Server (`ADR-003`, `ADR-015`):** SQLite is prohibited for central Phase 2 production storage (SQLite remains valid for Phase 1 fallback and `sensor-rs` local WAL spill queue).
5. **15 Watched Event IDs Invariant (`ADR-010`):** Security (`4624`, `4625`, `4634`, `4648`, `4688`, `4689`, `4698`, `4720`, `4722`, `4726`, `4732`) and Sysmon (`1`, `3`, `11`, `22`).
6. **Vue 3 Isolated Foundation:** `frontend/vue.html` + `frontend/src/vue/` remain isolated from `frontend/index.html`; React remains production frontend until parity & API contracts are approved.
7. **IoT Protection Explicitly ON HOLD (`ADR-011`):** Excluded from all sprints and schemas.
8. **Machine-Bound Device Identity (Stage 1):** `sensor-rs/src/identity/` uses `UUIDv4` + `ST-DEVICE-*` bound to SHA-256 hashed `MachineGuid` + SMBIOS UUID in `%ProgramData%\SentinelTwin\sensor_identity.json`.
9. **Free-Only AI Model Policy:** Development infrastructure must use verified free-tier models only via OmniRoute (no Claude, no paid subscriptions, no paid fallback).
