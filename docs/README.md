# SentinelTwin Documentation

Welcome to the SentinelTwin architectural and technical documentation.

---

## Quick Navigation

- 🧭 **[Master Documentation Index](DOCUMENTATION_INDEX.md)**: Full catalog of architectural specifications, runbooks, and decisions.
- 📋 **[Requirements Traceability Matrix](requirements/REQUIREMENTS_TRACEABILITY.md)**: Extracted requirements from `Phase 2 Planning.txt`, milestone mappings, and TBD register.
- 🏗 **[System Architecture](architecture/SYSTEM_ARCHITECTURE.md)**: Modern FastAPI, PostgreSQL, React+Vite, Tauri 2+Rust target architecture.
- 🔄 **[Data Flow Architecture](architecture/DATA_FLOW.md)**: Detailed data flows for telemetry, device onboarding, health diagnostics, and SSE streaming.
- 🔌 **[API Contract Specification](architecture/API_CONTRACT.md)**: Modern `/api/v1` contracts and existing sensor compatibility expectations.
- ⚖ **[Architecture Decisions (ADRs)](architecture/DECISIONS.md)**: Accepted ADRs (ADR-001 through ADR-013) establishing technical baselines.
- 📜 **[Changelog](CHANGELOG.md)**: History of changes, tasks, and verification records.

---

## Architectural Principles & Invariants

1. **Mandatory Documentation Synchronization**: Every modification to code, configuration, or API routes must be synchronized with documentation in `docs/` in the same task.
2. **Fixed 15 Watched Windows Event IDs**:
   - **Security Log (11 IDs)**: `4624`, `4625`, `4634`, `4648`, `4688`, `4689`, `4698`, `4720`, `4722`, `4726`, `4732`.
   - **Sysmon Log (4 IDs)**: `1`, `3`, `11`, `22`.
   - *(Event ID 4738 is strictly prohibited).*
3. **IoT Protection On Hold**: No IoT requirements, models, or tasks are permitted in Phase 2.
4. **Protected Assets Invariant**: `sensor-rs/`, `release/SentinelTwin-Sensor.exe`, `sensor/`, `backend/`, `frontend/`, and `data/sentineltwin.db` are protected migration baselines and must not be deleted or modified.
