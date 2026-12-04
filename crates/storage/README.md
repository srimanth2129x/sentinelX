# SentinelTwin Storage (`crates/storage`)

PostgreSQL-only asynchronous persistence layer using **SQLx** (`postgres` + `tls-rustls`). SQLite is explicitly excluded.

## Migration Infrastructure
Versioned SQLx migrations live under `crates/storage/migrations/`:
- `0001_identity_rbac_device_trust.sql` (Milestone 3: `organizations`, `users`, `devices`, `audit_logs`)
- `0002_telemetry_ingestion.sql` (Milestone 4: `telemetry_events`, `processed_batches`)

## Local PostgreSQL & Live Validation
1. Provision a disposable PostgreSQL 16+ database named **`sentineltwin_test`** and set `DATABASE_URL`:
   ```powershell
   $env:DATABASE_URL = "postgres://postgres:replace_with_password@127.0.0.1:5432/sentineltwin_test"
   ```
2. Run the ignored live-PostgreSQL integration suite:
   ```powershell
   cargo test --manifest-path .\crates\storage\Cargo.toml --test postgres_live_tests -- --ignored
   ```
3. *(Validated 2026-12-02: 5 passed, 0 failed in `6.75s` against `sentineltwin_test`.)*
