# SentinelTwin — Coordinated Task Board

**Active Feature Branch:** `feat/phase2-rust-server-foundation`  
**Coordination Branch (PR #3):** `chore/agent-coordination-bootstrap`  
**Updated:** 2026-12-20

## Completed Milestones
- [x] **Stabilization & Pre-Commit Audit** — 5 logical commits (`f2e8e9d`, `c6da155`, `b5003f7`, `896642d`, `f523dc4`), SonarQube Quality Gate `PASSED` (`80.1%` new-code coverage, `0` open issues).
- [x] **Post-Commit Verification & Sign-Off** — `docs/POST_COMMIT_VERIFICATION_REPORT.md` & `docs/SECURITY_STABILITY_SIGNOFF_REPORT.md` (`CONDITIONAL SIGN-OFF`).
- [x] **Rust Discovery Stage 0 & Stage 1 (Device Identity)** — Implemented in `sensor-rs/src/identity/` (`93/93` tests passed, Clippy `0`); documented in `docs/RUST_DEVICE_IDENTITY_STAGE1_REPORT.md`.
- [x] **Benchmark 001 & 002 (Alert Center Investigation)** — Independent Antigravity, OpenCode, and Kilo Code investigations completed.
- [x] **`SENTINELX-ARCH-002` Phase 1 Multi-Agent Spec** — Approved by Kilo Code (`276019c6-9ef7-4db3-b739-91f18528a1ff`) and authorized by Project Owner.

## Active Coordination Tasks
- [ ] **`ST-COORD-003` (In Review):** Reconcile PR #3 (`chore/agent-coordination-bootstrap`) with Kilo Code reviewer role, OmniRoute shared infrastructure, Concord native delivery contracts, and worktree protection rules (PR #3 remains draft pending Kilo & Project Owner sign-off).

## Pending Operational / Verification Tasks (User / Manual)
- [ ] **Elevated Local Sensor + `val_admin` Validation** — Run backend with temporary `BOOTSTRAP_ADMIN_USER=val_admin` and elevated `SentinelTwin-Sensor.exe` to confirm end-to-end live Security Event Log ingestion.
- [ ] **Multi-Host Remote LAN Test** — Test `SentinelTwin-Sensor.exe` from a second physical host against `SENTINEL_BIND_HOST=<LAN_IP>:5000`.

## Planned Rust-First Development Stages (Gated on Approval)
- [ ] **`ST-ALERT-001`:** Alert Center Phase 2 Rust implementation (`0004_alerts.sql`, `PgAlertRepository`, `/api/v1/alerts`) + Vue/React integration.
- [ ] **Stage 2:** `sensor-rs` Unified Connection Manager + `reqwest` (`rustls`) + WireGuard/Tailscale/DNS endpoint priority + SQLite spill recovery.
- [ ] **Stage 3:** `apps/server` + `sensor-rs` mDNS/DNS-SD (`_sentineltwin._tcp.local.`) discovery with `server_id`/fingerprint pinning.
- [ ] **Stage 4:** TLS pinning, `POST /api/sensor/register` enrollment parity, and DPAPI token protection.
- [ ] **Maintenance:** Standalone `style(rust): apply cargo fmt` commit (`21` files) and `main:sensor/build_config.py` `python:S5332` remediation.
