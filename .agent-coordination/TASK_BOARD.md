# SentinelTwin — Coordinated Task Board

**Active Branch:** `feat/phase2-rust-server-foundation`  
**Updated:** 2026-12-13

## Completed Milestones
- [x] **Stabilization & Pre-Commit Audit** — 5 logical commits (`f2e8e9d`, `c6da155`, `b5003f7`, `896642d`, `f523dc4`), SonarQube Quality Gate `PASSED` (`80.1%` new-code coverage, `0` open issues).
- [x] **Post-Commit Verification & Sign-Off** — `docs/POST_COMMIT_VERIFICATION_REPORT.md` & `docs/SECURITY_STABILITY_SIGNOFF_REPORT.md` (`CONDITIONAL SIGN-OFF`).
- [x] **Rust Discovery Stage 0 Audit** — Complete read-only Rust/Python/security audit.
- [x] **Rust Discovery Stage 1 (Device Identity)** — Implemented in `sensor-rs/src/identity/` (`93/93` tests passed, Clippy `0`); documented in `docs/RUST_DEVICE_IDENTITY_STAGE1_REPORT.md`.
- [x] **Project Context & AI Infrastructure Audit** — `PROJECT_CONTEXT.md` + `.agent-coordination/` initialized.

## Pending Operational / Verification Tasks (User / Manual)
- [ ] **Elevated Local Sensor + `val_admin` Validation** — Run backend with temporary `BOOTSTRAP_ADMIN_USER=val_admin` and elevated `SentinelTwin-Sensor.exe` to confirm end-to-end live Security Event Log ingestion.
- [ ] **Multi-Host Remote LAN Test** — Test `SentinelTwin-Sensor.exe` from a second physical host against `SENTINEL_BIND_HOST=<LAN_IP>:5000`.
- [ ] **GitHub Multi-Agent Automation (Next Approved Phase)** — Configure GitHub Issues task queue, GitHub Actions CI/monitoring, and local 5-minute Windows coordinator polling (with OmniRoute already connected).

## Planned Rust-First Development Stages (Gated on Approval)
- [ ] **Stage 2:** `sensor-rs` Unified Connection Manager + `reqwest` (`rustls`) + WireGuard/Tailscale/DNS endpoint priority + SQLite spill recovery.
- [ ] **Stage 3:** `apps/server` + `sensor-rs` mDNS/DNS-SD (`_sentineltwin._tcp.local.`) discovery with `server_id`/fingerprint pinning.
- [ ] **Stage 4:** TLS pinning, `POST /api/sensor/register` enrollment parity, and DPAPI token protection.
- [ ] **Maintenance:** Standalone `style(rust): apply cargo fmt` commit (`21` files) and `main:sensor/build_config.py` `python:S5332` remediation.
