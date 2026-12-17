# SentinelTwin — Complete Project Context

**Repository Root:** `.` (`SentinelX` / `SentinelTwin`)  
**Active Feature Branch:** `feat/phase2-rust-server-foundation`  
**Last Audited:** 2026-12-17  

---

## 1. Purpose & Objectives

SentinelTwin is an enterprise-focused Windows endpoint cybersecurity monitoring, behavioral anomaly detection, and attack-propagation modeling ("Digital Twin") platform. It collects Windows Security Event Log and Sysmon telemetry from endpoints, normalizes and persists events, detects MITRE ATT&CK techniques, builds per-entity/peer-group CyberDNA behavioral baselines, computes explainable risk scores, and simulates lateral-movement blast radius on a network topology graph.

---

## 2. Actual Current Architecture (Source of Truth)

SentinelTwin currently operates as a **dual-generation architecture** undergoing a controlled, incremental **Rust-first** migration while keeping **Phase 1 (Flask + SQLite + React + Python Sensor)** operational as the production/fallback baseline:

1. **Phase 1 Production/Fallback Stack (Operational):**
   - **Backend (`backend/`):** Python Flask REST API (`backend/app.py`, `backend/api/routes.py`, `backend/api/auth.py`, `backend/config.py`) with Waitress WSGI support (`waitress` optional in dev, required when `FLASK_ENV=production`).
   - **Persistence (`backend/database/db.py`):** SQLite (`data/sentineltwin.db`) with `PRAGMA foreign_keys = ON`, covering `users`, `devices`, `topology_edges`, `cyberdna_baselines`, `events`, `alerts`, `simulations`, and `processed_batches`.
   - **Analytics & Detection (`backend/services/`):**
     - Event normalization & idempotent ingestion (`event_processing/processor.py`)
     - Deterministic 11-rule MITRE ATT&CK mapper (`mitre_mapping.py`: `T1059.001`, `T1059.003`, `T1003.001`, `T1543.003`, `T1070.001`, `T1046`, `T1082`, `T1041`, `T1053.005`, `T1136.001`, `T1098`)
     - CyberDNA statistical behavioral baseline & Welford drift detector (`cyberdna/engine.py`)
     - Multi-signal correlator (`detection/signal_correlator.py`)
     - Explainable risk scoring (`risk/engine.py`, `risk/scorer.py`)
     - Network discovery & SSE streaming (`network_discovery/manager.py`, `discovery.py`)
     - Digital Twin topology & BFS propagation simulator (`digital_twin/service.py`, `cyber_twin/simulator.py`)
     - Evidence graph (`evidence_graph.py`)
     - Google Drive asynchronous relay sync (`drive_sync.py`)
   - **Windows Sensor (`sensor/` & `release/SentinelTwin-Sensor/`):**
     - `sensor/windows_sensor.py` (packaged via `scripts/build_sensor_exe.bat` into `release/SentinelTwin-Sensor/SentinelTwin-Sensor.exe`, config in `sentinel_sensor.json`)
     - Collects Windows `Security` (11 IDs: `4624`, `4625`, `4634`, `4648`, `4688`, `4689`, `4698`, `4720`, `4722`, `4726`, `4732`) and `Microsoft-Windows-Sysmon/Operational` (4 IDs: `1`, `3`, `11`, `22`).
     - Supports Direct HTTP, Private Network HTTP, crash-safe Google Drive batch relay, and local JSON offline queue (`sensor_offline_queue.json`) with `/api/events/batch` recovery.
   - **Production Web Console (`frontend/` -> `frontend/index.html`):** React 19 + Vite + Tailwind CSS + Recharts + Cytoscape SOC console (`Overview`, `Devices`, `Network`, `Events`, `Alerts`, `Incidents`, `CyberDNA`, `CyberTwin`, `RiskIntel`).

2. **Phase 2 Rust-First Platform (Implemented Foundation + Active Migration):**
   - **Central Server (`apps/server/`):** Axum + Tokio server exposing `/api/v1/*` (auth, devices, events, twin) and legacy `/api/*` sensor compatibility (`/api/health`, `/api/sensor/register`, `/api/events`, `/api/events/ingest`, `/api/events/batch`).
   - **Workspace Crates (`crates/`):**
     - `crates/domain/`: Core domain models (`Device`, `User`, `Organization`, `Telemetry`, `Role`, `DeviceTrustStatus`).
     - `crates/api-contracts/`: Typed DTOs for sensor & Digital Twin APIs.
     - `crates/storage/`: PostgreSQL + SQLx async repositories & migrations (`0001`–`0003`, including `0003_digital_twin_graph.sql`).
     - `crates/ingestion/`: Bounded ingestion queue, backpressure, evaluator, and worker pool.
     - `crates/analytics-bridge/`: Bounded `PyO3` bridge calling Python analytics (`MitreMapper`, `CyberDNA`, `SignalCorrelator`, `RiskEngine`).
     - `crates/detection/` & `crates/risk/`: Native Rust parity ports for MITRE mapping, signal correlation, CyberDNA, and risk scoring.
     - `crates/graph/`: In-memory `OrgTwinGraph` topology, provenance/evidence tracking, hop-constrained Dijkstra risk paths.
   - **Rust Sensor (`sensor-rs/`, excluded from root workspace):**
     - Pure-Rust Windows Event Log XML parser & 15-ID normalizer (`xml_parser.rs`, `model.rs`).
     - Durable SQLite WAL spill/watermark/backpressure/epoch/reconciler (`storage/`).
     - **Stage 1 Machine-Bound Device Identity (`identity/`):** Implemented and passing `93/93` tests (`UUIDv4` + `ST-DEVICE-*`, SHA-256 hashed `MachineGuid` + SMBIOS UUID fingerprinting, copy/corruption recovery, read-only legacy `sensor_device.json` inspection).

---

## 3. Implementation Status Classification

| Capability | Status | Notes |
|---|---|---|
| Phase 1 Flask + SQLite + React + Python Sensor | **Implemented & Verified** | `58/58` pytest, Pyright `0`, `vite build` `0`, local WSGI E2E passed |
| Rust Central Server, PG Storage, Graph, PyO3 Bridge | **Implemented & Verified** | Clippy `0`, all active tests + `9/9` live PG tests (`sentineltwin_test`) passed |
| `sensor-rs` XML Parser, SQLite Spill, Stage 1 Identity | **Implemented & Verified** | `93/93` tests passed, Clippy `0` |
| Isolated Vue 3 Migration Foundation (`frontend/vue.html`) | **Partial (Foundation)** | Shell, `AppLayout`, `OverviewPage`, `PlannedPage`, `SignInPage`, `NotFoundPage` pass `vue-tsc` & Vitest; auth & API bindings intentionally deferred |
| Rust Sensor HTTP/Overlay Transport & Connection Manager | **Planned (Stage 2)** | Next implementation stage after Stage 1 |
| Rust mDNS Local Discovery (`_sentineltwin._tcp.local.`) | **Planned (Stage 3)** | Not started |
| TLS Pinning, Enrollment Parity, DPAPI Token Storage | **Planned (Stage 4)** | Not started |
| Tauri 2 + Leptos Desktop Client | **Planned (Deferred)** | No Tauri shell exists in repo yet |
| `apps/api/` FastAPI Scaffold | **Superseded / Retained** | Superseded by Rust Axum (`ADR-014`); retained untouched, not active runtime |
| Elevated Windows Security Event Log Live Sensor Run | **Environment-Unverified** | Elevated `OpenEventLog('Security')` verified (`35,748` records), full sensor+backend run pending user manual execution |
| Multi-Host Remote LAN Sensor Connectivity | **Environment-Unverified** | Only single-host local tests verified |
| IoT Protection | **Explicitly On Hold** | Excluded per `ADR-011` |

---

## 4. Known Issues, Debt & Security Boundaries

1. **Duplicate Device ID Incident (Addressed in Stage 1 `sensor-rs`, Still Present in Legacy Python Sensor):** Copying `release/SentinelTwin-Sensor/` after a run copies `data/sensor_device.json`.
2. **Rust `POST /api/sensor/register` Compatibility Gap:** Rust Axum requires `X-Enrollment-Key`, whereas Phase 1 Python sensors register keyless (`127.0.0.1` auto-`AUTHORIZED`, remote `PENDING`).
3. **Rust Formatting (`cargo fmt --all -- --check`):** Exits non-zero on `21` pre-existing/incremental Rust files (deferred to a dedicated `style(rust)` pass).
4. **Separate `main` Branch Finding:** `main:sensor/build_config.py:2` still has `python:S5332` (a hardcoded plaintext HTTP private LAN URL); already resolved (`EMBEDDED_SERVER_URL = None`) on `feat/phase2-rust-server-foundation`.
5. **Accepted SonarQube Findings (`16` on `sentineltwin`):** `1` `python:S4502` (`backend/app.py:42` — Bearer/token auth, no cookie CSRF) + `15` `S1313` non-credential IP constants. Quality Gate is **PASSED (`OK`)** with `0` open issues and `80.1%` new-code coverage.
