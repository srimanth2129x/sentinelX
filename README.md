# SentinelX

**Cyber Behavior + Network Impact Intelligence Platform**

Real Network · Real Telemetry · Explainable Detection · Graph-Based Simulation · Standalone Desktop App

---

## 📚 Documentation

All detailed guides, runbooks, and architecture documents are organized in the [`docs/`](docs/) directory:

- 📖 **[Main Project Documentation](docs/README.md)**: Architecture overview, pipeline design, and stack details.
- 📘 **[Documentation index](docs/DOCUMENTATION_INDEX.md)**: Guides, architecture records, and requirements traceability.

---

## 🚀 Scripts & Service Automation

All launchers and build scripts are organized in the [`scripts/`](scripts/) directory:

| Script | Description |
| :--- | :--- |
| **[`scripts/build_sensor_exe.bat`](scripts/build_sensor_exe.bat)** | Builds the standalone Windows endpoint sensor executable with PyInstaller. |
| **[`scripts/start_all.bat`](scripts/start_all.bat)** | Starts the backend server and frontend console simultaneously. |
| **[`scripts/start_backend.bat`](scripts/start_backend.bat)** | Launches the Flask REST API service (`http://127.0.0.1:5000`). |
| **[`scripts/start_frontend.bat`](scripts/start_frontend.bat)** | Launches the React Enterprise SOC Console (`http://localhost:5173`). |
| **[`scripts/stop_all.bat`](scripts/stop_all.bat)** | Stops all running SentinelTwin local processes. |

---

## 🖥️ Desktop Application & Migration Roadmap

> [!NOTE]
> **Status: Rust-first central-server foundation in progress**
> The Axum/Tokio server, PostgreSQL storage foundation, and domain crates are the active Phase 2 baseline. The legacy Flask/React application remains a behavioral reference while the migration continues.

- **Retired Component**: The legacy Electron individual-user application (`individual-user-app/` and related build scripts) has been fully retired and removed from the active repository.
- **Target desktop client**: A high-performance native operator client built with **Tauri 2 + Leptos** is planned for a later Phase 2 milestone.
- **Central server**: The active target runtime is **Rust + Axum + Tokio**, with controlled Python interoperability where parity is required.
- **Central storage**: **PostgreSQL** with SQLx migrations is the active target persistence layer.
- **Legacy baseline**: The existing **Flask REST API**, **SQLite** database, and **React SOC Console** remain behavioral references during this transition.
- **Windows Telemetry Sensor**: The standalone **Windows Telemetry Sensor** (`sensor/`, `scripts/build_sensor_exe.bat`, and `release/SentinelTwin-Sensor.exe`) remains a fully supported, active, and verified core component.
