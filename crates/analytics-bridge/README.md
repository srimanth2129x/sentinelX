# SentinelTwin Analytics Bridge (`crates/analytics-bridge`)

Controlled **PyO3 0.30.1** interoperability bridge for reusing existing Python intelligence modules (`backend/services/`) from Rust without blocking Tokio async runtime threads.

## Python Runtime Prerequisites
- **Verified Local Runtime**: `D:\sentineltwin\sentineltwin\venv\Scripts\python.exe` (Python 3.14.6, 64-bit Windows).
- **PyO3 Compatibility**: `pyo3 = "0.30.1"` (supports Python 3.14 natively without `abi3` forward compatibility).

## Building & Testing
Set `PYO3_PYTHON` to the workspace virtual environment interpreter before invoking Cargo:
```powershell
$env:PYO3_PYTHON = "D:\sentineltwin\sentineltwin\venv\Scripts\python.exe"
cargo test -p sentineltwin-analytics-bridge -- --nocapture
```

## Concurrency Bound
- Provisional `PYO3_MAX_CONCURRENT_CALLS = 2` (configurable via `AnalyticsBridgePool::new(max_concurrent_calls, ...)`), subject to load measurement.
