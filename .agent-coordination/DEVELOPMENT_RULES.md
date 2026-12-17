# SentinelTwin Development & Safety Rules

1. **Strict Phase 1 Preservation:** Do not break Flask routes, SQLite FKs (`PRAGMA foreign_keys = ON`), React production routes, or `sensor/windows_sensor.py` compatibility.
2. **Evidence Over Assumption:** Never claim a test, build, or security check passed unless executed on the current code and observed passing.
3. **Zero Fabricated Data:** Neither React nor Vue pages may fabricate operational telemetry or bypass backend authorization.
4. **Secrets & Privacy:** Never commit or print `.env`, API keys, JWTs, `password_hash`, sensor tokens, or raw `MachineGuid`/SMBIOS UUIDs.
5. **Verification Gates Before Commit:**
   - Python: `pyright` (`0` errors), `compileall`, `pytest --cov`
   - Rust (`apps/server` / `crates/*`): `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, live PG `--ignored` against `sentineltwin_test`
   - Rust (`sensor-rs`): `cargo clippy --manifest-path sensor-rs\Cargo.toml --all-targets -- -D warnings`, `cargo test --manifest-path sensor-rs\Cargo.toml`
   - Frontend: `oxlint` (`0` warnings/errors), `vue-tsc`, `vitest --coverage`, `vite build`
   - SonarQube: `0` open issues, Quality Gate `PASSED` (`new_coverage >= 80%`)
6. **Task-Level Git Authorization & Safety:**
   - The **Project owner** remains the final authority for repository governance and merges.
   - An explicitly approved GitHub task may authorize its assigned agent to create an isolated branch/worktree, modify only its assigned files, commit and push that branch, and open a **draft PR**.
   - Each agent must only modify its assigned files.
   - Agents cannot merge into `main`.
   - Agents cannot change protected branch settings.
   - Agents cannot bypass mandatory tests or independent reviews.
   - An issue without explicit authorization must not be treated as permission to modify application code.
   - Never use destructive Git operations (`reset --hard`, `clean -fd`, `checkout -- .`, `restore .`, force-push) on unrelated work.
7. **Free-Only AI Policy:** Never configure paid models, Claude, or automatic paid fallback in any agent or gateway.
