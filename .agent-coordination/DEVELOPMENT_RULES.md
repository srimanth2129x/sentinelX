# SentinelTwin Development & Safety Rules

1. **Strict Phase 1 Preservation:** Do not break Flask routes, SQLite FKs (`PRAGMA foreign_keys = ON`), React production routes, or `sensor/windows_sensor.py` compatibility.
2. **Evidence Over Assumption:** Never claim a test, build, or security check passed unless executed on the current code and observed passing.
3. **Zero Fabricated Data:** Neither React nor Vue pages may fabricate operational telemetry or bypass backend authorization.
4. **Secrets, Privacy & Concord Local-Store Security:**
   - Never commit or print `.env`, API keys, JWTs, `password_hash`, sensor tokens, or raw `MachineGuid`/SMBIOS UUIDs.
   - Concord runs in `store: local` mode (`.concord/concord.db` on local NTFS with OS user isolation and no WAN exposure). Never commit `.concord/` to Git and never place secrets or raw telemetry inside Concord messages or reports.
5. **Verification Gates Before Commit:**
   - Python: `pyright` (`0` errors), `compileall`, `pytest --cov`
   - Rust (`apps/server` / `crates/*`): `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, live PG `--ignored` against `sentineltwin_test`
   - Rust (`sensor-rs`): `cargo clippy --manifest-path sensor-rs\Cargo.toml --all-targets -- -D warnings`, `cargo test --manifest-path sensor-rs\Cargo.toml`
   - Frontend: `oxlint` (`0` warnings/errors), `vue-tsc`, `vitest --coverage`, `vite build`
   - SonarQube: `0` open issues, Quality Gate `PASSED` (`new_coverage >= 80%`)
6. **Task-Level Git Authorization & Worktree Protection:**
   - The **Project Owner** remains the final authority for repository governance and merges.
   - An explicitly approved task may authorize its assigned agent to create an isolated worktree (`D:\sentineltwin\wt-<task-id>`) and branch, modify only its `expected_files`, commit/push that branch, and open a **draft PR**.
   - **Existing Worktree Protection:** The dirty primary worktree (`feat/phase2-rust-server-foundation`) and existing `.kilo/worktrees/*` are strictly protected; never edit feature code, switch branches, `reset`, `clean`, or `stash` in those worktrees.
   - Agents cannot merge into `main`, change protected branch settings, bypass mandatory tests or Kilo Code's blocking review, or treat unauthorized issues as permission to edit application code.
   - Never use destructive Git operations (`reset --hard`, `clean -fd`, `checkout -- .`, `restore .`, force-push) on unrelated work.
7. **Free-Only AI Policy:** Never configure paid models, Claude, or automatic paid fallback in any agent or shared OmniRoute infrastructure.
