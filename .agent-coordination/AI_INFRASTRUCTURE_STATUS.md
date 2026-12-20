# AI Development Infrastructure Status

**Audited:** 2026-12-20 (No secrets printed; existing OmniRoute and NVIDIA Nemotron configurations preserved)

## 1. Agents vs. Shared Infrastructure

| Component | Classification | Operational / Integration Status | Verified Location / Version | Notes & Capabilities |
|---|---|---|---|---|
| **Antigravity** (`antigravity:0567425e`) | **Agent (Primary Orchestrator & Backend Owner)** | **Active & Live (`harness-monitor`)** | Host IDE/Agent (`node v24.19.0`, `npm 11.17.0`, `@sonar/scan@5.1.0`) | Owns architecture, API contracts, Rust/Python backend, task delegation, and integration. Uses `concord inbox watch` for wake-up. |
| **OpenCode** (`opencode:884730d5`) | **Agent (Frontend Developer)** | **Integrated (`v2.5.1` + OmniRoute v2 plugin)** | `%LOCALAPPDATA%/OpenCode-bin/opencode.cmd`; `~/.config/opencode/opencode.json` | Implements React & Vue 3 frontend against Antigravity contracts. Use `concord adapters opencode` for live steering or `concord inbox register` / `drain`. |
| **Kilo Code** (`kilo:sentineltwin-kilo-01`) | **Agent (Independent Security & QA Reviewer)** | **Active (`v7.10.0` VS Code / `kilo.exe`)** | `%USERPROFILE%/.vscode/extensions/kilocode.kilo-code-7.10.0-win32-x64` | Independent security/QA reviewer with blocking authority. Connects to OmniRoute (`omniroute/*`); pulls Concord messages via `inspect_work` / `concord inbox drain`. |
| **Concord** (`v0.29.1`) | **Shared Coordination Infrastructure** | **Operational (`store: local`, schema `v22`)** | `.concord/concord.db` (excluded from Git) | Provides agent registry, `start_work`/`expected_files` overlap checks, `finish_work (review_ready)`, and durable inbox (24h prompt TTL). |
| **OmniRoute** (`v3.8.55`) | **Shared Model-Routing Infrastructure (Not an Agent)** | **Connected & Running (`127.0.0.1:20128`)** | `%APPDATA%/npm/node_modules/omniroute`; `http://127.0.0.1:20128` | Localhost-only free-tier model gateway serving participating agents. |

## 2. Actual Free Model Availability & Policy
- **Verified Free-Tier Providers in OmniRoute:** NVIDIA NIM (free-tier Nemotron/Kimi models; direct OpenCode NVIDIA Nemotron configs preserved), Google AI Studio (Flash / Flash-Lite), Z.AI (`glm-4.7-flash` only), OpenRouter (`:free` `$0` models only).
- **Ineligible / Excluded:** `mistral` (no recurring free API inference tier), Claude, paid subscriptions, paid API calls, automatic paid fallback, automatic upgrades, and hidden billing. Agents must stop/wait or switch to an existing free fallback profile when quotas exhaust or upstream `504` timeouts occur.
- **Pending Providers:** Groq and Cloudflare Workers AI (not yet configured).

## 3. Remaining Infrastructure Work
1. **OmniRoute Provider & Fallback Hygiene:** Disable/remove the ineligible `mistral` connection and configure explicit free-only fallback profiles to mitigate upstream NVIDIA NIM `504` timeouts.
2. **Phase 2 Concord Hardening (Non-Blocking):** Explicitly document `.concord/concord.db` WAL/backup/encryption-at-rest practices.
