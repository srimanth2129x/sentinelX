# AI Development Infrastructure Status

**Audited:** 2026-12-17 (No secrets printed)

## 1. Agent & Tool Inventory

| Component | Status | Verified Location / Version | Notes |
|---|---|---|---|
| **Antigravity Desktop** | **Active** | Host IDE/Agent | Main orchestrator, backend owner & primary backend coder |
| **Node.js & npm** | **Installed** | `node v24.19.0`, `npm 11.17.0` (`Program Files/nodejs/`) | Global npm includes `@sonar/scan@5.1.0` |
| **OpenCode** | **Integrated (v2.5.1 + OmniRoute v2 plugin)** | `%LOCALAPPDATA%/OpenCode-bin/opencode.cmd`; `~/.config/opencode/opencode.json` | Primary frontend developer; integrated `@omniroute/opencode-plugin-v2@0.1.2` (`http://127.0.0.1:20128`, strict `visibleModels` free-only allowlist); `computer-use` MCP connected; existing direct NVIDIA Nemotron models & OpenCode auth preserved |
| **Cline (VS Code)** | **Installed** | `%USERPROFILE%/.vscode/extensions/saoudrizwan.claude-dev-4.1.28` | Independent code reviewer, testing & debugging; OmniRoute endpoint wiring (`http://127.0.0.1:20128/v1`) pending |
| **OmniRoute** | **Connected & Running (v3.8.55)** | `%APPDATA%/npm/node_modules/omniroute`; `http://127.0.0.1:20128` | Localhost-only (`127.0.0.1:20128`); 4 eligible free providers verified (`nvidia`, `gemini`, `zai` Flash-only, `openrouter` `:free`-only); `mistral` marked **Ineligible** (no recurring free API tier) |

## 2. Strict Free-Model Policy
- **Allowed Providers (Free-Tier Only):** NVIDIA NIM, Google AI Studio (Flash / Flash-Lite), Z.AI (`glm-4.7-flash` only), OpenRouter (verified `:free` models with `$0` pricing only); Groq and Cloudflare Workers AI pending setup.
- **Ineligible / Excluded:** Mistral (no recurring free API inference access), Claude, paid subscriptions, paid API calls, automatic paid fallback, automatic upgrades, hidden billing. Stop/wait when eligible free quotas are exhausted.

## 3. Next Infrastructure Steps
1. Disable/remove the ineligible `mistral` connection in OmniRoute; optionally add Groq and Cloudflare Workers AI.
2. Configure free-only quota-exhaustion fallback/stop rules inside OmniRoute routing profiles.
3. Wire Cline to OmniRoute's local gateway URL (`http://127.0.0.1:20128/v1`) and implement GitHub-based task polling when authorized.
