# Frontend implementation status

## Stage 1 — design system and shell

Status: **Implemented (provisional visual source)**

- Shared SOC tokens, focus treatment, reduced-motion behavior, panel/control/table utilities, and light/dark color-scheme support are defined in `frontend/src/index.css` and `frontend/tailwind.config.js`.
- Reusable `Button` and `PageHeader` primitives have been added under `frontend/src/components/ui/` for subsequent feature work.
- The existing shell remains React + Vite and retains all current routes and backend behavior.
- Sidebar active navigation is now monochrome to match the approved Stitch reference; threat colors remain reserved for security semantics.

## Design-source note

The approved local source is the Stitch reference in `frontend/DESIGN.md`. No SentinelTwin Figma design file was available during Stage 0/1, so no implementation is represented as Figma-approved. A Figma `/design/` URL is required before Figma-derived component work begins.

## Integration blockers

- Current React client targets legacy `/api/*` Python routes.
- The Rust service exposes a partial `/api/v1/*` surface, including the typed Twin API.
- No Tauri shell currently exists in this repository.
- Secure token storage for a future Tauri client is pending backend/platform agreement.

## Stage 2 — Vue 3 + TypeScript foundation

Status: **Implemented; isolated migration entry (stabilized)**

- `frontend/vue.html` is a separate Vite entry for the Vue migration foundation. The existing React `frontend/index.html` and React entry remain intact.
- Vue 3, TypeScript, Pinia, Vue Router, Apache ECharts, Vitest, Vue Test Utils, `@vitest/coverage-v8` (`lcov` output to `frontend/coverage/lcov.info`), and Vue type checking are configured in the existing frontend project.
- Vue source lives under `frontend/src/vue/` and is organized by app, components, layouts (`AppLayout.vue`), pages (`OverviewPage.vue`, `PlannedPage.vue`, `SignInPage.vue`, `NotFoundPage.vue`), router, stores, services, composables, types, and utilities.
- Initial protected/public/not-found route metadata is defined, with a `getActivePinia()` guard in `src/vue/router/index.ts` so router tests and early navigation do not fail; no frontend route guard is used as a security mechanism.
- The typed HTTP client has no endpoint bindings until the Rust `/api/v1/*` and legacy `/api/*` compatibility strategy is agreed. It cannot produce fake operational data.
- Authentication remains unimplemented in Vue by design. No token is stored or migrated.
- `oxlint` `react(only-export-components)` warnings in `ThemeContext.jsx` (hook split to `src/context/useTheme.js`) and `dock.jsx` were resolved (`0` errors, `0` warnings).

## Future Tauri requirements

Tauri remains out of scope. A later approved desktop phase needs a dedicated entry point, explicit permissions/capabilities, narrow native commands, lifecycle handling, packaging/signing decisions, and secure token storage agreed with backend/platform owners.
