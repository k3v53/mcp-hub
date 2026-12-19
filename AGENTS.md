# AGENTS.md — mcp-hub

Gateway MCP con soporte OAuth 2.1 (CIMD/DCR), tokens por recurso, unlock con ventana rolling, artifact fallback y scale-to-zero en Kubernetes.

## Estructura
- `src/` — Código fuente TypeScript (ESM):
  - `config.ts` — Parser, validación y watcher de `mcp.json` (incluye `instructions`).
  - `hub.ts` — Meta-herramientas agregadas en `/hub` (`list_servers`, `list_tools`, `get_tool_schema`, `call_tool`, `wake_server`, `sleep_server`, `request_unlock`, `lock_server`).
  - `index.ts` — Servidor HTTP principal y rutas OAuth/MCP.
  - `stdio.ts` — Modo stdio local.
  - `supervisor.ts`, `lifecycle/`, `unlock/`, `upstream/`, `auth/`, `sandbox/`.
- `test/` — Tests unitarios e integración con Vitest.
- `e2e/` — Suites end-to-end.

## Comandos
- Instalar dependencias: `npm ci`
- Build (TypeScript): `npm run build`
- Lint: `npm run lint`
- Tests: `npm test` (rápido puntual: `npx vitest run test/<archivo>.test.ts`)
- Typecheck tests: `npm run typecheck:test`
- E2E: `npm run test:e2e`

## Convenciones de git
- Trabajar en rama propia (`feat/...`, `fix/...`), **no commitear directo a `main`**.
- Commits chicos y descriptivos (Conventional Commits).
- Correr `npm run build` y los tests relevantes antes de commitear.
