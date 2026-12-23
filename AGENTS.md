# AGENTS.md — wardix

Conventions for AI agents and humans working in this repo:

- TypeScript + Node >=20, npm workspaces under `packages/*`.
  `npm run lint` (biome), `npm test` (vitest), `npm run build` (tsup).
- `packages/core` stays free of agent-framework dependencies (zod + Node stdlib +
  subprocess/HTTP only) so MCP and CLI wrappers stay thin.
- Criteria are data: `profiles/*.yaml`, validated by zod — never hard-coded in the engine.
- Deterministic tools (trivy / osv-scanner / gitleaks / dig) are subprocess-only;
  parse their JSON/SARIF output.
- License: MITNC-1.0 for everything here (MIT + NO CLAUDE; see LICENSE).
- Planning, decisions (D1–D10), and research notes live in the separate workspace
  `anti-attack-framework/docs/` and `anti-attack-framework/notes/`.
