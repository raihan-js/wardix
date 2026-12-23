# Wardix

Anti-attack framework: a criteria layer plus a model wall that guards any AI agent —
built for non-technical people. Model-agnostic; cloud-first compute.

> **Status: scaffold (Phase 1).** Repository structure and toolchain only. The engine,
> wall adapters, and CLI land in Phase 1; the eval table lands in Phase 2.1 (no numbers
> are claimed yet). Plan of record: the `anti-attack-framework` planning workspace
> (`docs/`, decisions D1–D10).

## Packages

| Package          | What it is                                                                                 | Phase   |
| ---------------- | ------------------------------------------------------------------------------------------ | ------- |
| `packages/core`  | Engine: profiles, deterministic checks, wall adapters, verdict — zero agent-framework deps | 1.1–1.3 |
| `packages/mcp`   | MCP server: scan / verify / verdict / remediate tools                                      | 1.6     |
| `packages/cli`   | `wardix` CLI: scan / verify / status                                                       | 1.5     |
| `packages/skill` | Agensi skill package (SKILL.md + thin npx wrapper)                                         | 3.2     |

Other directories: `profiles/` (criteria packs — the product), `fixtures/` (injection
sets, safe prompts, OOD items), `spikes/` (Phase 0 harnesses; results in
`spikes/RESULTS.md`), `scripts/` (license verification, profile compiler, HF bundle).

## Dev

```sh
npm install     # install all workspaces
npm run lint    # biome check
npm test        # vitest
npm run build   # tsup per package
```

## License

MITNC-1.0 ("MIT + NO CLAUDE") — see [LICENSE](LICENSE).
