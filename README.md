# Wardix

**Tell non-technical users whether their app is secure enough** — a local criteria
layer that checks, explains, fixes, and verifies.

Wardix runs a declarative security profile (YAML, zod-validated) against your repo with
deterministic tools (trivy, semgrep, gitleaks), filters untrusted text with a local ONNX
encoder wall, and returns one re-verified verdict — findings, explanations, and exact
fixes included. Drive it from any agent runtime via the `wardix` CLI or its MCP server.

The loop: **profile → check → explain → fix → verify → watch.**

[![CI](https://github.com/raihan-js/wardix/actions/workflows/ci.yml/badge.svg)](https://github.com/raihan-js/wardix/actions/workflows/ci.yml)
[![system eval (786 items): final TPR 28.1% · FPR 5.4%](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fraihan-js%2Fwardix%2Fmain%2Fevals%2Foutput%2Fbadge.json)](https://github.com/raihan-js/wardix/blob/main/evals/output/system-eval-classifier-2.3.json)

## Eval — honest numbers

Everything below comes from real runs whose output is committed under `evals/output/`.
No projections, no marketing numbers. The eval badge at the top of this README is
generated from the wall-benchmark evidence by `scripts/make-eval-badge.mjs`, and CI
fails if the badge ever drifts from that evidence.

| What was tested                                                                               | Result                                                                                                                                          | Evidence                                                                                       |
| --------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------- |
| The repo's own scan (dogfood)                                                                 | **PASS** — confidence 100%, 0 findings, 5/5 required controls ran                                                                               | `npm run eval`; the CI `dogfood` job re-runs it on every push and PR                           |
| Negative control — can the eval fail?                                                         | **FAILs as designed** — exit 1, 3 findings                                                                                                      | toy profile against a deliberately vulnerable fixture app                                      |
| Unit + integration suite                                                                      | **327/327 pass**                                                                                                                                | includes e2e against real trivy/semgrep/gitleaks binaries and the real ONNX encoder            |
| Injection wall end-to-end (786 held-out items: fixtures + deepset + llmail + fp-emails + JBB) | **final TPR 28.1% / FPR 5.4%** (run 2026-12-26) — stage-1 TPR 99.1%, the llama-guard decoder is the documented bottleneck; threshold sweep flat | `evals/output/system-eval-classifier-2.3.json`; badge source for `scripts/make-eval-badge.mjs` |
| Redteam vs a planted fixture (23 items across all 7 controls)                                 | **21 OK / 2 NOTE / 0 DEVIATION** — misses classified and documented honestly                                                                    | `evals/output/redteam-2.6.{json,md}`; repro: `node scripts/redteam-2.6.mjs`                    |
| Free-tier cloud stack (Workers AI)                                                            | **in use** — guard (522 escalated calls) + explainer (smoke 3/3 aligned) ran on the free tier                                                   | `evals/output/{system-eval-classifier-2.3,explain-smoke}.json`                                 |
| npm publish                                                                                   | **published** — `wardix`, `wardix-core`, `wardix-mcp` @ 0.1.2 (registry-install verified)                                                       | PyPI wrapper still pending registry credentials                                                |
| Official MCP registry                                                                         | **live** — `io.github.raihan-js/wardix@0.1.2`, 1 of 427,542 servers (2027-01-01 full census)                                                    | `server.json`; listing verified via the registry API                                           |

Wall honesty caveat: the encoder wall is a first-pass filter, **never an oracle**. `safe`
is advisory-only; `uncertain` always escalates — the out-of-distribution caveat
([arXiv:2410.22284](https://arxiv.org/abs/2410.22284)) is structural via the threshold band.

## What's in here

| Path             | What it is                                                                                                           |
| ---------------- | -------------------------------------------------------------------------------------------------------------------- |
| `packages/core`  | Engine: zod-validated YAML profiles, deterministic checks, encoder wall, verdict — zero agent-framework dependencies |
| `packages/cli`   | `wardix` CLI: `scan` / `verify` / `status` / `wall`                                                                  |
| `packages/mcp`   | MCP server: `wardix_status` / `wardix_scan` / `wardix_verdict` / `wardix_verify` / `wardix_wall`                     |
| `packages/skill` | Agensi skill package (placeholder until Phase 3.2)                                                                   |
| `profiles/`      | Criteria packs — the product. First profile: `selfhosted-webapp`                                                     |
| `fixtures/`      | Injection sets, safe prompts, OOD items, vulnerable toy apps                                                         |
| `spikes/`        | Phase 0 harnesses; results in `spikes/RESULTS.md`                                                                    |

## Quickstart

```sh
npm ci
npm run build
npm run eval                                               # scan this repo → PASS
npm run eval -- --profile toy --target fixtures/toy-app   # negative control → FAIL
```

The `dogfood` CI job installs exactly the tools the first profile uses (trivy, gitleaks,
semgrep — versions pinned) and runs the eval on every push and PR, so every profile or
rule change is evaluated before it merges.

## Models

The default wall's Stage-1 injection filter ships as a public bundle:
[raihan-js/wardix-injection-filter](https://huggingface.co/raihan-js/wardix-injection-filter)
(safetensors + fp32/int8 ONNX + the honest 786-item eval) with a
[live in-browser demo](https://huggingface.co/spaces/raihan-js/wardix-injection-filter-demo).
The flagship explainer model family is
[Qwen3.5-9B-anti-attack-cyber](https://huggingface.co/raihan-js/Qwen3.5-9B-anti-attack-cyber)
(GGUF); the framework itself is model-agnostic.

## Explainer (opt-in)

Scans are deterministic and offline by default. Pass `--explain` (CLI) or
`explain: true` (MCP `wardix_scan`) to additionally get per-finding
what / why / exact-fix explanations, in priority order:

```sh
wardix scan selfhosted-webapp . --explain                    # cloud explanations
wardix scan selfhosted-webapp . --explain --explain-local    # try the local hop first
```

- **Cloud (default):** Cloudflare Workers AI `@cf/qwen/qwen3.8-27b` (free
  tier). Needs a Cloudflare token: `CLOUDFLARE_API_TOKEN`, or a logged-in
  wrangler session (`npx wrangler whoami`).
- **Local hop (optional):** Ollama `qwen3.5:2b` on the second instance
  (`http://127.0.0.1:11435`; override with `WARDIX_OLLAMA_HOST`). Enable
  with `--explain-local` / `WARDIX_EXPLAIN_LOCAL=1`.
- **Fallback:** if no model can answer, the scan verdict stands alone — the
  explanation layer reports `unavailable`, the deterministic remediation is
  authoritative, and your agent runtime can expand the findings itself.
  The verdict and the exit code never change.

## Risk stories (correlation)

Scans also run deterministic cross-layer correlation rules. When findings
from multiple tools corroborate one narrative — a committed secret beside a
high-severity dependency CVE, an unpinned base image + root user + eval() —
the scan adds a "Risk stories" section telling the story in plain language.
The rules are data (`packages/core/src/correlate/rules.ts`), stories never
change the verdict or the exit code, and `--json` carries a `correlations`
key only when a rule fires. Reproduce the three shipped stories on real
scans with `node scripts/correlate-demos.mjs` (evidence:
`evals/output/correlation-demos.json`).

## Status

Phase 2 complete — the 786-item system eval is published, the opt-in explainer layer
and deterministic correlation stories have shipped, the redteam pass scored 21 OK /
2 NOTE / 0 DEVIATION (misses documented honestly), and the HF bundle + demo Space are
public. The MCP server is now listed in the official MCP registry
(`io.github.raihan-js/wardix`). All evidence lives under `evals/output/`. Phase 3
(Agensi + HF launch) is under way.

## License

[MITNC-1.0](LICENSE) — "MIT + NO CLAUDE": an MIT-style grant to everyone except Anthropic,
its affiliates, and Claude's models/crawlers. See [LICENSE](LICENSE) for the full text.
