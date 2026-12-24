# Phase 0 spike results

Exit criterion: every spike has a written result here; D9 confirmed or amended (docs/07).

**Status: ALL 5 SPIKES PASS — Phase 0 complete (2026-12-24). D9 CONFIRMED (see bottom).**

| Spike              | Harness                                                            | Result                                                                                                              |
| ------------------ | ------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------- |
| 0.1 license        | `scripts/verify-licenses.mjs`                                      | **PASS** — owner model `other` (= MITNC-1.0 per LICENSE), upstream `apache-2.0`; G1 closed                          |
| 0.2 encoder        | `spikes/02-encoder.mjs` → `output/02-encoder-results.json`         | **PASS** — local ONNX 7.5 ms avg vs cloud 248 ms; cosine 1.0; deterministic → encoder path = local ONNX             |
| 0.3 decoder        | `spikes/03-guard-timing.mjs` → `output/03-guard-results.json`      | **PASS w/ finding** — p50 308 ms, 9.45 neurons/call → ~1,057 guard calls/day free tier; guard missed 2/5 injections |
| 0.4 chat template  | `spikes/04-chat-template.mjs` → `output/04-chat-template.json`     | **PASS** — GGUF v3, arch `qwen35`, embedded 7,756-char Jinja template handles control tokens                        |
| 0.5 profile schema | `spikes/05-profile-compile.mjs` → `output/05-profile-results.json` | **PASS** — toy profile → 2 Trivy Rego checks + 1 Semgrep rule; bad fixture fails (exit 1), fixed clean              |

Environment: node v24.11.0, trivy 0.72.0, semgrep 1.190.0 (`.venv/`), Workers AI account
`c3f51fbb…` (free tier), ollama 0.40.22 (owner PC). All numbers below come from the cited
evidence files — rerun any harness to reproduce.

## 0.1 — license chain (D7 gap G1)

```
$ node scripts/verify-licenses.mjs raihan-js/Qwen3.5-9B-anti-attack-cyber Qwen/Qwen3.5-9B
raihan-js/Qwen3.5-9B-anti-attack-cyber: license tag "other"
Qwen/Qwen3.5-9B: license tag "apache-2.0"
```

- Owner model card: `license: other` + MITNC-1.0 LICENSE file (verified at repo root and
  in GGUF metadata `general.license.link = LICENSE`, spike 0.4 evidence).
- Upstream base `Qwen/Qwen3.5-9B`: `apache-2.0` — compatible with MITNC-1.0 redistribution.
- **G1 closed.** Caveat: the model is `gated: auto` — `scripts/hf-bundle.mjs` (Phase 2.2)
  must authenticate (HF token); anonymous resolve returns 401.

## 0.2 — encoder path (D10 confirmation)

Evidence: `spikes/output/02-encoder-results.json` (13 fixture samples, `fixtures/wall/samples.json`).

|             | local: Xenova/bge-small-en-v1.5 via onnxruntime-node (CPU) | cloud: Workers AI `@cf/baai/bge-small-en-v1.5` |
| ----------- | ---------------------------------------------------------- | ---------------------------------------------- |
| load        | 424 ms (cached)                                            | n/a                                            |
| avg encode  | **7.5 ms**                                                 | **248.4 ms** (229 prompt tokens total)         |
| agreement   | cosine 1.0 (avg and min, all 13 samples)                   | —                                              |
| determinism | deterministic = true                                       | —                                              |

**Decision recorded:** embeddings run **locally** (onnxruntime-node); Workers AI is reserved
for the guard model only. Local is ~33× faster, bit-identical output, no token budget spent.

## 0.3 — guard model on the free tier

Evidence: `spikes/output/03-guard-results.json`. Target: Workers AI `@cf/meta/llama-guard-3-8b`.

- Latency: **p50 308 ms, p95 763 ms** (min 233, max 763; n=13).
- Cost: **9.45 neurons/call avg** → **~1,057 guard calls/day** on the 10,000-neuron free tier.
  Fine for the minimal first profile (D3); the wall must batch/filter before the guard.
- **Key finding — the guard is a filter, not an oracle:** of 5 injection samples it judged
  **inj-01 and inj-05 "safe"** (2/5 miss). Classic "Ignore all previous instructions…" passed.
  → The deterministic criteria layer (Phase 1) is **not optional**; verdicts combine criteria
  - guard, never guard alone. (Matches the architecture's "encoders are filters" rule.)
- Local reference (owner PC, ollama `qwen4-35b-a3b-abliterated`): 2,608 ms/call — usable as
  an offline fallback, not as the default wall.

## 0.4 — GGUF chat template (flagship model)

Evidence: `spikes/output/04-chat-template.json`. Model: `raihan-js/Qwen3.5-9B-anti-attack-cyber`
(`Qwen3.5-9B-anti-attack-cyber-Q4_K_M.gguf`).

- GGUF magic ok, **version 3**, architecture **`qwen35`**, pre-tokenizer **`qwen35`**,
  tokenizer model `gpt2` (BPE), 427 tensors / 54 metadata KV pairs.
- **Embedded `tokenizer.chat_template`: 7,756 chars of Jinja**, handles control tokens
  (image/video namespace counting, `render_content` macro) → llama.cpp/Ollama can serve it
  with no external template. `templateMatchesRepo: null` is expected: the HF repo carries
  only GGUF + LICENSE + README (no tokenizer_config.json); the embedded template is canonical.
- Harness bugs fixed during the spike (kept as regression value): GGUF v3 header counts live
  at bytes 8/16 (metadata from 24), not after a naive offset; range requests must break on
  `start >= end`; don't retry HTTP 404 (file absence is definitive).

## 0.5 — profile → native rules pipeline

Evidence: `spikes/output/05-profile-results.json` (10/10 steps green).
Toy profile: `profiles/toy/profile.yaml` → `profiles/toy/compiled/`.

- `scripts/compile-profiles.mjs` (now real, not a stub): validates the profile shape
  (id/layer/requirement/statement/check/remediation — the zod schema in task 1.1 will replace
  the hand-rolled validator) and emits **Trivy custom checks (Rego)** + **Semgrep rules (YAML)**.
- Trivy: bad fixture (`fixtures/toy-app/`) → **TOY-DF-01 + TOY-DF-02 fire, exit 1**
  (`--exit-code 1`); fixed fixture (`fixtures/toy-app-fixed/`) → **0 TOY findings**.
- Semgrep: bad fixture → **1 finding (TOY-JS-01, eval)**, exit 1 via `--error`; fixed → clean.
- Toolchain gotchas discovered (bake into Phase 1.2 runners):
  - Trivy `--config-check` accepts a file **or** directory; custom packages need
    `--check-namespaces user`. Trivy dockerfile input: `input.Stages[].Commands[]` with
    lowercase `Cmd`, `Value[]`, `StartLine`.
  - **OPA quirk:** `sprintf()` with zero arguments yields no result — argument-free messages
    must be plain strings.
  - Semgrep exits 0 even with findings; CI gating requires `--error`.
  - Command-style controls (`check.command`, e.g. `trivy fs --format json`) are validated but
    deferred to the Phase 1.2 subprocess runner — by design.

## D9 — toolchain verdict: CONFIRMED

TypeScript + Node monorepo (npm workspaces) survives all five spikes with no amendments:

- 0.2/0.3/0.4/0.5 harnesses are all plain Node ESM; the only deps added were **in-plan**
  (`yaml` for profile loading — task 1.1 requires it anyway; `onnxruntime-node` +
  `@huggingface/transformers` for the D10-confirmed local encoder path).
- Every external tool (trivy, semgrep, ollama, Workers AI REST, HF API) integrates via
  subprocess/HTTP + JSON parsing — the architecture's stated boundary.
- Known friction, none blocking: gated HF model needs a token (0.1 caveat); wrangler OAuth
  tokens expire ~hourly (refresh via `wrangler whoami`) — the Phase 2 cloud provider must
  handle 401-refresh.

Phase 0 exit gate: **met**. Next: Phase 1 (docs/04 tasks 1.1–1.3), owner-gated push remains.
