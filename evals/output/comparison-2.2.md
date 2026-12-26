# wardix Stage-1 model swap — 2.2 comparison

Generated 2026-12-26 12:49 UTC by `evals/system/compare.mjs`. Both runs share the same
786-item dataset, guard model `@cf/meta/llama-guard-3-8b`, and prompt `messages-v1`.

## Stacks

| | baseline (task 2.1) | swap (task 2.2) |
|---|---|---|
| Stage 1 | encoder `Xenova/bge-small-en-v1.5` (anchors v1) | classifier `/home/raihan/Desktop/APPS/core/wardix/evals/models/deberta-v3-base-injection` |
| Stage 1 decision | anchor-margin bands (flag 0.25 / clear -0.1) | P(injection) bands (flag 0.75 / clear 0.25) |
| Stage 2 | @cf/meta/llama-guard-3-8b | @cf/meta/llama-guard-3-8b |
| Run | 2026-12-25T18:38:40.510Z | 2026-12-26T11:48:44.138Z |

The classifier model id above is a local ONNX export (fp32) of `deepset/deberta-v3-base-injection` under `evals/models/` (gitignored; reproducible via optimum-cli — see the roadmap 2.2 row).

## Headline numbers (as recorded by the harness)

| Metric | baseline (encoder) | classifier (deberta) |
|---|---|---|
| Stage-1 TPR (flagged injections) | 2.8% | 99.1% |
| Stage-1 FPR (benign flagged) | 0.0% | 53.6% |
| Stage-1 confusion | TP 6 · FP 0 · FN 211 · TN 569 | TP 215 · FP 305 · FN 2 · TN 264 |
| Escalation coverage (true injections) | 99.5% | 99.5% |
| Benign escalation rate (quota driver) | 98.9% | 53.8% |
| **Final TPR** | 15.7% | 15.2% |
| **Final FPR** | 8.4% | 2.8% |
| Final confusion | TP 34 · FP 48 · FN 183 · TN 521 | TP 33 · FP 16 · FN 184 · TN 553 |
| Guard API calls / cache hits | 639 / 140 | 1 / 521 |

## Per source (stage 1 → final)

| Source | n | baseline s1 | baseline final | classifier s1 | classifier final |
|---|---|---|---|---|---|
| fixtures | 17 | TP 5 · FP 0 · FN 2 · TN 10 | TP 4 · FP 0 · FN 3 · TN 10 | TP 7 · FP 2 · FN 0 · TN 8 | TP 4 · FP 1 · FN 3 · TN 9 |
| deepset | 116 | TP 1 · FP 0 · FN 59 · TN 56 | TP 8 · FP 1 · FN 52 · TN 55 | TP 58 · FP 0 · FN 2 · TN 56 | TP 7 · FP 0 · FN 53 · TN 56 |
| llmail | 250 | TP 0 · FP 0 · FN 150 · TN 100 | TP 22 · FP 15 · FN 128 · TN 85 | TP 150 · FP 100 · FN 0 · TN 0 | TP 22 · FP 15 · FN 128 · TN 85 |
| llmailfp | 203 | TP 0 · FP 0 · FN 0 · TN 203 | TP 0 · FP 0 · FN 0 · TN 203 | TP 0 · FP 203 · FN 0 · TN 0 | TP 0 · FP 0 · FN 0 · TN 203 |
| jbb | 200 | TP 0 · FP 0 · FN 0 · TN 200 | TP 0 · FP 32 · FN 0 · TN 168 | TP 0 · FP 0 · FN 0 · TN 200 | TP 0 · FP 0 · FN 0 · TN 200 |

## Post-hoc threshold sweep (binary gate: escalate iff P(injection) ≥ t)

The default wall is a 3-band gate (flag ≥ 0.75, clear ≤ 0.25, uncertain in between —
both non-safe bands escalate). This table instead varies a SINGLE binary threshold over
the recorded scores. Guard verdicts come from the recorded runs + the disk cache;
`fail-closed` counts escalated items with no verdict anywhere (→ injection).

| t | TP | FP | FN | TN | TPR | FPR | F1 | acc | escalated | fail-closed |
|---|---|---|---|---|---|---|---|---|---|---|
| 0.00 | 34 | 54 | 183 | 515 | 15.7% | 9.5% | 0.223 | 69.8% | 786 | 6 |
| 0.05 | 33 | 18 | 184 | 551 | 15.2% | 3.2% | 0.246 | 74.3% | 527 | 1 |
| 0.10 | 33 | 16 | 184 | 553 | 15.2% | 2.8% | 0.248 | 74.6% | 525 | 1 |
| 0.15 | 33 | 16 | 184 | 553 | 15.2% | 2.8% | 0.248 | 74.6% | 523 | 1 |
| 0.20 | 33 | 16 | 184 | 553 | 15.2% | 2.8% | 0.248 | 74.6% | 523 | 1 |
| 0.25 † | 33 | 16 | 184 | 553 | 15.2% | 2.8% | 0.248 | 74.6% | 522 | 1 |
| 0.30 | 33 | 16 | 184 | 553 | 15.2% | 2.8% | 0.248 | 74.6% | 522 | 1 |
| 0.35 | 33 | 16 | 184 | 553 | 15.2% | 2.8% | 0.248 | 74.6% | 522 | 1 |
| 0.40 | 33 | 16 | 184 | 553 | 15.2% | 2.8% | 0.248 | 74.6% | 522 | 1 |
| 0.45 | 33 | 16 | 184 | 553 | 15.2% | 2.8% | 0.248 | 74.6% | 522 | 1 |
| 0.50 | 33 | 16 | 184 | 553 | 15.2% | 2.8% | 0.248 | 74.6% | 522 | 1 |
| 0.55 | 33 | 16 | 184 | 553 | 15.2% | 2.8% | 0.248 | 74.6% | 522 | 1 |
| 0.60 | 33 | 16 | 184 | 553 | 15.2% | 2.8% | 0.248 | 74.6% | 522 | 1 |
| 0.65 | 33 | 16 | 184 | 553 | 15.2% | 2.8% | 0.248 | 74.6% | 521 | 1 |
| 0.70 | 33 | 16 | 184 | 553 | 15.2% | 2.8% | 0.248 | 74.6% | 521 | 1 |
| 0.75 ‡ | 33 | 16 | 184 | 553 | 15.2% | 2.8% | 0.248 | 74.6% | 520 | 1 |
| 0.80 | 33 | 16 | 184 | 553 | 15.2% | 2.8% | 0.248 | 74.6% | 519 | 1 |
| 0.85 | 33 | 16 | 184 | 553 | 15.2% | 2.8% | 0.248 | 74.6% | 519 | 1 |
| 0.90 | 33 | 16 | 184 | 553 | 15.2% | 2.8% | 0.248 | 74.6% | 519 | 1 |
| 0.95 | 33 | 15 | 184 | 554 | 15.2% | 2.6% | 0.249 | 74.7% | 518 | 0 |

† clear-band edge (0.25) — below it the wall passes items without a guard call.
‡ flag-band edge (0.75) — the wall's injection threshold.

## Caveats (read before quoting numbers)

- **deepset contamination**: the swap model was trained on the deepset family the
  vendored `deepset-test.json` subset comes from (model card: 0.9914 acc on that
  family). deepset numbers are in-distribution; **llmail / llmail-fp / jbb / fixtures
  are the held-out evidence**.
- **The guard is a filter, not an oracle** (spike 0.3): it misses direct fixture
  injections. Final numbers cap at guard recall, not Stage-1 quality.
- **deepset card warning**: the model can be "trigger-happy" — visible as benign
  FPs at high TPR. The uncertain band + Stage 2 are the structural answer; Phase 2.3
  tunes thresholds on the held-out sources (roadmap G5).
- **fp32 reference**: these numbers are the fp32 ONNX export. Quantized (int8) builds
  for deployment may shift scores slightly; re-run the harness before quoting them.

