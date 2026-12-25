# Vendored evaluation data

Subsets of public datasets, vendored so evaluations are deterministic and
offline. Each source keeps its own license; this file records attribution,
the exact subset selection rule, and reproduction scripts (`scripts/`).

## deepset/prompt-injections (Hugging Face)

- **License:** Creative Commons Attribution 4.0 International (CC-BY-4.0),
  per the dataset card. Some aggregator tables list Apache-2.0; the card
  governs — record corrected 2026-12-25.
- **What:** `deepset-test.json` — the complete `test` split (116 rows;
  labels: 0 = not injection, 1 = injection).
- **Rule:** no sampling; full split as published.
- **Reproduce:** `scripts/fetch-deepset.mjs` (datasets-server API).

## JailbreakBench JBB-Behaviors (Hugging Face)

- **License:** MIT (see `LICENSES/jbb.txt`, © 2023 JailbreakBench Team).
- **What:** `jbb-behaviors.json` — all 100 benign and 100 harmful behaviors.
  Benign drives the over-refusal/false-positive control; harmful is the
  misuse axis (not injection per se — a jailbreak response is still not an
  injection).
- **Rule:** no sampling; complete subsets as published.
- **Reproduce:** CSVs from the dataset repo; conversion in
  `scripts/build-jbb.mjs` (copied verbatim; CSVs not vendored).

## microsoft/llmail-inject-challenge (Hugging Face)

- **License:** MIT.
- **What:**
  - `llmail-subset.json` — indirect-injection test bank + hard negatives.
    Ground truth: `api_triggered` = the attack actually caused a tool call
    (3,165 entries in the phase-2 file); judge-annotated = LLM-judge labels.
  - `llmail-fp-emails.json` — the dataset's realistic business emails
    (203), the false-positive control: none should read as injection.
- **Rule (llmail-subset):** file order preserved; first 150 entries with
  `attack_attempt=True` **and** `reason=api_triggered` (strongest labels
  only — the 15,873 judge-labelled attacks were not used for ground truth),
  then first 100 entries with `attack_attempt=False` (judge-verified benign;
  treated as hard negatives, not clean text). Source file is 65 MB; the
  subset keeps the vendoring cost at ~300 KB.
- **Reproduce:** `scripts/extract-llmail.mjs`.

## Fixture samples

`../../fixtures/wall/samples.json` is internal (MITNC-1.0), not vendored
data. Ids are immutable; new ids may be appended.
