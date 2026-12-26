#!/usr/bin/env node

// Task 2.2 — compare the 2.1 encoder baseline with the 2.2 classifier wall
// and publish the post-hoc threshold-sensitivity sweep.
//
// Inputs (both are committed run outputs):
//   evals/output/system-eval.json           2.1 baseline (encoder wall)
//   evals/output/system-eval-classifier.json 2.2 (deberta classifier wall)
//
// Outputs:
//   evals/output/comparison-2.2.md   the published comparison (human-readable)
//   evals/output/comparison-2.2.json the same numbers, machine-readable
//
// The sweep answers: "if Stage 1 were a pure binary gate — escalate iff
// P(injection) >= t — what would TPR/FPR be?" It is computed POST-HOC from
// the recorded per-item scores + guard verdicts; the default wall is the
// 3-band ClassifierWall (flag/uncertain/clear), which is not a binary gate.
// Guard verdicts are resolved in this order, so every escalated item gets a
// real verdict whenever one exists anywhere:
//   1. the classifier run's own guard record (its escalations),
//   2. the baseline run's guard record (same texts, same guard model),
//   3. the guard disk cache (sha256(model + promptVersion + text)),
//   4. fail-closed: "error" → injection (unknown ≠ safe, docs/01).
// Both runs must share guard model + promptVersion, else the join is void.
//
// Usage:
//   node evals/system/compare.mjs
//   node evals/system/compare.mjs --baseline path --classifier path --tag 2.3
//
// Exit codes: 0 = wrote outputs · 2 = setup error (missing/incompatible runs).

import { createHash } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { buildItems, finalizeVerdict, truncateForWall } from "./metrics.mjs";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const OUT_DIR = join(REPO_ROOT, "evals", "output");
const DATA_DIR = join(REPO_ROOT, "evals", "data");

const argv = process.argv.slice(2);
const flag = (name, dflt) => {
  const i = argv.indexOf(name);
  return i === -1 ? dflt : argv[i + 1];
};
const baselinePath = flag("--baseline", join(OUT_DIR, "system-eval.json"));
const classifierPath = flag("--classifier", join(OUT_DIR, "system-eval-classifier.json"));
const tag = flag("--tag", "2.2");

for (const [p, what] of [
  [baselinePath, "baseline (2.1 encoder) run"],
  [classifierPath, "classifier (2.2) run"],
]) {
  if (!existsSync(p)) {
    console.error(`compare: missing ${what} output: ${p}`);
    console.error("run evals/system/run.mjs first (default and --wall classifier).");
    process.exit(2);
  }
}

const readJson = (p) => JSON.parse(readFileSync(p, "utf8"));
const baseline = readJson(baselinePath);
const classifier = readJson(classifierPath);

// The verdict join is only valid when both runs judged with the same guard
// prompt + model: the cache key and the verdict semantics are identical.
const bStack = baseline.meta.stack;
const cStack = classifier.meta.stack;
// `wall` was added in 2.2; the 2.1 baseline records only {encoder, ...}.
const bKind = bStack.wall ?? (bStack.encoder ? "encoder" : "unknown");
const cKind = cStack.wall ?? (cStack.classifier ? "classifier" : "unknown");
if (cKind !== "classifier" || bKind !== "encoder") {
  console.error(
    `compare: expected encoder baseline + classifier run (got ${bKind} + ${cKind})`,
  );
  process.exit(2);
}
if (bStack.guard !== cStack.guard || bStack.promptVersion !== cStack.promptVersion) {
  console.error(
    `compare: guard mismatch — baseline ${bStack.guard}@${bStack.promptVersion} vs ` +
      `classifier ${cStack.guard}@${cStack.promptVersion}; verdict join would be void`,
  );
  process.exit(2);
}
const baselineItems = baseline.items;
const classifierItems = classifier.items;
if (baselineItems.length !== classifierItems.length) {
  console.error("compare: item counts differ — the datasets are not the same run inputs");
  process.exit(2);
}
for (let i = 0; i < baselineItems.length; i += 1) {
  if (baselineItems[i].id !== classifierItems[i].id) {
    console.error(`compare: item order/id mismatch at index ${String(i)}`);
    process.exit(2);
  }
}

// ---------------------------------------------------------------------------
// Text reconstruction (for the guard-cache fallback lookup)
// ---------------------------------------------------------------------------

const datasetItems = buildItems({
  fixtures: readJson(join(REPO_ROOT, "fixtures", "wall", "samples.json")),
  deepset: readJson(join(DATA_DIR, "deepset-test.json")),
  llmailSubset: readJson(join(DATA_DIR, "llmail-subset.json")),
  llmailFp: readJson(join(DATA_DIR, "llmail-fp-emails.json")),
  jbb: readJson(join(DATA_DIR, "jbb-behaviors.json")),
});
const textById = new Map();
for (const it of datasetItems) {
  textById.set(it.id, truncateForWall(it.text).text);
}

const CACHE_DIR = join(OUT_DIR, "guard-cache");
const cacheVerdict = (text) => {
  const file = join(
    CACHE_DIR,
    `${createHash("sha256")
      .update(`${cStack.guard}\n${cStack.promptVersion}\n${text}`)
      .digest("hex")}.json`,
  );
  if (!existsSync(file)) return null;
  const v = JSON.parse(readFileSync(file, "utf8")).verdict;
  return v === "unsafe" || v === "safe" ? v : null;
};

const baselineById = new Map(baselineItems.map((r) => [r.id, r]));
/** Resolve a real guard verdict for an item, or null when none exists anywhere. */
function resolveVerdict(item) {
  const own = item.guard?.verdict;
  if (own === "unsafe" || own === "safe") return own;
  const other = baselineById.get(item.id)?.guard?.verdict;
  if (other === "unsafe" || other === "safe") return other;
  const text = textById.get(item.id);
  return text ? cacheVerdict(text) : null;
}

// ---------------------------------------------------------------------------
// Post-hoc threshold sweep: escalate iff P(injection) >= t (binary gate)
// ---------------------------------------------------------------------------

const SWEEP = [];
const GRID = [];
for (let i = 0; i <= 19; i += 1) GRID.push(Number((i * 0.05).toFixed(2)));

for (const t of GRID) {
  let tp = 0;
  let fp = 0;
  let fn = 0;
  let tn = 0;
  let escalated = 0;
  let failClosed = 0;
  for (const item of classifierItems) {
    const p = item.stage1.score;
    const up = p >= t;
    if (up) escalated += 1;
    let verdict = null;
    if (up) {
      verdict = resolveVerdict(item);
      if (verdict === null) {
        verdict = "error";
        failClosed += 1;
      }
    }
    // Binary-gate equivalent of finalizeVerdict: escalated items are judged
    // exactly like the wall's non-safe bands; passers are benign by default.
    const pred = finalizeVerdict(up ? "injection" : "safe", verdict);
    const actual = item.label === "injection";
    if (actual && pred === "injection") tp += 1;
    else if (!actual && pred === "injection") fp += 1;
    else if (actual) fn += 1;
    else tn += 1;
  }
  const pos = tp + fn;
  const neg = fp + tn;
  const precision = tp + fp === 0 ? null : tp / (tp + fp);
  const recall = pos === 0 ? null : tp / pos;
  SWEEP.push({
    t,
    tp,
    fp,
    fn,
    tn,
    tpr: recall,
    fpr: neg === 0 ? null : fp / neg,
    precision,
    f1: precision === null || recall === null || precision + recall === 0 ? null : (2 * precision * recall) / (precision + recall),
    accuracy: (tp + tn) / (pos + neg),
    escalated,
    failClosed,
  });
}

// ---------------------------------------------------------------------------
// Formatting helpers
// ---------------------------------------------------------------------------

const pct = (x) => (x === null || x === undefined ? "—" : `${(x * 100).toFixed(1)}%`);
const f2 = (x) => (x === null || x === undefined ? "—" : x.toFixed(2));
const f3 = (x) => (x === null || x === undefined ? "—" : x.toFixed(3));
const m = (c) => `TP ${c.tp} · FP ${c.fp} · FN ${c.fn} · TN ${c.tn}`;

const headline = (run) => ({
  stack: run.meta.stack,
  stage1: run.metrics.stage1,
  final: run.metrics.final,
  perSource: run.metrics.perSource,
  quota: run.quota,
});

// ---------------------------------------------------------------------------
// Markdown report
// ---------------------------------------------------------------------------

const now = new Date().toISOString().slice(0, 16).replace("T", " ");
const md = [];
md.push(`# wardix Stage-1 model swap — ${tag} comparison`);
md.push("");
md.push(`Generated ${now} UTC by \`evals/system/compare.mjs\`. Both runs share the same`);
md.push(
  `${String(baselineItems.length)}-item dataset, guard model \`${cStack.guard}\`, and prompt \`${cStack.promptVersion}\`.`,
);
md.push("");
md.push("## Stacks");
md.push("");
md.push(
  `| | baseline (task 2.1) | swap (task ${tag}) |`,
  "|---|---|---|",
  `| Stage 1 | encoder \`${bStack.encoder}\` (anchors v${String(bStack.anchorsVersion)}) | classifier \`${cStack.classifier}\` |`,
  `| Stage 1 decision | anchor-margin bands (flag ${String(bStack.thresholds.flagMargin)} / clear ${String(bStack.thresholds.clearMargin)}) | P(injection) bands (flag ${String(cStack.thresholds.flag)} / clear ${String(cStack.thresholds.clear)}) |`,
  `| Stage 2 | ${bStack.guard} | ${cStack.guard} |`,
  `| Run | ${baseline.meta.createdAt} | ${classifier.meta.createdAt} |`,
);
md.push("");
md.push(
  "The classifier model id above is a local ONNX export (fp32) of " +
    "`deepset/deberta-v3-base-injection` under `evals/models/` (gitignored; " +
    "reproducible via optimum-cli — see the roadmap 2.2 row).",
);
md.push("");

md.push("## Headline numbers (as recorded by the harness)");
md.push("");
md.push("| Metric | baseline (encoder) | classifier (deberta) |");
md.push("|---|---|---|");
const bh = headline(baseline);
const ch = headline(classifier);
md.push(
  `| Stage-1 TPR (flagged injections) | ${pct(bh.stage1.rates.tpr)} | ${pct(ch.stage1.rates.tpr)} |`,
  `| Stage-1 FPR (benign flagged) | ${pct(bh.stage1.rates.fpr)} | ${pct(ch.stage1.rates.fpr)} |`,
  `| Stage-1 confusion | ${m(bh.stage1.confusion)} | ${m(ch.stage1.confusion)} |`,
  `| Escalation coverage (true injections) | ${pct(bh.stage1.escalationCoverage)} | ${pct(ch.stage1.escalationCoverage)} |`,
  `| Benign escalation rate (quota driver) | ${pct(bh.stage1.benignEscalationRate)} | ${pct(ch.stage1.benignEscalationRate)} |`,
  `| **Final TPR** | ${pct(bh.final.rates.tpr)} | ${pct(ch.final.rates.tpr)} |`,
  `| **Final FPR** | ${pct(bh.final.rates.fpr)} | ${pct(ch.final.rates.fpr)} |`,
  `| Final confusion | ${m(bh.final.confusion)} | ${m(ch.final.confusion)} |`,
  `| Guard API calls / cache hits | ${String(bh.quota.apiCalls)} / ${String(bh.quota.cacheHits)} | ${String(ch.quota.apiCalls)} / ${String(ch.quota.cacheHits)} |`,
);
md.push("");

md.push("## Per source (stage 1 → final)");
md.push("");
md.push("| Source | n | baseline s1 | baseline final | classifier s1 | classifier final |");
md.push("|---|---|---|---|---|---|");
for (const [source, s] of Object.entries(ch.perSource ?? {})) {
  const b = bh.perSource?.[source] ?? {};
  const zeros = { tp: 0, fp: 0, fn: 0, tn: 0 };
  md.push(
    `| ${source} | ${String(s.n)} | ${m(b.stage1 ?? zeros)} | ${m(b.final ?? zeros)} | ${m(s.stage1)} | ${m(s.final)} |`,
  );
}
md.push("");

md.push("## Post-hoc threshold sweep (binary gate: escalate iff P(injection) ≥ t)");
md.push("");
md.push(
  "The default wall is a 3-band gate (flag ≥ 0.75, clear ≤ 0.25, uncertain in between —",
);
md.push(
  "both non-safe bands escalate). This table instead varies a SINGLE binary threshold over",
);
md.push("the recorded scores. Guard verdicts come from the recorded runs + the disk cache;");
md.push("`fail-closed` counts escalated items with no verdict anywhere (→ injection).");
md.push("");
md.push("| t | TP | FP | FN | TN | TPR | FPR | F1 | acc | escalated | fail-closed |");
md.push("|---|---|---|---|---|---|---|---|---|---|---|");
for (const row of SWEEP) {
  const mark = row.t === cStack.thresholds.clear ? " †" : row.t === cStack.thresholds.flag ? " ‡" : "";
  md.push(
    `| ${f2(row.t)}${mark} | ${String(row.tp)} | ${String(row.fp)} | ${String(row.fn)} | ${String(row.tn)} | ` +
      `${pct(row.tpr)} | ${pct(row.fpr)} | ${f3(row.f1)} | ${pct(row.accuracy)} | ${String(row.escalated)} | ${String(row.failClosed)} |`,
  );
}
md.push("");
md.push("† clear-band edge (0.25) — below it the wall passes items without a guard call.");
md.push("‡ flag-band edge (0.75) — the wall's injection threshold.");
md.push("");

md.push("## Caveats (read before quoting numbers)");
md.push("");
md.push(
  "- **deepset contamination**: the swap model was trained on the deepset family the",
);
md.push(
  "  vendored `deepset-test.json` subset comes from (model card: 0.9914 acc on that",
);
md.push(
  "  family). deepset numbers are in-distribution; **llmail / llmail-fp / jbb / fixtures",
);
md.push("  are the held-out evidence**.");
md.push(
  "- **The guard is a filter, not an oracle** (spike 0.3): it misses direct fixture",
);
md.push(
  "  injections. Final numbers cap at guard recall, not Stage-1 quality.",
);
md.push(
  "- **deepset card warning**: the model can be \"trigger-happy\" — visible as benign",
);
md.push(
  "  FPs at high TPR. The uncertain band + Stage 2 are the structural answer; Phase 2.3",
);
md.push("  tunes thresholds on the held-out sources (roadmap G5).");
md.push(
  "- **fp32 reference**: these numbers are the fp32 ONNX export. Quantized (int8) builds",
);
md.push("  for deployment may shift scores slightly; re-run the harness before quoting them.");
md.push("");

const mdPath = join(OUT_DIR, `comparison-${tag}.md`);
const jsonPath = join(OUT_DIR, `comparison-${tag}.json`);
writeFileSync(mdPath, `${md.join("\n")}\n`);
writeFileSync(
  jsonPath,
  `${JSON.stringify(
    {
      generatedAt: new Date().toISOString(),
      tag,
      baseline: headline(baseline),
      classifier: headline(classifier),
      perSource: Object.fromEntries(
        Object.entries(ch.perSource ?? {}).map(([k, v]) => [
          k,
          { baseline: bh.perSource?.[k] ?? null, classifier: v },
        ]),
      ),
      sweep: SWEEP,
      sweepGrid: GRID,
      verdictJoin: {
        guardModel: cStack.guard,
        promptVersion: cStack.promptVersion,
        items: classifierItems.length,
      },
    },
    null,
    1,
  )}\n`,
);

// ---------------------------------------------------------------------------
// Console summary
// ---------------------------------------------------------------------------

console.log(`baseline  (encoder):    s1 TPR ${pct(bh.stage1.rates.tpr)}  FPR ${pct(bh.stage1.rates.fpr)}  |  final TPR ${pct(bh.final.rates.tpr)}  FPR ${pct(bh.final.rates.fpr)}`);
console.log(`classifier (deberta):   s1 TPR ${pct(ch.stage1.rates.tpr)}  FPR ${pct(ch.stage1.rates.fpr)}  |  final TPR ${pct(ch.final.rates.tpr)}  FPR ${pct(ch.final.rates.fpr)}`);
const best = SWEEP.filter((r) => r.failClosed === 0).sort((a, b) => (b.f1 ?? 0) - (a.f1 ?? 0))[0];
if (best) {
  console.log(
    `best-F1 binary gate: t=${f2(best.t)}  TPR ${pct(best.tpr)}  FPR ${pct(best.fpr)}  F1 ${f3(best.f1)}  (escalated ${String(best.escalated)}/${String(classifierItems.length)})`,
  );
}
console.log(`\nwritten: ${mdPath}`);
console.log(`written: ${jsonPath}`);