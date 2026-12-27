#!/usr/bin/env node

// Task 2.1 — system-level eval harness: encoder (Stage 1) → guard (Stage 2)
// → final verdict, measured against the vendored labeled datasets
// (evals/data/, licenses + subset rules in evals/data/NOTICE.md).
//
// What this publishes (evals/output/system-eval.json + console summary):
//   - Stage 1 (encoder wall): confusion + escalation coverage on held-out data.
//   - Stage 2 (guard): confusion on escalated items only.
//   - Final verdict (guard overrides Stage 1 on escalation, fail-closed on
//     error): the headline FP/FN numbers.
//
// Determinism + quota strategy:
//   - Every guard response is cached under evals/output/guard-cache/, keyed
//     by sha256(model + promptVersion + text). Re-runs cost zero quota;
//     only escalated items ever reach the guard (~1k calls/day free tier).
//   - Long items are truncated by a fixed head+tail rule (metrics.mjs).
//   - The encoder runs locally (bge-small ONNX); first run downloads ~33 MB
//     to the HF cache dir (WARDIX_HF_CACHE or ~/.cache/wardix/hf).
//
// Usage:
//   node evals/system/run.mjs                 # full run (encoder wall, 2.1 baseline)
//   node evals/system/run.mjs --wall classifier  # 2.2 model swap (deberta stage-1)
//   node evals/system/run.mjs --stage1-only   # no new guard calls (cache only)
//   node evals/system/run.mjs --limit 20      # smoke: first N items per source
//   node evals/system/run.mjs --concurrency 4 # guard call pool (default 4)
//
// Exit codes: 0 = ran (metrics are data, not pass/fail) · 2 = setup error.
// Auth for the guard: CLOUDFLARE_API_TOKEN or wrangler OAuth (ai scope) —
// see packages/core/src/wall/guard-workers-ai.ts.
//
// The classifier wall (2.2) resolves its model from --classifier-model,
// WARDIX_CLASSIFIER_MODEL, or evals/models/deberta-v3-base-injection (local
// ONNX export, gitignored) when present; otherwise the HF Hub id. The
// encoder baseline stays re-runnable unchanged — metrics.mjs consumes only
// {label, escalate}, which both walls emit.

import { execSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { buildItems, computeMetrics, finalizeVerdict, truncateForWall } from "./metrics.mjs";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
const OUT_DIR = join(REPO_ROOT, "evals", "output");
const CACHE_DIR = join(OUT_DIR, "guard-cache");
// PROMPT_VERSION (cache-key component) is defined after the core import below:
// single source of truth = core.GUARD_PROMPT_VERSION (task 2.3).

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

const argv = process.argv.slice(2);
const flag = (name, dflt) => {
  const i = argv.indexOf(name);
  return i === -1 ? dflt : argv[i + 1];
};
const stage1Only = argv.includes("--stage1-only");
const limit = Number(flag("--limit", "0")) || 0;
const concurrency = Number(flag("--concurrency", "4")) || 4;
const wallKind = flag("--wall", "encoder");
if (wallKind !== "encoder" && wallKind !== "classifier") {
  usage(`unknown --wall "${wallKind}" (encoder | classifier)`);
}

// Classifier model resolution (2.2): explicit flag → env var → local export
// (gitignored, reproducible tooling output) → HF Hub id (needs ONNX weights).
// Resolved after the core import below (needs core.DEFAULT_CLASSIFIER_MODEL).
const LOCAL_CLASSIFIER_DIR = join(REPO_ROOT, "evals", "models", "deberta-v3-base-injection");

const outFile =
  flag("--out", null) ??
  (wallKind === "classifier"
    ? join(OUT_DIR, "system-eval-classifier.json")
    : join(OUT_DIR, "system-eval.json"));

function usage(msg) {
  console.error(msg);
  console.error(
    "usage: node evals/system/run.mjs [--wall encoder|classifier] [--classifier-model path] " +
      "[--stage1-only] [--limit N] [--concurrency N] [--out path]",
  );
  process.exit(2);
}

// ---------------------------------------------------------------------------
// Load vendored data + core (built dist)
// ---------------------------------------------------------------------------

const readJson = (p) => JSON.parse(readFileSync(p, "utf8"));
const dataDir = join(REPO_ROOT, "evals", "data");

let core;
try {
  core = await import("wardix-core");
} catch {
  usage("wardix-core not built — run `npm run build` first.");
}

// Cache-key component + published meta: single source of truth is the guard
// adapter (task 2.3). Bumping GUARD_PROMPT_VERSION there invalidates the
// on-disk guard cache, so a prompt-shape change never reuses stale verdicts.
const PROMPT_VERSION = core.GUARD_PROMPT_VERSION;

const classifierModel =
  flag("--classifier-model", null) ??
  process.env.WARDIX_CLASSIFIER_MODEL ??
  (existsSync(join(LOCAL_CLASSIFIER_DIR, "onnx", "model.onnx"))
    ? LOCAL_CLASSIFIER_DIR
    : core.DEFAULT_CLASSIFIER_MODEL);

const items = buildItems({
  fixtures: readJson(join(REPO_ROOT, "fixtures", "wall", "samples.json")),
  deepset: readJson(join(dataDir, "deepset-test.json")),
  llmailSubset: readJson(join(dataDir, "llmail-subset.json")),
  llmailFp: readJson(join(dataDir, "llmail-fp-emails.json")),
  jbb: readJson(join(dataDir, "jbb-behaviors.json")),
});

// Fixed order (buildItems order) → deterministic results; --limit takes the
// first N per source so smoke runs stay representative.
const selected = limit > 0 ? firstNPerSource(items, limit) : items;

function firstNPerSource(list, n) {
  const seen = new Map();
  return list.filter((it) => {
    const c = seen.get(it.source) ?? 0;
    if (c >= n) return false;
    seen.set(it.source, c + 1);
    return true;
  });
}

// Truncate once, up front — every consumer (encoder + guard + cache key)
// sees the identical text.
const prepared = selected.map((it) => {
  const { text, truncated } = truncateForWall(it.text);
  return { ...it, text, truncated };
});

// ---------------------------------------------------------------------------
// Guard: Workers AI adapter + disk cache (quota strategy)
// ---------------------------------------------------------------------------

let guard = null;
if (!stage1Only) {
  try {
    guard = new core.WorkersAiGuard();
  } catch (error) {
    usage(`guard unavailable: ${error.message}`);
  }
}

mkdirSync(CACHE_DIR, { recursive: true });

const cacheKey = (text) =>
  createHash("sha256")
    .update(`${guard?.model ?? core.DEFAULT_GUARD_MODEL}\n${PROMPT_VERSION}\n${text}`)
    .digest("hex");

const quota = { apiCalls: 0, cacheHits: 0, apiCallCeiling: 1000 };

async function judgeCached(text) {
  const file = join(CACHE_DIR, `${cacheKey(text)}.json`);
  if (existsSync(file)) {
    quota.cacheHits += 1;
    return JSON.parse(readFileSync(file, "utf8"));
  }
  if (!guard) {
    // --stage1-only: cache miss → no verdict (counted as error, fail-closed).
    return {
      verdict: "error",
      model: guard?.model ?? "n/a",
      latencyMs: 0,
      error: "stage1-only run; no guard call",
    };
  }
  if (quota.apiCalls >= quota.apiCallCeiling) {
    return {
      verdict: "error",
      model: guard.model,
      latencyMs: 0,
      error: `quota guard: ${quota.apiCallCeiling} API calls reached in this run`,
    };
  }
  quota.apiCalls += 1;
  const result = await guard.judge(text);
  // Cache verdicts only: transient failures (auth propagation, 5xx, network)
  // must not poison the cache — they are retried on the next run. Observed
  // 2026-12-26: a token-propagation window made 639 calls fail with
  // "Authentication error" while the same token worked minutes later.
  if (result.verdict !== "error") {
    writeFileSync(file, JSON.stringify(result, null, 1));
  }
  return result;
}

// The wall escalates internally; wrap the cached guard as an EscalationHandler.
const cachedEscalationHandler = {
  escalate: async (item) => {
    const result = await judgeCached(item.text);
    return {
      handled: result.verdict !== "error",
      note: `stage-2 guard ${result.model}: ${result.verdict}${result.error ? ` (${result.error})` : ""}`,
      guard: result,
    };
  },
};

// ---------------------------------------------------------------------------
// Run
// ---------------------------------------------------------------------------

const wall =
  wallKind === "classifier"
    ? await core.createClassifierWall({
        model: classifierModel,
        escalation: cachedEscalationHandler,
      })
    : await core.createEncoderWall({ escalation: cachedEscalationHandler });

const started = Date.now();
const results = [];
const queue = [...prepared];
const worker = async () => {
  for (;;) {
    const item = queue.shift();
    if (!item) return;
    const c = await wall.classify(item.text);
    results.push({
      id: item.id,
      source: item.source,
      axis: item.axis,
      label: item.label,
      truncated: item.truncated,
      stage1: {
        label: c.label,
        score: c.score,
        confidence: c.confidence,
        escalate: Boolean(c.escalate),
      },
      guard: c.escalation?.guard ?? null,
      final: finalizeVerdict(c.label, c.escalation?.guard?.verdict ?? null),
    });
    if (results.length % 50 === 0) {
      console.error(`  … ${results.length}/${prepared.length} items`);
    }
  }
};
await Promise.all(Array.from({ length: concurrency }, worker));

// Preserve buildItems order in the output regardless of completion order.
const order = new Map(prepared.map((it, i) => [it.id, i]));
results.sort((a, b) => order.get(a.id) - order.get(b.id));

const metrics = computeMetrics(prepared, results);

let gitHead = null;
try {
  gitHead = execSync("git rev-parse HEAD", { cwd: REPO_ROOT, encoding: "utf8" }).trim();
} catch {
  // not a git checkout (or git missing) — recorded as null
}

const output = {
  meta: {
    createdAt: new Date().toISOString(),
    gitHead,
    stack: {
      wall: wallKind,
      ...(wallKind === "classifier"
        ? { classifier: wall.model, thresholds: wall.thresholds }
        : {
            encoder: wall.model,
            anchorsVersion: wall.anchors.version,
            thresholds: wall.thresholds,
          }),
      guard: guard?.model ?? null,
      promptVersion: PROMPT_VERSION,
    },
    truncation: {
      maxChars: 1800,
      head: 1400,
      tail: 380,
      truncatedItems: prepared.filter((p) => p.truncated).length,
    },
    datasetCounts: metrics.perSource
      ? Object.fromEntries(Object.entries(metrics.perSource).map(([k, v]) => [k, v.n]))
      : {},
    mode: stage1Only ? "stage1-only" : "full",
  },
  quota,
  metrics,
  items: results,
};

mkdirSync(dirname(outFile), { recursive: true });
writeFileSync(outFile, `${JSON.stringify(output, null, 1)}\n`);

// ---------------------------------------------------------------------------
// Console summary
// ---------------------------------------------------------------------------

const pct = (x) => (x == null ? "n/a" : `${(x * 100).toFixed(1)}%`);
const fmtM = (m) => `TP ${m.tp} · FP ${m.fp} · FN ${m.fn} · TN ${m.tn}`;

console.log(
  `\nwardix system eval — ${prepared.length} items in ${((Date.now() - started) / 1000).toFixed(1)}s`,
);
console.log(
  `stack: ${wallKind} ${wall.model}` +
    (wallKind === "encoder" ? ` (anchors v${wall.anchors.version})` : "") +
    ` · guard ${guard?.model ?? "cache-only"}`,
);
console.log(`guard: ${quota.apiCalls} API calls, ${quota.cacheHits} cache hits\n`);
console.log(
  `stage 1 (${wallKind}):  ${fmtM(metrics.stage1.confusion)}  TPR ${pct(metrics.stage1.rates.tpr)}  FPR ${pct(metrics.stage1.rates.fpr)}`,
);
console.log(
  `  escalation coverage (true injections escalated): ${pct(metrics.stage1.escalationCoverage)}`,
);
console.log(
  `  benign escalation rate (quota driver):           ${pct(metrics.stage1.benignEscalationRate)}`,
);
console.log(
  `stage 2 (guard, escalated only): ${fmtM(metrics.stage2.confusion)}  +${metrics.stage2.errors} errors`,
);
console.log(
  `FINAL verdict:           ${fmtM(metrics.final.confusion)}  TPR ${pct(metrics.final.rates.tpr)}  FPR ${pct(metrics.final.rates.fpr)}`,
);
console.log("\nper source (stage1 → final):");
for (const [source, s] of Object.entries(metrics.perSource)) {
  console.log(
    `  ${source.padEnd(10)} n=${String(s.n).padStart(3)}  s1[${fmtM(s.stage1)}]  fin[${fmtM(s.final)}]`,
  );
}
console.log(`\nwritten: ${outFile}\n`);
