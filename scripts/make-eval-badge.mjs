#!/usr/bin/env node

// Task 2.7 — the CI eval badge. Generates `evals/output/badge.json` (shields.io
// endpoint format) from the committed system-eval evidence, so the README badge
// is never hand-typed: every number is read from the run's own output file.
// The CI `check` job runs `--check` on every push/PR, which keeps the published
// badge from drifting away from the evidence it claims (badge == f(evidence),
// enforced mechanically).
//
//   node scripts/make-eval-badge.mjs           # regenerate badge.json
//   node scripts/make-eval-badge.mjs --check   # exit 0 if current, 1 if stale
//
// Headline evidence = the latest full 786-item system eval (task 2.1 harness,
// task 2.2 classifier wall, task 2.3 injection-framed guard). When a new
// headline run lands: point EVAL_EVIDENCE at it and refresh the README eval
// table in the same commit — the --check gate then fails until badge.json is
// regenerated, which is the point.
//
// Exit codes: 0 generated/matches · 1 stale (check mode) · 2 usage/evidence error.

import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");

const EVAL_EVIDENCE = join(repoRoot, "evals", "output", "system-eval-classifier-2.3.json");
const BADGE_OUT = join(repoRoot, "evals", "output", "badge.json");

const pct = (x) => `${(x * 100).toFixed(1)}%`;

function buildBadge() {
  let evidence;
  try {
    evidence = JSON.parse(readFileSync(EVAL_EVIDENCE, "utf8"));
  } catch (err) {
    console.error(`make-eval-badge: cannot read evidence ${EVAL_EVIDENCE}: ${err.message}`);
    process.exit(2);
  }
  const m = evidence?.metrics;
  if (!m?.n || !m.final?.rates?.tpr || !m.final?.rates?.fpr) {
    console.error(
      `make-eval-badge: unexpected evidence shape (need metrics.n + metrics.final.rates.{tpr,fpr}) in ${EVAL_EVIDENCE}`,
    );
    process.exit(2);
  }
  return {
    schemaVersion: 1,
    label: `system eval (${m.n} items)`,
    message: `final TPR ${pct(m.final.rates.tpr)} · FPR ${pct(m.final.rates.fpr)}`,
    // Neutral blue on purpose: these are honest end-to-end numbers, not a
    // marketing green (the guard is the documented bottleneck — README §Eval).
    color: "blue",
  };
}

const check = process.argv.includes("--check");
const badge = buildBadge();
const text = `${JSON.stringify(badge, null, 2)}\n`;

if (check) {
  let current = null;
  try {
    current = readFileSync(BADGE_OUT, "utf8");
  } catch {
    current = null;
  }
  if (current === text) {
    console.log(
      `make-eval-badge: OK — badge.json matches the committed evidence (${EVAL_EVIDENCE}).`,
    );
    process.exit(0);
  }
  console.error(
    "make-eval-badge: badge.json is stale — regenerate with `node scripts/make-eval-badge.mjs`.",
  );
  console.error(`expected:\n${text}found:\n${current ?? "(missing)"}`);
  process.exit(1);
}

writeFileSync(BADGE_OUT, text);
console.log(`make-eval-badge: wrote ${BADGE_OUT}\n${text}`);
