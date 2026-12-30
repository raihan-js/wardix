// Task 2.4 exit evidence — the explainer layer driven end to end
// (roadmap 2.4: "Explainer output reviewed against findings; fallback tested").
//
//   (a) cloud: real CLI scan of the bad fixture with --explain on Workers AI
//       (@cf/qwen/qwen3.8-27b) → evals/output/explain-smoke.json
//   (b) fallback chain: cloud forced down (unknown model id) with the local
//       Ollama hop on the SECOND instance (:11435) → the hop answers →
//       evals/output/explain-smoke-fallback.json
//   (c) direct local: the Ollama hop alone on :11435 →
//       evals/output/explain-smoke-local.json
//
// Usage:  node scripts/explain-smoke.mjs        (run `npm run build` first)
// Exit:   0 every recorded run met its contract · 1 a run failed assertions ·
//         2 startup/usage error or stale wrangler token (refresh: npx wrangler whoami)
//
// The token is never printed. A real scan shells out to trivy/semgrep/
// gitleaks/osv-scanner/dig, so timeouts are generous (the 2.3 dogfood ran
// ~1m end to end under load).

import { spawnSync } from "node:child_process";
import { existsSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import {
  createExplainerChain,
  createOllamaExplainer,
  // Record the prompt shape the adapters actually used (cache-attribution
  // lesson: a stale version string in an eval record is worse than none).
  EXPLAIN_PROMPT_VERSION,
  explainerInputFromVerdict,
  loadProfile,
  sortFindingsForExplanation,
} from "wardix-core";

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const cliPath = join(repoRoot, "packages", "cli", "dist", "index.js");
const profilesRoot = join(repoRoot, "profiles");
const toyProfileDir = join(profilesRoot, "toy");
const toyApp = join(repoRoot, "fixtures", "toy-app");
const outDir = join(repoRoot, "evals", "output");
const LOCAL_HOST = "http://127.0.0.1:11435"; // second Ollama instance, never :11434

if (!existsSync(cliPath)) {
  console.error(
    `wardix explain-smoke: built CLI not found at ${cliPath}\nRun 'npm run build' first.`,
  );
  process.exit(2);
}

const { profile } = loadProfile(toyProfileDir);
const requiredIds = profile.controls.filter((c) => c.requirement === "required").map((c) => c.id);

/** Items must align 1:1, in order, with the priority-sorted findings. */
function alignmentPerItem(findings, items) {
  const expected = sortFindingsForExplanation(findings, requiredIds).map((f) => f.id);
  const actual = (items ?? []).map((i) => i.findingId);
  return {
    expectedCount: expected.length,
    actualCount: actual.length,
    aligned: expected.length === actual.length && expected.every((id, i) => id === actual[i]),
  };
}

function baseRecord(runAt) {
  return { runAt, promptVersion: EXPLAIN_PROMPT_VERSION, toyApp, requiredControls: requiredIds };
}

// ---------------------------------------------------------------------------
// (a) cloud — real CLI scan with --explain on Workers AI
// ---------------------------------------------------------------------------

function runCliScan() {
  return spawnSync(
    process.execPath,
    [
      cliPath,
      "scan",
      "toy",
      toyApp,
      "--profile-dir",
      profilesRoot,
      "--repo-root",
      repoRoot,
      "--json",
      "--explain",
    ],
    { encoding: "utf8", timeout: 300_000, maxBuffer: 64 * 1024 * 1024 },
  );
}

const runAt = new Date().toISOString();
const scan = runCliScan();
if (scan.error || scan.status === null) {
  console.error(
    `wardix explain-smoke: CLI scan failed to start: ${String(scan.error ?? "signal")}`,
  );
  process.exit(2);
}

let parsed;
try {
  parsed = JSON.parse(scan.stdout);
} catch {
  console.error(
    `wardix explain-smoke: CLI stdout was not JSON (exit ${String(scan.status)}):\n${scan.stdout.slice(0, 400)}`,
  );
  process.exit(2);
}

const explanation = parsed.explanation ?? null;

// A stale wrangler token surfaces as an unavailable chain with the API's
// authentication message — distinct exit code so CI/operators know to refresh.
// (b)/(c) below do not need the token, so this is the only early exit.)
if (
  explanation &&
  explanation.status === "unavailable" &&
  /authentication|10000/i.test(explanation.error ?? "")
) {
  console.error("wardix explain-smoke: Cloudflare token rejected — run: npx wrangler whoami");
  process.exit(2);
}

const cloudRecord = {
  ...baseRecord(runAt),
  scenario: "cloud (Workers AI @cf/qwen/qwen3.8-27b) via CLI --explain",
  provider: explanation?.provider ?? null,
  model: explanation?.model ?? null,
  status: explanation?.status ?? "missing",
  latencyMs: explanation?.latencyMs ?? null,
  neurons: explanation?.neurons ?? null,
  findingsCount: parsed.verdict.findings.length,
  verdictPassed: parsed.verdict.passed,
  items: explanation?.items ?? [],
  alignmentPerItem: alignmentPerItem(parsed.verdict.findings, explanation?.items ?? []),
  error: explanation?.error ?? (explanation ? null : "no explanation key in the JSON output"),
};

const cloudOk =
  cloudRecord.status === "ok" &&
  cloudRecord.provider === "workers-ai" &&
  cloudRecord.alignmentPerItem.aligned &&
  cloudRecord.items.length > 0 &&
  cloudRecord.items.every((i) => i.what && i.why && i.exactFix);

writeFileSync(join(outDir, "explain-smoke.json"), `${JSON.stringify(cloudRecord, null, 2)}\n`);
console.log(
  `cloud:  status=${cloudRecord.status} provider=${String(cloudRecord.provider)} ` +
    `items=${String(cloudRecord.items.length)} aligned=${String(cloudRecord.alignmentPerItem.aligned)} ` +
    `latencyMs=${String(cloudRecord.latencyMs)} neurons=${String(cloudRecord.neurons)}`,
);
if (!cloudOk) {
  // A cloud failure must not hide the fallback evidence: record (b)/(c) too
  // and fail the whole smoke at the end.
  console.error(
    `wardix explain-smoke: cloud run failed its contract — see ${join(outDir, "explain-smoke.json")}`,
  );
}

// The verdict's findings (priority-sorted) are the input for the chain runs.
const input = explainerInputFromVerdict(parsed.verdict, requiredIds);

// ---------------------------------------------------------------------------
// (b) fallback chain — cloud forced down, local hop on :11435 must answer
// ---------------------------------------------------------------------------

const chain = createExplainerChain({
  workersAi: { model: "@cf/qwen/does-not-exist" }, // force the cloud hop down
  ollama: { host: LOCAL_HOST },
});
const fallback = await chain.explain(input);

const fallbackRecord = {
  ...baseRecord(new Date().toISOString()),
  scenario:
    "fallback chain: cloud forced down (model @cf/qwen/does-not-exist) → local Ollama hop :11435",
  chain: ["workers-ai(@cf/qwen/does-not-exist)", `ollama(${LOCAL_HOST}, qwen3.5:2b)`, "host-agent"],
  provider: fallback.provider,
  model: fallback.model ?? null,
  status: fallback.status,
  latencyMs: fallback.latencyMs ?? null,
  neurons: fallback.neurons ?? null,
  items: fallback.items,
  alignmentPerItem: alignmentPerItem(parsed.verdict.findings, fallback.items),
  error: fallback.error ?? null,
};

// Graceful degradation: the LOCAL hop answers before the host-agent fallback.
const fallbackOk =
  (fallbackRecord.status === "ok" || fallbackRecord.status === "partial") &&
  fallbackRecord.provider === "ollama" &&
  fallbackRecord.items.length > 0;

writeFileSync(
  join(outDir, "explain-smoke-fallback.json"),
  `${JSON.stringify(fallbackRecord, null, 2)}\n`,
);
console.log(
  `chain:  status=${fallbackRecord.status} provider=${fallbackRecord.provider} ` +
    `items=${String(fallbackRecord.items.length)} aligned=${String(fallbackRecord.alignmentPerItem.aligned)}`,
);

// ---------------------------------------------------------------------------
// (c) direct local — the Ollama hop alone on :11435
// ---------------------------------------------------------------------------

const local = createOllamaExplainer({ host: LOCAL_HOST });
const localRun = await local.explain(input);

const localRecord = {
  ...baseRecord(new Date().toISOString()),
  scenario: "direct local: Ollama hop alone (:11435, qwen3.5:2b)",
  provider: localRun.provider,
  model: localRun.model ?? null,
  status: localRun.status,
  latencyMs: localRun.latencyMs ?? null,
  items: localRun.items,
  alignmentPerItem: alignmentPerItem(parsed.verdict.findings, localRun.items),
  error: localRun.error ?? null,
};

const localOk =
  (localRecord.status === "ok" || localRecord.status === "partial") &&
  localRecord.provider === "ollama" &&
  localRecord.items.length > 0;

writeFileSync(
  join(outDir, "explain-smoke-local.json"),
  `${JSON.stringify(localRecord, null, 2)}\n`,
);
console.log(
  `local:  status=${localRecord.status} provider=${localRecord.provider} ` +
    `items=${String(localRecord.items.length)} aligned=${String(localRecord.alignmentPerItem.aligned)} ` +
    `latencyMs=${String(localRecord.latencyMs)}`,
);

if (!cloudOk || !fallbackOk || !localOk) {
  const failed = [
    !cloudOk ? "cloud" : null,
    !fallbackOk ? "fallback chain" : null,
    !localOk ? "direct local" : null,
  ]
    .filter((part) => part !== null)
    .join(", ");
  console.error(`wardix explain-smoke: failed contract(s): ${failed} — records in ${outDir}`);
  process.exit(1);
}

console.log("wardix explain-smoke: all three scenarios recorded OK");
