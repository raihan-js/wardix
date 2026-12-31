// Task 2.5 exit evidence — cross-layer correlation demos driven end to end
// (roadmap 2.5: ">=3 real correlation demos reproducible").
//
//   (a) toy x fixtures/toy-app                      → corr-container-escalation
//   (b) selfhosted-webapp x fixtures/secret-dep-app → corr-secret-dep
//   (c) selfhosted-webapp x fixtures/secret-dep-app
//       + --domain overreacted.io                   → corr-mail-spoof
//       (corr-secret-dep also fires there — recorded, expected)
//
// Each demo runs the BUILT CLI with --json and parses its output (the
// strongest dogfood: the same surface a user or an agent drives). The
// verdict/exit codes stay verdict-driven — correlations are additive
// (all three fixtures FAIL on purpose; the exit code must stay 1).
//
// Usage:  node scripts/correlate-demos.mjs        (run `npm run build` first)
// Exit:   0 every expected story fired · 1 a demo missed its story ·
//         2 startup/usage error
//
// Grounding (2026-12-30): overreacted.io has A records but its TXT carries
// only google-site-verification (no v=spf1) and _dmarc is empty — both mail
// records are genuinely missing, verified with dig at report time. If DNS
// ever changes, demo (c) fails honestly and the record below is re-verified.

import { spawnSync } from "node:child_process";
import { existsSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const cliPath = join(repoRoot, "packages", "cli", "dist", "index.js");
const profilesRoot = join(repoRoot, "profiles");
const toyApp = join(repoRoot, "fixtures", "toy-app");
const secretDepApp = join(repoRoot, "fixtures", "secret-dep-app");
const outDir = join(repoRoot, "evals", "output");
const MAIL_DOMAIN = "overreacted.io";

if (!existsSync(cliPath)) {
  console.error(
    `wardix correlate-demos: built CLI not found at ${cliPath}\nRun 'npm run build' first.`,
  );
  process.exit(2);
}

/** Run the built CLI scan with --json; returns { exitCode, parsed }. */
function runDemoScan(args) {
  const run = spawnSync(
    process.execPath,
    [cliPath, "scan", "--profile-dir", profilesRoot, "--repo-root", repoRoot, "--json", ...args],
    { encoding: "utf8", timeout: 300_000, maxBuffer: 64 * 1024 * 1024 },
  );
  if (run.error || run.status === null) {
    console.error(`wardix correlate-demos: CLI failed to start: ${String(run.error ?? "signal")}`);
    process.exit(2);
  }
  let parsed;
  try {
    parsed = JSON.parse(run.stdout);
  } catch {
    console.error(
      `wardix correlate-demos: CLI stdout was not JSON (exit ${String(run.status)}):\n${run.stdout.slice(0, 400)}`,
    );
    process.exit(2);
  }
  return { exitCode: run.status, parsed };
}

const demos = [
  {
    name: "container-escalation",
    story: "corr-container-escalation",
    args: ["toy", toyApp],
    // Extra stories allowed to fire alongside (recorded, not asserted away).
    alsoExpect: [],
  },
  {
    name: "secret-dep",
    story: "corr-secret-dep",
    args: ["selfhosted-webapp", secretDepApp],
    alsoExpect: [],
  },
  {
    name: "mail-spoof",
    story: "corr-mail-spoof",
    args: ["selfhosted-webapp", secretDepApp, "--domain", MAIL_DOMAIN],
    // The secret+dep story fires here too — same tree, same evidence.
    alsoExpect: ["corr-secret-dep"],
  },
];

const runAt = new Date().toISOString();
const records = [];
let allOk = true;

for (const demo of demos) {
  const { exitCode, parsed } = runDemoScan(demo.args);
  const correlations = parsed.correlations ?? [];
  const firedIds = correlations.map((c) => c.id);
  const expectedIds = [demo.story, ...demo.alsoExpect];
  const ok =
    expectedIds.every((id) => firedIds.includes(id)) &&
    // Additive contract: the verdict stays verdict-driven (these fixtures
    // carry confirmed required-control findings, so the scan must FAIL).
    parsed.verdict.passed === false &&
    exitCode === 1;
  if (!ok) allOk = false;

  records.push({
    name: demo.name,
    profile: parsed.profile,
    target: demo.args[1],
    domain: demo.args.includes("--domain") ? MAIL_DOMAIN : null,
    runAt,
    exitCode,
    verdictPassed: parsed.verdict.passed,
    failingControls: parsed.verdict.failingControls,
    firedCorrelations: firedIds,
    expectedCorrelations: expectedIds,
    correlations,
    ok,
  });

  console.log(
    `${demo.name}: fired=[${firedIds.join(", ")}] expected=[${expectedIds.join(", ")}] ` +
      `verdict=${parsed.verdict.passed ? "PASS" : "FAIL"} exit=${String(exitCode)} → ${ok ? "OK" : "MISS"}`,
  );
}

writeFileSync(
  join(outDir, "correlation-demos.json"),
  `${JSON.stringify({ runAt, mailDomain: MAIL_DOMAIN, demos: records }, null, 2)}\n`,
);

if (!allOk) {
  console.error(
    `wardix correlate-demos: a demo missed its story — records in ${join(outDir, "correlation-demos.json")}`,
  );
  process.exit(1);
}

console.log("wardix correlate-demos: all three stories fired on real scans");
