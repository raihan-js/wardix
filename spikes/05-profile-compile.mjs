// Spike 0.5 — profile schema → native rules (docs/07).
//
// Validates the full pipeline:
//   1. profiles/toy/profile.yaml compiles (scripts/compile-profiles.mjs)
//      → Trivy custom checks (Rego) + Semgrep rules (YAML).
//   2. Trivy FAILS the deliberately-bad fixture (TOY-DF-01, TOY-DF-02),
//      exit code 1 with --exit-code 1.
//   3. Trivy is CLEAN on the fixed fixture (0 TOY-* findings).
//   4. Semgrep FLAGS eval() in the bad fixture (TOY-JS-01), exit 1 with --error.
//   5. Semgrep is CLEAN on the fixed fixture.
//
// Usage: node spikes/05-profile-compile.mjs
// Output: spikes/output/05-profile-results.json

import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const COMPILED = join(ROOT, "profiles", "toy", "compiled");
const BAD = join(ROOT, "fixtures", "toy-app");
const GOOD = join(ROOT, "fixtures", "toy-app-fixed");
const SEMGREP = join(ROOT, ".venv", "bin", "semgrep");

function run(cmd, args, opts = {}) {
  try {
    const out = execFileSync(cmd, args, { cwd: ROOT, encoding: "utf8", maxBuffer: 32e6, ...opts });
    return { code: 0, out, err: "" };
  } catch (e) {
    return { code: e.status ?? -1, out: e.stdout ?? "", err: e.stderr ?? "" };
  }
}

const results = { spike: "0.5", steps: [], pass: true };
function step(name, ok, detail) {
  results.steps.push({ name, ok, detail });
  if (!ok) results.pass = false;
  console.log(`${ok ? "✓" : "✗"} ${name}${detail ? ` — ${detail}` : ""}`);
}

// 1. Compile -----------------------------------------------------------------
const compile = run("node", ["scripts/compile-profiles.mjs"]);
step("compile toy profile", compile.code === 0, compile.out.trim().split("\n")[0]);
if (compile.code !== 0) {
  console.error(compile.out);
} else {
  for (const f of ["toy-df-01.rego", "toy-df-02.rego", join("semgrep", "toy-js-01.yaml")]) {
    step(`compiled artifact exists: ${f}`, existsSync(join(COMPILED, f)));
  }
}

// 2. Trivy on bad fixture — must FAIL with both TOY-DF findings --------------
const trivyBad = run("trivy", [
  "config",
  "--skip-version-check",
  "--exit-code",
  "1",
  "--config-check",
  COMPILED,
  "--check-namespaces",
  "user",
  "--format",
  "json",
  BAD,
]);
let trivyBadFindings = [];
try {
  const d = JSON.parse(trivyBad.out);
  trivyBadFindings = (d.Results ?? []).flatMap((r) => r.Misconfigurations ?? []).map((f) => f.ID);
} catch {
  /* leave empty */
}
step("trivy fails bad fixture (exit 1)", trivyBad.code === 1, `exit=${trivyBad.code}`);
step(
  "trivy reports TOY-DF-01 + TOY-DF-02",
  trivyBadFindings.includes("TOY-DF-01") && trivyBadFindings.includes("TOY-DF-02"),
  `ids=[${trivyBadFindings.join(", ")}]`,
);

// 3. Trivy on fixed fixture — must be CLEAN of TOY-* -------------------------
const trivyGood = run("trivy", [
  "config",
  "--skip-version-check",
  "--config-check",
  COMPILED,
  "--check-namespaces",
  "user",
  "--format",
  "json",
  GOOD,
]);
let trivyGoodToy = [];
try {
  const d = JSON.parse(trivyGood.out);
  trivyGoodToy = (d.Results ?? [])
    .flatMap((r) => r.Misconfigurations ?? [])
    .map((f) => f.ID)
    .filter((id) => id.startsWith("TOY"));
} catch {
  /* leave empty */
}
step(
  "trivy clean on fixed fixture (0 TOY-* findings)",
  trivyGoodToy.length === 0,
  `toy=[${trivyGoodToy.join(", ")}]`,
);

// 4. Semgrep on bad fixture — must FLAG eval(), --error exit 1 ---------------
const semgrepBad = run(SEMGREP, [
  "--metrics=off",
  "--disable-version-check",
  "--error",
  "--config",
  join(COMPILED, "semgrep"),
  "--json",
  join(BAD, "server.js"),
]);
let semgrepBadCount = -1;
try {
  semgrepBadCount = JSON.parse(semgrepBad.out).results.length;
} catch {
  /* leave -1 */
}
step(
  "semgrep flags bad fixture (exit 1 via --error)",
  semgrepBad.code === 1,
  `exit=${semgrepBad.code}`,
);
step(
  "semgrep reports exactly 1 finding (TOY-JS-01)",
  semgrepBadCount === 1,
  `count=${semgrepBadCount}`,
);

// 5. Semgrep on fixed fixture — must be CLEAN --------------------------------
const semgrepGood = run(SEMGREP, [
  "--metrics=off",
  "--disable-version-check",
  "--error",
  "--config",
  join(COMPILED, "semgrep"),
  "--json",
  join(GOOD, "server.js"),
]);
let semgrepGoodCount = -1;
try {
  semgrepGoodCount = JSON.parse(semgrepGood.out).results.length;
} catch {
  /* leave -1 */
}
step(
  "semgrep clean on fixed fixture (exit 0)",
  semgrepGood.code === 0 && semgrepGoodCount === 0,
  `exit=${semgrepGood.code} count=${semgrepGoodCount}`,
);

// ---------------------------------------------------------------------------
const outDir = join(ROOT, "spikes", "output");
mkdirSync(outDir, { recursive: true });
results.toolVersions = {
  trivy: run("trivy", ["--version"]).out.split("\n")[0],
  semgrep: run(SEMGREP, ["--version"]).out.trim(),
  node: process.version,
};
writeFileSync(join(outDir, "05-profile-results.json"), `${JSON.stringify(results, null, 2)}\n`);
console.log(
  `\nspike 0.5 ${results.pass ? "PASS" : "FAIL"} → spikes/output/05-profile-results.json`,
);
process.exit(results.pass ? 0 : 1);
