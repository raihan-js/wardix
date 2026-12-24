// Task 1.8 — the CI eval entry point ("dogfood your own loop", docs/03 §CI
// eval check): scan the wardix repository itself with its own first profile.
// Thin, dependency-free wrapper over the built CLI so CI (and humans) can
// gate with a single named command:
//
//   npm run eval                          # selfhosted-webapp against the repo root
//   npm run eval -- --profile toy         # any profile id
//   npm run eval -- --target packages/cli # any target path
//
// Exit codes are the CLI's contract (roadmap 1.8): 0 pass · 1 fail · 2 error.

import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const cli = join(repoRoot, "packages", "cli", "dist", "index.js");

if (!existsSync(cli)) {
  console.error(`wardix eval: built CLI not found at ${cli}\nRun 'npm run build' first.`);
  process.exit(2);
}

const argv = process.argv.slice(2);
let profile = "selfhosted-webapp";
let target = ".";
for (let i = 0; i < argv.length; i += 1) {
  const arg = argv[i];
  if (arg === "--profile") {
    profile = argv[i + 1] ?? "";
    i += 1;
  } else if (arg === "--target") {
    target = argv[i + 1] ?? ".";
    i += 1;
  } else if (arg === "--help" || arg === "-h") {
    console.log("usage: npm run eval [-- --profile <profile-id>] [-- --target <path>]");
    process.exit(0);
  }
}

if (!profile) {
  console.error("wardix eval: --profile requires a value");
  process.exit(2);
}

const result = spawnSync(
  process.execPath,
  [cli, "scan", profile, target, "--repo-root", repoRoot],
  { stdio: "inherit", cwd: repoRoot },
);

if (result.error) {
  console.error(`wardix eval: failed to run the CLI — ${result.error.message}`);
  process.exit(2);
}
process.exit(result.status ?? 2);
