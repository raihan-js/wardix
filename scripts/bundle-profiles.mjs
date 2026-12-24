// Packaging prep — copy the repo's profiles/ (profile.yaml + compiled/ native
// check artifacts) into each published wrapper package, so an npm-installed
// CLI/MCP can resolve built-in profiles when the user's project has none.
//
// The runners read <profileDir>/compiled/ at runtime (checks/trivy.ts,
// checks/semgrep.ts), so the bundle must carry compiled/ too — it is
// committed and kept fresh by scripts/compile-profiles.mjs.
//
// Wired as "prepack" in packages/cli and packages/mcp (npm runs prepack
// automatically on `npm pack` / `npm publish`). The target dirs are
// gitignored; this script is their only source.
//
// Usage:  node scripts/bundle-profiles.mjs

import { cpSync, existsSync, rmSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const SRC = join(ROOT, "profiles");
const TARGETS = [
  join(ROOT, "packages", "cli", "profiles"),
  join(ROOT, "packages", "mcp", "profiles"),
];

if (!existsSync(SRC)) {
  console.error(`bundle-profiles: no profiles/ at ${SRC}`);
  process.exit(1);
}

for (const target of TARGETS) {
  rmSync(target, { recursive: true, force: true });
  cpSync(SRC, target, { recursive: true });
  console.log(`✓ bundled profiles/ → ${target}`);
}
console.log("bundle-profiles: done");
