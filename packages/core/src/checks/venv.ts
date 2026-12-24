// Shared semgrep-venv resolution. Semgrep is pip-installed into the repo
// venv (<repoRoot>/.venv/bin/semgrep — the spike/CI layout), while the other
// deterministic tools are system binaries. Both the scanner (semgrep.ts) and
// the toolchain probe (toolchain.ts) must resolve it identically, so `wardix
// status` and `wardix scan` can never disagree about which semgrep runs.
//
// Resolution order:
//   1. <repoRoot>/.venv/bin/semgrep when an explicit repoRoot is given,
//   2. walking up from startDir (default: cwd) so the tool works from any
//      depth inside the repo without flags,
//   3. callers fall back to the bare PATH name.

import { existsSync } from "node:fs";
import { dirname, join, resolve } from "node:path";

const VENV_SEMGREP_REL = join(".venv", "bin", "semgrep");

/** Absolute path to a .venv semgrep, or null when none exists. Never throws. */
export function findVenvSemgrep(repoRoot?: string, startDir?: string): string | null {
  if (repoRoot) {
    const candidate = join(resolve(repoRoot), VENV_SEMGREP_REL);
    if (existsSync(candidate)) return candidate;
  }
  let dir = resolve(startDir ?? process.cwd());
  for (;;) {
    const candidate = join(dir, VENV_SEMGREP_REL);
    if (existsSync(candidate)) return candidate;
    const parent = dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return null;
}
