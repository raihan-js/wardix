// Task 1.8 (dogfood) — scan.exclude matcher. Pure, tool-agnostic path logic:
// a profile may exclude paths (profile.scan.exclude, schema.ts) so test data
// (fixtures, planted secrets) does not trip the repo's own checks. The
// pipeline (checks/index.ts) applies it centrally to every control's
// findings — one implementation for trivy / semgrep / gitleaks / osv.
//
// Matching rules (deliberately simple, documented in the schema):
//   - an entry matches when a whole path segment equals it, at any depth
//     ("fixtures" excludes "fixtures/x" and "packages/core/test/fixtures/y"),
//   - or when the path starts with the entry as a path prefix
//     ("packages/core/test" excludes "packages/core/test/a.ts"),
//   - separators are normalised to "/" (both \\ and / accepted on input),
//   - an entry never matches a substring of a segment ("myfixtures" ≠
//     "fixtures"), and findings without a file location are never excluded.
//
// This module also owns the coordinate fix (task 2.5): tools disagree about
// the paths they report, so toolFileToTarget() normalises a tool-reported
// file to target-relative coordinates — runners use it at the source, the
// central exclusion matcher uses it as a fallback.

import { isAbsolute, relative, resolve } from "node:path";

/** Normalise a path or exclude entry to clean "/"-separated form. */
export function normalizePath(p: string): string {
  return p.replace(/\\/g, "/").replace(/^\.\//, "").replace(/\/+$/, "");
}

/**
 * True when `file` lives under an excluded path. `exclude` comes from
 * profile.scan.exclude; an empty list (the default) excludes nothing.
 */
export function pathIsExcluded(file: string, exclude: readonly string[]): boolean {
  if (exclude.length === 0) return false;
  const segments = normalizePath(file).split("/");
  for (const raw of exclude) {
    const entry = normalizePath(raw);
    if (entry.length === 0) continue;
    const entrySegments = entry.split("/");
    // Whole-segment match at any depth, or prefix match from the root.
    for (let i = 0; i + entrySegments.length <= segments.length; i += 1) {
      if (entrySegments.every((seg, j) => segments[i + j] === seg)) return true;
    }
  }
  return false;
}

/**
 * Express a tool-reported file path relative to the scan target
 * (task 2.5 coordinate fix). Tools disagree about the coordinates they
 * report — verified empirically 2026-12-31 against the shipped toolchain:
 *
 *   - trivy reports target-relative paths ("package-lock.json");
 *   - gitleaks reports whatever --source resolved to: absolute when the
 *     source is absolute, CWD-relative when it is relative;
 *   - semgrep reports CWD-relative paths for a relative target
 *     ("fixtures/toy-app/server.js");
 *   - osv-scanner reports absolute paths.
 *
 * Runners invoke the tools without a cwd override, so a relative tool path
 * is CWD-relative. This helper resolves that: when the file lies inside the
 * target it comes back target-relative (the one coordinate system every
 * downstream consumer — exclusion matcher, correlation engine, reports —
 * should see); otherwise the original path is returned unchanged
 * (best effort: outside the target, equal to it, or unresolvable — the
 * matcher judges whatever it gets). `undefined` passes through: a finding
 * without a file location stays unlocatable.
 */
export function toolFileToTarget(file: string | undefined, target: string): string | undefined {
  if (file === undefined || file.length === 0) return file;
  const abs = isAbsolute(file) ? file : resolve(file);
  const rel = relative(resolve(target), abs);
  const norm = rel.replace(/\\/g, "/");
  if (norm.length === 0 || norm === ".." || norm.startsWith("../") || isAbsolute(rel)) {
    return file;
  }
  return rel;
}
