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
