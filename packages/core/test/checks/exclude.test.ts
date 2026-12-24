// Task 1.8 (dogfood) — scan.exclude matcher unit tests. The matcher is the
// engine-level, tool-agnostic filter that keeps test data (fixtures, planted
// secrets) out of the repo's own profile scan. Pure path logic; the pipeline
// wiring is covered in runProfile.test.ts.

import { describe, expect, it } from "vitest";
import { normalizePath, pathIsExcluded } from "../../src/checks/exclude";

describe("normalizePath", () => {
  it("normalises separators and redundant prefixes/suffixes", () => {
    expect(normalizePath(".\\fixtures\\toy\\Dockerfile")).toBe("fixtures/toy/Dockerfile");
    expect(normalizePath("./fixtures/")).toBe("fixtures");
    expect(normalizePath("fixtures///")).toBe("fixtures");
    expect(normalizePath("plain/path")).toBe("plain/path");
  });
});

describe("pathIsExcluded", () => {
  const exclude = ["fixtures"];

  it("excludes nothing when the list is empty (the default)", () => {
    expect(pathIsExcluded("fixtures/toy/Dockerfile", [])).toBe(false);
    expect(pathIsExcluded("anything", [])).toBe(false);
  });

  it("matches a whole segment at the root", () => {
    expect(pathIsExcluded("fixtures/toy/Dockerfile", exclude)).toBe(true);
    expect(pathIsExcluded("fixtures", exclude)).toBe(true); // the dir itself
  });

  it("matches a whole segment at any depth", () => {
    expect(pathIsExcluded("packages/core/test/fixtures/gitleaks-report.json", exclude)).toBe(true);
    expect(pathIsExcluded("a/b/fixtures/c/d.ts", exclude)).toBe(true);
  });

  it("matches a multi-segment prefix", () => {
    expect(pathIsExcluded("packages/core/test/integration/x.test.ts", ["packages/core/test"])).toBe(
      true,
    );
  });

  it("never matches a substring of a segment", () => {
    expect(pathIsExcluded("myfixtures/toy/Dockerfile", exclude)).toBe(false);
    expect(pathIsExcluded("packages/fixtures-x/y.ts", exclude)).toBe(false);
    // "fixtures" must not match "packages/core/test" (different segments).
    expect(pathIsExcluded("packages/core/test/a.ts", exclude)).toBe(false);
  });

  it("does not let a shorter path be excluded by a longer entry", () => {
    // Entry "packages/core/test" must not match "packages/core" alone.
    expect(pathIsExcluded("packages/core", ["packages/core/test"])).toBe(false);
  });

  it("handles backslash input on the file side", () => {
    expect(pathIsExcluded("fixtures\\toy\\server.js", exclude)).toBe(true);
  });

  it("supports several entries at once", () => {
    const multi = ["fixtures", "packages/core/test"];
    expect(pathIsExcluded("fixtures/a", multi)).toBe(true);
    expect(pathIsExcluded("packages/core/test/a", multi)).toBe(true);
    expect(pathIsExcluded("packages/cli/src/index.ts", multi)).toBe(false);
  });

  it("ignores empty entries", () => {
    expect(pathIsExcluded("fixtures/a", ["", "fixtures"])).toBe(true);
    expect(pathIsExcluded("src/a.ts", [""])).toBe(false);
  });
});
