// Task 1.8 (dogfood) — scan.exclude matcher unit tests. The matcher is the
// engine-level, tool-agnostic filter that keeps test data (fixtures, planted
// secrets) out of the repo's own profile scan. Pure path logic; the pipeline
// wiring is covered in runProfile.test.ts. toolFileToTarget (task 2.5)
// normalises tool-reported paths to target-relative coordinates.

import { describe, expect, it } from "vitest";
import { normalizePath, pathIsExcluded, toolFileToTarget } from "../../src/checks/exclude";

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

describe("toolFileToTarget (task 2.5 coordinate fix)", () => {
  // The helper must be CWD-independent in its assertions: relative inputs
  // resolve against process.cwd() on BOTH sides, so the inside/outside
  // outcome does not depend on where the tests run.

  it("expresses an absolute path inside the target as target-relative", () => {
    expect(toolFileToTarget("/repo/fixtures/x/.env", "/repo/fixtures/x")).toBe(".env");
    expect(toolFileToTarget("/repo/fixtures/x/sub/deep.lock", "/repo/fixtures/x")).toBe(
      "sub/deep.lock",
    );
  });

  it("keeps an absolute path outside the target unchanged", () => {
    expect(toolFileToTarget("/repo/other/x.lock", "/repo/fixtures/x")).toBe("/repo/other/x.lock");
  });

  it("resolves a CWD-relative path against the CWD, not the target (the 2.5 bug)", () => {
    // gitleaks/semgrep shape: relative target "fixtures/secret-dep-app",
    // tool reports "fixtures/secret-dep-app/.env". Resolving the file
    // against the TARGET double-counts the prefix and the finding looks
    // like it lives under fixtures/ again; resolving against the CWD puts
    // it inside the target at ".env".
    expect(toolFileToTarget("fixtures/secret-dep-app/.env", "fixtures/secret-dep-app")).toBe(
      ".env",
    );
  });

  it("keeps a CWD-relative path outside the target unchanged", () => {
    expect(toolFileToTarget("other/x.lock", "fixtures/x")).toBe("other/x.lock");
  });

  it("leaves already target-relative paths untouched (trivy shape)", () => {
    expect(toolFileToTarget("package-lock.json", "/scan/target")).toBe("package-lock.json");
    expect(toolFileToTarget("sub/x.lock", "fixtures/x")).toBe("sub/x.lock");
  });

  it("passes undefined and empty strings through (unlocatable findings stay unlocatable)", () => {
    expect(toolFileToTarget(undefined, "/t")).toBeUndefined();
    expect(toolFileToTarget("", "/t")).toBe("");
  });

  it("treats a file equal to the target as unchanged", () => {
    expect(toolFileToTarget("/repo/fixtures/x", "/repo/fixtures/x")).toBe("/repo/fixtures/x");
  });
});
