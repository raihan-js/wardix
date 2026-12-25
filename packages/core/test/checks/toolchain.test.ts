// Task 1.5 — toolchain detection. Shape is asserted unconditionally; the
// availability assertions are gated on the binaries this machine actually
// has (same pattern as test/integration), so the suite stays green on a
// machine without the full scanner toolchain.

import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { join } from "node:path";

import { describe, expect, it } from "vitest";
import { resolveSemgrepBinary } from "../../src/checks/semgrep";
import { detectToolchain } from "../../src/checks/toolchain";
import { findVenvSemgrep } from "../../src/checks/venv";
import { REPO_ROOT } from "../helpers/paths";

function onPath(cmd: string): boolean {
  const r = spawnSync(cmd, ["--version"], { encoding: "utf8", timeout: 10_000 });
  return !r.error;
}

// Mirror detectToolchain's resolution: prefer the repo venv semgrep.
const VENV_SEMGREP = join(REPO_ROOT, ".venv", "bin", "semgrep");
const hasSemgrep = existsSync(VENV_SEMGREP)
  ? !spawnSync(VENV_SEMGREP, ["--version"], { encoding: "utf8", timeout: 30_000 }).error
  : onPath("semgrep");

const hasTrivy = onPath("trivy");
const hasGitleaks = onPath("gitleaks");
const hasOsv = onPath("osv-scanner");
const hasDig = onPath("dig");

// Each detectToolchain call spawns 5+ subprocess probes (trivy / semgrep /
// gitleaks / osv-scanner / dig). Under the full parallel suite that exceeds
// vitest's 5 s default (measured 20 s+ under load); explicit timeout, same
// precedent as the wall e2e.
describe("detectToolchain", () => {
  it("probes all five deterministic tools", () => {
    const report = detectToolchain({ repoRoot: REPO_ROOT });
    expect(report.tools.map((t) => t.name)).toEqual([
      "trivy",
      "semgrep",
      "gitleaks",
      "osv-scanner",
      "dig",
    ]);
    for (const tool of report.tools) {
      expect(typeof tool.available).toBe("boolean");
      expect(typeof tool.binary).toBe("string");
      expect(tool.version === null || typeof tool.version === "string").toBe(true);
    }
    expect(typeof report.allAvailable).toBe("boolean");
  });

  it("availability matches what the machine actually has", () => {
    const report = detectToolchain({ repoRoot: REPO_ROOT });
    const byName = new Map(report.tools.map((t) => [t.name, t.available]));
    expect(byName.get("trivy")).toBe(hasTrivy);
    expect(byName.get("semgrep")).toBe(hasSemgrep);
    expect(byName.get("gitleaks")).toBe(hasGitleaks);
    expect(byName.get("osv-scanner")).toBe(hasOsv);
    expect(byName.get("dig")).toBe(hasDig);
  });

  it("prefers the repo venv semgrep when present (mirrors resolveSemgrepBinary)", () => {
    const report = detectToolchain({ repoRoot: REPO_ROOT });
    const semgrep = report.tools.find((t) => t.name === "semgrep");
    if (semgrep?.available && existsSync(VENV_SEMGREP)) {
      expect(semgrep.binary).toBe(VENV_SEMGREP);
    }
  });

  it("never throws for a bogus repoRoot", () => {
    const report = detectToolchain({ repoRoot: "/nonexistent/wardix-root" });
    expect(report.tools).toHaveLength(5);
  });

  it("finds the venv semgrep by walking up from cwd without repoRoot", () => {
    // vitest runs from the repo root; the walk-up must find the same venv
    // binary that the explicit repoRoot path finds.
    const report = detectToolchain();
    const semgrep = report.tools.find((t) => t.name === "semgrep");
    if (existsSync(VENV_SEMGREP)) {
      expect(semgrep?.binary).toBe(VENV_SEMGREP);
    }
  });
}, 120_000);

describe("findVenvSemgrep", () => {
  it("resolves via an explicit repoRoot", () => {
    if (existsSync(VENV_SEMGREP)) {
      expect(findVenvSemgrep(REPO_ROOT)).toBe(VENV_SEMGREP);
    }
  });

  it("walks up from a nested directory when repoRoot is absent", () => {
    if (existsSync(VENV_SEMGREP)) {
      const nested = join(REPO_ROOT, "packages", "core", "src");
      expect(findVenvSemgrep(undefined, nested)).toBe(VENV_SEMGREP);
    }
  });

  it("returns null when no venv exists up the tree", () => {
    // No .venv at /tmp or / — deterministic on this platform.
    expect(findVenvSemgrep(undefined, "/tmp")).toBeNull();
  });
});

describe("resolveSemgrepBinary", () => {
  it("finds the venv semgrep without an explicit repoRoot", () => {
    const binary = resolveSemgrepBinary({ target: "/tmp", profileDir: "/tmp" });
    if (existsSync(VENV_SEMGREP)) {
      expect(binary).toBe(VENV_SEMGREP);
    } else {
      expect(binary).toBe("semgrep");
    }
  });
});
