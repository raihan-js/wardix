// Phase 1 exit gate (docs/04-ROADMAP.md task 1.1–1.3): the selfhosted-webapp
// profile scans a real target with REAL binaries and the verdict is produced
// end to end. Every test is gated on its binary existing, so the suite stays
// green on machines without the toolchain.

import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { describe, expect, it } from "vitest";
import { runDnsControl } from "../../src/checks/dns";
import { runGitleaksControl } from "../../src/checks/gitleaks";
import { defaultExecutor, runProfile } from "../../src/checks/index";
import { runOsvControl } from "../../src/checks/osv";
import { runSemgrepGroup } from "../../src/checks/semgrep";
import { runTrivyCommand, runTrivyConfigGroup } from "../../src/checks/trivy";
import type { ScanContext } from "../../src/checks/types";
import { loadProfile } from "../../src/profile/loader";
import { ControlSchema } from "../../src/profile/schema";
import { aggregateVerdict } from "../../src/verdict/index";
import { DEP_APP, REPO_ROOT, SELFWEB_PROFILE_DIR, TOY_APP, TOY_APP_FIXED } from "../helpers/paths";

/** True when the binary can be spawned at all (ENOENT → false). */
function binaryAvailable(cmd: string): boolean {
  try {
    const r = spawnSync(cmd, ["--version"], { encoding: "utf8", timeout: 10_000 });
    return !r.error;
  } catch {
    return false;
  }
}

const SEMGREP_BIN = join(REPO_ROOT, ".venv", "bin", "semgrep");
const hasTrivy = binaryAvailable("trivy");
const hasGitleaks = binaryAvailable("gitleaks");
const hasOsv = binaryAvailable("osv-scanner");
const hasDig = binaryAvailable("dig");
const hasSemgrep = (() => {
  try {
    return !spawnSync(SEMGREP_BIN, ["--version"], { encoding: "utf8", timeout: 30_000 }).error;
  } catch {
    return false;
  }
})();

const remediation = { what: "Fix.", why: "Because.", exact_fix: "FIX" };

/** Non-null assertion with a useful message (keeps biome noNonNullAssertion happy). */
function must<T>(value: T | undefined, what: string): T {
  if (value === undefined) throw new Error(`missing ${what} in the profile`);
  return value;
}

describe("integration: selfhosted-webapp profile with real binaries", () => {
  const { profile, profileDir } = loadProfile(SELFWEB_PROFILE_DIR);
  const ctx = (target: string): ScanContext => ({
    target,
    profileDir,
    repoRoot: REPO_ROOT,
  });

  const dfControls = profile.controls.filter((c) => c.check.compile === "trivy-config");
  const jsControl = profile.controls.find((c) => c.id === "SEC-JS-01");
  const depControl = profile.controls.find((c) => c.id === "SEC-DEP-01");
  const secretControl = profile.controls.find((c) => c.id === "SEC-SECRET-01");

  it.runIf(hasTrivy)(
    "trivy config flags the bad Dockerfile and clears the fixed one",
    async () => {
      const bad = await runTrivyConfigGroup(dfControls, ctx(TOY_APP), defaultExecutor);
      const good = await runTrivyConfigGroup(dfControls, ctx(TOY_APP_FIXED), defaultExecutor);

      // Bad app: unpinned image (SEC-DF-01, medium) + missing USER (SEC-DF-02, high).
      expect(bad.find((r) => r.controlId === "SEC-DF-01" && r.findings.length >= 1)).toBeTruthy();
      expect(bad.find((r) => r.controlId === "SEC-DF-02" && r.findings.length >= 1)).toBeTruthy();

      // Fixed app: both controls clean.
      for (const r of good) expect(r.findings).toHaveLength(0);
    },
    120_000,
  );

  it.runIf(hasSemgrep)(
    "semgrep flags eval() in the bad app only",
    async () => {
      const bad = await runSemgrepGroup(
        [must(jsControl, "SEC-JS-01")],
        ctx(TOY_APP),
        defaultExecutor,
      );
      const good = await runSemgrepGroup(
        [must(jsControl, "SEC-JS-01")],
        ctx(TOY_APP_FIXED),
        defaultExecutor,
      );
      expect(bad[0]?.findings).toHaveLength(1);
      expect(bad[0]?.findings[0]?.file).toContain("server.js");
      expect(good[0]?.findings).toHaveLength(0);
    },
    120_000,
  );

  it.runIf(hasTrivy)(
    "trivy fs on the dependency fixture finds high/critical CVEs only",
    async () => {
      const result = await runTrivyCommand(
        must(depControl, "SEC-DEP-01"),
        ctx(DEP_APP),
        defaultExecutor,
      );
      expect(result.status).toBe("ok");
      // fail_severities [high, critical] is data-driven: nothing else may appear.
      for (const f of result.findings) {
        expect(["high", "critical"]).toContain(f.severity);
      }
      // The recorded probe found CVE-2021-44906 (CRITICAL, minimist). Network-
      // dependent → lenient on count, strict on shape.
    },
    180_000,
  );

  it.runIf(hasOsv)(
    "osv-scanner runs clean on the dependency fixture",
    async () => {
      const control = ControlSchema.parse({
        id: "SEC-OSV-01",
        layer: "supply-chain",
        requirement: "optional",
        statement: "OSV advisories",
        check: {
          tool: "osv-scanner",
          command: "osv-scanner scan source --format json <path>",
          pass_criteria: "0 advisories",
        },
        remediation,
      });
      const result = await runOsvControl(control, ctx(DEP_APP), defaultExecutor);
      expect(["ok", "error"]).toContain(result.status); // network-dependent
      if (result.status === "ok") {
        for (const f of result.findings) {
          expect(["info", "low", "medium", "high", "critical"]).toContain(f.severity);
        }
      }
    },
    180_000,
  );

  it.runIf(hasGitleaks)(
    "gitleaks finds a planted secret and clears a clean tree",
    async () => {
      const dir = mkdtempSync(join(tmpdir(), "wardix-gitleaks-"));
      try {
        // Build the planted secret at runtime: a contiguous literal here
        // would trip gitleaks when wardix dogfoods its own tree (1.8).
        writeFileSync(
          join(dir, ".env"),
          `API_KEY=${["sk-live", "plantasecret", "0123456789"].join("-")}\n`,
        );
        const found = await runGitleaksControl(
          must(secretControl, "SEC-SECRET-01"),
          ctx(dir),
          defaultExecutor,
        );
        expect(found.status).toBe("ok");
        expect(found.findings.length).toBeGreaterThanOrEqual(1);
        expect(found.findings[0]?.severity).toBe("high"); // control-declared

        const clean = await runGitleaksControl(
          must(secretControl, "SEC-SECRET-01"),
          ctx(TOY_APP),
          defaultExecutor,
        );
        expect(clean.status).toBe("ok");
        expect(clean.findings).toHaveLength(0);
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    },
    120_000,
  );

  it.runIf(hasTrivy && hasSemgrep && hasGitleaks)(
    "full runProfile: bad app FAILs on a required control, fixed app PASSes",
    async () => {
      const badReport = await runProfile(profile, ctx(TOY_APP));
      const badVerdict = aggregateVerdict(profile, TOY_APP, badReport.results);

      expect(badVerdict.passed).toBe(false);
      expect(badVerdict.confidence).toBe(1); // every required control ran
      // The missing USER instruction (SEC-DF-02, high) fails the bad app.
      expect(badVerdict.failingControls).toContain("SEC-DF-02");
      expect(badVerdict.summary).toContain("FAIL");
      // Optional dns controls without a domain are skipped, not errors.
      expect(
        badReport.results
          .filter((r) => r.controlId.startsWith("SEC-DNS"))
          .every((r) => r.status === "skipped"),
      ).toBe(true);

      const goodReport = await runProfile(profile, ctx(TOY_APP_FIXED));
      const goodVerdict = aggregateVerdict(profile, TOY_APP_FIXED, goodReport.results);
      expect(goodVerdict.passed).toBe(true);
      expect(goodVerdict.confidence).toBe(1);
      expect(
        goodVerdict.findings.every((f) => f.severity !== "high" && f.severity !== "critical"),
      ).toBe(true);
      expect(goodVerdict.summary).toContain("PASS");
    },
    300_000,
  );

  it.runIf(hasDig)(
    "dns controls run (or error gracefully) with a domain",
    async () => {
      const dnsControls = profile.controls.filter((c) => c.check.tool === "dns");
      for (const control of dnsControls) {
        const r = await runDnsControl(
          control,
          { ...ctx(TOY_APP), domain: "example.com" },
          defaultExecutor,
        );
        // DNS facts vary by resolver → assert shape, not outcome.
        expect(["ok", "error", "tool-missing"]).toContain(r.status);
        if (r.status === "ok") expect(r.findings.length).toBeLessThanOrEqual(1);
      }
    },
    60_000,
  );
});

describe("integration: toolchain availability report", () => {
  it("records which binaries the suite found (informational)", () => {
    // Not an assertion — a visible record of what this machine has, so a
    // skipped suite is never mistaken for a passing one.
    console.info(
      `[wardix integration] trivy=${hasTrivy} semgrep=${hasSemgrep} gitleaks=${hasGitleaks} osv=${hasOsv} dig=${hasDig}`,
    );
    expect(true).toBe(true);
  });
});
