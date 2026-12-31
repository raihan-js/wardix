// Task 1.3 — the anti-soliloquizing test (roadmap task 1.3 exit): a finding
// injected into ONE pass of the pipeline must come out "unconfirmed" and be
// excluded from the verdict. runProfile() runs every control TWICE and
// reconciles by fingerprint (docs/01-ARCHITECTURE §(b) stage 4).

import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { runProfile } from "../../src/checks/index";
import type { ControlRunResult, Executor, ToolResult } from "../../src/checks/types";
import { parseProfileYaml } from "../../src/profile/loader";
import { aggregateVerdict, verifyAfterFix } from "../../src/verdict/index";
import { fixture, TOY_PROFILE_DIR } from "../helpers/paths";

/** Minimal profile with one trivy-fs command control (fake-executed). */
function profileWithDepControl() {
  const text = `
profile: fake-dep
version: 0.1
app_type: test
controls:
  - id: SEC-DEP-01
    layer: supply-chain
    requirement: required
    statement: "Known CVEs triaged"
    check:
      tool: trivy
      command: "trivy fs --format json <path>"
      pass_criteria: "0 CVEs"
    remediation:
      what: "Fix."
      why: "Because."
      exact_fix: "DO-X"
`;
  return parseProfileYaml(text);
}

const recordedTrivyFs = () => readFixture("trivy-fs.json");

function readFixture(name: string): string {
  return readFileSync(fixture(name), "utf8");
}

/** Inject one phantom CRITICAL vuln into a trivy fs JSON document. */
function withPhantom(json: string): string {
  const doc = JSON.parse(json) as {
    Results: Array<{ Vulnerabilities?: unknown[] }>;
  };
  doc.Results[0]?.Vulnerabilities?.push({
    VulnerabilityID: "CVE-PHANTOM-0001",
    Title: "Phantom advisory that does not reproduce",
    PkgName: "phantom",
    InstalledVersion: "1.0.0",
    FixedVersion: "1.0.1",
    Severity: "CRITICAL",
  });
  return JSON.stringify(doc);
}

describe("runProfile double-run reconciliation", () => {
  it("marks a pass-1-only finding unconfirmed and keeps real ones confirmed", async () => {
    const profile = profileWithDepControl();
    let call = 0;
    const exec: Executor = async (): Promise<ToolResult> => {
      call += 1;
      // Pass 1 carries the phantom; pass 2 is the recorded clean output.
      const stdout = call === 1 ? withPhantom(recordedTrivyFs()) : recordedTrivyFs();
      return { exitCode: 0, stdout, stderr: "", durationMs: 1 };
    };

    const report = await runProfile(
      profile,
      { target: "/t", profileDir: "/p" },
      { executor: exec },
    );

    expect(call).toBe(2); // every control runs twice
    const result = report.results.find((r) => r.controlId === "SEC-DEP-01");
    expect(result?.findings).toHaveLength(6); // 5 real + 1 phantom

    const phantom = result?.findings.find((f) => f.title.startsWith("CVE-PHANTOM-0001"));
    expect(phantom?.status).toBe("unconfirmed");

    const real = result?.findings.filter((f) => f.id !== phantom?.id);
    expect(real).toHaveLength(5);
    expect(real?.every((f) => f.status === "confirmed")).toBe(true);
  });

  it("a stable finding across both passes stays confirmed", async () => {
    const profile = profileWithDepControl();
    const exec: Executor = async () => ({
      exitCode: 0,
      stdout: recordedTrivyFs(),
      stderr: "",
      durationMs: 1,
    });
    const report = await runProfile(
      profile,
      { target: "/t", profileDir: "/p" },
      { executor: exec },
    );
    const result = report.results.find((r) => r.controlId === "SEC-DEP-01");
    expect(result?.findings).toHaveLength(5);
    expect(result?.findings.every((f) => f.status === "confirmed")).toBe(true);
  });

  it("the verdict excludes unconfirmed findings from pass/fail", async () => {
    const profile = profileWithDepControl();
    let call = 0;
    const exec: Executor = async (): Promise<ToolResult> => {
      call += 1;
      // Pass 1: phantom HIGH only. Pass 2: clean (no findings at all).
      const stdout =
        call === 1
          ? JSON.stringify({
              Results: [
                {
                  Vulnerabilities: [
                    {
                      VulnerabilityID: "CVE-PHANTOM-0002",
                      Title: "Ghost",
                      PkgName: "ghost",
                      InstalledVersion: "0.0.1",
                      FixedVersion: "0.0.2",
                      Severity: "HIGH",
                    },
                  ],
                },
              ],
            })
          : JSON.stringify({ Results: [] });
      return { exitCode: 0, stdout, stderr: "", durationMs: 1 };
    };

    const report = await runProfile(
      profile,
      { target: "/t", profileDir: "/p" },
      { executor: exec },
    );
    const verdict = aggregateVerdict(profile, "/t", report.results);

    // The ghost never reproduced → verdict still passes, note recorded.
    expect(verdict.passed).toBe(true);
    expect(verdict.findings).toHaveLength(1);
    expect(verdict.findings[0]?.status).toBe("unconfirmed");
    expect(verdict.notes.some((n) => n.includes("did not reproduce"))).toBe(true);
    expect(verdict.failingControls).toEqual([]);
  });

  it("runs every control of a profile exactly twice, in one report", async () => {
    const profile = parseProfileYaml(readFileSync(join(TOY_PROFILE_DIR, "profile.yaml"), "utf8"));
    const seen: string[] = [];
    const exec: Executor = async (cmd, args) => {
      seen.push([cmd, ...args].join(" "));
      // Toy profile: 2 trivy-config controls (ONE grouped invocation),
      // 1 semgrep control (ONE grouped invocation), 1 command control
      // (TOY-DEP-01, trivy fs) → 3 invocations per pass, 2 passes = 6.
      if (cmd === "trivy" && args[0] === "config") {
        return { exitCode: 0, stdout: readFixture("trivy-config.json"), stderr: "", durationMs: 1 };
      }
      if (cmd === "semgrep") {
        return {
          exitCode: 1,
          stdout: readFixture("semgrep-results.json"),
          stderr: "",
          durationMs: 1,
        };
      }
      return { exitCode: 0, stdout: readFixture("trivy-fs.json"), stderr: "", durationMs: 1 };
    };

    const report = await runProfile(
      profile,
      { target: "/t", profileDir: join(TOY_PROFILE_DIR) },
      { executor: exec },
    );
    expect(report.results).toHaveLength(profile.controls.length);
    expect(seen).toHaveLength(6); // 3 invocations × 2 passes
    expect(new Set(seen).size).toBe(3); // deterministic: same argv every time
  });
});

describe("verifyAfterFix integration", () => {
  it("verifies a fix once the control re-runs clean", () => {
    const profile = parseProfileYaml(readFileSync(join(TOY_PROFILE_DIR, "profile.yaml"), "utf8"));
    const fixed: ControlRunResult[] = [
      {
        controlId: "TOY-DF-02",
        tool: "trivy",
        status: "ok",
        findings: [],
        durationMs: 1,
      },
    ];
    expect(verifyAfterFix(profile, "TOY-DF-02", fixed).verified).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// scan.exclude (task 1.8 dogfood): profile data drops findings whose file
// lives under an excluded path — uniformly, on BOTH passes, before the
// reconciliation, so fingerprints stay comparable.
// ---------------------------------------------------------------------------

/** Profile with scan.exclude plus one trivy-fs control (fake-executed). */
function profileWithExclude() {
  return parseProfileYaml(`
profile: fake-exclude
version: 0.1
app_type: test
scan:
  exclude:
    - fixtures
controls:
  - id: SEC-DEP-01
    layer: supply-chain
    requirement: required
    statement: "Known CVEs triaged"
    check:
      tool: trivy
      command: "trivy fs --format json <path>"
      pass_criteria: "0 CVEs"
    remediation:
      what: "Fix."
      why: "Because."
      exact_fix: "DO-X"
`);
}

/** Two vuln blocks: one under fixtures/ (excluded), one at the root (kept). */
const mixedTreeTrivyFs = () =>
  JSON.stringify({
    Results: [
      {
        Target: "fixtures/dep-app/package-lock.json",
        Vulnerabilities: [
          {
            VulnerabilityID: "CVE-EX-0001",
            Title: "Fixture-only advisory",
            PkgName: "fixture-dep",
            InstalledVersion: "1.0.0",
            FixedVersion: "1.0.1",
            Severity: "HIGH",
          },
        ],
      },
      {
        Target: "package-lock.json",
        Vulnerabilities: [
          {
            VulnerabilityID: "CVE-EX-0002",
            Title: "Product advisory",
            PkgName: "product-dep",
            InstalledVersion: "2.0.0",
            FixedVersion: "2.0.1",
            Severity: "HIGH",
          },
        ],
      },
      {
        // No Target: an unlocatable finding must survive exclusion.
        Vulnerabilities: [
          {
            VulnerabilityID: "CVE-EX-0003",
            Title: "Unlocatable advisory",
            PkgName: "mystery",
            InstalledVersion: "0.1.0",
            FixedVersion: "0.1.1",
            Severity: "HIGH",
          },
        ],
      },
    ],
  });

describe("runProfile scan.exclude", () => {
  it("drops excluded findings on both passes and keeps the rest confirmed", async () => {
    const profile = profileWithExclude();
    let calls = 0;
    const exec: Executor = async (): Promise<ToolResult> => {
      calls += 1;
      return { exitCode: 0, stdout: mixedTreeTrivyFs(), stderr: "", durationMs: 1 };
    };

    const report = await runProfile(
      profile,
      { target: "/t", profileDir: "/p" },
      { executor: exec },
    );

    expect(calls).toBe(2); // exclusion happens after each pass, not instead of one
    const result = report.results.find((r) => r.controlId === "SEC-DEP-01");
    const titles = result?.findings.map((f) => f.title);
    expect(titles).toEqual(["CVE-EX-0002: Product advisory", "CVE-EX-0003: Unlocatable advisory"]);
    expect(result?.findings.every((f) => f.status === "confirmed")).toBe(true);
    expect(result?.status).toBe("ok");
    expect(result?.detail).toContain("1 finding(s) excluded by scan.exclude");
  });

  it("is a no-op when the profile declares no exclude", async () => {
    const profile = profileWithDepControl(); // no scan section
    const exec: Executor = async () => ({
      exitCode: 0,
      stdout: mixedTreeTrivyFs(),
      stderr: "",
      durationMs: 1,
    });
    const report = await runProfile(
      profile,
      { target: "/t", profileDir: "/p" },
      { executor: exec },
    );
    const result = report.results.find((r) => r.controlId === "SEC-DEP-01");
    expect(result?.findings).toHaveLength(3);
    expect(result?.detail).toBeUndefined();
  });

  // Task 2.5 (correlate-demos demo (b) missed on this): tools disagree
  // about path coordinates — gitleaks reports ABSOLUTE paths (whatever
  // --source resolved to), trivy reports target-relative ones. The central
  // matcher resolves every finding's file against the scan target first, so
  // a direct scan of an excluded directory keeps its own findings (they are
  // the point of the scan), while dogfood exclusions still drop.
  it("matches exclusions relative to the scan target", async () => {
    const profile = profileWithExclude();
    const vuln = (id: string, title: string) => ({
      VulnerabilityID: id,
      Title: title,
      PkgName: "p",
      InstalledVersion: "1.0.0",
      FixedVersion: "1.0.1",
      Severity: "HIGH",
    });
    const exec: Executor = async (): Promise<ToolResult> => ({
      exitCode: 0,
      stdout: JSON.stringify({
        Results: [
          // Absolute path INSIDE the target (gitleaks shape): kept.
          {
            Target: "/repo/fixtures/secret-dep-app/.env",
            Vulnerabilities: [vuln("CVE-TGT-0001", "Inside the target")],
          },
          // Absolute path OUTSIDE the target, under fixtures/: dropped.
          {
            Target: "/repo/other/fixtures/x.lock",
            Vulnerabilities: [vuln("CVE-TGT-0002", "Outside the target")],
          },
          // Relative path with a fixtures segment INSIDE the target: the
          // nested fixtures/ is still test data — dropped.
          {
            Target: "fixtures/nested.lock",
            Vulnerabilities: [vuln("CVE-TGT-0003", "Nested fixtures")],
          },
        ],
      }),
      stderr: "",
      durationMs: 1,
    });

    const report = await runProfile(
      profile,
      { target: "/repo/fixtures/secret-dep-app", profileDir: "/p" },
      { executor: exec },
    );

    const result = report.results.find((r) => r.controlId === "SEC-DEP-01");
    expect(result?.findings.map((f) => f.title)).toEqual(["CVE-TGT-0001: Inside the target"]);
    expect(result?.findings.every((f) => f.status === "confirmed")).toBe(true);
    expect(result?.detail).toContain("2 finding(s) excluded by scan.exclude");
  });
});
