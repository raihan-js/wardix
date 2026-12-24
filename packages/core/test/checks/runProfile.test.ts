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
