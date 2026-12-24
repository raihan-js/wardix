// Task 1.3 — verdict engine rules (docs/01-ARCHITECTURE §(b) stage 4,
// §(d) re-verification; scoring math is [A] owner policy):
//
//   passed     = no CONFIRMED high/critical finding on a REQUIRED control.
//   confidence = required controls that ran ok / total required.
//   unconfirmed / optional findings are reported but never fail.

import { describe, expect, it } from "vitest";
import type { ControlRunResult } from "../../src/checks/types";
import { type Profile, ProfileSchema } from "../../src/profile/schema";
import type { Finding } from "../../src/types";
import { aggregateVerdict, verifyAfterFix } from "../../src/verdict/index";

function profileWith(
  controls: Array<{ id: string; requirement?: "required" | "optional" | "acceptable-risk" }>,
): Profile {
  return ProfileSchema.parse({
    profile: "verdict-test",
    version: 0.1,
    app_type: "test",
    controls: controls.map((c) => ({
      id: c.id,
      layer: "tool",
      requirement: c.requirement ?? "required",
      statement: `Statement for ${c.id}.`,
      check: {
        tool: "gitleaks",
        command: "gitleaks detect --no-git --source <path> --report-format json",
        pass_criteria: "0 findings",
      },
      remediation: { what: "Fix.", why: "Because.", exact_fix: "FIX" },
    })),
    verdict: { confidence_thresholds: { pass: 1.0 } },
  });
}

function finding(
  controlId: string,
  severity: Finding["severity"],
  status: Finding["status"] = "confirmed",
): Finding {
  return {
    id: `${controlId}-f`,
    controlId,
    title: `finding on ${controlId}`,
    severity,
    evidence: "e",
    source: "test",
    status,
  };
}

function result(
  controlId: string,
  findings: Finding[] = [],
  status: ControlRunResult["status"] = "ok",
): ControlRunResult {
  return { controlId, tool: "gitleaks", status, findings, durationMs: 1 };
}

describe("aggregateVerdict", () => {
  it("passes when every required control ran clean", () => {
    const profile = profileWith([{ id: "SEC-A-01" }, { id: "SEC-B-01" }]);
    const verdict = aggregateVerdict(profile, "/t", [result("SEC-A-01"), result("SEC-B-01")]);
    expect(verdict.passed).toBe(true);
    expect(verdict.confidence).toBe(1);
    expect(verdict.failingControls).toEqual([]);
    expect(verdict.summary).toContain("PASS");
  });

  it("fails on a confirmed high finding on a required control", () => {
    const profile = profileWith([{ id: "SEC-A-01" }]);
    const verdict = aggregateVerdict(profile, "/t", [
      result("SEC-A-01", [finding("SEC-A-01", "high")]),
    ]);
    expect(verdict.passed).toBe(false);
    expect(verdict.failingControls).toEqual(["SEC-A-01"]);
    expect(verdict.summary).toContain("SEC-A-01");
    expect(verdict.summary).toContain("FAIL");
  });

  it("fails on a confirmed critical finding too", () => {
    const profile = profileWith([{ id: "SEC-A-01" }]);
    const verdict = aggregateVerdict(profile, "/t", [
      result("SEC-A-01", [finding("SEC-A-01", "critical")]),
    ]);
    expect(verdict.passed).toBe(false);
  });

  it("medium/low/info findings on required controls do not fail", () => {
    const profile = profileWith([{ id: "SEC-A-01" }]);
    const verdict = aggregateVerdict(profile, "/t", [
      result("SEC-A-01", [
        finding("SEC-A-01", "medium"),
        finding("SEC-A-01", "low"),
        finding("SEC-A-01", "info"),
      ]),
    ]);
    expect(verdict.passed).toBe(true);
    expect(verdict.findings).toHaveLength(3); // still reported
  });

  it("unconfirmed findings never fail the verdict", () => {
    const profile = profileWith([{ id: "SEC-A-01" }]);
    const verdict = aggregateVerdict(profile, "/t", [
      result("SEC-A-01", [finding("SEC-A-01", "critical", "unconfirmed")]),
    ]);
    expect(verdict.passed).toBe(true);
    expect(verdict.failingControls).toEqual([]);
    expect(verdict.notes.some((n) => n.includes("did not reproduce"))).toBe(true);
  });

  it("high findings on OPTIONAL controls are reported but do not fail", () => {
    const profile = profileWith([
      { id: "SEC-A-01" },
      { id: "SEC-OPT-01", requirement: "optional" },
    ]);
    const verdict = aggregateVerdict(profile, "/t", [
      result("SEC-A-01"),
      result("SEC-OPT-01", [finding("SEC-OPT-01", "high")]),
    ]);
    expect(verdict.passed).toBe(true);
    expect(verdict.findings).toHaveLength(1);
    expect(verdict.notes.some((n) => n.includes("optional"))).toBe(true);
  });

  it("a required control that did not run lowers confidence and adds a note", () => {
    const profile = profileWith([{ id: "SEC-A-01" }, { id: "SEC-B-01" }]);
    const verdict = aggregateVerdict(profile, "/t", [
      result("SEC-A-01"),
      result("SEC-B-01", [], "tool-missing"),
    ]);
    expect(verdict.confidence).toBe(0.5);
    expect(verdict.passed).toBe(true); // no confirmed finding → still passes
    expect(verdict.notes.some((n) => n.includes("SEC-B-01") && n.includes("tool-missing"))).toBe(
      true,
    );
    expect(verdict.summary).toContain("50%");
    // Below the profile's pass threshold (1.0) → provisional note.
    expect(verdict.notes.some((n) => n.includes("provisional"))).toBe(true);
  });

  it("an errored required control is a note, not a failure", () => {
    const profile = profileWith([{ id: "SEC-A-01" }]);
    const verdict = aggregateVerdict(profile, "/t", [result("SEC-A-01", [], "error")]);
    expect(verdict.confidence).toBe(0);
    expect(verdict.passed).toBe(true);
    expect(verdict.notes.length).toBeGreaterThan(0);
  });

  it("a missing result for a required control is noted", () => {
    const profile = profileWith([{ id: "SEC-A-01" }]);
    const verdict = aggregateVerdict(profile, "/t", []);
    expect(verdict.passed).toBe(true);
    expect(verdict.notes.some((n) => n.includes("did not run"))).toBe(true);
  });

  it("a profile with no required controls has confidence 1", () => {
    const profile = profileWith([{ id: "SEC-OPT-01", requirement: "acceptable-risk" }]);
    const verdict = aggregateVerdict(profile, "/t", [
      result("SEC-OPT-01", [finding("SEC-OPT-01", "critical")]),
    ]);
    expect(verdict.confidence).toBe(1);
    expect(verdict.passed).toBe(true);
  });

  it("carries profile identity into the verdict", () => {
    const profile = profileWith([{ id: "SEC-A-01" }]);
    const verdict = aggregateVerdict(profile, "/some/target", [result("SEC-A-01")]);
    expect(verdict.profile).toBe("verdict-test");
    expect(verdict.target).toBe("/some/target");
    expect(verdict.generatedAt).toMatch(/^\d{4}-\d{2}-\d{2}T/);
  });
});

describe("verifyAfterFix", () => {
  const profile = profileWith([{ id: "SEC-A-01" }, { id: "SEC-B-01" }]);

  it("verifies when the control re-ran ok with zero confirmed findings", () => {
    expect(verifyAfterFix(profile, "SEC-A-01", [result("SEC-A-01", [])]).verified).toBe(true);
  });

  it("does not verify while a confirmed finding remains", () => {
    const r = verifyAfterFix(profile, "SEC-A-01", [
      result("SEC-A-01", [finding("SEC-A-01", "high")]),
    ]);
    expect(r.verified).toBe(false);
    expect(r.reason).toContain("1 confirmed");
  });

  it("unconfirmed findings do not block verification (never proven)", () => {
    const r = verifyAfterFix(profile, "SEC-A-01", [
      result("SEC-A-01", [finding("SEC-A-01", "high", "unconfirmed")]),
    ]);
    expect(r.verified).toBe(true);
  });

  it("uses the LATEST result when several exist", () => {
    const r = verifyAfterFix(profile, "SEC-A-01", [
      result("SEC-A-01", [finding("SEC-A-01", "high")]), // before fix
      result("SEC-A-01", []), // after fix
    ]);
    expect(r.verified).toBe(true);
  });

  it("fails verification for an unknown control", () => {
    expect(verifyAfterFix(profile, "SEC-NOPE", [result("SEC-A-01")]).verified).toBe(false);
  });

  it("fails verification when the control has no result", () => {
    expect(verifyAfterFix(profile, "SEC-A-01", []).verified).toBe(false);
  });

  it("fails verification when the control errored", () => {
    const r = verifyAfterFix(profile, "SEC-A-01", [result("SEC-A-01", [], "error")]);
    expect(r.verified).toBe(false);
    expect(r.reason).toContain("error");
  });
});
