import { describe, expect, it } from "vitest";

import { aggregate, Finding, Severity } from "../src/index";

describe("core types", () => {
  it("validates a finding", () => {
    const finding = Finding.parse({
      id: "f1",
      controlId: "c1",
      title: "t",
      severity: "high",
      evidence: "e",
      source: "test",
    });
    expect(finding.severity).toBe("high");
  });

  it("rejects an unknown severity", () => {
    expect(Severity.safeParse("fatal").success).toBe(false);
  });
});

describe("verdict aggregation (scaffold rule)", () => {
  const base = {
    id: "f1",
    controlId: "c1",
    title: "t",
    evidence: "e",
    source: "test",
  };

  it("passes when only info/low/medium findings exist", () => {
    const verdict = aggregate("p", "t", [
      Finding.parse({ ...base, severity: "info" }),
      Finding.parse({ ...base, severity: "medium" }),
    ]);
    expect(verdict.passed).toBe(true);
    expect(verdict.findings).toHaveLength(2);
  });

  it("fails when a high or critical finding remains", () => {
    const verdict = aggregate("p", "t", [Finding.parse({ ...base, severity: "critical" })]);
    expect(verdict.passed).toBe(false);
  });
});
