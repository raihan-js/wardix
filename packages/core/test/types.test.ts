// Core engine types (task 1.1 refinement): Finding carries the
// confirmed/unconfirmed re-verification status; Severity is the shared unit.

import { describe, expect, it } from "vitest";

import { Finding, Severity } from "../src/index";

describe("Finding schema", () => {
  const base = {
    id: "f1",
    controlId: "SEC-T-01",
    title: "t",
    evidence: "e",
    source: "test",
  };

  it("validates a finding and defaults status to confirmed", () => {
    const finding = Finding.parse({ ...base, severity: "high" });
    expect(finding.severity).toBe("high");
    expect(finding.status).toBe("confirmed");
  });

  it("accepts an explicit unconfirmed status", () => {
    const finding = Finding.parse({ ...base, severity: "low", status: "unconfirmed" });
    expect(finding.status).toBe("unconfirmed");
  });

  it("rejects an unknown severity", () => {
    expect(Severity.safeParse("fatal").success).toBe(false);
  });

  it("rejects a finding without a control id", () => {
    const { controlId: _drop, ...rest } = { ...base, severity: "high" };
    expect(Finding.safeParse(rest).success).toBe(false);
  });
});
