// Task 1.1 — ProfileSchema / CheckSchema behaviour. Criteria are data: the
// schema is the gate every profile.yaml must pass (AGENTS.md).

import { describe, expect, it } from "vitest";

import { CheckSchema, ControlSchema, ProfileSchema } from "../../src/profile/schema";

const remediation = {
  what: "Fix it.",
  why: "Because.",
  exact_fix: "exact fix text",
};

function control(overrides: Record<string, unknown> = {}) {
  return {
    id: "SEC-T-01",
    layer: "tool",
    requirement: "required",
    statement: "A statement.",
    check: {
      tool: "gitleaks",
      command: "gitleaks detect --no-git --source <path> --report-format json",
      pass_criteria: "0 detected secrets",
    },
    remediation,
    ...overrides,
  };
}

function profile(controls: unknown[]) {
  return {
    profile: "selfhosted-web",
    version: 0.1,
    app_type: "small self-hosted web app",
    controls,
  };
}

describe("CheckSchema", () => {
  it("accepts a command-style control", () => {
    expect(CheckSchema.safeParse(control().check).success).toBe(true);
  });

  it("accepts a compile trivy-config control with rule.kind", () => {
    const check = {
      tool: "trivy",
      compile: "trivy-config",
      target: "dockerfile",
      rule: { kind: "dockerfile-image-pinned" },
      pass_criteria: "pinned",
    };
    expect(CheckSchema.safeParse(check).success).toBe(true);
  });

  it("accepts a dns control with rule.kind and no command", () => {
    const check = {
      tool: "dns",
      rule: { kind: "spf-record" },
      pass_criteria: "v=spf1 present",
    };
    expect(CheckSchema.safeParse(check).success).toBe(true);
  });

  it("rejects compile without rule.kind", () => {
    const check = {
      tool: "trivy",
      compile: "trivy-config",
      pass_criteria: "pinned",
    };
    expect(CheckSchema.safeParse(check).success).toBe(false);
  });

  it("rejects compile and command together (mutually exclusive)", () => {
    const check = {
      tool: "semgrep",
      compile: "semgrep",
      rule: { kind: "no-eval" },
      command: "semgrep --config x <path>",
      pass_criteria: "0 eval",
    };
    expect(CheckSchema.safeParse(check).success).toBe(false);
  });

  it("rejects compile:trivy-config on a non-trivy tool", () => {
    const check = {
      tool: "semgrep",
      compile: "trivy-config",
      rule: { kind: "dockerfile-image-pinned" },
      pass_criteria: "pinned",
    };
    expect(CheckSchema.safeParse(check).success).toBe(false);
  });

  it("rejects a non-dns tool without command or compile", () => {
    const check = { tool: "gitleaks", pass_criteria: "0 secrets" };
    expect(CheckSchema.safeParse(check).success).toBe(false);
  });

  it("rejects an unknown tool", () => {
    const check = { tool: "nmap", command: "nmap <path>", pass_criteria: "ok" };
    expect(CheckSchema.safeParse(check).success).toBe(false);
  });

  it("accepts the optional severity field and rejects unknown severities", () => {
    const base = control().check as Record<string, unknown>;
    expect(CheckSchema.safeParse({ ...base, severity: "high" }).success).toBe(true);
    expect(CheckSchema.safeParse({ ...base, severity: "fatal" }).success).toBe(false);
  });

  it("accepts fail_severities as severity names", () => {
    const base = control().check as Record<string, unknown>;
    expect(CheckSchema.safeParse({ ...base, fail_severities: ["high", "critical"] }).success).toBe(
      true,
    );
  });
});

describe("ControlSchema", () => {
  it("rejects lower-case control ids", () => {
    expect(ControlSchema.safeParse(control({ id: "sec-t-01" })).success).toBe(false);
  });

  it("rejects an unknown layer", () => {
    expect(ControlSchema.safeParse(control({ layer: "vibes" })).success).toBe(false);
  });

  it("rejects an unknown requirement", () => {
    expect(ControlSchema.safeParse(control({ requirement: "maybe" })).success).toBe(false);
  });

  it("accepts verify_after_fix pointing at an existing control (validated at profile level)", () => {
    expect(ControlSchema.safeParse(control({ verify_after_fix: "SEC-T-01" })).success).toBe(true);
  });
});

describe("ProfileSchema", () => {
  it("accepts a valid profile with self-referencing verify_after_fix", () => {
    const parsed = ProfileSchema.parse(profile([control({ verify_after_fix: "SEC-T-01" })]));
    expect(parsed.profile).toBe("selfhosted-web");
    expect(parsed.controls).toHaveLength(1);
  });

  it("rejects an empty control list", () => {
    expect(ProfileSchema.safeParse(profile([])).success).toBe(false);
  });

  it("rejects a non-slug profile id", () => {
    expect(
      ProfileSchema.safeParse({ ...profile([control()]), profile: "SelfHosted" }).success,
    ).toBe(false);
  });

  it("rejects duplicate control ids", () => {
    expect(ProfileSchema.safeParse(profile([control(), control()])).success).toBe(false);
  });

  it("rejects verify_after_fix pointing at a control that does not exist", () => {
    const p = profile([control({ id: "SEC-A-01", verify_after_fix: "SEC-B-01" })]);
    expect(ProfileSchema.safeParse(p).success).toBe(false);
  });

  it("accepts verify_after_fix across distinct controls", () => {
    const other = control({ id: "SEC-B-01" });
    expect(
      ProfileSchema.safeParse(profile([control({ verify_after_fix: "SEC-B-01" }), other])).success,
    ).toBe(true);
  });

  it("accepts a verdict confidence_thresholds block", () => {
    const p = { ...profile([control()]), verdict: { confidence_thresholds: { pass: 1.0 } } };
    expect(ProfileSchema.safeParse(p).success).toBe(true);
  });
});
