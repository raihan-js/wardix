// Task 2.5 — correlation engine rules (docs/01-ARCHITECTURE "risk stories"):
//
//   fires  = EVERY requirement satisfied by >= 1 CONFIRMED finding
//            AND the matched findings span >= minSources distinct tools,
//   additive = pure function over findings — it never touches the verdict
//            (the CLI/MCP response contracts are covered in their own tests).

import { describe, expect, it } from "vitest";
import {
  BUILTIN_CORRELATION_RULES,
  CorrelationRule,
  type CorrelationRule as CorrelationRuleT,
  evaluateCorrelations,
} from "../../src/correlate/index";
import type { Finding } from "../../src/types";

function finding(overrides: Partial<Finding> & { controlId: string }): Finding {
  return {
    id: `f-${overrides.controlId}`,
    title: "test finding",
    severity: "high",
    evidence: "evidence",
    source: "test",
    status: "confirmed",
    ...overrides,
  };
}

/** The three toy findings that make the container story fire (2 tools). */
function containerFindings(): Finding[] {
  return [
    finding({
      controlId: "TOY-DF-01",
      source: "trivy",
      severity: "medium",
      title: "base image not pinned",
    }),
    finding({
      controlId: "TOY-DF-02",
      source: "trivy",
      severity: "high",
      title: "runs as root",
    }),
    finding({
      controlId: "TOY-JS-01",
      source: "semgrep",
      severity: "high",
      title: "eval() call site",
    }),
  ];
}

function customRule(overrides: Partial<CorrelationRuleT> & { id: string }): CorrelationRuleT {
  return {
    title: "custom story",
    story: "custom narrative",
    minSources: 2,
    requirements: [{ controlIds: ["X-1"] }, { controlIds: ["X-2"] }],
    ...overrides,
  };
}

describe("evaluateCorrelations — built-in library", () => {
  it("ships exactly three rules with unique ids and a >=2 source guard", () => {
    expect(BUILTIN_CORRELATION_RULES).toHaveLength(3);
    const ids = BUILTIN_CORRELATION_RULES.map((r) => r.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const rule of BUILTIN_CORRELATION_RULES) {
      expect(rule.minSources).toBeGreaterThanOrEqual(2);
      expect(rule.requirements.length).toBeGreaterThanOrEqual(2);
    }
  });

  it("fires the container story when the findings corroborate across tools", () => {
    const fired = evaluateCorrelations(containerFindings());
    expect(fired).toHaveLength(1);
    const story = fired[0];
    expect(story.id).toBe("corr-container-escalation");
    expect(story.severity).toBe("high"); // max across matched findings
    expect(story.sources).toEqual(["semgrep", "trivy"]);
    expect(story.controlIds).toEqual(["TOY-DF-01", "TOY-DF-02", "TOY-JS-01"]);
    expect(story.findingIds).toHaveLength(3);
    // findingIds are sorted even when insertion order disagrees.
    expect(story.findingIds).toEqual([...story.findingIds].sort());
  });

  it("does not fire while a requirement is unmet (no eval finding)", () => {
    const findings = containerFindings().filter((f) => f.controlId !== "TOY-JS-01");
    expect(evaluateCorrelations(findings)).toEqual([]);
  });

  it("excludes unconfirmed findings — a story must be re-proven too", () => {
    const findings = containerFindings().map((f) =>
      f.controlId === "TOY-JS-01" ? { ...f, status: "unconfirmed" as const } : f,
    );
    expect(evaluateCorrelations(findings)).toEqual([]);
  });

  it("the story severity is the max across matched findings", () => {
    const findings = containerFindings().map((f) =>
      f.controlId === "TOY-JS-01" ? { ...f, severity: "critical" as const } : f,
    );
    const fired = evaluateCorrelations(findings);
    expect(fired).toHaveLength(1);
    expect(fired[0].severity).toBe("critical");
  });

  it("fires the secret+dep story on gitleaks + trivy evidence", () => {
    const findings = [
      finding({ controlId: "SEC-SECRET-01", source: "gitleaks", severity: "high" }),
      finding({ controlId: "SEC-DEP-01", source: "trivy", severity: "critical" }),
    ];
    const fired = evaluateCorrelations(findings);
    expect(fired).toHaveLength(1);
    expect(fired[0].id).toBe("corr-secret-dep");
    expect(fired[0].sources).toEqual(["gitleaks", "trivy"]);
  });

  it("the dep requirement needs high severity (minSeverity floor)", () => {
    const findings = [
      finding({ controlId: "SEC-SECRET-01", source: "gitleaks", severity: "high" }),
      finding({ controlId: "SEC-DEP-01", source: "trivy", severity: "medium" }),
    ];
    expect(evaluateCorrelations(findings)).toEqual([]);
  });

  it("fires the mail-spoof story on dns + gitleaks evidence", () => {
    const findings = [
      finding({ controlId: "SEC-DNS-01", source: "dns", severity: "medium" }),
      finding({ controlId: "SEC-DNS-02", source: "dns", severity: "medium" }),
      finding({ controlId: "SEC-SECRET-01", source: "gitleaks", severity: "high" }),
    ];
    const fired = evaluateCorrelations(findings);
    expect(fired).toHaveLength(1);
    expect(fired[0].id).toBe("corr-mail-spoof");
    expect(fired[0].sources).toEqual(["dns", "gitleaks"]);
    expect(fired[0].severity).toBe("high");
  });

  it("empty findings produce no correlations", () => {
    expect(evaluateCorrelations([])).toEqual([]);
  });
});

describe("evaluateCorrelations — custom rules + guards", () => {
  const twoSourceFindings = [
    finding({ controlId: "X-1", source: "trivy" }),
    finding({ controlId: "X-2", source: "semgrep" }),
  ];

  it("custom rules REPLACE the built-in library", () => {
    // The same findings that fire corr-container-escalation ...
    expect(evaluateCorrelations(containerFindings()).length).toBe(1);
    // ... fire nothing under a custom rule that cannot match.
    expect(
      evaluateCorrelations(containerFindings(), [
        customRule({
          id: "corr-never",
          requirements: [{ controlIds: ["NOPE-1"] }, { controlIds: ["NOPE-2"] }],
        }),
      ]),
    ).toEqual([]);
  });

  it("the structural guard blocks single-source stories", () => {
    const oneSource = [
      finding({ controlId: "X-1", source: "solo" }),
      finding({ controlId: "X-2", source: "solo" }),
    ];
    expect(evaluateCorrelations(oneSource, [customRule({ id: "corr-solo" })])).toEqual([]);
    // Two distinct tools → the same rule fires.
    expect(evaluateCorrelations(twoSourceFindings, [customRule({ id: "corr-solo" })])).toHaveLength(
      1,
    );
  });

  it("minSeverity floors a requirement", () => {
    const rule = customRule({
      id: "corr-floor",
      requirements: [{ controlIds: ["X-1"] }, { controlIds: ["X-2"], minSeverity: "high" }],
    });
    const low = [
      finding({ controlId: "X-1", source: "trivy" }),
      finding({ controlId: "X-2", source: "semgrep", severity: "low" }),
    ];
    expect(evaluateCorrelations(low, [rule])).toEqual([]);
    expect(evaluateCorrelations(twoSourceFindings, [rule])).toHaveLength(1);
  });

  it("titleIncludes/evidenceIncludes match case-insensitively", () => {
    const rule = customRule({
      id: "corr-text",
      requirements: [{ titleIncludes: "ROOT" }, { evidenceIncludes: "dockerfile:2" }],
    });
    const findings = [
      finding({ controlId: "X-1", source: "trivy", title: "runs as root" }),
      finding({ controlId: "X-2", source: "semgrep", evidence: "Dockerfile:2" }),
    ];
    expect(evaluateCorrelations(findings, [rule])).toHaveLength(1);
  });

  it("output is deterministic: severity desc beats id order", () => {
    const rules = [
      customRule({
        id: "zzz-high",
        requirements: [{ controlIds: ["X-1"] }, { controlIds: ["X-2"] }],
      }),
      customRule({
        id: "aaa-crit",
        requirements: [{ controlIds: ["X-3"] }, { controlIds: ["X-4"] }],
      }),
    ];
    const findings = [
      finding({ controlId: "X-1", source: "trivy", severity: "high" }),
      finding({ controlId: "X-2", source: "semgrep", severity: "high" }),
      finding({ controlId: "X-3", source: "trivy", severity: "critical" }),
      finding({ controlId: "X-4", source: "semgrep", severity: "medium" }),
    ];
    const fired = evaluateCorrelations(findings, rules);
    expect(fired.map((c) => c.id)).toEqual(["aaa-crit", "zzz-high"]);
    expect(fired[0].severity).toBe("critical");
  });

  it("equal severity ties break on rule id ascending", () => {
    const rules = [
      customRule({ id: "zzz", requirements: [{ controlIds: ["X-1"] }, { controlIds: ["X-2"] }] }),
      customRule({ id: "aaa", requirements: [{ controlIds: ["X-1"] }, { controlIds: ["X-2"] }] }),
    ];
    const fired = evaluateCorrelations(twoSourceFindings, rules);
    expect(fired.map((c) => c.id)).toEqual(["aaa", "zzz"]);
  });
});

describe("CorrelationRule schema", () => {
  it("rejects a requirement with no criterion (it would match everything)", () => {
    expect(() =>
      CorrelationRule.parse({
        id: "corr-bad",
        title: "t",
        story: "s",
        requirements: [{}, { controlIds: ["X-1"] }],
      }),
    ).toThrow();
  });

  it("rejects fewer than two requirements and a single-source floor", () => {
    expect(() =>
      CorrelationRule.parse({
        id: "corr-bad",
        title: "t",
        story: "s",
        requirements: [{ controlIds: ["X-1"] }],
      }),
    ).toThrow();
    expect(() =>
      CorrelationRule.parse({
        id: "corr-bad",
        title: "t",
        story: "s",
        minSources: 1,
        requirements: [{ controlIds: ["X-1"] }, { controlIds: ["X-2"] }],
      }),
    ).toThrow();
  });

  it("defaults minSources to 2 when omitted", () => {
    const parsed = CorrelationRule.parse({
      id: "corr-ok",
      title: "t",
      story: "s",
      requirements: [{ controlIds: ["X-1"] }, { controlIds: ["X-2"] }],
    });
    expect(parsed.minSources).toBe(2);
  });
});
