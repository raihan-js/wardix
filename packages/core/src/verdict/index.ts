import type { Finding, Verdict } from "../types";

// Phase 1.3: real aggregation + deterministic re-run rule (docs/07 task 1.3).
// Scaffold rule: a verdict passes unless a high/critical finding remains.

export function aggregate(profile: string, target: string, findings: readonly Finding[]): Verdict {
  return {
    profile,
    target,
    passed: findings.every((f) => f.severity !== "high" && f.severity !== "critical"),
    findings: [...findings],
    generatedAt: new Date().toISOString(),
  };
}
