// Core engine types. The profile schema lives in ./profile/schema (task 1.1);
// the verdict schema in ./verdict/aggregate (task 1.3). A Finding is the unit
// every deterministic tool emits — and the unit the verdict re-verifies
// (docs/01-ARCHITECTURE §(b) stage 4: every user-visible finding is re-proven
// by deterministic re-runs).

import { z } from "zod";

export const Severity = z.enum(["info", "low", "medium", "high", "critical"]);
export type Severity = z.infer<typeof Severity>;

export const FindingStatus = z.enum(["confirmed", "unconfirmed"]);
export type FindingStatus = z.infer<typeof FindingStatus>;

export const Finding = z.object({
  /** Stable unique id within one scan run. */
  id: z.string(),
  /** Control that produced this finding (profiles/<name>/profile.yaml). */
  controlId: z.string(),
  title: z.string(),
  severity: Severity,
  /** Tool-native evidence (file:line, record, message) — never rewritten. */
  evidence: z.string(),
  /** Tool that produced it, e.g. "trivy", "semgrep", "gitleaks", "dns". */
  source: z.string(),
  /**
   * File location when the tool reports one, normalised by the runners to
   * be RELATIVE TO THE SCAN TARGET (toolFileToTarget, checks/exclude.ts —
   * task 2.5); the tool's original path is kept when the file lies outside
   * the target or cannot be resolved.
   */
  file: z.string().optional(),
  line: z.number().int().optional(),
  /**
   * Re-verification state (task 1.3): "confirmed" = reproduced by the
   * deterministic re-run; "unconfirmed" = did not reproduce → reported but
   * excluded from the verdict's pass/fail.
   */
  status: FindingStatus.default("confirmed"),
  /** Plain-language fix text carried from the control's remediation block. */
  remediation: z.string().optional(),
});
export type Finding = z.infer<typeof Finding>;

export const VERSION = "0.1.2";
