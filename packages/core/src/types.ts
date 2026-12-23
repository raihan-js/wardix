import { z } from "zod";

// Scaffold schemas. Phase 1.1 replaces these with the real profile/verdict
// schema drafted in docs/01-ARCHITECTURE.md §a; deliberately loose for now —
// no invented taxonomy.

export const Severity = z.enum(["info", "low", "medium", "high", "critical"]);
export type Severity = z.infer<typeof Severity>;

export const Finding = z.object({
  id: z.string(),
  controlId: z.string(),
  title: z.string(),
  severity: Severity,
  evidence: z.string(),
  source: z.string(),
  remediation: z.string().optional(),
});
export type Finding = z.infer<typeof Finding>;

export const Control = z.object({
  id: z.string(),
  layer: z.string(),
  requirement: z.string(),
  check: z.string(),
});
export type Control = z.infer<typeof Control>;

export const Verdict = z.object({
  profile: z.string(),
  target: z.string(),
  passed: z.boolean(),
  findings: z.array(Finding),
  generatedAt: z.string(),
});
export type Verdict = z.infer<typeof Verdict>;

export const VERSION = "0.1.0";
