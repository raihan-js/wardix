// Task 1.1 — the profile schema (docs/01-ARCHITECTURE.md §(a) draft, pinned).
//
// Criteria are data: every control in a profile is validated here and nothing
// is hard-coded in the engine (AGENTS.md). The schema is deliberately aligned
// with scripts/compile-profiles.mjs (spike 0.5 validation) and extends it with
// the remaining deterministic tools (gitleaks / osv-scanner / dns).
//
// Taxonomy citations (maps:) are version-pinned in profiles/citations.yaml —
// MCP Top 10 is beta and the NISTIR 8605/8605A items are drafts (risk 2).

import { z } from "zod";

// Severity is defined once, in ../types (the engine-wide unit). Imported —
// not re-exported — so the package root has no ambiguous star-export.
import { Severity } from "../types";

export const LAYERS = [
  "tool",
  "state",
  "identity",
  "supply-chain",
  "host",
  "network",
  "email-dns",
] as const;

export const REQUIREMENTS = ["required", "optional", "acceptable-risk"] as const;

export const TOOLS = ["trivy", "semgrep", "gitleaks", "osv-scanner", "dns"] as const;

export const COMPILE_TARGETS = ["trivy-config", "semgrep"] as const;

/** Control ids look like SEC-DF-01 / TOY-JS-01: upper-case segments. */
export const CONTROL_ID_PATTERN = /^[A-Z][A-Z0-9]*(-[A-Z0-9]+)*$/;

/** Profile ids are slugs: selfhosted-webapp. */
export const PROFILE_ID_PATTERN = /^[a-z][a-z0-9-]*$/;

const RuleSchema = z.object({
  /** Registered in scripts/compile-profiles.mjs (compile styles) or the dns runner. */
  kind: z.string().min(1),
});

export const CheckSchema = z
  .object({
    tool: z.enum(TOOLS),
    /** Compile style: trivy-config (Rego) or semgrep (YAML rule). Mutually exclusive with command. */
    compile: z.enum(COMPILE_TARGETS).optional(),
    /** Free-form note for humans; the tool decides what it means (e.g. "dockerfile"). */
    target: z.string().optional(),
    rule: RuleSchema.optional(),
    /**
     * Command style: exact argv template, substituted with <path> (scan target)
     * and <domain> (scan context domain). Profiles must not use shell syntax —
     * the runner splits on whitespace and spawns without a shell.
     */
    command: z.string().optional(),
    /**
     * Only findings at these severities fail the control (data-driven
     * pass_criteria). Omitted = every finding fails the control.
     */
    fail_severities: z.array(Severity).optional(),
    /**
     * Severity assigned to findings from tools that do not report one
     * (gitleaks, dns). Tools that report severity (trivy, semgrep,
     * osv-scanner) ignore this field. Omitted = "medium" (engine default,
     * docs/01-ARCHITECTURE §(b): scoring math is [A] owner policy).
     */
    severity: Severity.optional(),
    pass_criteria: z.string().min(1),
  })
  .superRefine((check, ctx) => {
    if (check.compile) {
      if (!check.rule?.kind) {
        ctx.addIssue({
          code: "custom",
          path: ["rule"],
          message: `compile:"${check.compile}" requires rule.kind`,
        });
      }
      if (check.compile === "trivy-config" && check.tool !== "trivy") {
        ctx.addIssue({
          code: "custom",
          path: ["tool"],
          message: "compile:trivy-config requires tool:trivy",
        });
      }
      if (check.compile === "semgrep" && check.tool !== "semgrep") {
        ctx.addIssue({
          code: "custom",
          path: ["tool"],
          message: "compile:semgrep requires tool:semgrep",
        });
      }
      if (check.command) {
        ctx.addIssue({
          code: "custom",
          path: ["command"],
          message: "compile and command are mutually exclusive",
        });
      }
    } else if (check.tool === "dns") {
      if (!check.rule?.kind) {
        ctx.addIssue({
          code: "custom",
          path: ["rule"],
          message: "tool:dns requires rule.kind (spf-record | dmarc-policy | mx-records)",
        });
      }
    } else if (!check.command) {
      ctx.addIssue({
        code: "custom",
        message:
          "check needs compile+rule.kind (trivy-config | semgrep | dns) or a command template",
      });
    }
  });

export const RemediationSchema = z.object({
  what: z.string().min(1),
  why: z.string().min(1),
  exact_fix: z.string().min(1),
});

/**
 * Taxonomy mappings (llm / asi / mcp / atlas / ...). Keys must exist in
 * profiles/citations.yaml (validated at load time by loadCitations + test).
 */
export const MapsSchema = z.record(z.string(), z.string());

export const ControlSchema = z.object({
  id: z
    .string()
    .regex(CONTROL_ID_PATTERN, "control id must be upper-case segments, e.g. SEC-DF-01"),
  layer: z.enum(LAYERS),
  requirement: z.enum(REQUIREMENTS),
  statement: z.string().min(1),
  check: CheckSchema,
  remediation: RemediationSchema,
  /** Re-run this control (by id) after the fix is applied — the verdict model's re-verification rule. */
  verify_after_fix: z.string().regex(CONTROL_ID_PATTERN).optional(),
  maps: MapsSchema.optional(),
});

export const VerdictConfigSchema = z.object({
  /** Per-layer confidence thresholds (encoders are filters, not oracles — 01-ARCHITECTURE §(b)). */
  confidence_thresholds: z.record(z.string(), z.number()).optional(),
});

export const ScanConfigSchema = z.object({
  /**
   * Paths excluded from every path-based check (task 1.8 dogfood): a finding
   * whose file lives under one of these paths is dropped before the
   * two-pass reconciliation — uniformly, for every tool, at the engine level.
   * Entries match a whole path segment at any depth ("fixtures" excludes
   * fixtures/ and packages/core/test/fixtures/) or a path prefix
   * ("packages/core/test" excludes that subtree). Findings without a file
   * location are never excluded. Test data (fixtures, planted secrets) is
   * the common use case; the profile owner edits this data to tune.
   * Matching is relative to the scan target (task 2.5): a scan aimed at an
   * excluded directory keeps its own findings — the exclusion is for
   * dogfood scans of a bigger tree, not for scans aimed at the test data.
   */
  exclude: z.array(z.string().min(1)).optional(),
});

export const ProfileSchema = z
  .object({
    profile: z.string().regex(PROFILE_ID_PATTERN, "profile id must be a slug, e.g. selfhosted-web"),
    version: z.union([z.number().positive(), z.string().min(1)]),
    app_type: z.string().min(1),
    controls: z.array(ControlSchema).min(1),
    verdict: VerdictConfigSchema.optional(),
    scan: ScanConfigSchema.optional(),
  })
  .superRefine((profile, ctx) => {
    const seen = new Set<string>();
    for (const [i, control] of profile.controls.entries()) {
      if (seen.has(control.id)) {
        ctx.addIssue({
          code: "custom",
          path: ["controls", i, "id"],
          message: `duplicate control id ${control.id}`,
        });
      }
      seen.add(control.id);
    }
    for (const [i, control] of profile.controls.entries()) {
      if (control.verify_after_fix && !seen.has(control.verify_after_fix)) {
        ctx.addIssue({
          code: "custom",
          path: ["controls", i, "verify_after_fix"],
          message: `verify_after_fix "${control.verify_after_fix}" is not a control id in this profile`,
        });
      }
    }
  });

export type Profile = z.infer<typeof ProfileSchema>;
export type Control = z.infer<typeof ControlSchema>;
export type Check = z.infer<typeof CheckSchema>;
export type Remediation = z.infer<typeof RemediationSchema>;
