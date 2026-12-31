// Phase 2.5 — cross-layer correlation rules (docs/01-ARCHITECTURE: "risk
// stories"). A rule fires when findings from MULTIPLE deterministic tools
// corroborate one narrative — the deterministic echo of what a human analyst
// would connect. Principles (locked 2026-12-30):
//   - deterministic: no model calls, ever (same guarantee as the verdict),
//   - additive: correlations never change the verdict or the exit codes,
//   - data: rules are declarative objects evaluated by a generic engine
//     (engine.ts) — criteria are data, never hard-coded logic,
//   - structural guard: a rule only fires when the matched findings span
//     >= minSources distinct tools (default 2, enforced by the schema), so a
//     single tool's output can never tell a cross-layer story alone.
//
// Honesty note: the architecture's example story ("open port 5432 + weak
// auth") is NOT coverable yet — the shipped toolset (trivy, semgrep,
// gitleaks, osv-scanner, dig) has no port/network scanner. The rule library
// below covers exactly the controls the shipped profiles implement; network
// controls wait for the coverage-matrix decision (see the header of
// profiles/selfhosted-webapp/profile.yaml).

import { z } from "zod";

import { Severity } from "../types";

/**
 * One requirement of a correlation rule. All PRESENT criteria must match
 * (AND); controlIds/sources are ANY-OF lists; at least one criterion is
 * required so an empty requirement cannot match "everything".
 */
export const CorrelationRequirement = z
  .object({
    /** controlId matches are exact, across the TOY-* and SEC-* namespaces. */
    controlIds: z.array(z.string().min(1)).min(1).optional(),
    /** Finding.source matches are exact tool names ("trivy", "gitleaks", ...). */
    sources: z.array(z.string().min(1)).min(1).optional(),
    /** Only findings at or above this severity satisfy the requirement. */
    minSeverity: Severity.optional(),
    /** Case-insensitive substring of the finding title. */
    titleIncludes: z.string().min(1).optional(),
    /** Case-insensitive substring of the tool-native evidence. */
    evidenceIncludes: z.string().min(1).optional(),
  })
  .refine(
    (r) =>
      r.controlIds !== undefined ||
      r.sources !== undefined ||
      r.minSeverity !== undefined ||
      r.titleIncludes !== undefined ||
      r.evidenceIncludes !== undefined,
    { message: "correlation requirement needs at least one criterion" },
  );
export type CorrelationRequirement = z.infer<typeof CorrelationRequirement>;

export const CorrelationRule = z.object({
  /** Stable kebab-case id, e.g. "corr-secret-dep". */
  id: z.string().regex(/^[a-z][a-z0-9-]*$/),
  /** One-line headline for the story. */
  title: z.string().min(1),
  /** The narrative: what the combination means for a non-technical owner. */
  story: z.string().min(1),
  /**
   * Structural guard: distinct finding.source values across the matched
   * findings must be >= this. Cross-layer stories need >= 2 tools by
   * construction; the schema floor is 2 (a 1-source "story" is not a story).
   */
  minSources: z.number().int().min(2).default(2),
  /** A rule fires iff EVERY requirement is satisfied by >= 1 confirmed finding. */
  requirements: z.array(CorrelationRequirement).min(2),
});
export type CorrelationRule = z.infer<typeof CorrelationRule>;

// ---------------------------------------------------------------------------
// Built-in rule library — one rule per corroborated narrative the shipped
// profiles can actually produce. Every rule spans >= 2 tools by construction
// (tool mapping verified against profiles/*/profile.yaml + the check runners:
// DF/DEP controls -> trivy, JS -> semgrep, SECRET -> gitleaks, DNS -> dig).
// ---------------------------------------------------------------------------

export const BUILTIN_CORRELATION_RULES: CorrelationRule[] = CorrelationRule.array().parse([
  {
    id: "corr-secret-dep",
    title: "A committed secret beside a vulnerable dependency stack",
    story:
      "A live secret is committed to the tree AND the dependency stack carries " +
      "high-severity CVEs. Read the two together: anyone who can read the repo " +
      "(or a leaked, compromised package) gets both the keys and a known entry " +
      "point. Rotate the secret and patch the dependencies as one task, not two.",
    minSources: 2,
    requirements: [
      // gitleaks is the only secret tool shipped; pinning the source keeps the
      // story cross-tool by construction.
      { controlIds: ["SEC-SECRET-01"], sources: ["gitleaks"] },
      // Matched by controlId, NOT title text: trivy VulnerabilityIDs for npm
      // advisories are GHSA-*, not always "CVE" (grounding, 2026-12-30).
      { controlIds: ["SEC-DEP-01", "TOY-DEP-01"], minSeverity: "high" },
    ],
  },
  {
    id: "corr-container-escalation",
    title: "Unpinned base image, root user, eval(): a container-escape chain",
    story:
      "Three independent checks agree on one chain: the base image is unpinned " +
      "(the image can change under you between builds), the process runs as " +
      "root (an escape lands with full uid), and the server evaluates strings " +
      "as code (the cheapest injection path in). Any ONE link weakens the " +
      "chain; all three together are the story.",
    minSources: 2,
    requirements: [
      { controlIds: ["SEC-DF-01", "TOY-DF-01"] },
      { controlIds: ["SEC-DF-02", "TOY-DF-02"] },
      { controlIds: ["SEC-JS-01", "TOY-JS-01"] },
    ],
  },
  {
    id: "corr-mail-spoof",
    title: "A spoofable domain with a committed secret",
    story:
      "Two identity failures in one scan: the domain's identity cannot be " +
      "verified by receivers (no SPF, no DMARC — anyone can send mail claiming " +
      "to be you), and the app's own secret is committed to the tree (whoever " +
      "reads the repo can take it). Treat as one trust story: publish SPF and " +
      "DMARC, and rotate the secret.",
    minSources: 2,
    requirements: [
      { controlIds: ["SEC-DNS-01"] },
      { controlIds: ["SEC-DNS-02"] },
      { controlIds: ["SEC-SECRET-01"], sources: ["gitleaks"] },
    ],
  },
]);
