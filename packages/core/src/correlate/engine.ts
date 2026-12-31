// Phase 2.5 — the generic correlation engine. Deterministic, additive: it
// runs AFTER the verdict is aggregated and NEVER changes it (the same
// contract as the 2.4 explanation layer — the verdict and the exit codes
// stay verdict-driven). No model calls: a "story" is a human-written
// narrative attached to a rule that fires on deterministic evidence alone.

import type { Finding, Severity } from "../types";

import { BUILTIN_CORRELATION_RULES, type CorrelationRequirement, CorrelationRule } from "./rules";

/** A fired rule: the story + the deterministic evidence behind it. */
export interface Correlation {
  id: string;
  title: string;
  story: string;
  /** Max severity across the matched findings (drives display order). */
  severity: Severity;
  /** Ids of the matched findings (sorted; deterministic). */
  findingIds: string[];
  /** Distinct controlIds matched (sorted). */
  controlIds: string[];
  /** Distinct finding.source values across the match (sorted; >= minSources). */
  sources: string[];
}

export const SEVERITY_RANK: Record<Severity, number> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

/**
 * A finding satisfies a requirement when every PRESENT criterion matches
 * (controlIds/sources ANY-OF, minSeverity floor, case-insensitive substring
 * checks). An empty requirement is rejected by the schema, so at least one
 * criterion always applies.
 */
function matchesRequirement(finding: Finding, req: CorrelationRequirement): boolean {
  if (req.controlIds && !req.controlIds.includes(finding.controlId)) return false;
  if (req.sources && !req.sources.includes(finding.source)) return false;
  if (req.minSeverity && SEVERITY_RANK[finding.severity] < SEVERITY_RANK[req.minSeverity]) {
    return false;
  }
  if (req.titleIncludes && !finding.title.toLowerCase().includes(req.titleIncludes.toLowerCase())) {
    return false;
  }
  if (
    req.evidenceIncludes &&
    !finding.evidence.toLowerCase().includes(req.evidenceIncludes.toLowerCase())
  ) {
    return false;
  }
  return true;
}

/**
 * Evaluate correlation rules against scan findings.
 *
 * Contract:
 *  - only `status === "confirmed"` findings participate — the verdict already
 *    excludes unconfirmed noise; a story must be re-proven too,
 *  - a rule fires iff EVERY requirement is satisfied by >= 1 finding AND the
 *    matched findings span >= rule.minSources distinct tools,
 *  - the story severity is the max severity among the matched findings,
 *  - output is deterministic: severity desc, then rule id asc.
 *
 * `rules` REPLACES the built-in library (unit tests; future profile-driven
 * rules). Each rule is zod-validated here — criteria are data, and a
 * malformed rule fails loudly instead of silently matching everything.
 */
export function evaluateCorrelations(
  findings: readonly Finding[],
  rules: readonly CorrelationRule[] = BUILTIN_CORRELATION_RULES,
): Correlation[] {
  const confirmed = findings.filter((f) => f.status === "confirmed");
  const fired: Correlation[] = [];

  for (const raw of rules) {
    const rule = CorrelationRule.parse(raw);

    // Every requirement must be satisfied by >= 1 confirmed finding; the
    // matched set is the union of all findings satisfying any requirement
    // (each finding satisfies one requirement in practice — the guard is the
    // distinct-source count across the union, not per-requirement overlap).
    const matched = new Map<string, Finding>();
    let allSatisfied = true;
    for (const req of rule.requirements) {
      let satisfied = false;
      for (const f of confirmed) {
        if (matchesRequirement(f, req)) {
          satisfied = true;
          matched.set(f.id, f);
        }
      }
      if (!satisfied) {
        allSatisfied = false;
        break;
      }
    }
    if (!allSatisfied) continue;

    // Structural cross-layer guard: a story needs >= minSources tools.
    const sources = [...new Set([...matched.values()].map((f) => f.source))].sort();
    if (sources.length < rule.minSources) continue;

    const severity = [...matched.values()].reduce<Severity>(
      (max, f) => (SEVERITY_RANK[f.severity] > SEVERITY_RANK[max] ? f.severity : max),
      "info",
    );

    fired.push({
      id: rule.id,
      title: rule.title,
      story: rule.story,
      severity,
      findingIds: [...matched.keys()].sort(),
      controlIds: [...new Set([...matched.values()].map((f) => f.controlId))].sort(),
      sources,
    });
  }

  // Byte-stable tie-break on rule id: ids are ASCII-constrained
  // (rules.ts /^[a-z][a-z0-9-]*$/), so plain comparison is locale-independent
  // where localeCompare is not (CTO 2.5 defect #2).
  fired.sort(
    (a, b) =>
      SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] ||
      (a.id < b.id ? -1 : a.id > b.id ? 1 : 0),
  );
  return fired;
}
