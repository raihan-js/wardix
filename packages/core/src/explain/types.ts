// Task 2.4 — explainer layer types (docs/04 roadmap 2.4: turn verdict
// findings into "what / why / exact-fix" for non-technical owners).
//
// The explainer is OPT-IN and additive: it never changes the verdict, the
// exit code, or the default scan path. Every adapter speaks plain
// Explanation-in / Explanation-out and NEVER throws from explain() — a dead
// provider is a status, not an exception (same fail-soft contract as the
// stage-2 guard: errors are verdicts, never exceptions).
//
// Provider statuses:
//   ok          every finding explained, items aligned 1:1 with findings
//   partial     the provider answered but the reply was unparseable or
//               misaligned (id/order mismatch) after the retry nudge
//   unavailable the provider could not answer at all (no credentials,
//               connection refused, empty reply) — the chain falls through

import type { Finding } from "../types";

export const EXPLANATION_STATUSES = ["ok", "partial", "unavailable"] as const;
export type ExplanationStatus = (typeof EXPLANATION_STATUSES)[number];

/** One explained finding. findingId must equal the input finding's id. */
export interface ExplanationItem {
  findingId: string;
  /** What the finding means for THIS app, plain language, grounded in evidence. */
  what: string;
  /** Why it matters — the risk if left unfixed, for a non-technical owner. */
  why: string;
  /** The concrete fix: command, config change, or code edit. */
  exactFix: string;
}

export interface Explanation {
  /** Adapter that produced this explanation ("workers-ai", "ollama", "host-agent", "chain"). */
  provider: string;
  /** Model id when the provider named one. */
  model?: string;
  status: ExplanationStatus;
  /** Aligned 1:1 with ExplainerInput.findings when status="ok". */
  items: ExplanationItem[];
  generatedAt: string;
  latencyMs?: number;
  /** Workers AI usage.neurons — the per-call cost of explaining (task 2.4 evidence). */
  neurons?: number;
  error?: string;
}

/** Everything the explainer needs about one verdict. Findings arrive pre-sorted by priority. */
export interface ExplainerInput {
  target: string;
  appType: string;
  passed: boolean;
  /** 0..1 — verdict confidence, passed through to the prompt as context. */
  confidence: number;
  summary: string;
  findings: Finding[];
  /** Required control ids (used for priority sorting + prompt context). */
  requiredControls?: string[];
}

/** The contract every explainer adapter implements. explain() never throws. */
export interface Explainer {
  readonly provider: string;
  explain(input: ExplainerInput): Promise<Explanation>;
}
