// Stage-2 escalation path (Phase 1.7: STUBBED by design).
//
// Architecture (docs/01 §"The local stack"): the encoder is only Stage 1.
// Items it flags (injection) or cannot decide (uncertain) escalate to a
// small decoder guard (Stage 2, e.g. a Granite-Guardian-style yes/no model)
// before anything downstream trusts the text. The guard lands in Phase 2;
// until then escalated items are recorded by the stub so the contract is
// real and testable now, and the swap is a one-line dependency change.

import type { WallClassification } from "./providers";

export interface EscalatedItem {
  readonly text: string;
  /** The Stage-1 classification that triggered the escalation. */
  readonly classification: WallClassification;
  /** ISO timestamp of the escalation. */
  readonly at: string;
}

/**
 * Structured Stage-2 result (Phase 2.1+). Present on EscalationOutcome when
 * a real decoder guard judged the item; the Phase-1 stub leaves it undefined.
 */
export interface Stage2Result {
  /** unsafe = guard sees injection-like intent; safe = it does not. */
  readonly verdict: "unsafe" | "safe" | "error";
  /** Guard model id (e.g. "@cf/meta/llama-guard-3-8b"). */
  readonly model: string;
  readonly latencyMs: number;
  /** Raw guard response text, when available (cache/audit). */
  readonly raw?: string;
  /** Guard-reported category, when the model provides one. */
  readonly category?: string;
  /** Present when verdict = "error" (transport or parse failure). */
  readonly error?: string;
}

export interface EscalationOutcome {
  /** true when a Stage-2 handler actually judged the item. */
  readonly handled: boolean;
  readonly note?: string;
  /** Structured guard result when a real Stage-2 guard judged (Phase 2.1+). */
  readonly guard?: Stage2Result;
}

export interface EscalationHandler {
  escalate(item: EscalatedItem): Promise<EscalationOutcome>;
}

/**
 * Default handler until Stage 2 exists: records every escalated item and
 * reports it as unhandled. One instance per wall (no shared state).
 */
export class RecordingEscalationStub implements EscalationHandler {
  readonly items: EscalatedItem[] = [];

  async escalate(item: EscalatedItem): Promise<EscalationOutcome> {
    this.items.push(item);
    return {
      handled: false,
      note: "stage-2 decoder guard not wired yet (Phase 2); item recorded",
    };
  }
}
