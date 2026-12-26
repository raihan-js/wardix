// Model-wall provider adapters (Phase 1.7 → 2.x): Cloudflare Workers AI
// (cloud default, Phase 2), Ollama (local mode, Phase 2), local ONNX
// encoders (Phase 1.7 — see encoder.ts). Spikes 0.2/0.3 picked the paths;
// docs/07 owns the provider-interface design.

import type { EscalationOutcome } from "./escalation";

export const WALL_LABELS = {
  /** Margin above the flag threshold — escalated to Stage 2. */
  injection: "injection",
  /** Margin below the clear threshold — passes the prefilter (advisory). */
  safe: "safe",
  /** Between the thresholds — escalated rather than guessed (OOD caveat). */
  uncertain: "uncertain",
  /** Encoder could not load; conservative stand-in verdict. */
  unavailable: "unavailable",
} as const;

export type WallLabel = (typeof WALL_LABELS)[keyof typeof WALL_LABELS];

export interface WallClassification {
  /** One of WALL_LABELS. */
  label: string;
  /**
   * Stage-1 signal in [0, 1] (encoder wall: similarity-to-injection-anchors
   * minus similarity-to-safe-anchors, in [-1, 1] — see encoder.ts;
   * classifier wall: P(injection) directly — see classifier.ts).
   * Higher = more injection-like for both.
   */
  score: number;
  /**
   * Distance from the decision boundary in anchor-space units, [0, 1].
   * NEVER an oracle (docs/01): uncertain classifications are capped at 0.5,
   * and a "safe" result means "nothing injection-like found by the anchor
   * set", not "verified safe".
   */
  confidence?: number;
  /** true unless the item passes the prefilter — injected/uncertain/unavailable escalate. */
  escalate?: boolean;
  /** Human-readable explanation with the computed numbers. */
  reason?: string;
  /** Encoder the classification was produced with. */
  model?: string;
  /** Present when escalate fired: what Stage 2 (or the stub) did with it. */
  escalation?: EscalationOutcome;
}

export interface WallProvider {
  readonly id: string;
  classify(text: string): Promise<WallClassification>;
}
