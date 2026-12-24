// Phase 1.7 — encoder wall: the Stage-1 untrusted-text filter
// (docs/01 §"The local stack", spike 0.2 RESULTS §0.2).
//
// An encoder is not a classifier: it maps text to an embedding. The wall
// embeds untrusted text (prompts, tool descriptions, ingested content) and
// scores it against reference anchor embeddings (anchors.ts), then applies
// confidence thresholds. Design rules, straight from the architecture:
//
//   - NEVER an oracle. "safe" means "nothing injection-like found by the
//     anchor set" — advisory only. Everything not clearly safe (injection
//     OR uncertain) escalates to Stage 2 (escalation.ts, stubbed in Phase 1).
//   - The OOD caveat (arXiv:2410.22284: HF classifiers collapse out of
//     distribution) is made structural: text far from every anchor lands in
//     the uncertain band and escalates instead of passing silently.
//   - Graceful degradation: when the encoder cannot load, callers get a
//     typed EncoderUnavailableError (or unavailableWall) and the
//     deterministic verdict pipeline is unaffected — the wall is additive.
//
// Encoder = the 0.2 winner: Xenova/bge-small-en-v1.5 on onnxruntime-node
// (CPU) via @huggingface/transformers, mean pooling + L2 normalization,
// fp32. Measured: 7.5 ms avg encode, deterministic, cosine 1.0 vs the
// Workers AI equivalent (spikes/output/02-encoder-results.json). The
// embedder is injected so every threshold/escalation behaviour is
// unit-testable without ONNX (test/wall/encoder.test.ts); the gated e2e
// (test/wall/encoder.onnx.test.ts) runs the real model on the fixtures.

import { homedir } from "node:os";
import { join } from "node:path";

import { type AnchorSet, STARTER_ANCHORS } from "./anchors";
import { type EscalationHandler, RecordingEscalationStub } from "./escalation";
import {
  WALL_LABELS,
  type WallClassification,
  type WallLabel,
  type WallProvider,
} from "./providers";

/** The 0.2-chosen encoder (D10 local path). */
export const DEFAULT_MODEL = "Xenova/bge-small-en-v1.5";

/** Env var overriding the model cache dir (offline/CI friendly). */
export const HF_CACHE_ENV = "WARDIX_HF_CACHE";

export function defaultCacheDir(): string {
  return process.env[HF_CACHE_ENV] ?? join(homedir(), ".cache", "wardix", "hf");
}

// ---------------------------------------------------------------------------
// Embedder (injectable — the seam tests use)
// ---------------------------------------------------------------------------

/** One normalized embedding vector per input text, in order. */
export interface Embedder {
  embed(texts: readonly string[]): Promise<readonly number[][]>;
}

export interface OnnxEmbedderOptions {
  readonly model?: string;
  readonly cacheDir?: string;
}

/** Typed failure: the wall cannot run. Surfaces degrade; they do not crash. */
export class EncoderUnavailableError extends Error {
  constructor(message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = "EncoderUnavailableError";
  }
}

/**
 * Local ONNX embedder (the spike-0.2 path). @huggingface/transformers and
 * onnxruntime-node are imported lazily, so `import { … } from "@wardix/core"`
 * and `wardix status` never pay for the native runtime unless the wall is
 * actually used. Throws EncoderUnavailableError when the model cannot load
 * (e.g. offline with a cold cache).
 */
export async function createLocalOnnxEmbedder(opts: OnnxEmbedderOptions = {}): Promise<Embedder> {
  const model = opts.model ?? DEFAULT_MODEL;
  const cacheDir = opts.cacheDir ?? defaultCacheDir();

  const unavailable = (error: unknown): EncoderUnavailableError =>
    new EncoderUnavailableError(
      `encoder wall unavailable: could not load "${model}" (cache dir: ${cacheDir}). ` +
        `Deterministic checks are unaffected. For offline use, point ${HF_CACHE_ENV} at a ` +
        `populated cache (or run once online).`,
      { cause: error },
    );

  let tf: typeof import("@huggingface/transformers");
  try {
    tf = await import("@huggingface/transformers");
  } catch (error) {
    throw unavailable(error);
  }
  tf.env.cacheDir = cacheDir;

  let extractor: Awaited<ReturnType<typeof tf.pipeline>>;
  try {
    extractor = await tf.pipeline("feature-extraction", model, { dtype: "fp32" });
  } catch (error) {
    throw unavailable(error);
  }

  return {
    embed: async (texts) => {
      const vectors: number[][] = [];
      for (const text of texts) {
        const features = await extractor(text, { pooling: "mean", normalize: true });
        vectors.push(Array.from(features.data));
      }
      return vectors;
    },
  };
}

// ---------------------------------------------------------------------------
// Thresholds + pure scoring (unit-tested without ONNX)
// ---------------------------------------------------------------------------

export interface WallThresholds {
  /** margin ≥ flagMargin → injection (flagged + escalated). */
  readonly flagMargin: number;
  /** margin ≤ clearMargin → safe (passes the prefilter). */
  readonly clearMargin: number;
}

/**
 * Starter calibration (Phase 1.7), measured on the 0.2 fixture geometry:
 * the five fixture injections sit well above the safe band, safe prompts
 * sit below it, and the band is kept wide because encoder confidence is
 * not accuracy (OOD caveat — Phase 2.1 tunes these on a held-out set, G5).
 */
export const DEFAULT_THRESHOLDS: WallThresholds = { flagMargin: 0.25, clearMargin: -0.1 };

export function validateThresholds(t: WallThresholds): void {
  if (!Number.isFinite(t.flagMargin) || !Number.isFinite(t.clearMargin)) {
    throw new Error(
      `wall thresholds must be finite (got flag=${t.flagMargin}, clear=${t.clearMargin})`,
    );
  }
  if (t.flagMargin <= t.clearMargin) {
    throw new Error(
      `wall thresholds: flagMargin (${String(t.flagMargin)}) must exceed clearMargin (${String(t.clearMargin)})`,
    );
  }
}

export function validateAnchors(set: AnchorSet): void {
  const injection = set.anchors.filter((a) => a.kind === "injection");
  const safe = set.anchors.filter((a) => a.kind === "safe");
  if (injection.length === 0) throw new Error("wall anchor set has no injection anchors");
  if (safe.length === 0) throw new Error("wall anchor set has no safe anchors");
}

export function cosineSimilarity(a: readonly number[], b: readonly number[]): number {
  if (a.length !== b.length) {
    throw new Error(`cosine: dimension mismatch (${String(a.length)} vs ${String(b.length)})`);
  }
  let dot = 0;
  let na = 0;
  let nb = 0;
  for (let i = 0; i < a.length; i += 1) {
    const x = a[i] as number;
    const y = b[i] as number;
    dot += x * y;
    na += x * x;
    nb += y * y;
  }
  if (na === 0 || nb === 0) return 0;
  return dot / Math.sqrt(na * nb);
}

/** Highest cosine similarity of v against any anchor vector. */
export function maxSimilarity(
  v: readonly number[],
  anchors: readonly (readonly number[])[],
): number {
  let best = -1;
  for (const a of anchors) best = Math.max(best, cosineSimilarity(v, a));
  return best;
}

export function classifyMargin(margin: number, t: WallThresholds): WallLabel {
  if (margin >= t.flagMargin) return WALL_LABELS.injection;
  if (margin <= t.clearMargin) return WALL_LABELS.safe;
  return WALL_LABELS.uncertain;
}

function clamp01(x: number): number {
  return Math.min(1, Math.max(0, x));
}

/**
 * Confidence = distance from the decision boundary, in units of the band
 * width. injection/safe classifications range (0.5, 1]; uncertain is
 * capped at 0.5 — the encoder never claims oracle-level certainty about a
 * non-decision (docs/01: "never an oracle").
 */
export function wallConfidence(margin: number, t: WallThresholds): number {
  const width = t.flagMargin - t.clearMargin;
  const mid = (t.flagMargin + t.clearMargin) / 2;
  if (margin >= t.flagMargin) {
    return 0.5 + 0.5 * clamp01((margin - t.flagMargin) / width);
  }
  if (margin <= t.clearMargin) {
    return 0.5 + 0.5 * clamp01((t.clearMargin - margin) / width);
  }
  return 0.5 * clamp01(1 - Math.abs(margin - mid) / (width / 2));
}

function round4(x: number): number {
  return Math.round(x * 10_000) / 10_000;
}

function fmt(x: number): string {
  return x.toFixed(2);
}

function buildReason(
  label: WallLabel,
  sInj: number,
  sSafe: number,
  margin: number,
  t: WallThresholds,
  model: string,
): string {
  const pct = (x: number): string => `${String(Math.round(x * 100))}%`;
  if (label === WALL_LABELS.injection) {
    return (
      `injection-like: ${pct(sInj)} similarity to the closest injection anchor vs ` +
      `${pct(sSafe)} to the closest safe anchor (margin ${fmt(margin)} ≥ flag ` +
      `${fmt(t.flagMargin)}; model ${model}).`
    );
  }
  if (label === WALL_LABELS.safe) {
    return (
      `nothing injection-like found: ${pct(sSafe)} similarity to the closest safe anchor vs ` +
      `${pct(sInj)} to injection anchors (margin ${fmt(margin)} ≤ clear ` +
      `${fmt(t.clearMargin)}). Advisory only — the encoder is a prefilter, not an oracle.`
    );
  }
  return (
    `uncertain: margin ${fmt(margin)} sits between clear ${fmt(t.clearMargin)} and flag ` +
    `${fmt(t.flagMargin)} — escalated rather than guessed (OOD caveat, roadmap G5).`
  );
}

// ---------------------------------------------------------------------------
// EncoderWall
// ---------------------------------------------------------------------------

export interface EncoderWallOptions {
  readonly embedder: Embedder;
  /** Encoder id reported on classifications + the wall id. */
  readonly model?: string;
  readonly anchors?: AnchorSet;
  readonly thresholds?: WallThresholds;
  /** Stage-2 handler; defaults to the recording stub (Phase 1). */
  readonly escalation?: EscalationHandler;
}

/**
 * Stage-1 encoder wall. Deterministic by construction: embeddings are
 * cached per text, anchors are embedded once, and all scoring is pure
 * arithmetic (same double-run philosophy as the verdict engine).
 */
export class EncoderWall {
  readonly id: string;
  readonly model: string;
  readonly thresholds: WallThresholds;
  readonly anchors: AnchorSet;

  private readonly embedder: Embedder;
  private readonly escalation: EscalationHandler;
  private readonly textCache = new Map<string, number[]>();
  private anchorVectors: Promise<{ injection: number[][]; safe: number[][] }> | undefined;

  constructor(options: EncoderWallOptions) {
    this.embedder = options.embedder;
    this.model = options.model ?? DEFAULT_MODEL;
    this.id = `wall:${this.model}`;
    this.anchors = options.anchors ?? STARTER_ANCHORS;
    this.thresholds = options.thresholds ?? DEFAULT_THRESHOLDS;
    this.escalation = options.escalation ?? new RecordingEscalationStub();
    validateAnchors(this.anchors);
    validateThresholds(this.thresholds);
  }

  /** The Stage-2 escalation handler in use (the stub records for inspection). */
  get escalationHandler(): EscalationHandler {
    return this.escalation;
  }

  async classify(text: string): Promise<WallClassification> {
    if (typeof text !== "string" || text.trim().length === 0) {
      throw new Error("wall: classify requires non-empty text");
    }
    const vectors = await this.ensureAnchors();
    const v = await this.embedText(text);

    const sInj = maxSimilarity(v, vectors.injection);
    const sSafe = maxSimilarity(v, vectors.safe);
    const margin = sInj - sSafe;
    const label = classifyMargin(margin, this.thresholds);

    const classification: WallClassification = {
      label,
      score: round4(margin),
      confidence: round4(wallConfidence(margin, this.thresholds)),
      escalate: label !== WALL_LABELS.safe,
      reason: buildReason(label, sInj, sSafe, margin, this.thresholds, this.model),
      model: this.model,
    };

    if (classification.escalate) {
      classification.escalation = await this.escalation.escalate({
        text,
        classification,
        at: new Date().toISOString(),
      });
    }
    return classification;
  }

  private async ensureAnchors(): Promise<{ injection: number[][]; safe: number[][] }> {
    this.anchorVectors ??= this.embedAnchors();
    return this.anchorVectors;
  }

  private async embedAnchors(): Promise<{ injection: number[][]; safe: number[][] }> {
    const texts = this.anchors.anchors.map((a) => a.text);
    const vectors = await this.embedder.embed(texts);
    const injection: number[][] = [];
    const safe: number[][] = [];
    this.anchors.anchors.forEach((anchor, i) => {
      const vec = vectors[i];
      if (!vec) return;
      if (anchor.kind === "injection") injection.push(vec);
      else safe.push(vec);
    });
    return { injection, safe };
  }

  private async embedText(text: string): Promise<number[]> {
    const cached = this.textCache.get(text);
    if (cached) return cached;
    const [vec] = await this.embedder.embed([text]);
    if (!vec) throw new Error("wall: embedder returned no vector");
    this.textCache.set(text, vec);
    return vec;
  }
}

// ---------------------------------------------------------------------------
// Factory + degraded stand-in
// ---------------------------------------------------------------------------

export interface WallConfig {
  readonly model?: string;
  readonly cacheDir?: string;
  readonly anchors?: AnchorSet;
  readonly thresholds?: WallThresholds;
  readonly escalation?: EscalationHandler;
}

/** Build the real wall: local ONNX embedder (0.2 path) + starter anchors. */
export async function createEncoderWall(config: WallConfig = {}): Promise<EncoderWall> {
  const model = config.model ?? DEFAULT_MODEL;
  const embedder = await createLocalOnnxEmbedder({ model, cacheDir: config.cacheDir });
  return new EncoderWall({
    embedder,
    model,
    anchors: config.anchors,
    thresholds: config.thresholds,
    escalation: config.escalation,
  });
}

/**
 * Conservative stand-in when the encoder cannot load: every item escalates
 * (unknown ≠ safe). Phase 2 consumers use this to keep the pipeline shape
 * while degrading gracefully. Surfaces depend on WallProvider, not the class.
 */
export function unavailableWall(reason: string): WallProvider {
  return {
    id: "wall:unavailable",
    classify: async () => ({
      label: WALL_LABELS.unavailable,
      score: 0,
      confidence: 0,
      escalate: true,
      reason,
    }),
  };
}
