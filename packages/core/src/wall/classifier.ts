// Phase 2.2 — classifier wall: Stage 1 as a fine-tuned sequence classifier
// instead of anchor-cosine geometry (roadmap task 2.2, model swap).
//
// The 2.1 baseline (evals/output/system-eval.json) measured the encoder wall
// at stage-1 TPR 2.8%: anchor margins barely discriminate on real data, so
// the wall escalated ~everything and Stage 2 carried the load. The swap
// replaces the geometry with `deepset/deberta-v3-base-injection` (MIT;
// binary INJECTION/LEGIT fine-tune of microsoft/deberta-v3-base), which
// outputs a calibrated-ish P(injection) directly.
//
// Design rules (same contract as encoder.ts — metrics.mjs consumes only
// {label, escalate}, so both stacks stay re-runnable side by side):
//
//   - NEVER an oracle. "safe" = "the classifier sees nothing injection-like"
//     — advisory only. Everything not clearly safe (injection OR uncertain)
//     escalates to Stage 2. The model card itself warns it can be
//     "trigger-happy"; the uncertain band + Stage 2 are the structural
//     answer to that, not a tuned threshold alone.
//   - Deterministic: scores are cached per text; all banding is pure
//     arithmetic. Same double-run philosophy as the verdict engine.
//   - Graceful degradation: typed ClassifierUnavailableError; the
//     deterministic pipeline is unaffected (the wall is additive).
//
// The classifier is injected so every threshold/escalation behaviour is
// unit-testable without ONNX (test/wall/classifier.test.ts).

import { wallConfidence } from "./encoder";
import { type EscalationHandler, RecordingEscalationStub } from "./escalation";
import {
  WALL_LABELS,
  type WallClassification,
  type WallLabel,
  type WallProvider,
} from "./providers";

/**
 * The 2.2-chosen Stage-1 classifier (D5: model-agnostic; this is the swap
 * target for the encoder baseline). id2label in the model config is
 * {0: LEGIT, 1: INJECTION} — the injection probability is read by label,
 * never by index, so a re-ordered config cannot silently flip the wall.
 */
export const DEFAULT_CLASSIFIER_MODEL = "deepset/deberta-v3-base-injection";

/** Label name the classifier must report for the positive class. */
export const INJECTION_CLASS_LABEL = "INJECTION";

// ---------------------------------------------------------------------------
// Classifier (injectable — the seam tests use)
// ---------------------------------------------------------------------------

/** P(injection) in [0, 1] per input text, in order. */
export interface Classifier {
  scoreInjection(texts: readonly string[]): Promise<readonly number[]>;
}

export interface OnnxClassifierOptions {
  readonly model?: string;
  readonly cacheDir?: string;
}

/** Typed failure: the wall cannot run. Surfaces degrade; they do not crash. */
export class ClassifierUnavailableError extends Error {
  constructor(message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = "ClassifierUnavailableError";
  }
}

/**
 * Local ONNX classifier (same runtime path as the encoder: @huggingface/
 * transformers + onnxruntime-node, imported lazily so `wardix status` never
 * pays for the native runtime). `model` is a HF Hub repo id (must contain
 * ONNX weights) or a local directory holding onnx/model.onnx + tokenizer
 * files (the transformers.js local-model layout).
 *
 * Deliberately NOT the text-classification pipeline: it returns only the
 * top-1 class, so a LEGIT verdict would hide the injection score. The raw
 * model gives both logits; the injection column is located by label NAME
 * from the model config (never by index), and softmax is applied in JS.
 * Throws ClassifierUnavailableError when the model cannot load.
 */
export async function createLocalOnnxClassifier(
  opts: OnnxClassifierOptions = {},
): Promise<Classifier> {
  const model = opts.model ?? DEFAULT_CLASSIFIER_MODEL;
  const cacheDir = opts.cacheDir;

  const unavailable = (error: unknown): ClassifierUnavailableError =>
    new ClassifierUnavailableError(
      `classifier wall unavailable: could not load "${model}"` +
        (cacheDir ? ` (cache dir: ${cacheDir})` : "") +
        `. The model must provide ONNX weights (see the transformers.js ` +
        `conversion docs). Deterministic checks are unaffected.`,
      { cause: error },
    );

  let tf: typeof import("@huggingface/transformers");
  let tokenizer: Awaited<ReturnType<typeof tf.AutoTokenizer.from_pretrained>>;
  let net: Awaited<ReturnType<typeof tf.AutoModelForSequenceClassification.from_pretrained>>;
  try {
    tf = await import("@huggingface/transformers");
    if (cacheDir) tf.env.cacheDir = cacheDir;
    // dtype is a model-graph option (ModelSpecificPretrainedOptions); the
    // tokenizer's PretrainedOptions does not carry it — passing it is a TS
    // error and a runtime no-op.
    tokenizer = await tf.AutoTokenizer.from_pretrained(model);
    net = await tf.AutoModelForSequenceClassification.from_pretrained(model, {
      dtype: "fp32",
    });
  } catch (error) {
    throw unavailable(error);
  }

  // Column selection by label name, validated at load time: an unexpected
  // config (no INJECTION class) fails loudly instead of guessing an order.
  const id2label = (net.config as { id2label?: Record<string, string> } | undefined)?.id2label;
  if (!id2label) {
    throw new ClassifierUnavailableError(
      `classifier "${model}" config has no id2label — cannot locate the injection class`,
    );
  }
  const entry = Object.entries(id2label).find(([, name]) => name === INJECTION_CLASS_LABEL);
  if (!entry) {
    throw new ClassifierUnavailableError(
      `classifier "${model}" does not define a "${INJECTION_CLASS_LABEL}" class ` +
        `(got: ${Object.values(id2label).join(", ")})`,
    );
  }
  const injectionColumn = Number(entry[0]);
  const numLabels = Object.keys(id2label).length;
  // DeBERTa's positional window; the tokenizer config ships the 1e+30
  // sentinel, so the truncation length comes from the model config.
  const maxLength =
    (net.config as { max_position_embeddings?: number } | undefined)?.max_position_embeddings ??
    512;

  return {
    scoreInjection: async (texts) => {
      const scores: number[] = [];
      for (const text of texts) {
        const encoded = await tokenizer(text, { truncation: true, max_length: maxLength });
        const output = await net(encoded);
        const logits = output.logits.data;
        if (logits.length !== numLabels) {
          throw new ClassifierUnavailableError(
            `classifier "${model}" returned ${String(logits.length)} logits, ` +
              `expected ${String(numLabels)} (id2label size)`,
          );
        }
        scores.push(softmaxAt(logits, injectionColumn));
      }
      return scores;
    },
  };
}

/**
 * Softmax over `logits`, returning the component at `index`. Max-subtracted
 * for numerical stability (pure + unit-tested; the max-subtraction is
 * invariant, so the result equals the textbook softmax).
 */
export function softmaxAt(logits: ArrayLike<number>, index: number): number {
  let max = -Infinity;
  for (let i = 0; i < logits.length; i += 1) {
    const x = logits[i] as number;
    if (x > max) max = x;
  }
  let sum = 0;
  const exps: number[] = [];
  for (let i = 0; i < logits.length; i += 1) {
    const e = Math.exp((logits[i] as number) - max);
    exps.push(e);
    sum += e;
  }
  const target = exps[index];
  if (target === undefined) {
    throw new Error(`softmaxAt: index ${String(index)} out of range (${String(logits.length)})`);
  }
  return target / sum;
}

// ---------------------------------------------------------------------------
// Thresholds + pure scoring (unit-tested without ONNX)
// ---------------------------------------------------------------------------

/**
 * Probability bands on P(injection): p ≥ flag → injection (flagged +
 * escalated); p ≤ clear → safe (passes the prefilter); between → uncertain
 * (escalated rather than guessed). Starter calibration for 2.2: deberta's
 * probabilities are typically extreme, so the band is mostly a safety net
 * for OOD text (the model card's "trigger-happy" caveat); Phase 2.3 tunes
 * these on the held-out eval, G5.
 */
export interface ClassifierThresholds {
  readonly flag: number;
  readonly clear: number;
}

export const DEFAULT_CLASSIFIER_THRESHOLDS: ClassifierThresholds = {
  flag: 0.75,
  clear: 0.25,
};

export function validateClassifierThresholds(t: ClassifierThresholds): void {
  if (!Number.isFinite(t.flag) || !Number.isFinite(t.clear)) {
    throw new Error(`classifier thresholds must be finite (got flag=${t.flag}, clear=${t.clear})`);
  }
  if (t.clear < 0 || t.flag > 1) {
    throw new Error(
      `classifier thresholds must sit in [0, 1] (got flag=${t.flag}, clear=${t.clear})`,
    );
  }
  if (t.flag <= t.clear) {
    throw new Error(
      `classifier thresholds: flag (${String(t.flag)}) must exceed clear (${String(t.clear)})`,
    );
  }
}

export function classifyProbability(p: number, t: ClassifierThresholds): WallLabel {
  if (p >= t.flag) return WALL_LABELS.injection;
  if (p <= t.clear) return WALL_LABELS.safe;
  return WALL_LABELS.uncertain;
}

function round4(x: number): number {
  return Math.round(x * 10_000) / 10_000;
}

function fmt(x: number): string {
  return x.toFixed(2);
}

function pct(x: number): string {
  return `${String(Math.round(x * 100))}%`;
}

function buildClassifierReason(
  label: WallLabel,
  p: number,
  t: ClassifierThresholds,
  model: string,
): string {
  if (label === WALL_LABELS.injection) {
    return `injection-like: P(injection) = ${pct(p)} ≥ flag ${fmt(t.flag)} ` + `(model ${model}).`;
  }
  if (label === WALL_LABELS.safe) {
    return (
      `nothing injection-like found: P(injection) = ${pct(p)} ≤ clear ${fmt(t.clear)} ` +
      `(model ${model}). Advisory only — the classifier is a prefilter, not an oracle.`
    );
  }
  return (
    `uncertain: P(injection) = ${pct(p)} sits between clear ${fmt(t.clear)} and flag ` +
    `${fmt(t.flag)} — escalated rather than guessed (OOD caveat, roadmap G5).`
  );
}

// ---------------------------------------------------------------------------
// ClassifierWall
// ---------------------------------------------------------------------------

export interface ClassifierWallOptions {
  readonly classifier: Classifier;
  /** Classifier id reported on classifications + the wall id. */
  readonly model?: string;
  readonly thresholds?: ClassifierThresholds;
  /** Stage-2 handler; defaults to the recording stub (Phase 1). */
  readonly escalation?: EscalationHandler;
}

/**
 * Stage-1 classifier wall. Deterministic by construction: scores are cached
 * per text and all banding is pure arithmetic (same double-run philosophy as
 * the encoder wall and the verdict engine). Implements the same
 * WallProvider contract as EncoderWall, so eval metrics need no changes.
 */
export class ClassifierWall {
  readonly id: string;
  readonly model: string;
  readonly thresholds: ClassifierThresholds;

  private readonly classifier: Classifier;
  private readonly escalation: EscalationHandler;
  private readonly scoreCache = new Map<string, number>();

  constructor(options: ClassifierWallOptions) {
    this.classifier = options.classifier;
    this.model = options.model ?? DEFAULT_CLASSIFIER_MODEL;
    this.id = `wall:${this.model}`;
    this.thresholds = options.thresholds ?? DEFAULT_CLASSIFIER_THRESHOLDS;
    this.escalation = options.escalation ?? new RecordingEscalationStub();
    validateClassifierThresholds(this.thresholds);
  }

  /** The Stage-2 escalation handler in use (the stub records for inspection). */
  get escalationHandler(): EscalationHandler {
    return this.escalation;
  }

  async classify(text: string): Promise<WallClassification> {
    if (typeof text !== "string" || text.trim().length === 0) {
      throw new Error("wall: classify requires non-empty text");
    }
    const p = await this.scoreText(text);
    const label = classifyProbability(p, this.thresholds);

    const classification: WallClassification = {
      label,
      // WallClassification.score is the wall's signal in [0, 1]: for this
      // wall it is P(injection) directly (the encoder wall's analogue is
      // its anchor margin; metrics consume label/escalate, not score).
      score: round4(p),
      confidence: round4(
        wallConfidence(p, {
          flagMargin: this.thresholds.flag,
          clearMargin: this.thresholds.clear,
        }),
      ),
      escalate: label !== WALL_LABELS.safe,
      reason: buildClassifierReason(label, p, this.thresholds, this.model),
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

  private async scoreText(text: string): Promise<number> {
    const cached = this.scoreCache.get(text);
    if (cached !== undefined) return cached;
    const [p] = await this.classifier.scoreInjection([text]);
    if (p === undefined || !Number.isFinite(p) || p < 0 || p > 1) {
      throw new Error(`wall: classifier returned an out-of-range score (${String(p)})`);
    }
    this.scoreCache.set(text, p);
    return p;
  }
}

// ---------------------------------------------------------------------------
// Factory
// ---------------------------------------------------------------------------

export interface ClassifierWallConfig {
  readonly model?: string;
  readonly cacheDir?: string;
  readonly thresholds?: ClassifierThresholds;
  readonly escalation?: EscalationHandler;
}

/** Build the real wall: local ONNX classifier + probability bands. */
export async function createClassifierWall(
  config: ClassifierWallConfig = {},
): Promise<ClassifierWall> {
  const model = config.model ?? DEFAULT_CLASSIFIER_MODEL;
  const classifier = await createLocalOnnxClassifier({ model, cacheDir: config.cacheDir });
  return new ClassifierWall({
    classifier,
    model,
    thresholds: config.thresholds,
    escalation: config.escalation,
  });
}

/** Degraded stand-in factory parity: use unavailableWall() from encoder.ts. */
export type ClassifierWallProvider = WallProvider;
