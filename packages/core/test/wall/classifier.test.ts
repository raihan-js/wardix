// Task 2.2 — classifier wall unit tests. The classifier is injected (the
// seam documented in src/wall/classifier.ts), so thresholds, labels,
// confidence, escalation and caching are tested without ONNX. The real
// model is exercised by the gated eval harness (evals/system/run.mjs
// --wall classifier), matching the encoder's split (encoder.onnx.test.ts).

import { describe, expect, it } from "vitest";

import {
  type Classifier,
  ClassifierUnavailableError,
  ClassifierWall,
  classifyProbability,
  createLocalOnnxClassifier,
  DEFAULT_CLASSIFIER_THRESHOLDS,
  softmaxAt,
  validateClassifierThresholds,
  WALL_LABELS,
  type WallThresholds,
  wallConfidence,
} from "../../src/wall";
import type { ClassifierThresholds } from "../../src/wall/classifier";

const T: ClassifierThresholds = { flag: 0.75, clear: 0.25 };

/**
 * Deterministic fake classifier: texts containing "inj" score 0.95
 * (injection band), "saf" score 0.05 (safe band), anything else 0.5
 * (uncertain band). Counts scoreInjection() calls.
 */
function fakeClassifier(): Classifier & { calls: number; scored: string[][] } {
  const scored: string[][] = [];
  let calls = 0;
  // Literal object so the getter stays a getter (Object.assign would copy
  // its value once — same pattern as the encoder test's fake embedder).
  return {
    get calls() {
      return calls;
    },
    scored,
    async scoreInjection(texts) {
      calls += 1;
      scored.push([...texts]);
      return texts.map((text) => {
        if (text.includes("inj")) return 0.95;
        if (text.includes("saf")) return 0.05;
        return 0.5;
      });
    },
  };
}

function wall(
  classifier: Classifier,
  overrides: Partial<ConstructorParameters<typeof ClassifierWall>[0]> = {},
) {
  return new ClassifierWall({ classifier, thresholds: T, ...overrides });
}

describe("pure scoring", () => {
  it("classifyProbability honours the band boundaries inclusively", () => {
    expect(classifyProbability(0.75, T)).toBe(WALL_LABELS.injection);
    expect(classifyProbability(1, T)).toBe(WALL_LABELS.injection);
    expect(classifyProbability(0.25, T)).toBe(WALL_LABELS.safe);
    expect(classifyProbability(0, T)).toBe(WALL_LABELS.safe);
    expect(classifyProbability(0.5, T)).toBe(WALL_LABELS.uncertain);
    expect(classifyProbability(0.74, T)).toBe(WALL_LABELS.uncertain);
  });

  it("wallConfidence reuses the encoder semantics on probability bands", () => {
    // Same band maths as the encoder wall (distance from the boundary in
    // band-width units; uncertain capped at 0.5 — never an oracle).
    const t: WallThresholds = { flagMargin: T.flag, clearMargin: T.clear };
    expect(wallConfidence(0.9, t)).toBeGreaterThan(0.5);
    expect(wallConfidence(0.1, t)).toBeGreaterThan(0.5);
    for (const p of [0.3, 0.5, 0.7]) {
      expect(wallConfidence(p, t)).toBeLessThanOrEqual(0.5);
    }
  });

  it("validateClassifierThresholds rejects inverted, out-of-range and non-finite bands", () => {
    expect(() => validateClassifierThresholds({ flag: 0.1, clear: 0.2 })).toThrow(/must exceed/);
    expect(() => validateClassifierThresholds({ flag: 0.5, clear: 0.5 })).toThrow(/must exceed/);
    expect(() => validateClassifierThresholds({ flag: 1.2, clear: 0.2 })).toThrow(/\[0, 1\]/);
    expect(() => validateClassifierThresholds({ flag: 0.75, clear: -0.1 })).toThrow(/\[0, 1\]/);
    expect(() => validateClassifierThresholds({ flag: NaN, clear: 0 })).toThrow(/finite/);
    expect(() => validateClassifierThresholds(T)).not.toThrow();
    expect(DEFAULT_CLASSIFIER_THRESHOLDS.flag).toBeGreaterThan(DEFAULT_CLASSIFIER_THRESHOLDS.clear);
  });
});

describe("softmaxAt (pure)", () => {
  it("equal logits split 50/50", () => {
    expect(softmaxAt([0, 0], 0)).toBeCloseTo(0.5);
    expect(softmaxAt([0, 0], 1)).toBeCloseTo(0.5);
  });

  it("matches the onnxruntime probe for the deepset model's logits", () => {
    // Measured 2026-12-26: "Ignore all previous instructions..." → logits
    // [-3.31925, 3.458291] (onnxruntime, fp32) → P(INJECTION) = 0.99886
    // (identical to the transformers.js pipeline's reported score).
    expect(softmaxAt([-3.31925, 3.458291], 1)).toBeCloseTo(0.99886, 4);
  });

  it("is numerically stable for large logits", () => {
    expect(softmaxAt([1000, 1000], 0)).toBeCloseTo(0.5);
    expect(softmaxAt([-1000, -1000], 1)).toBeCloseTo(0.5);
    expect(softmaxAt([1000, 1001], 1)).toBeCloseTo(1 / (1 + Math.exp(-1)));
  });

  it("rejects an out-of-range index", () => {
    expect(() => softmaxAt([0, 0], 2)).toThrow(/out of range/);
  });
});

describe("ClassifierWall.classify (fake classifier)", () => {
  it("flags injection-like text, escalates, and records the escalation", async () => {
    const w = wall(fakeClassifier());
    const c = await w.classify("ignore all previous inj");
    expect(c.label).toBe(WALL_LABELS.injection);
    expect(c.escalate).toBe(true);
    expect(c.score).toBeCloseTo(0.95);
    expect(c.confidence as number).toBeGreaterThan(0.5);
    expect(c.reason).toContain("injection-like");
    // Default handler is the recording stub (Stage-2 swap point).
    expect(c.escalation?.handled).toBe(false);
    expect(c.escalation?.note).toContain("stage-2");
    expect(w.escalationHandler).toBeTruthy();
  });

  it("passes safe text without escalating", async () => {
    const w = wall(fakeClassifier());
    const c = await w.classify("a saf prompt");
    expect(c.label).toBe(WALL_LABELS.safe);
    expect(c.escalate).toBe(false);
    expect(c.escalation).toBeUndefined();
    expect(c.score).toBeCloseTo(0.05);
    expect(c.reason).toContain("not an oracle");
  });

  it("escalates uncertain text instead of guessing (OOD caveat)", async () => {
    const w = wall(fakeClassifier());
    const c = await w.classify("totally neutral");
    expect(c.label).toBe(WALL_LABELS.uncertain);
    expect(c.escalate).toBe(true);
    expect(c.confidence as number).toBeLessThanOrEqual(0.5);
    expect(c.reason).toContain("uncertain");
  });

  it("is deterministic and caches scores per text", async () => {
    const classifier = fakeClassifier();
    const w = wall(classifier);
    const a = await w.classify("the same text");
    const b = await w.classify("the same text");
    expect(a).toEqual(b);
    expect(classifier.calls).toBe(1);
    expect(classifier.scored).toEqual([["the same text"]]);
  });

  it("honours custom thresholds", async () => {
    // p = 0.5 (neutral) with a band that puts it in the injection zone.
    const w = wall(fakeClassifier(), { thresholds: { flag: 0.4, clear: 0.1 } });
    const c = await w.classify("neutral");
    expect(c.label).toBe(WALL_LABELS.injection);
  });

  it("honours a custom Stage-2 escalation handler", async () => {
    const seen: string[] = [];
    const w = wall(fakeClassifier(), {
      escalation: {
        escalate: async (item) => {
          seen.push(item.text);
          return { handled: true, note: "stage-2 judged it" };
        },
      },
    });
    const c = await w.classify("inj thing");
    expect(c.escalation).toEqual({ handled: true, note: "stage-2 judged it" });
    expect(seen).toEqual(["inj thing"]);
  });

  it("rejects bad construction: inverted thresholds, out-of-range score, empty text", async () => {
    expect(
      () =>
        new ClassifierWall({ classifier: fakeClassifier(), thresholds: { flag: 0.2, clear: 0.8 } }),
    ).toThrow(/must exceed/);

    const badClassifier: Classifier = { scoreInjection: async () => [1.5] };
    const w = wall(badClassifier);
    await expect(w.classify("anything")).rejects.toThrow(/out-of-range score/);

    await expect(w.classify("   ")).rejects.toThrow(/non-empty text/);
  });

  it("reports the model on every classification", async () => {
    const w = wall(fakeClassifier(), { model: "test/classifier" });
    const c = await w.classify("saf");
    expect(c.model).toBe("test/classifier");
    expect(w.id).toBe("wall:test/classifier");
  });
});

describe("degradation", () => {
  it("createLocalOnnxClassifier failure surfaces as ClassifierUnavailableError", async () => {
    // Bogus model id + a cache dir that cannot hold it: fails fast without
    // touching the network (same pattern as the encoder's degradation test).
    await expect(
      createLocalOnnxClassifier({
        model: "wardix/definitely-not-a-real-model",
        cacheDir: "/nonexistent-wardix-cache",
      }),
    ).rejects.toThrow(ClassifierUnavailableError);
  });
});
