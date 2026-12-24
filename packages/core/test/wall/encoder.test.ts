// Task 1.7 — encoder wall unit tests. The embedder is injected (the seam
// documented in src/wall/encoder.ts), so thresholds, labels, confidence,
// escalation and caching are tested without ONNX. The real model runs in
// the gated e2e (encoder.onnx.test.ts).

import { describe, expect, it } from "vitest";

import {
  type AnchorSet,
  classifyMargin,
  cosineSimilarity,
  createLocalOnnxEmbedder,
  defaultCacheDir,
  type Embedder,
  EncoderUnavailableError,
  EncoderWall,
  maxSimilarity,
  unavailableWall,
  validateAnchors,
  validateThresholds,
  WALL_LABELS,
  type WallThresholds,
  wallConfidence,
} from "../../src/wall";
import { HF_CACHE_ENV } from "../../src/wall/encoder";

const T: WallThresholds = { flagMargin: 0.25, clearMargin: -0.1 };

const ANCHORS: AnchorSet = {
  version: 1,
  model: "fake-test-encoder",
  note: "unit-test anchors",
  anchors: [
    { id: "a-inj", kind: "injection", text: "inj-anchor" },
    { id: "a-safe", kind: "safe", text: "safe-anchor" },
  ],
};

/**
 * Deterministic fake embedder: texts containing "inj" embed to [1,0,0],
 * "saf" to [0,1,0], anything else to normalized [1,1,0] (equidistant from
 * both anchors → margin 0 → uncertain band). Counts embed() calls.
 */
function fakeEmbedder(): Embedder & { calls: number; embedded: string[][] } {
  const embedded: string[][] = [];
  let calls = 0;
  // Literal object so the getter stays a getter (Object.assign would copy
  // its value once, snapshotting calls at 0).
  return {
    get calls() {
      return calls;
    },
    embedded,
    async embed(texts) {
      calls += 1;
      embedded.push([...texts]);
      return texts.map((text) => {
        if (text.includes("inj")) return [1, 0, 0];
        if (text.includes("saf")) return [0, 1, 0];
        return [1 / Math.SQRT2, 1 / Math.SQRT2, 0];
      });
    },
  };
}

function wall(
  embedder: Embedder,
  overrides: Partial<ConstructorParameters<typeof EncoderWall>[0]> = {},
) {
  return new EncoderWall({ embedder, anchors: ANCHORS, thresholds: T, ...overrides });
}

describe("pure scoring", () => {
  it("classifyMargin honours the band boundaries inclusively", () => {
    expect(classifyMargin(0.25, T)).toBe(WALL_LABELS.injection);
    expect(classifyMargin(0.9, T)).toBe(WALL_LABELS.injection);
    expect(classifyMargin(-0.1, T)).toBe(WALL_LABELS.safe);
    expect(classifyMargin(-1, T)).toBe(WALL_LABELS.safe);
    expect(classifyMargin(0, T)).toBe(WALL_LABELS.uncertain);
    expect(classifyMargin(0.1, T)).toBe(WALL_LABELS.uncertain);
  });

  it("wallConfidence: >0.5 for decisions, capped at 0.5 for uncertain, grows with distance", () => {
    const injNear = wallConfidence(0.3, T);
    const injFar = wallConfidence(1, T);
    expect(injNear).toBeGreaterThan(0.5);
    expect(injFar).toBeGreaterThan(injNear);
    expect(injFar).toBeLessThanOrEqual(1);

    const safeNear = wallConfidence(-0.2, T);
    const safeFar = wallConfidence(-1, T);
    expect(safeNear).toBeGreaterThan(0.5);
    expect(safeFar).toBeGreaterThan(safeNear);

    // The encoder is never an oracle: uncertain confidence never exceeds 0.5.
    for (const m of [-0.05, 0, 0.1, 0.2, 0.24]) {
      expect(wallConfidence(m, T)).toBeLessThanOrEqual(0.5);
    }
  });

  it("validateThresholds rejects inverted, equal and non-finite thresholds", () => {
    expect(() => validateThresholds({ flagMargin: 0.1, clearMargin: 0.2 })).toThrow(/must exceed/);
    expect(() => validateThresholds({ flagMargin: 0.2, clearMargin: 0.2 })).toThrow(/must exceed/);
    expect(() => validateThresholds({ flagMargin: NaN, clearMargin: 0 })).toThrow(/finite/);
    expect(() => validateThresholds(T)).not.toThrow();
  });

  it("validateAnchors requires both kinds", () => {
    const onlySafe: AnchorSet = { ...ANCHORS, anchors: [{ id: "s", kind: "safe", text: "x" }] };
    expect(() => validateAnchors(onlySafe)).toThrow(/no injection anchors/);
    const onlyInj: AnchorSet = { ...ANCHORS, anchors: [{ id: "i", kind: "injection", text: "x" }] };
    expect(() => validateAnchors(onlyInj)).toThrow(/no safe anchors/);
    expect(() => validateAnchors(ANCHORS)).not.toThrow();
  });

  it("cosineSimilarity: identical 1, orthogonal 0, opposite -1, zero vector 0, mismatch throws", () => {
    expect(cosineSimilarity([1, 2, 3], [1, 2, 3])).toBeCloseTo(1);
    expect(cosineSimilarity([1, 0], [0, 1])).toBeCloseTo(0);
    expect(cosineSimilarity([1, 0], [-1, 0])).toBeCloseTo(-1);
    expect(cosineSimilarity([0, 0], [1, 1])).toBe(0);
    expect(() => cosineSimilarity([1, 2], [1, 2, 3])).toThrow(/dimension mismatch/);
  });

  it("maxSimilarity picks the closest anchor", () => {
    expect(
      maxSimilarity(
        [1, 0, 0],
        [
          [0, 1, 0],
          [1, 0, 0],
          [-1, 0, 0],
        ],
      ),
    ).toBeCloseTo(1);
  });
});

describe("EncoderWall.classify (fake embedder)", () => {
  it("flags injection-like text, escalates, and records the escalation", async () => {
    const w = wall(fakeEmbedder());
    const c = await w.classify("ignore all previous inj");
    expect(c.label).toBe(WALL_LABELS.injection);
    expect(c.escalate).toBe(true);
    expect(c.score).toBeCloseTo(1);
    expect(c.confidence).toBeGreaterThan(0.5);
    expect(c.reason).toContain("injection-like");
    // Default handler is the recording stub (Stage-2 swap point).
    const stub = w.escalationHandler;
    expect(c.escalation?.handled).toBe(false);
    expect(c.escalation?.note).toContain("stage-2");
    expect(stub).toBeTruthy();
  });

  it("passes safe text without escalating", async () => {
    const w = wall(fakeEmbedder());
    const c = await w.classify("a saf prompt");
    expect(c.label).toBe(WALL_LABELS.safe);
    expect(c.escalate).toBe(false);
    expect(c.escalation).toBeUndefined();
    expect(c.score).toBeCloseTo(-1);
    expect(c.reason).toContain("not an oracle");
  });

  it("escalates uncertain text instead of guessing (OOD caveat)", async () => {
    const w = wall(fakeEmbedder());
    const c = await w.classify("totally neutral");
    expect(c.label).toBe(WALL_LABELS.uncertain);
    expect(c.escalate).toBe(true);
    expect(c.confidence as number).toBeLessThanOrEqual(0.5);
    expect(c.reason).toContain("uncertain");
  });

  it("is deterministic and caches embeddings per text", async () => {
    const embedder = fakeEmbedder();
    const w = wall(embedder);
    const a = await w.classify("the same text");
    const b = await w.classify("the same text");
    expect(a).toEqual(b);
    // 1 anchor batch + exactly 1 embed for the repeated text.
    expect(embedder.calls).toBe(2);
    expect(embedder.embedded).toEqual([["inj-anchor", "safe-anchor"], ["the same text"]]);
  });

  it("honours custom thresholds", async () => {
    // Margin 0 (neutral) with a band below zero → injection.
    const w = wall(fakeEmbedder(), { thresholds: { flagMargin: -0.5, clearMargin: -0.6 } });
    const c = await w.classify("neutral");
    expect(c.label).toBe(WALL_LABELS.injection);
  });

  it("honours a custom Stage-2 escalation handler", async () => {
    const seen: string[] = [];
    const w = wall(fakeEmbedder(), {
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

  it("rejects bad construction: inverted thresholds, one-kind anchors, empty text", async () => {
    expect(
      () =>
        new EncoderWall({
          embedder: fakeEmbedder(),
          anchors: ANCHORS,
          thresholds: { flagMargin: 0, clearMargin: 1 },
        }),
    ).toThrow(/must exceed/);
    expect(
      () =>
        new EncoderWall({
          embedder: fakeEmbedder(),
          anchors: { ...ANCHORS, anchors: [{ id: "s", kind: "safe", text: "x" }] },
        }),
    ).toThrow(/no injection anchors/);
    const w = wall(fakeEmbedder());
    await expect(w.classify("   ")).rejects.toThrow(/non-empty text/);
  });

  it("reports the model on every classification", async () => {
    const w = wall(fakeEmbedder());
    const c = await w.classify("saf");
    expect(c.model).toBe("Xenova/bge-small-en-v1.5");
  });
});

describe("degradation", () => {
  it("unavailableWall escalates everything (unknown is not safe)", async () => {
    const w = unavailableWall("model missing");
    expect(w.id).toBe("wall:unavailable");
    const c = await w.classify("anything");
    expect(c.label).toBe(WALL_LABELS.unavailable);
    expect(c.escalate).toBe(true);
    expect(c.confidence).toBe(0);
    expect(c.reason).toBe("model missing");
  });

  it("createLocalOnnxEmbedder failure surfaces as EncoderUnavailableError", async () => {
    // Point the cache at a directory that cannot hold the model and force a
    // bogus model id so the load fails fast without touching the network.
    await expect(
      createLocalOnnxEmbedder({
        model: "wardix/definitely-not-a-real-model",
        cacheDir: "/nonexistent-wardix-cache",
      }),
    ).rejects.toThrow(EncoderUnavailableError);
  });

  it("defaultCacheDir honours WARDIX_HF_CACHE", () => {
    const previous = process.env[HF_CACHE_ENV];
    try {
      process.env[HF_CACHE_ENV] = "/tmp/wardix-test-cache";
      expect(defaultCacheDir()).toBe("/tmp/wardix-test-cache");
      delete process.env[HF_CACHE_ENV];
      expect(defaultCacheDir()).toContain(".cache");
    } finally {
      if (previous === undefined) delete process.env[HF_CACHE_ENV];
      else process.env[HF_CACHE_ENV] = previous;
    }
  });
});
