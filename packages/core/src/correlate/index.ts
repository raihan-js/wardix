// Phase 2.5: cross-layer correlation rules (docs/01-ARCHITECTURE).
// Rules are data (rules.ts); the engine is generic (engine.ts). Both are
// deterministic and additive — they never change the verdict.

export * from "./engine";
export * from "./rules";
