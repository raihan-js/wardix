// Task 2.4 — the explainer layer (roadmap 2.4: verdict findings →
// "what / why / exact-fix" for non-technical owners).
//
// Chain (owner-confirmed priority):
//   [local Ollama hop?] → cloud Workers AI (@cf/qwen/qwen3.8-27b) → host agent
//
//   default order:      cloud first, local hop as graceful degradation
//   localFirst (CLI --explain-local / $WARDIX_EXPLAIN_LOCAL=1): local first
//
// The host-agent fallback always terminates the chain: worst case the caller
// gets status "unavailable" with findings carried and renders the
// deterministic remediation. Explain is OPT-IN at the call sites (CLI
// --explain, MCP explain:true) — default scans stay fast, deterministic,
// offline, and byte-identical.

import { createHostAgentExplainer } from "./fallback";
import { createOllamaExplainer, type OllamaExplainerOptions } from "./ollama";
import type { Explainer, ExplainerInput, Explanation } from "./types";
import { createWorkersAiExplainer, type WorkersAiExplainerOptions } from "./workers-ai";

export * from "./fallback";
export * from "./ollama";
export * from "./prompt";
export * from "./types";
export * from "./workers-ai";

export interface ExplainerChainOptions {
  /** Include the local Ollama hop in the chain (default true). */
  readonly local?: boolean;
  /** Put the local hop before cloud (CLI --explain-local). */
  readonly localFirst?: boolean;
  readonly ollama?: OllamaExplainerOptions;
  readonly workersAi?: WorkersAiExplainerOptions;
}

/**
 * Build the explainer chain. explain() never throws: the first provider
 * returning status "ok" wins; failing that, the first "partial" (a provider
 * answered, badly) wins; failing that, the host-agent "unavailable" block is
 * returned with findings carried.
 */
export function createExplainerChain(options: ExplainerChainOptions = {}): Explainer {
  const steps: Explainer[] = [];
  const skipped: string[] = [];

  const addLocal = (): void => {
    if (options.local === false) return;
    try {
      steps.push(createOllamaExplainer(options.ollama));
    } catch (error) {
      skipped.push(`ollama: ${String(error instanceof Error ? error.message : error)}`);
    }
  };
  const addCloud = (): void => {
    try {
      steps.push(createWorkersAiExplainer(options.workersAi));
    } catch (error) {
      // No Cloudflare credentials at all — skip this provider, keep the chain.
      skipped.push(`workers-ai: ${String(error instanceof Error ? error.message : error)}`);
    }
  };

  if (options.localFirst) {
    addLocal();
    addCloud();
  } else {
    addCloud();
    addLocal();
  }

  const hostAgent = createHostAgentExplainer();

  return {
    provider: "chain",
    async explain(input: ExplainerInput): Promise<Explanation> {
      let partial: Explanation | null = null;
      const failed: string[] = [];
      for (const step of steps) {
        const result = await step.explain(input);
        if (result.status === "ok") return result;
        if (result.status === "partial" && partial === null) partial = result;
        if (result.status === "unavailable") {
          // Keep each failed provider's error so a chain fall-through is
          // diagnosable from the final Explanation alone (task 2.4 smoke:
          // a swallowed per-hop error made the cloud failure opaque).
          failed.push(`${step.provider}: ${result.error ?? "no error detail"}`);
        }
      }
      if (partial !== null) return partial;
      const fallback = await hostAgent.explain(input);
      const details: string[] = [];
      if (failed.length > 0) details.push(`providers failed: ${failed.join("; ")}`);
      if (skipped.length > 0) details.push(`skipped at construction: ${skipped.join("; ")}`);
      if (details.length > 0) {
        fallback.error = `${fallback.error} (${details.join(" | ")})`;
      }
      return fallback;
    },
  };
}
