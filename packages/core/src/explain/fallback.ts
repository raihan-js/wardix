// Task 2.4 — final fallback: the host agent.
//
// When no model provider can explain (cloud down AND local hop down), the
// explainer does NOT invent an answer and does NOT fail the scan. It returns
// status "unavailable" with the findings carried, and the caller hands the
// explanation duty to the host agent (the AI runtime driving wardix over the
// CLI/MCP):
//   - the CLI renders each finding's deterministic remediation (already in
//     the verdict) and says explanations are unavailable;
//   - the MCP server returns the unavailable explanation block alongside the
//     verdict + findings, so the agent runtime can expand them itself.
//
// Exit codes stay verdict-driven — the explanation layer never changes them.

import type { Explainer, ExplainerInput, Explanation } from "./types";

export const HOST_AGENT_PROVIDER = "host-agent";

export function createHostAgentExplainer(): Explainer {
  return {
    provider: HOST_AGENT_PROVIDER,
    async explain(input: ExplainerInput): Promise<Explanation> {
      return {
        provider: HOST_AGENT_PROVIDER,
        status: "unavailable",
        items: [],
        generatedAt: new Date().toISOString(),
        error:
          `no explainer provider available; ${String(input.findings.length)} finding(s) carried — ` +
          `the host agent should explain them (deterministic remediation is attached to each finding)`,
      };
    },
  };
}
