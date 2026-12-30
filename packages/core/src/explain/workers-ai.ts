// Task 2.4 — Workers AI explainer adapter: @cf/qwen/qwen3.8-27b.
//
// Cloud explainer for the verdict → "what/why/exact-fix" layer. Speaks the
// Workers AI REST API with plain fetch (AGENTS.md: core = zod + Node stdlib +
// fetch/subprocess only). Model choice (owner-confirmed, verified live
// 2026-12-28): @cf/qwen/qwen3.8-27b — @cf/meta/llama-3.3-70b-instruct is
// retired (code 7000 "No route") and @cf/qwen/qwen3-30b-a3b-fp8 is deprecated
// (2026-11-20), so the 2.2 "swap the guard model" line does not transfer
// directly; this is the live qwen text-generation endpoint.
//
// Failure contract (explainer is additive — never crash a scan):
//   transport/API error, empty content  → status "unavailable" (chain falls
//                                         through to the next provider)
//   delivered but unparseable/misaligned → retry ONCE with the
//   "return only the JSON array" nudge; still bad → status "partial" + error
//
// Response shape (probed live): result.choices[0].message.{content,reasoning};
// result.usage.{prompt_tokens,completion_tokens,total_tokens,neurons}.
// content can start with "\n\n" (trimmed here). usage.neurons is recorded
// on the Explanation as the per-call cost evidence.
//
// Thinking is OFF on purpose (measured 2026-12-30, real 3-finding input):
// the route defaults to reasoning_effort "xhigh", whose chain-of-thought
// non-deterministically consumes the max_tokens budget → content null. The
// explainer is a formatting task; with chat_template_kwargs.enable_thinking
// false the same call returns finish_reason "stop" with clean content in
// ~9 s / ~150 neurons (vs 30–40 s / 240–570 neurons with reasoning on).
// Residual quirk (documented for the qwen3 family): with thinking off the
// answer can still be filed as reasoning with content null — such replies
// are promoted below instead of counting as empty.
//
// Auth: see ../wall/cloudflare (explicit > CLOUDFLARE_API_TOKEN > wrangler
// OAuth). The wrangler OAuth token expires ~hourly; expiry surfaces as API
// error code 10000 "Authentication error" — callers should tell the user to
// run `npx wrangler whoami`, not retry.

import {
  CLOUDFLARE_ACCOUNT_ENV,
  DEFAULT_ACCOUNT_ID,
  resolveCloudflareToken,
} from "../wall/cloudflare";
import {
  buildExplainMessages,
  extractExplanationItems,
  toExplanationItems,
  validateExplanationAlignment,
} from "./prompt";
import type { Explainer, ExplainerInput, Explanation } from "./types";

/** Live qwen text-generation model on Workers AI (verified 2026-12-28). */
export const DEFAULT_EXPLAIN_MODEL = "@cf/qwen/qwen3.8-27b";

export interface WorkersAiExplainerOptions {
  readonly model?: string;
  readonly accountId?: string;
  readonly token?: string;
  /** Injectable for tests (and AI-Gateway routing later). */
  readonly fetchImpl?: typeof globalThis.fetch;
  /** Per-call timeout; default 90 s (generous: explanations are longer than guard labels). */
  readonly timeoutMs?: number;
  /** Completion budget; default 2048 tokens. */
  readonly maxTokens?: number;
}

type CallResult =
  | { readonly ok: true; readonly content: string; readonly neurons?: number }
  | { readonly ok: false; readonly error: string };

export class WorkersAiExplainer implements Explainer {
  readonly provider = "workers-ai";
  readonly model: string;
  readonly accountId: string;
  private readonly token: string;
  private readonly fetchImpl: typeof globalThis.fetch;
  private readonly timeoutMs: number;
  private readonly maxTokens: number;

  constructor(options: WorkersAiExplainerOptions = {}) {
    this.model = options.model ?? DEFAULT_EXPLAIN_MODEL;
    this.accountId = options.accountId ?? process.env[CLOUDFLARE_ACCOUNT_ENV] ?? DEFAULT_ACCOUNT_ID;
    this.token = resolveCloudflareToken(options.token);
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch;
    this.timeoutMs = options.timeoutMs ?? 90_000;
    this.maxTokens = options.maxTokens ?? 2048;
  }

  /** One explanation run. Never throws: every failure is a status, not an exception. */
  async explain(input: ExplainerInput): Promise<Explanation> {
    const started = performance.now();
    const generatedAt = new Date().toISOString();
    let neurons: number | undefined;
    let latencyMs = 0;
    let previousContent: string | undefined;
    let lastItems: Explanation["items"] = [];
    let lastError = "no attempt made";

    // Attempt 0 = the real prompt; attempt 1 = nudge retry carrying the bad
    // reply as an assistant turn (buildExplainMessages wires the nudge).
    for (let attempt = 0; attempt <= 1; attempt += 1) {
      const messages = buildExplainMessages(input, previousContent);
      const call = await this.call(messages);
      latencyMs = Math.round(performance.now() - started);
      if (call.ok && call.neurons !== undefined) neurons = call.neurons;

      if (!call.ok) {
        // Provider did not deliver an answer: no retry (the next attempt would
        // hit the same wall) — report unavailable so the chain falls through.
        return {
          provider: this.provider,
          model: this.model,
          status: "unavailable",
          items: [],
          generatedAt,
          latencyMs,
          ...(neurons !== undefined ? { neurons } : {}),
          error: call.error,
        };
      }

      const items = extractExplanationItems(call.content);
      if (items !== null) {
        const misaligned = validateExplanationAlignment(items, input.findings);
        if (misaligned === null) {
          return {
            provider: this.provider,
            model: this.model,
            status: "ok",
            items: toExplanationItems(items),
            generatedAt,
            latencyMs,
            ...(neurons !== undefined ? { neurons } : {}),
          };
        }
        lastItems = toExplanationItems(items);
        previousContent = call.content;
        lastError = misaligned;
      } else {
        previousContent = call.content;
        lastError = "unparseable reply (no JSON array found)";
      }
    }

    // Retried once and still bad → partial CARRYING the best-effort items
    // from the last parsed reply (the renderers show items regardless of
    // status; the error explains what went wrong).
    return {
      provider: this.provider,
      model: this.model,
      status: "partial",
      items: lastItems,
      generatedAt,
      latencyMs,
      ...(neurons !== undefined ? { neurons } : {}),
      error: lastError,
    };
  }

  private async call(
    messages: Array<{ role: "user" | "assistant"; content: string }>,
  ): Promise<CallResult> {
    const url = `https://api.cloudflare.com/client/v4/accounts/${this.accountId}/ai/run/${this.model}`;
    try {
      const res = await this.fetchImpl(url, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${this.token}`,
          "Content-Type": "application/json",
        },
        // enable_thinking:false — see the module header for the measurement
        // (route default is reasoning_effort "xhigh", which truncates).
        body: JSON.stringify({
          messages,
          max_tokens: this.maxTokens,
          chat_template_kwargs: { enable_thinking: false },
        }),
        signal: AbortSignal.timeout(this.timeoutMs),
      });
      const json = (await res.json()) as {
        success?: boolean;
        result?: {
          choices?: Array<{
            message?: { content?: unknown; reasoning?: unknown; reasoning_content?: unknown };
          }>;
          usage?: { neurons?: unknown };
        };
        errors?: unknown;
      };
      if (!json.success) {
        return {
          ok: false,
          error: `Workers AI error: ${JSON.stringify(json.errors ?? res.status).slice(0, 200)}`,
        };
      }
      const message = json.result?.choices?.[0]?.message;
      const content = message?.content;
      const reasoning = message?.reasoning ?? message?.reasoning_content;
      const usageNeurons = json.result?.usage?.neurons;
      const neurons = typeof usageNeurons === "number" ? usageNeurons : undefined;
      if (typeof content !== "string" || content.trim().length === 0) {
        // Workers AI quirk (qwen3 family, documented + reproduced 2026-12-30):
        // with thinking off the answer can be filed as reasoning with content
        // null. We always send enable_thinking:false, so promote a
        // reasoning-only reply rather than calling it empty.
        if (typeof reasoning === "string" && reasoning.trim().length > 0) {
          return {
            ok: true,
            content: reasoning.trim(),
            ...(neurons !== undefined ? { neurons } : {}),
          };
        }
        return {
          ok: false,
          error: "empty content (no content or reasoning in reply)",
        };
      }
      return { ok: true, content: content.trim(), ...(neurons !== undefined ? { neurons } : {}) };
    } catch (error) {
      return {
        ok: false,
        error: String(error instanceof Error ? error.message : error).slice(0, 200),
      };
    }
  }
}

/**
 * Factory. Throws (typed Error) only when no Cloudflare credentials exist at
 * all — the chain factory catches that and skips this provider.
 */
export function createWorkersAiExplainer(
  options: WorkersAiExplainerOptions = {},
): WorkersAiExplainer {
  return new WorkersAiExplainer(options);
}
