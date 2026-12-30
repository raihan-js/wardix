// Task 2.4 — optional local Ollama hop for the explainer layer.
//
// The local hop exists so explanations keep working when the Cloudflare path
// is down (or for offline runs): same prompt protocol as the Workers AI
// adapter (../prompt), spoken to a local Ollama server instead. Like the
// cloud adapter, thinking is OFF (the qwen3.5 family is hybrid — default
// think blocks blow the token/time budget of a formatting task; measured in
// the call site below).
//
// IMPORTANT: the default host is the SECOND Ollama instance,
// http://127.0.0.1:11435 — the main instance on :11434 keeps the resident
// qwen4-35b model and must not be killed/unloaded by wardix work (owner
// rule). Design-spec model: qwen3.5:2b (smallest instruct model in the
// family; pulled onto :11435 for task 2.4).
//
// Failure contract: this adapter is a hop, not a last resort — every failure
// (connection refused, empty content, unparseable/misaligned reply) comes
// back as a status so the chain falls through to the next provider. It never
// throws from explain(). Retry policy mirrors the cloud adapter: one nudge
// retry for a delivered-but-bad reply (the local model is the flakiest link —
// measured 2026-12-30), no retry for a delivery failure. A "partial" result
// carries the best-effort items from the last parsed reply so the caller (and
// the CLI/MCP renderers, which render items regardless of status) can still
// show what the model produced.

import {
  buildExplainMessages,
  extractExplanationItems,
  toExplanationItems,
  validateExplanationAlignment,
} from "./prompt";
import type { Explainer, ExplainerInput, Explanation } from "./types";

/** Smallest qwen3.5 instruct model (design spec for the local hop). */
export const DEFAULT_OLLAMA_MODEL = "qwen3.5:2b";

/** Second Ollama instance — NOT the resident :11434 main instance. */
export const DEFAULT_OLLAMA_HOST = "http://127.0.0.1:11435";

/** Env override for the local hop host (e.g. point wardix at another box). */
export const OLLAMA_HOST_ENV = "WARDIX_OLLAMA_HOST";

export interface OllamaExplainerOptions {
  readonly model?: string;
  readonly host?: string;
  /** Injectable for tests. */
  readonly fetchImpl?: typeof globalThis.fetch;
  /** Per-call timeout; default 120 s (small local models are slower per token). */
  readonly timeoutMs?: number;
  /** Completion cap; default 1500 tokens (design spec: cap num_predict). */
  readonly numPredict?: number;
  /**
   * Sampling temperature; default 0.2 — a JSON formatting task should be
   * near-deterministic. Measured 2026-12-30 at Ollama's 0.8 default on the
   * real 3-finding input: 3 runs → 1 truncated item, 1 prose-tailed array,
   * 1 degenerate "[]" reply.
   */
  readonly temperature?: number;
}

export class OllamaExplainer implements Explainer {
  readonly provider = "ollama";
  readonly model: string;
  readonly host: string;
  private readonly fetchImpl: typeof globalThis.fetch;
  private readonly timeoutMs: number;
  private readonly numPredict: number;
  private readonly temperature: number;

  constructor(options: OllamaExplainerOptions = {}) {
    this.model = options.model ?? DEFAULT_OLLAMA_MODEL;
    this.host = options.host ?? process.env[OLLAMA_HOST_ENV] ?? DEFAULT_OLLAMA_HOST;
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch;
    this.timeoutMs = options.timeoutMs ?? 120_000;
    this.numPredict = options.numPredict ?? 1500;
    this.temperature = options.temperature ?? 0.2;
  }

  /** One explanation run. Never throws: every failure is a status. */
  async explain(input: ExplainerInput): Promise<Explanation> {
    const started = performance.now();
    const generatedAt = new Date().toISOString();
    const fail = (error: string): Explanation => ({
      provider: this.provider,
      model: this.model,
      status: "unavailable",
      items: [],
      generatedAt,
      latencyMs: Math.round(performance.now() - started),
      error,
    });

    let previousContent: string | undefined;
    let lastItems: Explanation["items"] = [];
    let lastError = "no attempt made";

    // Attempt 0 = the real prompt; attempt 1 = nudge retry carrying the bad
    // reply as an assistant turn (buildExplainMessages wires the nudge) —
    // same policy as the cloud adapter.
    for (let attempt = 0; attempt <= 1; attempt += 1) {
      const call = await this.call(buildExplainMessages(input, previousContent));
      if (!call.ok) {
        // Delivery failure: no retry (the next attempt would hit the same
        // wall) — report unavailable so the chain falls through.
        return fail(call.error);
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
            latencyMs: Math.round(performance.now() - started),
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
      latencyMs: Math.round(performance.now() - started),
      error: lastError,
    };
  }

  /** One HTTP call. Delivery failures are typed, never thrown. */
  private async call(
    messages: Array<{ role: "user" | "assistant"; content: string }>,
  ): Promise<{ ok: true; content: string } | { ok: false; error: string }> {
    try {
      const res = await this.fetchImpl(`${this.host}/api/chat`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          model: this.model,
          messages,
          stream: false,
          // Hybrid thinking models (the qwen3.5 family) generate long think
          // blocks by default: measured on the real 3-finding input, thinking
          // ON blew num_predict + the 120 s timeout (1100+ tokens at ~9 t/s
          // before the client abort), while think:false finished in 25.4 s /
          // 298 tokens with a valid aligned JSON array. Non-thinking models
          // ignore the parameter (verified 2026-12-30: llama-guard3:1b, same
          // instance, answers normally with think:false).
          think: false,
          options: { num_predict: this.numPredict, temperature: this.temperature },
        }),
        signal: AbortSignal.timeout(this.timeoutMs),
      });
      if (!res.ok) {
        return {
          ok: false,
          error: `Ollama HTTP ${String(res.status)}: ${(await res.text().catch(() => "")).slice(0, 160)}`,
        };
      }
      const json = (await res.json()) as { message?: { content?: unknown }; error?: unknown };
      const raw = json.message?.content;
      if (typeof raw !== "string" || raw.trim().length === 0) {
        // Empty content is a typed error, not a silent pass (design spec).
        return {
          ok: false,
          error: json.error
            ? `Ollama error: ${String(json.error).slice(0, 160)}`
            : "empty content from Ollama",
        };
      }
      return { ok: true, content: raw.trim() };
    } catch (error) {
      // Connection refused / timeout / DNS — the hop is down; fall through.
      return {
        ok: false,
        error: String(error instanceof Error ? error.message : error).slice(0, 200),
      };
    }
  }
}

/** Factory (never throws at construction — unlike the Workers AI adapter). */
export function createOllamaExplainer(options: OllamaExplainerOptions = {}): OllamaExplainer {
  return new OllamaExplainer(options);
}
