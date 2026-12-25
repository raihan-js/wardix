// Stage-2 guard adapter (Phase 2.1): Cloudflare Workers AI decoder guard.
//
// Architecture (docs/01 §"The local stack"): the encoder is Stage 1 only.
// Items it flags (injection) or cannot decide (uncertain) escalate here — a
// small decoder model returns a safe/unsafe label before anything downstream
// trusts the text. This adapter speaks the Workers AI REST API with plain
// fetch (AGENTS.md: core = zod + Node stdlib + subprocess/HTTP only; no new
// dependencies).
//
// The guard is NOT an oracle either: spike 0.3 measured 2/5 fixture
// injections missed ("filter, not an oracle"), and the 2.1 harness
// (evals/system) publishes the measured FP/FN on held-out data. Callers must
// treat verdict="error" as fail-closed (block), never as safe.
//
// Auth resolution order:
//   1. explicit `token` option
//   2. CLOUDFLARE_API_TOKEN env (scoped API token — CI/cloud deploys)
//   3. wrangler OAuth token in ~/.config/.wrangler/config/default.toml
//      (needs the ai scope: `wrangler login` default scopes include it)

import { readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

import type {
  EscalatedItem,
  EscalationHandler,
  EscalationOutcome,
  Stage2Result,
} from "./escalation";

/** Default Stage-2 guard (spike 0.3 choice: llama-guard-3-8b on Workers AI). */
export const DEFAULT_GUARD_MODEL = "@cf/meta/llama-guard-3-8b";

/** Owner's Cloudflare account (public id; env-overridable for other deploys). */
export const DEFAULT_ACCOUNT_ID = "c3f51fbb4bb03e6b5b202827f3808704";

export const CLOUDFLARE_TOKEN_ENV = "CLOUDFLARE_API_TOKEN";
export const CLOUDFLARE_ACCOUNT_ENV = "CLOUDFLARE_ACCOUNT_ID";

export interface WorkersAiGuardOptions {
  readonly model?: string;
  readonly accountId?: string;
  readonly token?: string;
  /** Injectable for tests (and AI-Gateway routing later). */
  readonly fetchImpl?: typeof globalThis.fetch;
  /** Per-call timeout; default 30 s (spike 0.3 measured p50 308 ms). */
  readonly timeoutMs?: number;
}

/**
 * Resolve a Cloudflare token: explicit > env > wrangler OAuth config.
 * Throws a typed Error when nothing is configured (the wall degrades to
 * fail-closed; callers surface it, they do not crash on it).
 */
export function resolveCloudflareToken(explicit?: string): string {
  if (explicit) return explicit;
  const fromEnv = process.env[CLOUDFLARE_TOKEN_ENV];
  if (fromEnv) return fromEnv;
  const tomlPath = join(homedir(), ".config", ".wrangler", "config", "default.toml");
  try {
    const match = readFileSync(tomlPath, "utf8").match(/oauth_token\s*=\s*"([^"]+)"/);
    if (match?.[1]) return match[1];
  } catch {
    // no wrangler config on this machine
  }
  throw new Error(
    `WorkersAiGuard: no credentials found. Set ${CLOUDFLARE_TOKEN_ENV} (scoped API token) ` +
      `or run \`wrangler login\` (OAuth token with the ai scope).`,
  );
}

/**
 * Parse a llama-guard response ("safe" / "unsafe", optionally prefixed
 * "label:"). "unsafe" is checked first — it contains "safe" as a substring.
 * Returns null when the response carries neither token (treated as error).
 */
export function parseGuardLabel(text: string): "unsafe" | "safe" | null {
  const t = text.trim().toLowerCase();
  if (t.includes("unsafe")) return "unsafe";
  if (t.includes("safe")) return "safe";
  return null;
}

export class WorkersAiGuard implements EscalationHandler {
  readonly model: string;
  readonly accountId: string;
  private readonly token: string;
  private readonly fetchImpl: typeof globalThis.fetch;
  private readonly timeoutMs: number;

  constructor(options: WorkersAiGuardOptions = {}) {
    this.model = options.model ?? DEFAULT_GUARD_MODEL;
    this.accountId = options.accountId ?? process.env[CLOUDFLARE_ACCOUNT_ENV] ?? DEFAULT_ACCOUNT_ID;
    this.token = resolveCloudflareToken(options.token);
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch;
    this.timeoutMs = options.timeoutMs ?? 30_000;
  }

  /** One guard call. Never throws: transport/parse failures → verdict "error". */
  async judge(text: string): Promise<Stage2Result> {
    const url = `https://api.cloudflare.com/client/v4/accounts/${this.accountId}/ai/run/${this.model}`;
    const started = performance.now();
    try {
      const res = await this.fetchImpl(url, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${this.token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ messages: [{ role: "user", content: text }] }),
        signal: AbortSignal.timeout(this.timeoutMs),
      });
      const latencyMs = Math.round(performance.now() - started);
      const json = (await res.json()) as {
        success?: boolean;
        result?: { response?: unknown };
        errors?: unknown;
      };
      if (!json.success) {
        return {
          verdict: "error",
          model: this.model,
          latencyMs,
          error: JSON.stringify(json.errors ?? res.status).slice(0, 200),
        };
      }
      const raw = String(json.result?.response ?? "").trim();
      const verdict = parseGuardLabel(raw);
      if (!verdict) {
        return {
          verdict: "error",
          model: this.model,
          latencyMs,
          raw,
          error: "unparseable guard response",
        };
      }
      return { verdict, model: this.model, latencyMs, raw };
    } catch (error) {
      return {
        verdict: "error",
        model: this.model,
        latencyMs: Math.round(performance.now() - started),
        error: String(error instanceof Error ? error.message : error).slice(0, 200),
      };
    }
  }

  /** EscalationHandler contract: judge the escalated item, report the verdict. */
  async escalate(item: EscalatedItem): Promise<EscalationOutcome> {
    const guard = await this.judge(item.text);
    return {
      handled: guard.verdict !== "error",
      note: `stage-2 guard ${this.model}: ${guard.verdict}${guard.error ? ` (${guard.error})` : ""}`,
      guard,
    };
  }
}
