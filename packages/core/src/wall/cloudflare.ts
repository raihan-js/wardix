// Cloudflare credential resolution shared by every Workers AI adapter
// (task 2.4). Extracted from guard-workers-ai.ts so the stage-2 guard and the
// explainer resolve tokens/accounts identically; guard-workers-ai.ts
// re-exports these symbols so existing imports keep working.
//
// Auth resolution order (same for every adapter):
//   1. explicit `token` option
//   2. CLOUDFLARE_API_TOKEN env (scoped API token — CI/cloud deploys)
//   3. wrangler OAuth token in ~/.config/.wrangler/config/default.toml
//      (needs the ai scope: `wrangler login` default scopes include it)
//
// Note: the wrangler OAuth token expires ~hourly. An expired token surfaces
// as Workers AI API error code 10000 "Authentication error" — callers should
// tell the user to run `wrangler login` / `npx wrangler whoami`, not retry.

import { readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

/** Owner's Cloudflare account (public id; env-overridable for other deploys). */
export const DEFAULT_ACCOUNT_ID = "c3f51fbb4bb03e6b5b202827f3808704";

export const CLOUDFLARE_TOKEN_ENV = "CLOUDFLARE_API_TOKEN";
export const CLOUDFLARE_ACCOUNT_ENV = "CLOUDFLARE_ACCOUNT_ID";

/**
 * Resolve a Cloudflare token: explicit > env > wrangler OAuth config.
 * Throws a typed Error when nothing is configured (adapters degrade — the
 * caller surfaces it, it does not crash the scan).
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
    `no Cloudflare credentials found. Set ${CLOUDFLARE_TOKEN_ENV} (scoped API token) ` +
      `or run \`wrangler login\` (OAuth token with the ai scope).`,
  );
}
