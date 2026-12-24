// Task 1.2 — subprocess executor. Deterministic tools are spawned without a
// shell (profiles supply argv templates, never shell syntax — AGENTS.md).
// ENOENT → { missing: true } so a missing binary is a structured finding, not
// a crash; timeouts are reported explicitly.

import { execFile } from "node:child_process";

import type { Executor, ToolResult } from "./types";

const DEFAULT_TIMEOUT_MS = 300_000;
const MAX_BUFFER = 64 * 1024 * 1024;

interface ExecError extends Error {
  code?: number | string;
  killed?: boolean;
  signal?: string;
}

export const defaultExecutor: Executor = (cmd, args, opts = {}) =>
  new Promise<ToolResult>((resolve) => {
    const start = Date.now();
    execFile(
      cmd,
      [...args],
      { cwd: opts.cwd, timeout: opts.timeoutMs ?? DEFAULT_TIMEOUT_MS, maxBuffer: MAX_BUFFER },
      (error, stdout, stderr) => {
        const durationMs = Date.now() - start;
        const out = typeof stdout === "string" ? stdout : String(stdout ?? "");
        const err = typeof stderr === "string" ? stderr : String(stderr ?? "");
        if (!error) {
          resolve({ exitCode: 0, stdout: out, stderr: err, durationMs });
          return;
        }
        const e = error as ExecError;
        if (e.code === "ENOENT") {
          resolve({ exitCode: null, stdout: out, stderr: err, durationMs, missing: true });
          return;
        }
        if (e.killed) {
          resolve({
            exitCode: typeof e.code === "number" ? e.code : null,
            stdout: out,
            stderr: err,
            durationMs,
            timedOut: true,
          });
          return;
        }
        resolve({
          exitCode: typeof e.code === "number" ? e.code : 1,
          stdout: out,
          stderr: err,
          durationMs,
        });
      },
    );
  });

/** Split an argv template into cmd + args (whitespace; no shell features). */
export function splitCommand(template: string): { cmd: string; args: string[] } {
  const parts = template.trim().split(/\s+/);
  const cmd = parts[0] ?? "";
  return { cmd, args: parts.slice(1) };
}

/** Substitute <path> / <domain> placeholders in a command template. */
export function substitute(template: string, vars: Record<string, string>): string {
  return template.replaceAll(/<(\w+)>/g, (whole, name: string) => vars[name] ?? whole);
}
