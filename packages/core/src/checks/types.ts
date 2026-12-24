// Task 1.2 — shared check-runner types.

import type { Finding } from "../types";

/** Outcome of running one control. */
export type ControlStatus =
  /** Tool ran; findings (if any) are the tool's own output. */
  | "ok"
  /** Tool binary not installed (ENOENT) — structured, never a crash. */
  | "tool-missing"
  /** Tool ran but failed: non-expected exit code, unparseable output, timeout. */
  | "error"
  /** Control did not run (e.g. dns control without a domain in scan context). */
  | "skipped";

export interface ControlRunResult {
  controlId: string;
  tool: string;
  status: ControlStatus;
  /** Structured findings emitted by the tool (empty when the control passed). */
  findings: Finding[];
  /** Error/summary detail for humans (stderr excerpt, skip reason). */
  detail?: string;
  durationMs: number;
}

/**
 * Scan context. `target` is the path scanned by every deterministic tool;
 * `domain` (optional) feeds email-dns controls; `profileDir` locates the
 * profile's compiled/ native-check artifacts; `repoRoot` locates tool
 * overrides (e.g. .venv/bin/semgrep).
 */
export interface ScanContext {
  target: string;
  domain?: string;
  profileDir: string;
  repoRoot?: string;
}

/** Subprocess result. exitCode 0/1 with parseable JSON is normal for our tools. */
export interface ToolResult {
  exitCode: number | null;
  stdout: string;
  stderr: string;
  durationMs: number;
  /** Binary not found (ENOENT). */
  missing?: boolean;
  /** Killed by the timeout. */
  timedOut?: boolean;
}

/** Injectable executor — tests substitute a fake; production uses defaultExecutor. */
export type Executor = (
  cmd: string,
  args: readonly string[],
  opts?: { cwd?: string; timeoutMs?: number },
) => Promise<ToolResult>;
