// Task 1.5 — toolchain detection for `wardix status` (and the MCP status
// tool). Probes each deterministic tool the profile runners shell out to
// (docs/01-ARCHITECTURE §(b): trivy / semgrep / gitleaks / osv-scanner / dig)
// and reports whether it is reachable plus its version line. Pure Node
// stdlib (AGENTS.md: core stays subprocess/HTTP only).

import { type SpawnSyncReturns, spawnSync } from "node:child_process";

import { findVenvSemgrep } from "./venv";

export interface ToolStatus {
  /** Tool name as used in profiles (check.tool). */
  name: "trivy" | "semgrep" | "gitleaks" | "osv-scanner" | "dig";
  /** The binary that was probed (resolved path, or the bare PATH name). */
  binary: string;
  /** True when the binary spawned and answered --version. */
  available: boolean;
  /** First non-empty line of --version output, or the probe error. */
  version: string | null;
}

export interface ToolchainReport {
  tools: ToolStatus[];
  /** True when every tool is available (a profile can fully run). */
  allAvailable: boolean;
}

const PROBE_TIMEOUT_MS = 15_000;

/** Version flags differ per tool: dig uses -v, the rest --version. */
const VERSION_FLAG: Record<ToolStatus["name"], string> = {
  trivy: "--version",
  semgrep: "--version",
  gitleaks: "--version",
  "osv-scanner": "--version",
  dig: "-v",
};

function probe(name: ToolStatus["name"], binary: string): ToolStatus {
  let result: SpawnSyncReturns<string>;
  try {
    result = spawnSync(binary, [VERSION_FLAG[name]], {
      encoding: "utf8",
      timeout: PROBE_TIMEOUT_MS,
    });
  } catch (error) {
    return { name, binary, available: false, version: String(error) };
  }
  if (result.error || result.status !== 0) {
    const reason = result.error?.message ?? `exit ${String(result.status)}`;
    return { name, binary, available: false, version: reason };
  }
  const output = `${result.stdout ?? ""}${result.stderr ?? ""}`;
  const firstLine =
    output
      .split("\n")
      .map((line) => line.trim())
      .find((line) => line.length > 0) ?? null;
  return { name, binary, available: true, version: firstLine };
}

export interface DetectToolchainOptions {
  /**
   * Repo root to prefer for the semgrep venv (<repoRoot>/.venv/bin/semgrep),
   * matching checks/semgrep.ts resolveSemgrepBinary(). Optional.
   */
  repoRoot?: string;
}

/** Probe every deterministic tool; never throws (missing → available:false). */
export function detectToolchain(opts: DetectToolchainOptions = {}): ToolchainReport {
  const semgrepBinary = findVenvSemgrep(opts.repoRoot) ?? "semgrep";

  const tools = [
    probe("trivy", "trivy"),
    probe("semgrep", semgrepBinary),
    probe("gitleaks", "gitleaks"),
    probe("osv-scanner", "osv-scanner"),
    probe("dig", "dig"),
  ];

  return { tools, allAvailable: tools.every((t) => t.available) };
}
