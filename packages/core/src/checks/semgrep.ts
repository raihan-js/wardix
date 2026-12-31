// Task 1.2 — Semgrep runner. One invocation for ALL semgrep controls in a
// profile, against the profile's compiled/semgrep rules (spike 0.5 verified,
// semgrep 1.190.0):
//
//   semgrep --config <compiled/semgrep> --json <target> --error --metrics=off \
//          --exclude node_modules
//
// Toolchain facts baked in: semgrep exits 0 with findings unless --error is
// passed (we parse JSON, so exit 0/1 are both normal); --metrics=off keeps
// telemetry out of CI logs; --exclude node_modules is verified to work and
// keeps large trees fast. Findings match controls by rule id: semgrep
// prefixes check_id with the config path ("profiles.toy.compiled.semgrep.
// TOY-JS-01"), so matching is on the trailing segment.
//
// Coordinate fact (verified 2026-12-31): for a relative target, semgrep
// reports result paths CWD-relative ("fixtures/toy-app/server.js"), not
// target-relative. The runner normalises them to target-relative at the
// source (toolFileToTarget, exclude.ts) so the exclusion matcher, the
// correlation engine, and reports all see one coordinate system (task 2.5).
//
// Severity mapping (extra.severity, [A] engine policy): ERROR→high,
// WARNING→medium, INFO→info.

import { join } from "node:path";
import type { Control } from "../profile/schema";
import type { Finding, Severity } from "../types";
import { toolFileToTarget } from "./exclude";
import type { ControlRunResult, Executor, ScanContext } from "./types";
import { findVenvSemgrep } from "./venv";

const SEMGREP_SEVERITY: Record<string, Severity> = {
  ERROR: "high",
  WARNING: "medium",
  INFO: "info",
};

export function mapSemgrepSeverity(raw: string | undefined): Severity {
  return SEMGREP_SEVERITY[(raw ?? "").toUpperCase()] ?? "info";
}

/** Resolve the semgrep binary: repo .venv first (spike layout), then PATH. */
export function resolveSemgrepBinary(ctx: ScanContext): string | null {
  return findVenvSemgrep(ctx.repoRoot) ?? "semgrep";
}

interface SemgrepResult {
  check_id?: string;
  path?: string;
  start?: { line?: number };
  extra?: { message?: string; severity?: string };
}

interface SemgrepJson {
  results?: SemgrepResult[];
  errors?: Array<{ message?: string; path?: string }>;
}

function parseSemgrepJson(stdout: string): SemgrepJson | null {
  try {
    return JSON.parse(stdout) as SemgrepJson;
  } catch {
    return null;
  }
}

/** Trailing segment of a dotted semgrep check_id (rule id). */
function ruleIdOf(checkId: string | undefined): string | undefined {
  if (!checkId) return undefined;
  const parts = checkId.split(".");
  return parts[parts.length - 1];
}

function remediationText(control: Control): string {
  const r = control.remediation;
  return `${r.what} ${r.why} Fix: ${r.exact_fix}`;
}

/** Run ALL semgrep controls of a profile in ONE semgrep invocation. */
export async function runSemgrepGroup(
  controls: readonly Control[],
  ctx: ScanContext,
  exec: Executor,
): Promise<ControlRunResult[]> {
  const start = Date.now();
  const binary = resolveSemgrepBinary(ctx);
  if (!binary) {
    return controls.map((c) => ({
      controlId: c.id,
      tool: "semgrep",
      status: "tool-missing" as const,
      findings: [],
      detail: "semgrep binary not found (expected <repoRoot>/.venv/bin/semgrep or on PATH)",
      durationMs: 0,
    }));
  }

  const rulesDir = join(ctx.profileDir, "compiled", "semgrep");
  const res = await exec(binary, [
    "--config",
    rulesDir,
    "--json",
    ctx.target,
    "--error",
    "--metrics=off",
    "--exclude",
    "node_modules",
  ]);

  if (res.missing) {
    return controls.map((c) => ({
      controlId: c.id,
      tool: "semgrep",
      status: "tool-missing" as const,
      findings: [],
      detail: "semgrep binary not found",
      durationMs: res.durationMs,
    }));
  }

  const parsed = parseSemgrepJson(res.stdout);
  if (!parsed) {
    return controls.map((c) => ({
      controlId: c.id,
      tool: "semgrep",
      status: "error" as const,
      findings: [],
      detail: `semgrep produced no JSON (exit=${res.exitCode} timedOut=${res.timedOut ?? false}): ${res.stderr.slice(0, 400)}`,
      durationMs: res.durationMs,
    }));
  }

  // Broken rule config: JSON parses but semgrep reports config errors and no
  // results — that is an error state, not a clean pass.
  const configErrors = (parsed.errors ?? []).filter((e) => e.message);
  if (configErrors.length && (parsed.results ?? []).length === 0) {
    return controls.map((c) => ({
      controlId: c.id,
      tool: "semgrep",
      status: "error" as const,
      findings: [],
      detail: `semgrep config errors: ${configErrors
        .map((e) => e.message)
        .join("; ")
        .slice(0, 400)}`,
      durationMs: res.durationMs,
    }));
  }

  const byRule = new Map<string, SemgrepResult[]>();
  for (const result of parsed.results ?? []) {
    const ruleId = ruleIdOf(result.check_id);
    if (!ruleId) continue;
    const list = byRule.get(ruleId) ?? [];
    list.push(result);
    byRule.set(ruleId, list);
  }

  return controls.map((control) => {
    const hits = byRule.get(control.id) ?? [];
    const findings: Finding[] = hits.map((hit, i) => ({
      id: `${control.id}-s${i}`,
      controlId: control.id,
      title: hit.extra?.message ?? `${control.id}: ${control.statement}`,
      severity: mapSemgrepSeverity(hit.extra?.severity),
      evidence: hit.extra?.message ?? control.check.pass_criteria,
      source: "semgrep",
      // Normalised to target-relative coordinates at the source (see header).
      file: toolFileToTarget(hit.path, ctx.target),
      line: hit.start?.line,
      status: "confirmed" as const,
      remediation: remediationText(control),
    }));
    return {
      controlId: control.id,
      tool: "semgrep",
      status: "ok" as const,
      findings,
      detail: findings.length ? undefined : `semgrep: 0 findings for ${control.id}`,
      durationMs: Date.now() - start,
    };
  });
}
