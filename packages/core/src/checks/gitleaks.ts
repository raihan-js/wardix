// Task 1.2 — gitleaks runner (command style only; no compiled artifacts).
// Verified against gitleaks 8.30.1:
//
//   gitleaks detect --no-git --source <path> --report-format json
//
// Toolchain fact baked in: with --report-format json and NO --report-path,
// gitleaks 8.30 writes the report to the FILE given by --report-path and
// prints nothing to stdout (exit 1 = leaks found, 0 = none). The runner
// therefore appends a temp --report-path, reads the JSON array, and cleans up.
// Report shape (recorded 2026-12-24): array of
// {RuleID, Description, StartLine, EndLine, Match, Secret, File, Fingerprint}.
// gitleaks reports no severity → the control's `severity` field decides
// (engine default "medium"; see CheckSchema.severity).
//
// Coordinate fact (verified 2026-12-31, gitleaks 8.30.1): File comes back in
// whatever coordinate system --source was given — absolute when the source
// is absolute, CWD-relative when it is relative. The runner normalises it
// to target-relative at the source (toolFileToTarget, exclude.ts) so the
// exclusion matcher, correlation engine, and reports all see one coordinate
// system. Without this, a relative-target scan double-counts the target
// prefix and scan.exclude silently drops the control's own findings (task
// 2.5 demo regression).

import { readFileSync, unlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { Control } from "../profile/schema";
import type { Finding } from "../types";
import { toolFileToTarget } from "./exclude";
import { splitCommand, substitute } from "./spawn";
import type { ControlRunResult, Executor, ScanContext } from "./types";

interface GitleaksLeak {
  RuleID?: string;
  Description?: string;
  File?: string;
  StartLine?: number;
  Match?: string;
  Fingerprint?: string;
}

let reportCounter = 0;

function reportPathFor(): string {
  reportCounter += 1;
  return join(tmpdir(), `wardix-gitleaks-${process.pid}-${reportCounter}.json`);
}

export function parseGitleaksReport(text: string): GitleaksLeak[] | null {
  try {
    const parsed: unknown = JSON.parse(text);
    return Array.isArray(parsed) ? (parsed as GitleaksLeak[]) : null;
  } catch {
    return null;
  }
}

export async function runGitleaksControl(
  control: Control,
  ctx: ScanContext,
  exec: Executor,
): Promise<ControlRunResult> {
  const template = substitute(control.check.command ?? "", { path: ctx.target });
  const { cmd, args } = splitCommand(template);
  const reportPath = reportPathFor();
  const res = await exec(cmd, [...args, "--report-path", reportPath]);

  // Read + remove the report regardless of exit code (0 = clean, 1 = leaks).
  let leaks: GitleaksLeak[] | null = null;
  let reportReadError: string | undefined;
  try {
    const text = readFileSync(reportPath, "utf8");
    leaks = parseGitleaksReport(text);
    if (leaks === null) reportReadError = "gitleaks report is not a JSON array";
  } catch {
    reportReadError = "gitleaks report file missing/unreadable";
  } finally {
    try {
      unlinkSync(reportPath);
    } catch {
      /* best effort */
    }
  }

  if (res.missing) {
    return {
      controlId: control.id,
      tool: "gitleaks",
      status: "tool-missing",
      findings: [],
      detail: `${cmd} binary not found`,
      durationMs: res.durationMs,
    };
  }

  if (reportReadError) {
    return {
      controlId: control.id,
      tool: "gitleaks",
      status: "error",
      findings: [],
      detail: `${reportReadError} (exit=${res.exitCode}): ${res.stderr.slice(0, 300)}`,
      durationMs: res.durationMs,
    };
  }

  if (res.exitCode !== null && res.exitCode !== 0 && res.exitCode !== 1) {
    return {
      controlId: control.id,
      tool: "gitleaks",
      status: "error",
      findings: [],
      detail: `gitleaks failed (exit=${res.exitCode}): ${res.stderr.slice(0, 300)}`,
      durationMs: res.durationMs,
    };
  }

  const severity = control.check.severity ?? "medium";
  const findings: Finding[] = (leaks ?? []).map((leak, i) => ({
    id: `${control.id}-g${i}`,
    controlId: control.id,
    title: `Secret detected (${leak.RuleID ?? "unknown rule"})`,
    severity,
    evidence: `${leak.Description ?? "secret found"} — matched: ${leak.Match ?? "?"}`,
    source: "gitleaks",
    // Normalised to target-relative coordinates at the source (see header).
    file: toolFileToTarget(leak.File, ctx.target),
    line: leak.StartLine,
    status: "confirmed",
    remediation: `${control.remediation.what} ${control.remediation.why} Fix: ${control.remediation.exact_fix}`,
  }));

  return {
    controlId: control.id,
    tool: "gitleaks",
    status: "ok",
    findings,
    detail: findings.length ? undefined : `gitleaks: 0 findings`,
    durationMs: res.durationMs,
  };
}
