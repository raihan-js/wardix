// Task 1.2 — the check pipeline. runProfile() executes every control in a
// profile through its deterministic runner, TWICE, and reconciles the two
// passes (docs/01-ARCHITECTURE §(b) stage 4: "every user-visible finding is
// re-proven by deterministic re-runs"). A finding that appears in only one
// pass is reported with status "unconfirmed" and excluded from the verdict's
// pass/fail — this is the anti-soliloquizing rule (roadmap task 1.3 exit).
//
// Dispatch is fully data-driven (AGENTS.md: criteria are data, nothing is
// hard-coded per control):
//   check.compile == "trivy-config"  → one trivy config invocation (grouped)
//   check.compile == "semgrep"       → one semgrep invocation (grouped)
//   tool trivy + command             → runTrivyCommand (e.g. trivy fs CVEs)
//   tool gitleaks + command          → runGitleaksControl
//   tool osv-scanner + command       → runOsvControl
//   tool dns + rule.kind             → runDnsControl

import type { Profile } from "../profile/schema";
import type { Finding } from "../types";
import { runDnsControl } from "./dns";
import { pathIsExcluded, toolFileToTarget } from "./exclude";
import { runGitleaksControl } from "./gitleaks";
import { runOsvControl } from "./osv";
import { runSemgrepGroup } from "./semgrep";
import { defaultExecutor } from "./spawn";
import { runTrivyCommand, runTrivyConfigGroup } from "./trivy";
import type { ControlRunResult, Executor, ScanContext } from "./types";

export interface ScanReport {
  profile: string;
  version: number | string;
  appType: string;
  target: string;
  /** Final per-control results; findings carry confirmed/unconfirmed status. */
  results: ControlRunResult[];
  durationMs: number;
}

export interface RunProfileOptions {
  /** Injectable for tests; production uses defaultExecutor (real subprocesses). */
  executor?: Executor;
}

export async function runProfile(
  profile: Profile,
  ctx: ScanContext,
  opts: RunProfileOptions = {},
): Promise<ScanReport> {
  const exec = opts.executor ?? defaultExecutor;
  const start = Date.now();
  // scan.exclude (profile data, task 1.8) is applied to BOTH passes before
  // reconciliation, so the two passes stay fingerprint-comparable and the
  // filter is uniform across every tool.
  const exclude = profile.scan?.exclude ?? [];
  const pass1 = applyExclusions(await executePlan(profile, ctx, exec), exclude, ctx.target);
  const pass2 = applyExclusions(await executePlan(profile, ctx, exec), exclude, ctx.target);
  const results = reconcile(pass1, pass2);
  return {
    profile: profile.profile,
    version: profile.version,
    appType: profile.app_type,
    target: ctx.target,
    results,
    durationMs: Date.now() - start,
  };
}

/**
 * Drop findings whose file lives under an excluded path (exclude.ts: whole
 * segment at any depth, or prefix). Findings without a file location are
 * kept — an unlocatable finding cannot honestly be attributed to an
 * exclusion. A control whose findings were all dropped stays "ok" with an
 * honest count in its detail.
 *
 * Exclusion matches paths RELATIVE TO THE SCAN TARGET (task 2.5 fix): each
 * finding's file is normalised with toolFileToTarget() before matching.
 * The runners already normalise their tools' output at the source (trivy
 * reports target-relative natively; gitleaks/semgrep/osv-scanner are
 * converted — see exclude.ts), so this is a uniform fallback that keeps one
 * coordinate system even for paths a runner did not normalise. It preserves
 * dogfood semantics (scan the repo root, fixtures/ findings are test data,
 * drop them) AND makes a direct scan of an excluded directory honest:
 * pointing the scan AT fixtures/x means its findings are the point of the
 * scan, not test data tripping a repo scan. (Caught by the 2.5 correlation
 * demos: the gitleaks half of corr-secret-dep was silently excluded when
 * scanning fixtures/secret-dep-app.)
 */
function applyExclusions(
  results: readonly ControlRunResult[],
  exclude: readonly string[],
  target: string,
): ControlRunResult[] {
  if (exclude.length === 0) return [...results];
  return results.map((r) => {
    const kept = r.findings.filter(
      (f) => !f.file || !pathIsExcluded(toolFileToTarget(f.file, target) ?? f.file, exclude),
    );
    if (kept.length === r.findings.length) return r;
    const dropped = r.findings.length - kept.length;
    return {
      ...r,
      findings: kept,
      detail: `${String(dropped)} finding(s) excluded by scan.exclude${r.detail ? `; ${r.detail}` : ""}`,
    };
  });
}

/** Run every control once, in a deterministic order. */
async function executePlan(
  profile: Profile,
  ctx: ScanContext,
  exec: Executor,
): Promise<ControlRunResult[]> {
  const out: ControlRunResult[] = [];

  const trivyConfig = profile.controls.filter((c) => c.check.compile === "trivy-config");
  if (trivyConfig.length) {
    out.push(...(await runTrivyConfigGroup(trivyConfig, ctx, exec)));
  }

  const semgrepControls = profile.controls.filter((c) => c.check.compile === "semgrep");
  if (semgrepControls.length) {
    out.push(...(await runSemgrepGroup(semgrepControls, ctx, exec)));
  }

  for (const control of profile.controls) {
    if (control.check.compile) continue; // handled by the grouped runners above
    switch (control.check.tool) {
      case "dns":
        out.push(await runDnsControl(control, ctx, exec));
        break;
      case "gitleaks":
        out.push(await runGitleaksControl(control, ctx, exec));
        break;
      case "osv-scanner":
        out.push(await runOsvControl(control, ctx, exec));
        break;
      case "trivy":
        out.push(await runTrivyCommand(control, ctx, exec));
        break;
      default: {
        const tool: string = control.check.tool;
        out.push({
          controlId: control.id,
          tool,
          status: "error",
          findings: [],
          detail: `unsupported tool "${tool}" for control ${control.id}`,
          durationMs: 0,
        });
      }
    }
  }

  return out;
}

/**
 * Stable identity of a finding across two runs. Deliberately excludes
 * tool-message fields that could carry volatile text; title carries the
 * rule id / CVE id, file+line carry the location.
 */
function fingerprint(f: Finding): string {
  return [f.controlId, f.source, f.file ?? "", String(f.line ?? ""), f.title].join("|");
}

/**
 * Merge two passes. A finding is "confirmed" only when its fingerprint is
 * present in BOTH passes; anything else (in one pass only, or in both but
 * with different content — impossible given the fingerprint) is
 * "unconfirmed": reported, never silently dropped, excluded from pass/fail.
 */
function reconcile(
  pass1: readonly ControlRunResult[],
  pass2: readonly ControlRunResult[],
): ControlRunResult[] {
  return pass2.map((second, i) => {
    const first = pass1[i];
    const firstFindings = first?.findings ?? [];
    const fp1 = new Set(firstFindings.map(fingerprint));
    const fp2 = new Set(second.findings.map(fingerprint));

    const merged = new Map<string, Finding>();
    for (const f of firstFindings) merged.set(fingerprint(f), f);
    for (const f of second.findings) {
      const fp = fingerprint(f);
      if (!merged.has(fp)) merged.set(fp, f);
    }

    const findings: Finding[] = [...merged.values()].map((f) => ({
      ...f,
      status: fp1.has(fingerprint(f)) && fp2.has(fingerprint(f)) ? "confirmed" : "unconfirmed",
    }));

    const statusChanged = first !== undefined && first.status !== second.status;
    return {
      ...second,
      findings,
      detail: statusChanged
        ? `re-run changed control status (${first?.status} → ${second.status})${second.detail ? `; ${second.detail}` : ""}`
        : second.detail,
    };
  });
}

export type { DnsRuleKind } from "./dns";
export { dnsArgv, dnsCheckPassed, isDnsRuleKind, parseDnsOutput, runDnsControl } from "./dns";
export { normalizePath, pathIsExcluded } from "./exclude";
export { parseGitleaksReport, runGitleaksControl } from "./gitleaks";
export { bandFromCvss, runOsvControl } from "./osv";
export { mapSemgrepSeverity, resolveSemgrepBinary, runSemgrepGroup } from "./semgrep";
export { defaultExecutor, splitCommand, substitute } from "./spawn";
export {
  type DetectToolchainOptions,
  detectToolchain,
  type ToolchainReport,
  type ToolStatus,
} from "./toolchain";
export { mapTrivySeverity, runTrivyCommand, runTrivyConfigGroup } from "./trivy";
export type { ControlRunResult, ControlStatus, Executor, ScanContext, ToolResult } from "./types";
export { findVenvSemgrep } from "./venv";
