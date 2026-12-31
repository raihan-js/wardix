// Task 1.2 — osv-scanner runner (command style only). Verified against
// osv-scanner 2.8.1:
//
//   osv-scanner scan source --format json <path>
//
// Output shape (recorded 2026-12-24):
//   { results: [ { source: {path,type}, packages: [ {
//       package: {name,version,ecosystem,purl},
//       groups: [ { ids: [...], aliases: [...], max_severity: "7.2" } ],
//       vulnerabilities: [ {id,aliases,summary,severity:[{score,type}],...} ]
//   } ] } ] }
// One finding per group (== one advisory); max_severity is a CVSS string.
// Severity banding from max_severity ([A] engine policy, standard CVSS
// bands): >=9 critical, >=7 high, >=4 medium, >0 low, else info.
// Exit 1 = findings, 0 = none; both are normal (JSON is parsed).

import type { Control } from "../profile/schema";
import type { Finding, Severity } from "../types";
import { toolFileToTarget } from "./exclude";
import { splitCommand, substitute } from "./spawn";
import type { ControlRunResult, Executor, ScanContext } from "./types";

interface OsvGroup {
  ids?: string[];
  aliases?: string[];
  max_severity?: string;
}

interface OsvPackage {
  package?: { name?: string; version?: string; ecosystem?: string };
  groups?: OsvGroup[];
  vulnerabilities?: Array<{ id?: string; summary?: string }>;
}

interface OsvResult {
  source?: { path?: string };
  packages?: OsvPackage[];
}

interface OsvJson {
  results?: OsvResult[];
}

export function bandFromCvss(cvss: string | undefined): Severity {
  const n = Number.parseFloat(cvss ?? "");
  if (!Number.isFinite(n)) return "info";
  if (n >= 9) return "critical";
  if (n >= 7) return "high";
  if (n >= 4) return "medium";
  return "low";
}

function parseOsvJson(stdout: string): OsvJson | null {
  try {
    return JSON.parse(stdout) as OsvJson;
  } catch {
    return null;
  }
}

export async function runOsvControl(
  control: Control,
  ctx: ScanContext,
  exec: Executor,
): Promise<ControlRunResult> {
  const template = substitute(control.check.command ?? "", { path: ctx.target });
  const { cmd, args } = splitCommand(template);
  const res = await exec(cmd, args);

  if (res.missing) {
    return {
      controlId: control.id,
      tool: control.check.tool,
      status: "tool-missing",
      findings: [],
      detail: `${cmd} binary not found`,
      durationMs: res.durationMs,
    };
  }

  const parsed = parseOsvJson(res.stdout);
  if (!parsed) {
    return {
      controlId: control.id,
      tool: control.check.tool,
      status: "error",
      findings: [],
      detail: `osv-scanner produced no JSON (exit=${res.exitCode} timedOut=${res.timedOut ?? false}): ${res.stderr.slice(0, 400)}`,
      durationMs: res.durationMs,
    };
  }

  const failSeverities = control.check.fail_severities;
  const findings: Finding[] = [];
  let i = 0;
  for (const result of parsed.results ?? []) {
    for (const pkg of result.packages ?? []) {
      const name = pkg.package?.name ?? "?";
      const version = pkg.package?.version ?? "?";
      const groups = pkg.groups ?? [];
      if (groups.length) {
        for (const group of groups) {
          const severity = bandFromCvss(group.max_severity);
          if (failSeverities && !failSeverities.includes(severity)) continue;
          findings.push({
            id: `${control.id}-o${i++}`,
            controlId: control.id,
            title: `${name}@${version}: ${group.ids?.[0] ?? "advisory"}`,
            severity,
            evidence: `${name}@${version} — advisories: ${(group.ids ?? []).join(", ")}${group.aliases?.length ? ` (also ${group.aliases.join(", ")})` : ""} — max CVSS ${group.max_severity ?? "?"}`,
            source: control.check.tool,
            // Normalised to target-relative coordinates at the source
            // (osv-scanner reports absolute; see exclude.ts, task 2.5).
            file: toolFileToTarget(result.source?.path, ctx.target),
            status: "confirmed",
            remediation: `${control.remediation.what} ${control.remediation.why} Fix: ${control.remediation.exact_fix}`,
          });
        }
      } else {
        // Fallback: package with vulnerability entries but no grouped
        // advisories — report at info severity so nothing is silently lost.
        for (const vuln of pkg.vulnerabilities ?? []) {
          if (failSeverities && !failSeverities.includes("info")) continue;
          findings.push({
            id: `${control.id}-o${i++}`,
            controlId: control.id,
            title: `${name}@${version}: ${vuln.id ?? "advisory"}`,
            severity: "info",
            evidence: `${name}@${version} — ${vuln.summary ?? vuln.id ?? "vulnerable"}`,
            source: control.check.tool,
            // Normalised to target-relative coordinates at the source
            // (osv-scanner reports absolute; see exclude.ts, task 2.5).
            file: toolFileToTarget(result.source?.path, ctx.target),
            status: "confirmed",
            remediation: `${control.remediation.what} ${control.remediation.why} Fix: ${control.remediation.exact_fix}`,
          });
        }
      }
    }
  }

  return {
    controlId: control.id,
    tool: control.check.tool,
    status: "ok",
    findings,
    detail: findings.length ? undefined : `${cmd}: 0 findings`,
    durationMs: res.durationMs,
  };
}
