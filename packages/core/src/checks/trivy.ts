// Task 1.2 — Trivy runner. Two forms, both spike-verified (spike 0.5,
// trivy 0.72.0):
//
//   compile:"trivy-config" — one `trivy config` invocation for ALL such
//     controls in a profile, against the profile's compiled/ Rego checks:
//       trivy config --skip-version-check --config-check <compiled> \
//            --check-namespaces user --format json <target>
//     Findings are matched to controls by Misconfiguration ID == control id.
//
//   command form — e.g. `trivy fs --skip-version-check --format json <path>`
//     for dependency CVEs; parsed from Results[].Vulnerabilities[].
//
// Toolchain facts baked in (spike 0.5 / RESULTS.md): trivy exits 0 even with
// findings unless --exit-code 1 is passed (we parse JSON instead, so exit 0/1
// are both normal); custom checks need --check-namespaces user; the dockerfile
// input shape is input.Stages[].Commands[] with lowercase Cmd.

import { join } from "node:path";
import type { Control } from "../profile/schema";
import type { Finding, Severity } from "../types";
import { splitCommand, substitute } from "./spawn";
import type { ControlRunResult, Executor, ScanContext } from "./types";

const TRIVY_SEVERITY: Record<string, Severity> = {
  CRITICAL: "critical",
  HIGH: "high",
  MEDIUM: "medium",
  LOW: "low",
  UNKNOWN: "info",
};

export function mapTrivySeverity(raw: string | undefined): Severity {
  return TRIVY_SEVERITY[(raw ?? "").toUpperCase()] ?? "info";
}

interface TrivyMisconfiguration {
  ID?: string;
  Title?: string;
  Severity?: string;
  Description?: string;
  /** trivy 0.72.0 puts custom rego deny messages here (e.g. "SEC-DF-01
   *  Dockerfile:6 — base image 'node:latest' is not pinned; …"). Carrying it
   *  into evidence preserves the line + offending value the rule reported. */
  Message?: string;
  Resolution?: string;
  CauseMetadata?: { StartLine?: number; EndLine?: number; Code?: { Lines?: string[] } };
}

interface TrivyResultBlock {
  Target?: string;
  Misconfigurations?: TrivyMisconfiguration[];
  Vulnerabilities?: TrivyVulnerability[];
}

interface TrivyVulnerability {
  VulnerabilityID?: string;
  PkgName?: string;
  InstalledVersion?: string;
  FixedVersion?: string;
  Severity?: string;
  Title?: string;
}

interface TrivyJson {
  Results?: TrivyResultBlock[];
}

function parseTrivyJson(stdout: string): TrivyJson | null {
  try {
    return JSON.parse(stdout) as TrivyJson;
  } catch {
    return null;
  }
}

function remediationText(control: Control): string {
  const r = control.remediation;
  return `${r.what} ${r.why} Fix: ${r.exact_fix}`;
}

/** Run ALL trivy-config controls of a profile in ONE trivy invocation. */
export async function runTrivyConfigGroup(
  controls: readonly Control[],
  ctx: ScanContext,
  exec: Executor,
): Promise<ControlRunResult[]> {
  const compiledDir = join(ctx.profileDir, "compiled");
  const args = [
    "config",
    "--skip-version-check",
    "--config-check",
    compiledDir,
    "--check-namespaces",
    "user",
    "--format",
    "json",
    ctx.target,
  ];
  const res = await exec("trivy", args);
  const start = Date.now();

  if (res.missing) {
    return controls.map((c) => ({
      controlId: c.id,
      tool: "trivy",
      status: "tool-missing" as const,
      findings: [],
      detail: "trivy binary not found (install trivy or adjust PATH)",
      durationMs: res.durationMs,
    }));
  }

  const parsed = parseTrivyJson(res.stdout);
  if (!parsed) {
    return controls.map((c) => ({
      controlId: c.id,
      tool: "trivy",
      status: "error" as const,
      findings: [],
      detail: `trivy config produced no JSON (exit=${res.exitCode} missing=${res.missing ?? false} timedOut=${res.timedOut ?? false}): ${res.stderr.slice(0, 400)}`,
      durationMs: res.durationMs,
    }));
  }

  // Attach each misconfiguration its source file, then group by control id.
  const byId = new Map<string, Array<{ mis: TrivyMisconfiguration; target?: string }>>();
  for (const block of parsed.Results ?? []) {
    for (const mis of block.Misconfigurations ?? []) {
      if (!mis.ID) continue;
      const list = byId.get(mis.ID) ?? [];
      list.push({ mis, target: block.Target });
      byId.set(mis.ID, list);
    }
  }

  return controls.map((control) => {
    const hits = byId.get(control.id) ?? [];
    const findings: Finding[] = hits.map(({ mis, target }, i) => ({
      id: `${control.id}-t${i}`,
      controlId: control.id,
      title: mis.Title ?? `${control.id}: ${control.statement}`,
      severity: mapTrivySeverity(mis.Severity),
      evidence: mis.Message ?? mis.Description ?? mis.Title ?? control.check.pass_criteria,
      source: "trivy",
      file: target,
      line: mis.CauseMetadata?.StartLine,
      status: "confirmed" as const,
      remediation: remediationText(control),
    }));
    return {
      controlId: control.id,
      tool: "trivy",
      status: "ok" as const,
      findings,
      detail: findings.length ? undefined : `trivy config: 0 findings for ${control.id}`,
      durationMs: Date.now() - start,
    };
  });
}

/** Command-form trivy check (e.g. `trivy fs ... <path>` for CVEs). */
export async function runTrivyCommand(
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

  const parsed = parseTrivyJson(res.stdout);
  if (!parsed && (res.exitCode === null || res.exitCode > 1 || res.timedOut)) {
    return {
      controlId: control.id,
      tool: control.check.tool,
      status: "error",
      findings: [],
      detail: `${cmd} failed (exit=${res.exitCode}): ${res.stderr.slice(0, 400)}`,
      durationMs: res.durationMs,
    };
  }

  const failSeverities = control.check.fail_severities;
  const findings: Finding[] = [];
  let i = 0;
  for (const block of parsed?.Results ?? []) {
    for (const vuln of block.Vulnerabilities ?? []) {
      const severity = mapTrivySeverity(vuln.Severity);
      if (failSeverities && !failSeverities.includes(severity)) continue;
      findings.push({
        id: `${control.id}-v${i++}`,
        controlId: control.id,
        title: `${vuln.VulnerabilityID ?? "CVE"}: ${vuln.Title ?? vuln.PkgName ?? "vulnerable dependency"}`,
        severity,
        evidence: `${vuln.PkgName ?? "?"}@${vuln.InstalledVersion ?? "?"} → fixed in ${vuln.FixedVersion ?? "?"} (${vuln.VulnerabilityID ?? "?"})`,
        source: control.check.tool,
        file: block.Target,
        status: "confirmed",
        remediation: remediationText(control),
      });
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
