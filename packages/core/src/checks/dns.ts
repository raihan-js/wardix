// Task 1.2 — email/DNS runner (dig; subprocess-only per AGENTS.md).
// Rule kinds (data-driven, validated by the schema):
//   spf-record   → dig +short TXT <domain>;        pass iff any record starts v=spf1
//   dmarc-policy → dig +short TXT _dmarc.<domain>; pass iff any record contains v=DMARC1
//   mx-records   → dig +short MX <domain>;         pass iff any record exists
// Policy-strength evaluation (p=quarantine vs p=none) is Phase 2+; 1.2 checks
// presence only. dig exits 0 even on empty answers; non-zero = error.
// No domain in the scan context → status "skipped" (never a crash).
// dig reports no severity → the control's `severity` field decides.

import type { Control } from "../profile/schema";
import type { Finding } from "../types";
import type { ControlRunResult, Executor, ScanContext } from "./types";

export type DnsRuleKind = "spf-record" | "dmarc-policy" | "mx-records";

export function isDnsRuleKind(kind: string): kind is DnsRuleKind {
  return kind === "spf-record" || kind === "dmarc-policy" || kind === "mx-records";
}

/** Build the dig argv for a rule kind (no shell; domain substituted). */
export function dnsArgv(kind: DnsRuleKind, domain: string): string[] {
  switch (kind) {
    case "spf-record":
      return ["dig", "+short", "TXT", domain];
    case "dmarc-policy":
      return ["dig", "+short", "TXT", `_dmarc.${domain}`];
    case "mx-records":
      return ["dig", "+short", "MX", domain];
  }
}

/** Parse dig output: one record per line, TXT records wrapped in quotes. */
export function parseDnsOutput(stdout: string): string[] {
  return stdout
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line.length > 0 && line !== ".")
    .map((line) => line.replace(/^"|"$/g, ""));
}

export function dnsCheckPassed(kind: DnsRuleKind, records: readonly string[]): boolean {
  switch (kind) {
    case "spf-record":
      return records.some((r) => r.toLowerCase().startsWith("v=spf1"));
    case "dmarc-policy":
      return records.some((r) => r.toLowerCase().includes("v=dmarc1"));
    case "mx-records":
      return records.length > 0;
  }
}

export async function runDnsControl(
  control: Control,
  ctx: ScanContext,
  exec: Executor,
): Promise<ControlRunResult> {
  const kind = control.check.rule?.kind;
  if (!kind || !isDnsRuleKind(kind)) {
    return {
      controlId: control.id,
      tool: "dns",
      status: "error",
      findings: [],
      detail: `unknown dns rule kind "${kind ?? "?"}" (expected spf-record | dmarc-policy | mx-records)`,
      durationMs: 0,
    };
  }

  const domain = ctx.domain;
  if (!domain) {
    return {
      controlId: control.id,
      tool: "dns",
      status: "skipped",
      findings: [],
      detail: "no domain in scan context (dns controls need --domain)",
      durationMs: 0,
    };
  }

  const argv = dnsArgv(kind, domain);
  const [cmd, ...args] = argv;
  const res = await exec(cmd ?? "dig", args ?? []);
  const start = Date.now();

  if (res.missing) {
    return {
      controlId: control.id,
      tool: "dns",
      status: "tool-missing",
      findings: [],
      detail: "dig binary not found",
      durationMs: res.durationMs,
    };
  }

  if (res.exitCode !== null && res.exitCode !== 0) {
    return {
      controlId: control.id,
      tool: "dns",
      status: "error",
      findings: [],
      detail: `dig failed (exit=${res.exitCode}): ${res.stderr.slice(0, 300)}`,
      durationMs: res.durationMs,
    };
  }

  const records = parseDnsOutput(res.stdout);
  const passed = dnsCheckPassed(kind, records);
  if (passed) {
    return {
      controlId: control.id,
      tool: "dns",
      status: "ok",
      findings: [],
      detail: `dns ${kind}: ok for ${domain}`,
      durationMs: Date.now() - start,
    };
  }

  const severity = control.check.severity ?? "medium";
  const finding: Finding = {
    id: `${control.id}-d0`,
    controlId: control.id,
    title: `${kind.replace(/-/g, " ")} check failed for ${domain}`,
    severity,
    evidence:
      records.length > 0
        ? `records found (none satisfy ${kind}): ${records.join(" | ").slice(0, 300)}`
        : `no records returned for ${kind} on ${domain}`,
    source: "dns",
    status: "confirmed",
    remediation: `${control.remediation.what} ${control.remediation.why} Fix: ${control.remediation.exact_fix}`,
  };

  return {
    controlId: control.id,
    tool: "dns",
    status: "ok",
    findings: [finding],
    durationMs: Date.now() - start,
  };
}
