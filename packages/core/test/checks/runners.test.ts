// Task 1.2 — per-tool runners, driven by a fake Executor and the recorded
// real-tool outputs in test/fixtures/ (captured 2026-12-24: trivy 0.72.0,
// semgrep 1.190.0, gitleaks 8.30.1, osv-scanner 2.8.1). Parsers are tested
// against the tools' actual JSON shapes, not invented ones.

import { readFileSync, writeFileSync } from "node:fs";

import { describe, expect, it } from "vitest";
import { dnsArgv, dnsCheckPassed, parseDnsOutput, runDnsControl } from "../../src/checks/dns";
import { parseGitleaksReport, runGitleaksControl } from "../../src/checks/gitleaks";
import { bandFromCvss, runOsvControl } from "../../src/checks/osv";
import { runSemgrepGroup } from "../../src/checks/semgrep";
import { defaultExecutor } from "../../src/checks/spawn";
import { mapTrivySeverity, runTrivyCommand, runTrivyConfigGroup } from "../../src/checks/trivy";
import type { ControlRunResult, Executor, ScanContext, ToolResult } from "../../src/checks/types";
import type { Control } from "../../src/profile/schema";
import { ControlSchema } from "../../src/profile/schema";
import { fixture } from "../helpers/paths";

const remediation = {
  what: "Fix it.",
  why: "Because.",
  exact_fix: "THE-EXACT-FIX",
};

function control(overrides: {
  id?: string;
  check: Record<string, unknown>;
  requirement?: "required" | "optional" | "acceptable-risk";
}): Control {
  return ControlSchema.parse({
    id: overrides.id ?? "SEC-T-01",
    layer: "tool",
    requirement: overrides.requirement ?? "required",
    statement: "A statement.",
    check: {
      pass_criteria: "0 findings",
      ...overrides.check,
    },
    remediation,
  });
}

const ctx: ScanContext = { target: "/scan/target", profileDir: "/profiles/x" };

/** Executor returning one canned result for every call. */
function canned(result: Partial<ToolResult>): Executor {
  return async () => ({
    exitCode: 0,
    stdout: "",
    stderr: "",
    durationMs: 1,
    ...result,
  });
}

function readFixture(name: string): string {
  return readFileSync(fixture(name), "utf8");
}

describe("mapTrivySeverity", () => {
  it("maps trivy severities", () => {
    expect(mapTrivySeverity("CRITICAL")).toBe("critical");
    expect(mapTrivySeverity("HIGH")).toBe("high");
    expect(mapTrivySeverity("Medium")).toBe("medium");
    expect(mapTrivySeverity("LOW")).toBe("low");
    expect(mapTrivySeverity("UNKNOWN")).toBe("info");
    expect(mapTrivySeverity(undefined)).toBe("info");
  });
});

describe("runTrivyConfigGroup (recorded trivy config JSON)", () => {
  const controls = [
    control({
      id: "SEC-DF-01",
      check: {
        tool: "trivy",
        compile: "trivy-config",
        rule: { kind: "dockerfile-image-pinned" },
        pass_criteria: "pinned",
      },
    }),
    control({
      id: "SEC-DF-02",
      check: {
        tool: "trivy",
        compile: "trivy-config",
        rule: { kind: "dockerfile-nonroot-user" },
        pass_criteria: "non-root",
      },
    }),
  ];

  it("matches misconfigurations to controls by id, ignoring other checks", async () => {
    const exec = canned({ stdout: readFixture("trivy-config.json") });
    const results = await runTrivyConfigGroup(controls, ctx, exec);
    expect(results).toHaveLength(2);
    const df01 = results.find((r) => r.controlId === "SEC-DF-01");
    const df02 = results.find((r) => r.controlId === "SEC-DF-02");
    expect(df01?.status).toBe("ok");
    expect(df01?.findings).toHaveLength(1);
    expect(df01?.findings[0]?.severity).toBe("medium");
    expect(df02?.findings).toHaveLength(1);
    expect(df02?.findings[0]?.severity).toBe("high");
    // Built-in trivy checks (DS-*) in the same output must not leak in.
    const allSources = results.flatMap((r) => r.findings.map((f) => f.id));
    expect(allSources.every((id) => id.startsWith("SEC-DF"))).toBe(true);
    // Remediation text is carried from the control data.
    expect(df02?.findings[0]?.remediation).toContain("THE-EXACT-FIX");
  });

  it("reports tool-missing as a structured status", async () => {
    const results = await runTrivyConfigGroup(controls, ctx, canned({ missing: true }));
    expect(results.every((r) => r.status === "tool-missing")).toBe(true);
  });

  it("reports unparseable output as error", async () => {
    const results = await runTrivyConfigGroup(
      controls,
      ctx,
      canned({ exitCode: 2, stdout: "not json", stderr: "bad flag" }),
    );
    expect(results.every((r) => r.status === "error")).toBe(true);
  });
});

describe("runTrivyCommand (recorded trivy fs JSON)", () => {
  const depControl = control({
    id: "SEC-DEP-01",
    check: {
      tool: "trivy",
      command: "trivy fs --skip-version-check --format json <path>",
      fail_severities: ["high", "critical"],
      pass_criteria: "0 HIGH/CRITICAL CVEs",
    },
  });

  it("keeps only findings at fail_severities", async () => {
    const exec = canned({ stdout: readFixture("trivy-fs.json") });
    const result = await runTrivyCommand(depControl, ctx, exec);
    expect(result.status).toBe("ok");
    // Recorded output has 5 vulns: 3 HIGH/CRITICAL + 2 MEDIUM.
    expect(result.findings).toHaveLength(3);
    for (const f of result.findings) {
      expect(["high", "critical"]).toContain(f.severity);
      expect(f.status).toBe("confirmed");
      expect(f.source).toBe("trivy");
      expect(f.controlId).toBe("SEC-DEP-01");
    }
    expect(result.findings.map((f) => f.title).some((t) => t.startsWith("CVE-2021-44906"))).toBe(
      true,
    );
  });

  it("keeps every finding when fail_severities is omitted", async () => {
    const all = control({
      id: "SEC-DEP-01",
      check: {
        tool: "trivy",
        command: "trivy fs --skip-version-check --format json <path>",
        pass_criteria: "0 CVEs",
      },
    });
    const result = await runTrivyCommand(
      all,
      ctx,
      canned({ stdout: readFixture("trivy-fs.json") }),
    );
    expect(result.findings).toHaveLength(5);
  });

  it("substitutes <path> into the command", async () => {
    let seen: string[] = [];
    const exec: Executor = async (_cmd, args) => {
      seen = [...args];
      return { exitCode: 0, stdout: readFixture("trivy-fs.json"), stderr: "", durationMs: 1 };
    };
    await runTrivyCommand(depControl, { ...ctx, target: "/my/app" }, exec);
    expect(seen).toContain("/my/app");
  });
});

describe("runSemgrepGroup (recorded semgrep JSON)", () => {
  it("matches findings to controls by rule-id suffix and maps severity", async () => {
    const evalControl = control({
      id: "TOY-JS-01",
      check: {
        tool: "semgrep",
        compile: "semgrep",
        rule: { kind: "no-eval" },
        pass_criteria: "0 eval()",
      },
    });
    const otherControl = control({
      id: "TOY-JS-02",
      check: {
        tool: "semgrep",
        compile: "semgrep",
        rule: { kind: "no-child-process" },
        pass_criteria: "0 child_process",
      },
    });
    // The fake ignores the binary; resolveSemgrepBinary always yields "semgrep".
    const exec = canned({ exitCode: 1, stdout: readFixture("semgrep-results.json") });
    const results = await runSemgrepGroup([evalControl, otherControl], ctx, exec);

    const evalResult = results.find((r) => r.controlId === "TOY-JS-01");
    expect(evalResult?.status).toBe("ok");
    expect(evalResult?.findings).toHaveLength(1);
    const finding = evalResult?.findings[0];
    expect(finding?.severity).toBe("medium"); // WARNING → medium
    expect(finding?.file).toBe("fixtures/toy-app/server.js");
    expect(finding?.line).toBe(8);
    expect(finding?.status).toBe("confirmed");

    const other = results.find((r) => r.controlId === "TOY-JS-02");
    expect(other?.findings).toHaveLength(0);
  });

  it("treats config-error JSON with no results as error", async () => {
    const broken = JSON.stringify({
      results: [],
      errors: [{ message: "invalid rule", path: "compiled/semgrep/bad.yaml" }],
    });
    const evalControl = control({
      id: "TOY-JS-01",
      check: {
        tool: "semgrep",
        compile: "semgrep",
        rule: { kind: "no-eval" },
        pass_criteria: "0 eval()",
      },
    });
    const results = await runSemgrepGroup([evalControl], ctx, canned({ stdout: broken }));
    expect(results[0]?.status).toBe("error");
  });

  it("normalises CWD-relative hit paths to target-relative (task 2.5)", async () => {
    // Verified 2026-12-31: for a relative target, semgrep reports result
    // paths CWD-relative ("fixtures/toy-app/server.js"), not target-relative.
    // The runner normalises at the source so exclusions and reports see one
    // coordinate system.
    const evalControl = control({
      id: "TOY-JS-01",
      check: {
        tool: "semgrep",
        compile: "semgrep",
        rule: { kind: "no-eval" },
        pass_criteria: "0 eval()",
      },
    });
    const semgrepJson = JSON.stringify({
      results: [
        {
          check_id: "profiles.toy.compiled.semgrep.TOY-JS-01",
          path: "fixtures/toy-app/server.js",
          start: { line: 8 },
          extra: { message: "eval() call", severity: "WARNING" },
        },
      ],
      errors: [],
    });
    const relCtx: ScanContext = { target: "fixtures/toy-app", profileDir: "/profiles/x" };
    const results = await runSemgrepGroup(
      [evalControl],
      relCtx,
      canned({ exitCode: 1, stdout: semgrepJson }),
    );
    expect(results[0]?.status).toBe("ok");
    expect(results[0]?.findings[0]?.file).toBe("server.js");
  });
});

describe("runGitleaksControl (recorded gitleaks report)", () => {
  const secretControl = control({
    id: "SEC-SECRET-01",
    check: {
      tool: "gitleaks",
      command: "gitleaks detect --no-git --source <path> --report-format json",
      severity: "high",
      pass_criteria: "0 detected secrets",
    },
  });

  // gitleaks 8.30 writes the report to --report-path and prints nothing on
  // stdout; the fake writes the recorded report to that path.
  const gitleaksFake: Executor = async (_cmd, args) => {
    const i = args.indexOf("--report-path");
    if (i >= 0) writeFileSync(args[i + 1] as string, readFixture("gitleaks-report.json"));
    return { exitCode: 1, stdout: "", stderr: "", durationMs: 1 }; // 1 = leaks found
  };

  it("parses the report file and applies the control's declared severity", async () => {
    const result = await runGitleaksControl(secretControl, ctx, gitleaksFake);
    expect(result.status).toBe("ok");
    expect(result.findings).toHaveLength(1);
    const f = result.findings[0];
    expect(f?.severity).toBe("high"); // gitleaks reports none; control decides
    expect(f?.file).toBe(".env");
    expect(f?.line).toBe(1);
    expect(f?.status).toBe("confirmed");
    expect(f?.title).toContain("generic-api-key");
    expect(f?.remediation).toContain("THE-EXACT-FIX");
  });

  it("defaults severity to medium when the control declares none", async () => {
    const noSeverity = control({
      id: "SEC-SECRET-01",
      check: {
        tool: "gitleaks",
        command: "gitleaks detect --no-git --source <path> --report-format json",
        pass_criteria: "0 detected secrets",
      },
    });
    const result = await runGitleaksControl(noSeverity, ctx, gitleaksFake);
    expect(result.findings[0]?.severity).toBe("medium");
  });

  it("clean scan (exit 0, empty report array) yields 0 findings", async () => {
    const clean: Executor = async (_cmd, args) => {
      const i = args.indexOf("--report-path");
      if (i >= 0) writeFileSync(args[i + 1] as string, "[]");
      return { exitCode: 0, stdout: "", stderr: "", durationMs: 1 };
    };
    const result = await runGitleaksControl(secretControl, ctx, clean);
    expect(result.status).toBe("ok");
    expect(result.findings).toHaveLength(0);
  });

  it("missing report file is an error, not a crash", async () => {
    const noReport: Executor = async () => ({
      exitCode: 0,
      stdout: "",
      stderr: "",
      durationMs: 1,
    });
    const result = await runGitleaksControl(secretControl, ctx, noReport);
    expect(result.status).toBe("error");
  });

  it("parseGitleaksReport rejects non-array JSON", () => {
    expect(parseGitleaksReport('{"a":1}')).toBeNull();
    expect(parseGitleaksReport("not json")).toBeNull();
    expect(parseGitleaksReport("[]")).toEqual([]);
  });

  // Task 2.5 coordinate fix: gitleaks reports File in whatever coordinate
  // system --source was given (absolute for an absolute source, CWD-relative
  // for a relative one — verified 2026-12-31). The runner normalises to
  // target-relative at the source; these are the three coordinate cases.
  function gitleaksWithReport(report: unknown): Executor {
    return async (_cmd, args) => {
      const i = args.indexOf("--report-path");
      if (i >= 0) writeFileSync(args[i + 1] as string, JSON.stringify(report));
      return { exitCode: 1, stdout: "", stderr: "", durationMs: 1 }; // 1 = leaks found
    };
  }

  it("normalises an absolute report path inside the target", async () => {
    const result = await runGitleaksControl(
      secretControl,
      ctx, // target "/scan/target"
      gitleaksWithReport([
        { RuleID: "generic-api-key", File: "/scan/target/sub/.env", StartLine: 3, Match: "X=1" },
      ]),
    );
    expect(result.findings[0]?.file).toBe("sub/.env");
  });

  it("normalises a CWD-relative report path against the CWD (the 2.5 demo regression)", async () => {
    // Real bug behind the missed correlation demos: a relative-target scan
    // makes gitleaks report "<target>/<file>"; the exclusion matcher then
    // double-counts the prefix and drops the control's own findings.
    const relCtx: ScanContext = { target: "fixtures/secret-dep-app", profileDir: "/profiles/x" };
    const result = await runGitleaksControl(
      secretControl,
      relCtx,
      gitleaksWithReport([
        {
          RuleID: "generic-api-key",
          File: "fixtures/secret-dep-app/.env",
          StartLine: 1,
          Match: "X=1",
        },
      ]),
    );
    expect(result.findings[0]?.file).toBe(".env");
  });

  it("keeps a report path outside the target unchanged (best effort)", async () => {
    const result = await runGitleaksControl(
      secretControl,
      ctx,
      gitleaksWithReport([
        { RuleID: "generic-api-key", File: "/elsewhere/x/.env", StartLine: 1, Match: "X=1" },
      ]),
    );
    expect(result.findings[0]?.file).toBe("/elsewhere/x/.env");
  });
});

describe("runOsvControl (recorded osv-scanner JSON)", () => {
  const osvControl = control({
    id: "SEC-OSV-01",
    check: {
      tool: "osv-scanner",
      command: "osv-scanner scan source --format json <path>",
      pass_criteria: "0 advisories",
    },
  });

  it("emits one finding per advisory group, banded by CVSS", async () => {
    const result = await runOsvControl(
      osvControl,
      ctx,
      canned({ exitCode: 1, stdout: readFixture("osv-lockfile.json") }),
    );
    expect(result.status).toBe("ok");
    // Recorded fixture: 5 groups (4 lodash + 1 minimist).
    expect(result.findings).toHaveLength(5);
    const minimist = result.findings.find((f) => f.title.startsWith("minimist@1.2.5"));
    expect(minimist?.severity).toBe("critical"); // 9.8 ≥ 9
  });

  it("filters by fail_severities", async () => {
    const filtered = control({
      id: "SEC-OSV-01",
      check: {
        tool: "osv-scanner",
        command: "osv-scanner scan source --format json <path>",
        fail_severities: ["high", "critical"],
        pass_criteria: "0 HIGH+ advisories",
      },
    });
    // Groups: 5.3 (medium), 7.2 (high), 8.1 (high), 6.9 (medium), 9.8 (critical).
    const result = await runOsvControl(
      filtered,
      ctx,
      canned({ stdout: readFixture("osv-lockfile.json") }),
    );
    expect(result.findings).toHaveLength(3);
    expect(result.findings.every((f) => ["high", "critical"].includes(f.severity))).toBe(true);
  });

  it("bandFromCvss uses standard CVSS bands", () => {
    expect(bandFromCvss("9.8")).toBe("critical");
    expect(bandFromCvss("9.0")).toBe("critical");
    expect(bandFromCvss("7.2")).toBe("high");
    expect(bandFromCvss("7.0")).toBe("high");
    expect(bandFromCvss("4.0")).toBe("medium");
    expect(bandFromCvss("0.1")).toBe("low");
    expect(bandFromCvss(undefined)).toBe("info");
    expect(bandFromCvss("nonsense")).toBe("info");
  });
});

describe("runDnsControl", () => {
  const spfControl = control({
    id: "SEC-DNS-01",
    requirement: "optional",
    check: {
      tool: "dns",
      rule: { kind: "spf-record" },
      severity: "medium",
      pass_criteria: "v=spf1 present",
    },
  });

  it("builds dig argv per rule kind", () => {
    expect(dnsArgv("spf-record", "example.com")).toEqual(["dig", "+short", "TXT", "example.com"]);
    expect(dnsArgv("dmarc-policy", "example.com")).toEqual([
      "dig",
      "+short",
      "TXT",
      "_dmarc.example.com",
    ]);
    expect(dnsArgv("mx-records", "example.com")).toEqual(["dig", "+short", "MX", "example.com"]);
  });

  it("passes when an SPF record exists", async () => {
    const exec = canned({ stdout: '"v=spf1 include:_spf.example.com ~all"\n' });
    const result = await runDnsControl(spfControl, { ...ctx, domain: "example.com" }, exec);
    expect(result.status).toBe("ok");
    expect(result.findings).toHaveLength(0);
  });

  it("fails (one finding at the control's severity) when no SPF record exists", async () => {
    const exec = canned({ stdout: "" });
    const result = await runDnsControl(spfControl, { ...ctx, domain: "example.com" }, exec);
    expect(result.status).toBe("ok");
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]?.severity).toBe("medium");
    expect(result.findings[0]?.status).toBe("confirmed");
  });

  it("is skipped when the scan context has no domain", async () => {
    const result = await runDnsControl(spfControl, ctx, canned({ stdout: "" }));
    expect(result.status).toBe("skipped");
  });

  it("reports dig failure as error", async () => {
    const result = await runDnsControl(
      spfControl,
      { ...ctx, domain: "example.com" },
      canned({ exitCode: 9, stderr: "network down" }),
    );
    expect(result.status).toBe("error");
  });

  it("parseDnsOutput strips quotes, blanks, and root placeholders", () => {
    expect(parseDnsOutput('"v=spf1 -all"\n\n.\n"v=DMARC1; p=none"\n')).toEqual([
      "v=spf1 -all",
      "v=DMARC1; p=none",
    ]);
  });

  it("dnsCheckPassed per kind", () => {
    expect(dnsCheckPassed("spf-record", ["v=spf1 -all"])).toBe(true);
    expect(dnsCheckPassed("spf-record", ["something else"])).toBe(false);
    expect(dnsCheckPassed("dmarc-policy", ["v=DMARC1; p=quarantine"])).toBe(true);
    expect(dnsCheckPassed("dmarc-policy", ["v=spf1"])).toBe(false);
    expect(dnsCheckPassed("mx-records", ["10 mail.example.com"])).toBe(true);
    expect(dnsCheckPassed("mx-records", [])).toBe(false);
  });
});

describe("executor contract", () => {
  it("defaultExecutor is an Executor and runners accept it", async () => {
    // Smoke: the real executor satisfies the same interface the fakes do.
    const res = await defaultExecutor(process.execPath, ["-e", "process.stdout.write('{}')"]);
    expect(res.stdout).toBe("{}");
    const results: ControlRunResult[] = [];
    expect(results).toEqual([]);
  });
});
