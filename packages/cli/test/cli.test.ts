// Task 1.5 — CLI tests. Three layers:
//   1. parseArgs units (pure),
//   2. rendering + run() wiring with fake Deps (real core verdict logic,
//      canned scan reports — no scanner binaries needed),
//   3. gated e2e: run() with the REAL core against fixtures/toy-app and
//      fixtures/toy-app-fixed (same it.runIf pattern as core integration).
//
// Exit-code contract (roadmap 1.8): 0 pass/verified · 1 fail/unverified ·
// 2 usage error / profile not found.

import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { join } from "node:path";
import type { Finding, ScanReport, ToolchainReport } from "@wardix/core";
import { aggregateVerdict, loadProfile, VERSION, verifyAfterFix } from "@wardix/core";
import { describe, expect, it } from "vitest";
import {
  PROFILES,
  REPO_ROOT,
  TOY_APP,
  TOY_APP_FIXED,
  TOY_PROFILE_DIR,
} from "../../core/test/helpers/paths";
import {
  type Deps,
  type Io,
  parseArgs,
  renderScan,
  renderStatus,
  renderVerify,
  run,
} from "../src/index";

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function captureIo(): { io: Io; out: () => string; err: () => string } {
  const out: string[] = [];
  const err: string[] = [];
  return {
    io: {
      stdout: (text) => out.push(text),
      stderr: (text) => err.push(text),
    },
    out: () => out.join(""),
    err: () => err.join(""),
  };
}

function finding(overrides: Partial<Finding> & { controlId: string }): Finding {
  return {
    id: `f-${overrides.controlId}-${Math.random().toString(36).slice(2, 8)}`,
    title: "test finding",
    severity: "high",
    evidence: "Dockerfile:1",
    source: "test",
    status: "confirmed",
    ...overrides,
  };
}

const allTools: ToolchainReport["tools"] = [
  { name: "trivy", binary: "trivy", available: true, version: "Version: 0.72.0" },
  { name: "semgrep", binary: "semgrep", available: true, version: "1.190.0" },
  { name: "gitleaks", binary: "gitleaks", available: true, version: "v8.30.1" },
  { name: "osv-scanner", binary: "osv-scanner", available: true, version: "2.8.1" },
  { name: "dig", binary: "dig", available: false, version: "not found" },
];

const toolchainReport: ToolchainReport = { tools: allTools, allAvailable: false };

/** Canned scan report: TOY-DF-02 carries one confirmed high finding. */
const failReport: ScanReport = {
  profile: "toy",
  version: 0.1,
  appType: "toy",
  target: "/some/target",
  results: [
    { controlId: "TOY-DF-01", tool: "trivy", status: "ok", findings: [], durationMs: 1 },
    {
      controlId: "TOY-DF-02",
      tool: "trivy",
      status: "ok",
      findings: [
        finding({
          controlId: "TOY-DF-02",
          severity: "high",
          title: "Dockerfile non-root user missing",
          remediation: "Add a USER instruction before CMD.",
        }),
      ],
      durationMs: 1,
    },
    { controlId: "TOY-JS-01", tool: "semgrep", status: "ok", findings: [], durationMs: 1 },
    { controlId: "TOY-DEP-01", tool: "trivy", status: "ok", findings: [], durationMs: 1 },
  ],
  durationMs: 4,
};

/** Canned scan report: every control clean. */
const passReport: ScanReport = {
  ...failReport,
  target: "/some/fixed-target",
  results: failReport.results.map((r) => ({ ...r, findings: [] })),
};

/** Fake Deps: real profile loading + real verdict logic, canned scans. */
function fakeDeps(report: ScanReport, overrides: Partial<Deps> = {}): Deps {
  return {
    detectToolchain: () => toolchainReport,
    findProfileDir: () => TOY_PROFILE_DIR,
    findProfilesRoot: () => PROFILES,
    listProfiles: () => [TOY_PROFILE_DIR],
    loadProfile: (dir) => loadProfile(dir),
    runProfile: async () => report,
    aggregateVerdict,
    verifyAfterFix,
    ...overrides,
  };
}

// ---------------------------------------------------------------------------
// 1. parseArgs
// ---------------------------------------------------------------------------

describe("parseArgs", () => {
  it("parses --version and -v", () => {
    expect(parseArgs(["--version"]).command).toBe("version");
    expect(parseArgs(["-v"]).command).toBe("version");
  });

  it("parses --help and -h", () => {
    expect(parseArgs(["--help"]).command).toBe("help");
    expect(parseArgs(["-h"]).command).toBe("help");
  });

  it("defaults to status when no command is given", () => {
    expect(parseArgs([]).command).toBe("status");
    expect(parseArgs(["--json"]).command).toBe("status");
  });

  it("parses commands and positional args", () => {
    const args = parseArgs(["scan", "selfhosted-webapp", "/path/to/app"]);
    expect(args.command).toBe("scan");
    expect(args.positional).toEqual(["selfhosted-webapp", "/path/to/app"]);
  });

  it("parses verify with an optional control id", () => {
    const args = parseArgs(["verify", "toy", "/app", "TOY-DF-02"]);
    expect(args.command).toBe("verify");
    expect(args.positional).toEqual(["toy", "/app", "TOY-DF-02"]);
  });

  it("parses flags in any position", () => {
    const args = parseArgs(["scan", "--json", "toy", "--domain", "example.com", "/app"]);
    expect(args.command).toBe("scan");
    expect(args.json).toBe(true);
    expect(args.domain).toBe("example.com");
    expect(args.positional).toEqual(["toy", "/app"]);
  });

  it("parses --profile-dir and --repo-root", () => {
    const args = parseArgs(["--profile-dir", "/p", "--repo-root", "/r", "status"]);
    expect(args.profileDir).toBe("/p");
    expect(args.repoRoot).toBe("/r");
    expect(args.command).toBe("status");
  });

  it("throws UsageError on an unknown flag", () => {
    expect(() => parseArgs(["--bogus"])).toThrow(/unknown flag --bogus/);
  });

  it("throws UsageError when a value flag has no value", () => {
    expect(() => parseArgs(["scan", "toy", "--domain"])).toThrow(/requires a value/);
  });
});

// ---------------------------------------------------------------------------
// 2. Rendering (pure)
// ---------------------------------------------------------------------------

describe("renderStatus", () => {
  it("renders tool availability and profiles", () => {
    const text = renderStatus(toolchainReport, [TOY_PROFILE_DIR], { json: false });
    expect(text).toContain("trivy");
    expect(text).toContain("Version: 0.72.0");
    expect(text).toContain("dig");
    expect(text).toContain("not found");
    expect(text).toContain(TOY_PROFILE_DIR);
    expect(text).toContain("Some tools missing");
  });

  it("renders machine-readable JSON", () => {
    const text = renderStatus(toolchainReport, [TOY_PROFILE_DIR], { json: true });
    const parsed = JSON.parse(text) as { allAvailable: boolean; profiles: string[] };
    expect(parsed.allAvailable).toBe(false);
    expect(parsed.profiles).toEqual([TOY_PROFILE_DIR]);
  });
});

describe("renderScan", () => {
  const { profile } = loadProfile(TOY_PROFILE_DIR);

  it("renders FAIL with failing controls and plain-language fixes", () => {
    const verdict = aggregateVerdict(profile, "/some/target", failReport.results);
    const text = renderScan(profile, verdict, { json: false });
    expect(text).toContain("FAIL");
    expect(text).toContain("TOY-DF-02");
    expect(text).toContain("HIGH");
    expect(text).toContain("How to fix:");
    expect(text).toContain("Add a USER instruction before CMD.");
  });

  it("renders PASS without a fixes section when clean", () => {
    const verdict = aggregateVerdict(profile, "/some/fixed-target", passReport.results);
    const text = renderScan(profile, verdict, { json: false });
    expect(text).toContain("PASS");
    expect(text).toContain("confidence 100%");
    expect(text).not.toContain("How to fix:");
  });

  it("separates unconfirmed findings from the verdict", () => {
    const unconfirmed = aggregateVerdict(profile, "/t", [
      ...failReport.results.slice(0, 1),
      {
        controlId: "TOY-DF-02",
        tool: "trivy",
        status: "ok" as const,
        findings: [finding({ controlId: "TOY-DF-02", status: "unconfirmed" })],
        durationMs: 1,
      },
      ...failReport.results.slice(2),
    ]);
    const text = renderScan(profile, unconfirmed, { json: false });
    expect(text).toContain("Unconfirmed findings");
    expect(text).toContain("excluded from the verdict");
    // An unconfirmed high does not fail the verdict.
    expect(unconfirmed.passed).toBe(true);
  });

  it("renders machine-readable JSON with the full verdict", () => {
    const verdict = aggregateVerdict(profile, "/some/target", failReport.results);
    const text = renderScan(profile, verdict, { json: true });
    const parsed = JSON.parse(text) as {
      version: string;
      profile: string;
      verdict: { passed: boolean; failingControls: string[] };
    };
    expect(parsed.version).toBe(VERSION);
    expect(parsed.profile).toBe("toy");
    expect(parsed.verdict.passed).toBe(false);
    expect(parsed.verdict.failingControls).toContain("TOY-DF-02");
  });
});

describe("renderVerify", () => {
  it("renders an all-verified result", () => {
    const text = renderVerify(
      [{ controlId: "TOY-DF-02", verified: true, reason: "0 confirmed findings" }],
      { json: false },
    );
    expect(text).toContain("All checked controls verified.");
    expect(text).toContain("✓ TOY-DF-02");
  });

  it("renders remaining work", () => {
    const text = renderVerify(
      [
        { controlId: "TOY-DF-01", verified: true, reason: "clean" },
        { controlId: "TOY-DF-02", verified: false, reason: "1 confirmed finding(s) remain" },
      ],
      { json: false },
    );
    expect(text).toContain("Some controls still need work:");
    expect(text).toContain("✗ TOY-DF-02");
  });
});

// ---------------------------------------------------------------------------
// 3. run() wiring with fake deps (no binaries)
// ---------------------------------------------------------------------------

describe("run() — status", () => {
  it("prints the toolchain + profiles and exits 0", async () => {
    const cap = captureIo();
    const code = await run(["status"], cap.io, fakeDeps(failReport));
    expect(code).toBe(0);
    expect(cap.out()).toContain("trivy");
    expect(cap.out()).toContain(TOY_PROFILE_DIR);
  });

  it("bare invocation defaults to status", async () => {
    const cap = captureIo();
    const code = await run([], cap.io, fakeDeps(failReport));
    expect(code).toBe(0);
    expect(cap.out()).toContain("status");
  });

  it("status --json is machine-readable", async () => {
    const cap = captureIo();
    const code = await run(["status", "--json"], cap.io, fakeDeps(failReport));
    expect(code).toBe(0);
    const parsed = JSON.parse(cap.out()) as { allAvailable: boolean };
    expect(parsed.allAvailable).toBe(false);
  });
});

describe("run() — scan", () => {
  it("exits 1 and explains the FAIL on a failing report", async () => {
    const cap = captureIo();
    const code = await run(["scan", "toy"], cap.io, fakeDeps(failReport));
    expect(code).toBe(1);
    expect(cap.out()).toContain("FAIL");
    expect(cap.out()).toContain("TOY-DF-02");
    expect(cap.out()).toContain("How to fix:");
  });

  it("exits 0 on a clean report", async () => {
    const cap = captureIo();
    const code = await run(["scan", "toy"], cap.io, fakeDeps(passReport));
    expect(code).toBe(0);
    expect(cap.out()).toContain("PASS");
  });

  it("exits 2 with usage error when no profile is given", async () => {
    const cap = captureIo();
    const code = await run(["scan"], cap.io, fakeDeps(failReport));
    expect(code).toBe(2);
    expect(cap.err()).toContain("scan requires a profile");
  });

  it("exits 2 when the profile cannot be found", async () => {
    const cap = captureIo();
    const code = await run(
      ["scan", "nope"],
      cap.io,
      fakeDeps(failReport, {
        findProfileDir: () => {
          throw new Error('wardix: profile "nope" not found (tried: /nowhere)');
        },
      }),
    );
    expect(code).toBe(2);
    expect(cap.err()).toContain("not found");
  });

  it("scan --json emits the verdict as JSON", async () => {
    const cap = captureIo();
    const code = await run(["scan", "toy", "--json"], cap.io, fakeDeps(failReport));
    expect(code).toBe(1);
    const parsed = JSON.parse(cap.out()) as { verdict: { passed: boolean } };
    expect(parsed.verdict.passed).toBe(false);
  });
});

describe("run() — verify", () => {
  it("exits 1 while a confirmed finding remains", async () => {
    const cap = captureIo();
    const code = await run(["verify", "toy", "/app", "TOY-DF-02"], cap.io, fakeDeps(failReport));
    expect(code).toBe(1);
    expect(cap.out()).toContain("✗ TOY-DF-02");
  });

  it("exits 0 when every required control verifies", async () => {
    const cap = captureIo();
    const code = await run(["verify", "toy", "/app"], cap.io, fakeDeps(passReport));
    expect(code).toBe(0);
    expect(cap.out()).toContain("All checked controls verified.");
  });

  it("exits 2 with usage error when target is missing", async () => {
    const cap = captureIo();
    const code = await run(["verify", "toy"], cap.io, fakeDeps(failReport));
    expect(code).toBe(2);
    expect(cap.err()).toContain("verify requires");
  });
});

describe("run() — version and help", () => {
  it("prints the version and exits 0", async () => {
    const cap = captureIo();
    const code = await run(["--version"], cap.io, fakeDeps(failReport));
    expect(code).toBe(0);
    expect(cap.out()).toBe(`wardix ${VERSION}\n`);
  });

  it("prints help and exits 0", async () => {
    const cap = captureIo();
    const code = await run(["--help"], cap.io, fakeDeps(failReport));
    expect(code).toBe(0);
    expect(cap.out()).toContain("Usage:");
    expect(cap.out()).toContain("wardix scan");
  });

  it("exits 2 on an unknown flag", async () => {
    const cap = captureIo();
    const code = await run(["--bogus"], cap.io, fakeDeps(failReport));
    expect(code).toBe(2);
    expect(cap.err()).toContain("unknown flag");
  });
});

// ---------------------------------------------------------------------------
// 4. Gated e2e — real core + real binaries against the fixtures
// ---------------------------------------------------------------------------

function binaryAvailable(cmd: string): boolean {
  try {
    return !spawnSync(cmd, ["--version"], { encoding: "utf8", timeout: 10_000 }).error;
  } catch {
    return false;
  }
}

const hasTrivy = binaryAvailable("trivy");
const hasSemgrep = (() => {
  const venvSemgrep = join(REPO_ROOT, ".venv", "bin", "semgrep");
  const binary = existsSync(venvSemgrep) ? venvSemgrep : "semgrep";
  try {
    return !spawnSync(binary, ["--version"], { encoding: "utf8", timeout: 30_000 }).error;
  } catch {
    return false;
  }
})();

describe.runIf(hasTrivy && hasSemgrep)("CLI e2e — real scan of the fixtures", () => {
  it("scan toy against the bad fixture FAILs (exit 1) with plain-language fixes", async () => {
    const cap = captureIo();
    const code = await run(
      ["scan", "toy", TOY_APP, "--profile-dir", PROFILES, "--repo-root", REPO_ROOT],
      cap.io,
    );
    expect(code).toBe(1);
    const text = cap.out();
    expect(text).toContain("FAIL");
    // SEC-equivalent: the missing USER (TOY-DF-02, high) must fail the bad app.
    expect(text).toContain("TOY-DF-02");
    expect(text).toContain("How to fix:");
  }, 300_000);

  it("scan toy --json against the bad fixture emits a machine-readable FAIL verdict", async () => {
    const cap = captureIo();
    const code = await run(
      ["scan", "toy", TOY_APP, "--json", "--profile-dir", PROFILES, "--repo-root", REPO_ROOT],
      cap.io,
    );
    expect(code).toBe(1);
    const parsed = JSON.parse(cap.out()) as {
      verdict: { passed: boolean; failingControls: string[]; confidence: number };
    };
    expect(parsed.verdict.passed).toBe(false);
    expect(parsed.verdict.failingControls).toContain("TOY-DF-02");
  }, 300_000);

  it("scan toy against the fixed fixture PASSes (exit 0)", async () => {
    const cap = captureIo();
    const code = await run(
      ["scan", "toy", TOY_APP_FIXED, "--profile-dir", PROFILES, "--repo-root", REPO_ROOT],
      cap.io,
    );
    expect(code).toBe(0);
    expect(cap.out()).toContain("PASS");
  }, 300_000);

  it("verify toy on the fixed fixture exits 0 (fix re-verified)", async () => {
    const cap = captureIo();
    const code = await run(
      ["verify", "toy", TOY_APP_FIXED, "--profile-dir", PROFILES, "--repo-root", REPO_ROOT],
      cap.io,
    );
    expect(code).toBe(0);
    expect(cap.out()).toContain("All checked controls verified.");
  }, 300_000);

  it("status exits 0 and reports the real toolchain", async () => {
    const cap = captureIo();
    const code = await run(["status", "--repo-root", REPO_ROOT], cap.io);
    expect(code).toBe(0);
    expect(cap.out()).toContain("trivy");
  }, 120_000);

  it("status finds the venv semgrep without --repo-root (walk-up)", async () => {
    const cap = captureIo();
    const code = await run(["status"], cap.io);
    expect(code).toBe(0);
    // No --repo-root: the .venv must still be discovered by walking up from
    // cwd, so a repo-local semgrep never shows as missing.
    expect(cap.out()).toContain("✓ semgrep");
  }, 120_000);
});
