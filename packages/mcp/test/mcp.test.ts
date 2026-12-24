// Task 1.6 — MCP server tests. Two layers:
//   1. a real MCP Client talks to buildServer() over InMemoryTransport with
//      fake deps (canned scan reports — no scanner binaries needed), covering
//      tools/list + every tool's success and error paths,
//   2. gated e2e: the REAL core drives a full scan + verify of the fixtures
//      through MCP (the task-1.6 exit: "an agent runtime can drive a full
//      scan via MCP" — InMemoryTransport is that agent runtime).

import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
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
import { buildServer, type McpDeps, realDeps } from "../src/index";

// ---------------------------------------------------------------------------
// Fixtures (same canned reports as the CLI tests)
// ---------------------------------------------------------------------------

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

const toolchainReport: ToolchainReport = {
  tools: [
    { name: "trivy", binary: "trivy", available: true, version: "Version: 0.72.0" },
    { name: "semgrep", binary: "semgrep", available: true, version: "1.190.0" },
    { name: "gitleaks", binary: "gitleaks", available: true, version: "v8.30.1" },
    { name: "osv-scanner", binary: "osv-scanner", available: true, version: "2.8.1" },
    { name: "dig", binary: "dig", available: false, version: "not found" },
  ],
  allAvailable: false,
};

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

const passReport: ScanReport = {
  ...failReport,
  target: "/some/fixed-target",
  results: failReport.results.map((r) => ({ ...r, findings: [] })),
};

function fakeDeps(report: ScanReport, overrides: Partial<McpDeps> = {}): McpDeps {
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

/** Connect a real MCP Client to a server built with the given deps. */
async function connectedClient(deps: McpDeps): Promise<Client> {
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: "wardix-test", version: "0.0.0" });
  await Promise.all([buildServer(deps).connect(serverTransport), client.connect(clientTransport)]);
  return client;
}

interface ToolCallShape {
  content: Array<{ type: string; text?: string }>;
  isError?: boolean;
  structuredContent?: Record<string, unknown>;
}

function call(
  client: Client,
  name: string,
  args?: Record<string, unknown>,
): Promise<ToolCallShape> {
  return client.callTool({ name, arguments: args }) as unknown as Promise<ToolCallShape>;
}

// ---------------------------------------------------------------------------
// tools/list
// ---------------------------------------------------------------------------

describe("MCP tools/list", () => {
  it("advertises status, scan, verdict and verify", async () => {
    const client = await connectedClient(fakeDeps(failReport));
    const { tools } = await client.listTools();
    expect(tools.map((t) => t.name).sort()).toEqual([
      "wardix_scan",
      "wardix_status",
      "wardix_verdict",
      "wardix_verify",
    ]);
    const scan = tools.find((t) => t.name === "wardix_scan");
    expect(scan?.inputSchema).toMatchObject({ required: ["profile"] });
    await client.close();
  });
});

// ---------------------------------------------------------------------------
// wardix_status
// ---------------------------------------------------------------------------

describe("wardix_status", () => {
  it("reports toolchain + profiles as structured content", async () => {
    const client = await connectedClient(fakeDeps(failReport));
    const res = await call(client, "wardix_status");
    expect(res.isError).toBeFalsy();
    const sc = res.structuredContent as {
      version: string;
      allToolsAvailable: boolean;
      tools: Array<{ name: string }>;
      profiles: string[];
    };
    expect(sc.version).toBe(VERSION);
    expect(sc.allToolsAvailable).toBe(false);
    expect(sc.tools.map((t) => t.name)).toContain("trivy");
    expect(sc.profiles).toEqual([TOY_PROFILE_DIR]);
    await client.close();
  });
});

// ---------------------------------------------------------------------------
// wardix_scan / wardix_verdict
// ---------------------------------------------------------------------------

describe("wardix_scan", () => {
  it("returns a FAIL verdict with findings and plain-language fixes", async () => {
    const client = await connectedClient(fakeDeps(failReport));
    const res = await call(client, "wardix_scan", { profile: "toy", target: "/some/target" });
    expect(res.isError).toBeFalsy();
    const sc = res.structuredContent as {
      verdict: { passed: boolean; failingControls: string[]; confidence: number };
      fixes: string[];
    };
    expect(sc.verdict.passed).toBe(false);
    expect(sc.verdict.failingControls).toContain("TOY-DF-02");
    expect(sc.verdict.confidence).toBe(1);
    expect(sc.fixes.join("\n")).toContain("Add a USER instruction before CMD.");
    // Human-readable text carries the same verdict + fixes.
    const text = res.content.map((c) => c.text ?? "").join("\n");
    expect(text).toContain("FAIL");
    expect(text).toContain("How to fix:");
    await client.close();
  });

  it("returns a PASS verdict for a clean report", async () => {
    const client = await connectedClient(fakeDeps(passReport));
    const res = await call(client, "wardix_scan", { profile: "toy" });
    expect(res.isError).toBeFalsy();
    const sc = res.structuredContent as { verdict: { passed: boolean } };
    expect(sc.verdict.passed).toBe(true);
    await client.close();
  });

  it("errors when the profile argument is missing", async () => {
    const client = await connectedClient(fakeDeps(failReport));
    const res = await call(client, "wardix_scan", {});
    expect(res.isError).toBe(true);
    expect(res.content[0]?.text).toContain("profile");
    await client.close();
  });

  it("errors when the profile cannot be resolved", async () => {
    const client = await connectedClient(
      fakeDeps(failReport, {
        findProfileDir: () => {
          throw new Error('wardix: profile "nope" not found');
        },
      }),
    );
    const res = await call(client, "wardix_scan", { profile: "nope" });
    expect(res.isError).toBe(true);
    expect(res.content[0]?.text).toContain("not found");
    await client.close();
  });
});

describe("wardix_verdict", () => {
  it("returns posture only — no per-finding detail", async () => {
    const client = await connectedClient(fakeDeps(failReport));
    const res = await call(client, "wardix_verdict", { profile: "toy" });
    expect(res.isError).toBeFalsy();
    const sc = res.structuredContent as Record<string, unknown>;
    expect(sc.passed).toBe(false);
    expect(sc.failingControls).toContain("TOY-DF-02");
    expect(sc.summary).toContain("FAIL");
    // Posture-only: no findings array in the structured payload.
    expect(sc.findings).toBeUndefined();
    await client.close();
  });
});

// ---------------------------------------------------------------------------
// wardix_verify
// ---------------------------------------------------------------------------

describe("wardix_verify", () => {
  it("reports an unverified control while findings remain", async () => {
    const client = await connectedClient(fakeDeps(failReport));
    const res = await call(client, "wardix_verify", {
      profile: "toy",
      target: "/some/target",
      controlId: "TOY-DF-02",
    });
    expect(res.isError).toBeFalsy();
    const sc = res.structuredContent as {
      allVerified: boolean;
      results: Array<{ verified: boolean }>;
    };
    expect(sc.allVerified).toBe(false);
    expect(sc.results[0]?.verified).toBe(false);
    await client.close();
  });

  it("verifies every required control on a clean report", async () => {
    const client = await connectedClient(fakeDeps(passReport));
    const res = await call(client, "wardix_verify", { profile: "toy", target: "/app" });
    expect(res.isError).toBeFalsy();
    const sc = res.structuredContent as {
      allVerified: boolean;
      results: Array<{ controlId: string; verified: boolean }>;
    };
    expect(sc.allVerified).toBe(true);
    expect(sc.results.map((r) => r.controlId).sort()).toEqual([
      "TOY-DEP-01",
      "TOY-DF-01",
      "TOY-DF-02",
      "TOY-JS-01",
    ]);
    await client.close();
  });

  it("errors when the target is missing", async () => {
    const client = await connectedClient(fakeDeps(failReport));
    const res = await call(client, "wardix_verify", { profile: "toy" });
    expect(res.isError).toBe(true);
    expect(res.content[0]?.text).toContain("target");
    await client.close();
  });
});

// ---------------------------------------------------------------------------
// Unknown tool
// ---------------------------------------------------------------------------

describe("unknown tool", () => {
  it("returns an isError result", async () => {
    const client = await connectedClient(fakeDeps(failReport));
    const res = await call(client, "wardix_nope");
    expect(res.isError).toBe(true);
    expect(res.content[0]?.text).toContain("Unknown tool");
    await client.close();
  });
});

// ---------------------------------------------------------------------------
// Gated e2e — real core + real binaries through MCP (task 1.6 exit)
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

describe.runIf(hasTrivy && hasSemgrep)("MCP e2e — full scan via the MCP surface", () => {
  it("drives a real scan: bad fixture FAILs with re-proven findings", async () => {
    const client = await connectedClient(realDeps);
    const res = await call(client, "wardix_scan", {
      profile: "toy",
      target: TOY_APP,
      profileDir: PROFILES,
      repoRoot: REPO_ROOT,
    });
    expect(res.isError).toBeFalsy();
    const sc = res.structuredContent as {
      verdict: { passed: boolean; failingControls: string[]; confidence: number };
      fixes: string[];
    };
    expect(sc.verdict.passed).toBe(false);
    expect(sc.verdict.failingControls).toContain("TOY-DF-02");
    expect(sc.verdict.confidence).toBe(1);
    expect(sc.fixes.length).toBeGreaterThan(0);
    await client.close();
  }, 300_000);

  it("drives a real verify: fixed fixture verifies clean", async () => {
    const client = await connectedClient(realDeps);
    const res = await call(client, "wardix_verify", {
      profile: "toy",
      target: TOY_APP_FIXED,
      profileDir: PROFILES,
      repoRoot: REPO_ROOT,
    });
    expect(res.isError).toBeFalsy();
    const sc = res.structuredContent as { allVerified: boolean };
    expect(sc.allVerified).toBe(true);
    await client.close();
  }, 300_000);
});
