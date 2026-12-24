// Wardix MCP server (Phase 1.6): exposes the wardix engine to any agent
// runtime (OpenCode, Claude Desktop, …) over stdio. Tools:
//
//   wardix_status  — engine + toolchain availability, profiles on disk
//   wardix_scan    — run a profile against a target; full verdict + findings
//                    + plain-language remediation (structuredContent: JSON)
//   wardix_verdict — posture-only view of a scan (no per-finding detail)
//   wardix_verify  — re-scan and verify a control's fix landed (or all
//                    required controls)
//
// Thin wrapper over packages/core (AGENTS.md): the engine does the work;
// this file only speaks MCP. buildServer() takes injectable deps so the whole
// surface is unit-testable without scanner binaries (see test/mcp.test.ts,
// which drives a real Client ↔ server round trip over InMemoryTransport).

import { realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import {
  CallToolRequestSchema,
  type CallToolResult,
  ListToolsRequestSchema,
} from "@modelcontextprotocol/sdk/types.js";
import {
  aggregateVerdict,
  type ControlRunResult,
  detectToolchain,
  findProfileDir,
  findProfilesRoot,
  listProfiles,
  loadProfile,
  type Profile,
  runProfile,
  type ScanContext,
  type ToolchainReport,
  VERSION,
  type Verdict,
  verifyAfterFix,
} from "@wardix/core";

const SERVER_INFO = { name: "wardix-mcp", version: VERSION } as const;

// ---------------------------------------------------------------------------
// Injectable deps (same pattern as the CLI: tests swap in fakes)
// ---------------------------------------------------------------------------

export interface McpDeps {
  detectToolchain: typeof detectToolchain;
  findProfileDir: typeof findProfileDir;
  findProfilesRoot: typeof findProfilesRoot;
  loadProfile: typeof loadProfile;
  listProfiles: typeof listProfiles;
  runProfile: typeof runProfile;
  aggregateVerdict: typeof aggregateVerdict;
  verifyAfterFix: typeof verifyAfterFix;
}

export const realDeps: McpDeps = {
  detectToolchain,
  findProfileDir,
  findProfilesRoot,
  loadProfile,
  listProfiles,
  runProfile,
  aggregateVerdict,
  verifyAfterFix,
};

// ---------------------------------------------------------------------------
// Tool input schemas (JSON Schema, advertised via tools/list)
// ---------------------------------------------------------------------------

const PROFILE_INPUT = {
  type: "object",
  properties: {
    profile: {
      type: "string",
      description: 'Profile id (e.g. "selfhosted-webapp") or a path to a profile directory.',
    },
    target: {
      type: "string",
      description: "Path to scan. Defaults to the server's working directory.",
    },
    domain: {
      type: "string",
      description: 'Domain for email-dns controls (e.g. "example.com"). Optional.',
    },
    repoRoot: {
      type: "string",
      description: "Repo root for tool overrides (.venv/bin/semgrep). Optional.",
    },
    profileDir: {
      type: "string",
      description: "Explicit profiles/ root when auto-discovery fails. Optional.",
    },
  },
  required: ["profile"],
} as const;

const VERIFY_INPUT = {
  ...PROFILE_INPUT,
  properties: {
    ...PROFILE_INPUT.properties,
    target: { type: "string", description: "Path that was (re)scanned. Required." },
    controlId: {
      type: "string",
      description: "Verify only this control. Omit to verify every required control.",
    },
  },
  required: ["profile", "target"],
} as const;

const TOOLS = [
  {
    name: "wardix_status",
    description:
      "Report wardix engine status: which deterministic tools (trivy, semgrep, gitleaks, osv-scanner, dig) are installed, and which profiles are available.",
    inputSchema: { type: "object", properties: {} },
  },
  {
    name: "wardix_scan",
    description:
      "Run a wardix profile against a target. Every finding is re-proven by a deterministic double-run before it is reported. Returns the posture verdict (pass/fail + confidence), all findings with severity and location, and plain-language remediation (what / why / exact fix) for each. structuredContent carries the full JSON.",
    inputSchema: PROFILE_INPUT,
  },
  {
    name: "wardix_verdict",
    description:
      "Run a wardix profile and return ONLY the posture verdict: pass/fail, confidence, failing controls, summary, notes. No per-finding detail — use wardix_scan for that.",
    inputSchema: PROFILE_INPUT,
  },
  {
    name: "wardix_verify",
    description:
      "Re-scan a target and verify that a fix landed: the named control (or every required control) must come back ok with zero confirmed findings. A fix is only done when re-verified.",
    inputSchema: VERIFY_INPUT,
  },
] as const;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function textResult(payload: unknown, structured: Record<string, unknown>): CallToolResult {
  return {
    content: [
      {
        type: "text",
        text: typeof payload === "string" ? payload : JSON.stringify(payload, null, 2),
      },
    ],
    structuredContent: structured,
  };
}

function errorResult(message: string): CallToolResult {
  return { content: [{ type: "text", text: message }], isError: true };
}

/** Resolve + load the profile named in a tool call. Throws Error on failure. */
function resolveProfile(
  deps: McpDeps,
  input: Record<string, unknown>,
): {
  profile: Profile;
  profileDir: string;
} {
  const profileId = input.profile;
  if (typeof profileId !== "string" || profileId.length === 0) {
    throw new Error("missing required argument: profile (profile id or directory path)");
  }
  const explicitDir = typeof input.profileDir === "string" ? input.profileDir : undefined;
  const profileDir = deps.findProfileDir(profileId, {
    profilesRoot: explicitDir ?? process.env.WARDIX_PROFILES,
  });
  return deps.loadProfile(profileDir);
}

function buildContext(
  input: Record<string, unknown>,
  profileDir: string,
  target: string,
): ScanContext {
  const ctx: ScanContext = { target, profileDir };
  if (typeof input.domain === "string") ctx.domain = input.domain;
  if (typeof input.repoRoot === "string") ctx.repoRoot = input.repoRoot;
  return ctx;
}

/** Run the scan pipeline and aggregate the verdict. Shared by scan/verdict. */
async function scanAndJudge(
  deps: McpDeps,
  input: Record<string, unknown>,
): Promise<{ verdict: Verdict; profile: Profile; results: ControlRunResult[] }> {
  const { profile, profileDir } = resolveProfile(deps, input);
  const target =
    typeof input.target === "string" && input.target.length > 0 ? input.target : process.cwd();
  const ctx = buildContext(input, profileDir, target);
  const report = await deps.runProfile(profile, ctx);
  const verdict = deps.aggregateVerdict(profile, target, report.results);
  return { verdict, profile, results: report.results };
}

/** Plain-language fix list from confirmed findings (deduplicated, ordered). */
function fixList(verdict: Verdict): string[] {
  const seen = new Set<string>();
  const fixes: string[] = [];
  const rank = ["critical", "high", "medium", "low", "info"];
  const confirmed = verdict.findings
    .filter((f) => f.status === "confirmed" && f.remediation)
    .sort((a, b) => rank.indexOf(a.severity) - rank.indexOf(b.severity));
  for (const f of confirmed) {
    const key = `${f.controlId}|${f.remediation}`;
    if (seen.has(key)) continue;
    seen.add(key);
    fixes.push(`[${f.severity}] ${f.controlId}: ${f.remediation}`);
  }
  return fixes;
}

function verdictSummaryText(verdict: Verdict): string {
  const lines = [
    `Verdict: ${verdict.passed ? "PASS" : "FAIL"} (confidence ${Math.round(verdict.confidence * 100)}%)`,
    `Target: ${verdict.target}`,
    verdict.summary,
  ];
  if (verdict.failingControls.length > 0) {
    lines.push(`Failing controls: ${verdict.failingControls.join(", ")}`);
  }
  for (const note of verdict.notes) lines.push(`Note: ${note}`);
  return lines.join("\n");
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

export function buildServer(deps: McpDeps = realDeps): Server {
  const server = new Server(SERVER_INFO, { capabilities: { tools: {} } });

  server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: TOOLS }));

  server.setRequestHandler(CallToolRequestSchema, async (request): Promise<CallToolResult> => {
    const name = request.params.name;
    const args = (request.params.arguments ?? {}) as Record<string, unknown>;

    try {
      switch (name) {
        case "wardix_status": {
          const toolchain: ToolchainReport = deps.detectToolchain(
            typeof args.repoRoot === "string" ? { repoRoot: args.repoRoot } : {},
          );
          const profilesRoot =
            (typeof args.profileDir === "string" ? args.profileDir : undefined) ??
            process.env.WARDIX_PROFILES ??
            deps.findProfilesRoot(process.cwd());
          const profiles = profilesRoot ? deps.listProfiles(profilesRoot) : [];
          return textResult(
            {
              version: VERSION,
              allToolsAvailable: toolchain.allAvailable,
              tools: toolchain.tools,
              profiles,
            },
            {
              version: VERSION,
              allToolsAvailable: toolchain.allAvailable,
              tools: toolchain.tools,
              profiles,
            },
          );
        }

        case "wardix_scan": {
          const { verdict, profile } = await scanAndJudge(deps, args);
          const fixes = fixList(verdict);
          const text = [
            verdictSummaryText(verdict),
            "",
            `Profile: ${profile.profile} v${String(profile.version)} (${profile.app_type})`,
            `Findings: ${verdict.findings.length} (confirmed: ${verdict.findings.filter((f) => f.status === "confirmed").length})`,
            "",
            fixes.length > 0 ? "How to fix:" : "",
            ...fixes.map((f, i) => `  ${String(i + 1)}. ${f}`),
          ]
            .filter((line) => line !== "")
            .join("\n");
          return textResult(text, {
            version: VERSION,
            profile: profile.profile,
            verdict,
            fixes,
          });
        }

        case "wardix_verdict": {
          const { verdict } = await scanAndJudge(deps, args);
          return textResult(verdictSummaryText(verdict), {
            version: VERSION,
            profile: verdict.profile,
            passed: verdict.passed,
            confidence: verdict.confidence,
            failingControls: verdict.failingControls,
            summary: verdict.summary,
            notes: verdict.notes,
          });
        }

        case "wardix_verify": {
          const { profile, profileDir } = resolveProfile(deps, args);
          const target = args.target;
          if (typeof target !== "string" || target.length === 0) {
            throw new Error("missing required argument: target (path that was re-scanned)");
          }
          const ctx = buildContext(args, profileDir, target);
          const report = await deps.runProfile(profile, ctx);
          const controlId = typeof args.controlId === "string" ? args.controlId : undefined;
          const ids = controlId
            ? [controlId]
            : profile.controls.filter((c) => c.requirement === "required").map((c) => c.id);
          const results = ids.map((id) => {
            const v = deps.verifyAfterFix(profile, id, report.results);
            return { controlId: id, verified: v.verified, reason: v.reason };
          });
          const allVerified = results.every((r) => r.verified);
          const text = [
            allVerified ? "All checked controls verified." : "Some controls still need work:",
            ...results.map((r) => `  ${r.verified ? "✓" : "✗"} ${r.controlId}: ${r.reason}`),
          ].join("\n");
          return textResult(text, { version: VERSION, allVerified, results });
        }

        default:
          return errorResult(`Unknown tool: ${name}`);
      }
    } catch (error) {
      return errorResult(`wardix: ${error instanceof Error ? error.message : String(error)}`);
    }
  });

  return server;
}

// ---------------------------------------------------------------------------
// Entry point (stdio)
// ---------------------------------------------------------------------------

async function run(): Promise<void> {
  const server = buildServer();
  await server.connect(new StdioServerTransport());
}

// realpathSync on both sides: npm/npx invokes the bin through a symlink
// (node_modules/.bin/wardix-mcp), while import.meta.url is the resolved path.
function invokedDirectly(): boolean {
  const argv1 = process.argv[1];
  if (!argv1) return false;
  try {
    return realpathSync(argv1) === fileURLToPath(import.meta.url);
  } catch {
    return false;
  }
}

if (invokedDirectly()) {
  run().catch((error: unknown) => {
    process.stderr.write(
      `wardix-mcp failed to start: ${error instanceof Error ? error.message : String(error)}\n`,
    );
    process.exit(1);
  });
}
