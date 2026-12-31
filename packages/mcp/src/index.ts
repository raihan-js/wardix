// Wardix MCP server (Phase 1.6): exposes the wardix engine to any agent
// runtime (OpenCode, Claude Desktop, …) over stdio. Tools:
//
//   wardix_status  — engine + toolchain availability, profiles on disk
//   wardix_scan    — run a profile against a target; full verdict + findings
//                    + plain-language remediation (structuredContent: JSON)
//   wardix_verdict — posture-only view of a scan (no per-finding detail)
//   wardix_verify  — re-scan and verify a control's fix landed (or all
//                    required controls)
//   wardix_wall    — stage-1 encoder prefilter on untrusted text (Task 1.7):
//                    injection-like / safe / uncertain + escalation signal.
//                    Advisory only — never an oracle (docs/01).
//
// Thin wrapper over packages/core (AGENTS.md): the engine does the work;
// this file only speaks MCP. buildServer() takes injectable deps so the whole
// surface is unit-testable without scanner binaries (see test/mcp.test.ts,
// which drives a real Client ↔ server round trip over InMemoryTransport).

import { existsSync, realpathSync } from "node:fs";
import { dirname, join } from "node:path";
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
  createEncoderWall,
  createExplainerChain,
  detectToolchain,
  EncoderUnavailableError,
  type Explanation,
  evaluateCorrelations,
  explainerInputFromVerdict,
  type Finding,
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
  WALL_LABELS,
} from "wardix-core";

// Built-in profiles bundled with this package (scripts/bundle-profiles.mjs
// copies the repo's profiles/ here at prepack time). Last resort for
// npm-installed MCP servers outside any repo — a project's own profiles/ wins.
const BUNDLED_PROFILES = join(dirname(fileURLToPath(import.meta.url)), "..", "profiles");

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
  createEncoderWall: typeof createEncoderWall;
  createExplainerChain: typeof createExplainerChain;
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
  createEncoderWall,
  createExplainerChain,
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

// wardix_scan adds the task-2.4 opt-in explanation flag on top of the shared
// profile inputs. Default (flag omitted) keeps the response byte-identical to
// pre-2.4 — no explanation key, no model call.
const SCAN_INPUT = {
  ...PROFILE_INPUT,
  properties: {
    ...PROFILE_INPUT.properties,
    explain: {
      type: "boolean",
      description:
        "Opt-in: add per-finding what/why/exact-fix explanations from the explainer layer (Workers AI qwen3.8-27b, optional local Ollama hop, host-agent fallback). Default false keeps the scan offline and fast. The verdict and exit semantics never change.",
    },
  },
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

const WALL_INPUT = {
  type: "object",
  properties: {
    text: {
      type: "string",
      description: "The untrusted text to screen: a prompt, tool description, or ingested content.",
    },
    model: {
      type: "string",
      description: "Encoder model id. Defaults to the local ONNX model (Xenova/bge-small-en-v1.5).",
    },
    cacheDir: {
      type: "string",
      description:
        "HuggingFace model cache dir. Defaults to ~/.cache/wardix/hf ($WARDIX_HF_CACHE).",
    },
  },
  required: ["text"],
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
      "Run a wardix profile against a target. Every finding is re-proven by a deterministic double-run before it is reported. Returns the posture verdict (pass/fail + confidence), all findings with severity and location, and plain-language remediation (what / why / exact fix) for each. Deterministic cross-layer risk stories (correlations) are attached automatically when findings from multiple tools corroborate one narrative — they never change the verdict. structuredContent carries the full JSON. Pass explain:true to additionally get model-generated per-finding explanations (Workers AI qwen3.8-27b; optional local Ollama hop; host-agent fallback when no provider is reachable).",
    inputSchema: SCAN_INPUT,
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
  {
    name: "wardix_wall",
    description:
      "Stage-1 encoder wall: screen untrusted text (prompt, tool description, ingested content) for prompt-injection similarity. Returns label (injection | safe | uncertain | unavailable), a similarity margin, confidence, and whether the item escalates to stage 2. ADVISORY ONLY — the encoder is a prefilter, never an oracle: 'safe' means nothing injection-like was found by the anchor set, and 'uncertain' always escalates rather than guessing.",
    inputSchema: WALL_INPUT,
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
    bundledProfilesRoot: BUNDLED_PROFILES,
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

/**
 * Task 2.4 — render the optional explanation block for the text content.
 * Items arrive in priority order (severity desc, required controls first,
 * confirmed first); key them back to findings for severity/control context.
 * When no provider could answer, say so plainly and point at the
 * deterministic remediation — the host agent's duty, never a scan failure.
 */
function explainText(explanation: Explanation, findings: Finding[]): string {
  if (explanation.status === "unavailable" || explanation.items.length === 0) {
    return [
      `Explanations: unavailable${explanation.error ? ` — ${explanation.error}` : ""}`,
      "  The host agent should expand on these findings; the",
      "  deterministic remediation above is authoritative.",
    ].join("\n");
  }
  const byId = new Map(findings.map((f) => [f.id, f]));
  const meta = [
    explanation.provider,
    explanation.model ?? null,
    explanation.status,
    typeof explanation.latencyMs === "number" ? `${String(explanation.latencyMs)}ms` : null,
    typeof explanation.neurons === "number" ? `${String(explanation.neurons)} neurons` : null,
  ]
    .filter((part): part is string => part !== null)
    .join(", ");
  const lines = [`Explanations (${meta}):`];
  explanation.items.forEach((item, i) => {
    const f = byId.get(item.findingId);
    const label = f ? ` [${f.severity.toUpperCase()}] ${f.controlId}` : ` ${item.findingId}`;
    lines.push(`  ${String(i + 1)}.${label}`);
    lines.push(`     What: ${item.what}`);
    lines.push(`     Why:  ${item.why}`);
    lines.push(`     Fix:  ${item.exactFix}`);
  });
  if (explanation.status === "partial" && explanation.error) {
    lines.push(`  (partial — ${explanation.error})`);
  }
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
            deps.findProfilesRoot(process.cwd()) ??
            (existsSync(BUNDLED_PROFILES) ? BUNDLED_PROFILES : null);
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
          // Task 2.5 — cross-layer correlation. Deterministic and additive:
          // with no rule firing the response stays byte-identical to pre-2.5
          // (no correlations key). The verdict never changes.
          const correlations = evaluateCorrelations(verdict.findings);
          // Task 2.4 — opt-in explanation layer. Additive: with the flag
          // omitted the response stays byte-identical to pre-2.4 (no model
          // call, no explanation key). The verdict never changes.
          let explanation: Explanation | undefined;
          if (args.explain === true) {
            const requiredIds = profile.controls
              .filter((c) => c.requirement === "required")
              .map((c) => c.id);
            const localFirst = process.env.WARDIX_EXPLAIN_LOCAL === "1";
            const explainer = deps.createExplainerChain({
              // The local Ollama hop is ALWAYS included (same as the CLI):
              // the env var reorders (localFirst), it does not control
              // inclusion — an MCP user whose cloud is down still gets the
              // local hop that exists. (D2 fix, CTO review 2026-12-30.)
              local: true,
              localFirst,
            });
            explanation = await explainer.explain(explainerInputFromVerdict(verdict, requiredIds));
          }
          const text = [
            verdictSummaryText(verdict),
            "",
            `Profile: ${profile.profile} v${String(profile.version)} (${profile.app_type})`,
            `Findings: ${verdict.findings.length} (confirmed: ${verdict.findings.filter((f) => f.status === "confirmed").length})`,
            ...(correlations.length > 0
              ? [
                  "",
                  "Risk stories (cross-layer, deterministic):",
                  ...correlations.flatMap((c) => [
                    `  [${c.severity.toUpperCase()}] ${c.title} (${c.id})`,
                    `    ${c.story}`,
                    `    Evidence: ${c.controlIds.join(", ")} via ${c.sources.join(" + ")}`,
                  ]),
                ]
              : []),
            "",
            fixes.length > 0 ? "How to fix:" : "",
            ...fixes.map((f, i) => `  ${String(i + 1)}. ${f}`),
            ...(explanation ? ["", explainText(explanation, verdict.findings)] : []),
          ]
            .filter((line) => line !== "")
            .join("\n");
          return textResult(text, {
            version: VERSION,
            profile: profile.profile,
            verdict,
            fixes,
            ...(correlations.length > 0 ? { correlations } : {}),
            ...(explanation ? { explanation } : {}),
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

        case "wardix_wall": {
          const text = args.text;
          if (typeof text !== "string" || text.trim().length === 0) {
            throw new Error("missing required argument: text (the untrusted text to screen)");
          }
          let wall: Awaited<ReturnType<typeof deps.createEncoderWall>>;
          try {
            wall = await deps.createEncoderWall({
              model: typeof args.model === "string" ? args.model : undefined,
              cacheDir: typeof args.cacheDir === "string" ? args.cacheDir : undefined,
            });
          } catch (error) {
            if (error instanceof EncoderUnavailableError) {
              // Graceful degradation: report unavailability, never a false verdict.
              return textResult(
                `wall unavailable — ${error.message} Deterministic checks are unaffected; ` +
                  `treat this item as untrusted until stage 2 can judge it.`,
                { version: VERSION, label: WALL_LABELS.unavailable, escalate: true, confidence: 0 },
              );
            }
            throw error;
          }
          const classification = await wall.classify(text);
          const lines = [
            `wall: ${classification.label} (confidence ${String(
              Math.round((classification.confidence ?? 0) * 100),
            )}%, escalate: ${String(classification.escalate ?? false)})`,
            `margin: ${String(classification.score)}`,
          ];
          if (classification.reason) lines.push(classification.reason);
          if (classification.escalation) {
            lines.push(
              `stage 2: ${classification.escalation.handled ? "handled" : "recorded"} — ${classification.escalation.note ?? ""}`,
            );
          }
          return textResult(lines.join("\n"), {
            version: VERSION,
            label: classification.label,
            score: classification.score,
            confidence: classification.confidence,
            escalate: classification.escalate,
            reason: classification.reason,
            model: classification.model,
            escalation: classification.escalation,
          });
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
