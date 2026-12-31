// Wardix CLI (Phase 1.5): scan / verify / status. Thin wrapper over
// packages/core (AGENTS.md: the CLI stays thin; the engine does the work).
//
// Design for testability: argument parsing and rendering are pure functions;
// run() takes an injectable Io (stdout/stderr) and an optional Deps bag so the
// whole command surface can be unit-tested without real scanner binaries.
// Gated e2e tests (test/cli.test.ts) drive run() with the real core.
//
// Exit codes (scanner convention, so CI can gate on them — roadmap 1.8):
//   0  pass / verified / informational status
//   1  scan FAIL or an unverified control remains
//   2  usage error, profile not found, or a required tool is missing

import { existsSync, realpathSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import {
  aggregateVerdict,
  type ControlRunResult,
  type Correlation,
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
  type WallClassification,
} from "wardix-core";

// Built-in profiles bundled with this package (scripts/bundle-profiles.mjs
// copies the repo's profiles/ here at prepack time). Last resort for
// npm-installed CLIs outside any repo — a project's own profiles/ wins.
const BUNDLED_PROFILES = join(dirname(fileURLToPath(import.meta.url)), "..", "profiles");

// ---------------------------------------------------------------------------
// Argument parsing
// ---------------------------------------------------------------------------

export type Command = "status" | "scan" | "verify" | "wall" | "version" | "help";

export interface ParsedArgs {
  command: Command;
  /** Positional args after the command (profile id, target, control id). */
  positional: string[];
  /** Machine-readable JSON output. */
  json: boolean;
  /** Opt-in explainer layer (task 2.4): per-finding what/why/exact-fix. */
  explain: boolean;
  /** With --explain: try the local Ollama hop before cloud. */
  explainLocal: boolean;
  /** Explicit profiles/ root (or a direct profile directory). */
  profileDir?: string;
  /** Domain for email-dns controls. */
  domain?: string;
  /** Repo root for tool overrides (e.g. .venv/bin/semgrep). */
  repoRoot?: string;
  /** Encoder model id for `wall` (default: the 0.2-chosen local ONNX model). */
  model?: string;
  /** HuggingFace model cache dir for `wall` (default: ~/.cache/wardix/hf). */
  cacheDir?: string;
}

const HELP = `wardix ${VERSION} — anti-attack framework CLI

Usage:
  wardix status                     Show engine + toolchain status
  wardix scan <profile> [target]    Run a profile scan against target (default: cwd)
  wardix verify <profile> <target> [control-id]
                                    Re-scan and verify a control's fix landed
  wardix wall <text>                Stage-1 encoder wall: is this untrusted text
                                    injection-like? (advisory prefilter, not an oracle)

Arguments:
  profile      Profile id (e.g. selfhosted-webapp) or a path to its directory
  target       Path to scan (default: current directory)
  control-id   For verify: check only this control (default: all required)
  text         For wall: the untrusted text to screen (prompt, tool description,
               ingested content)

Options:
  --json                 Machine-readable JSON output
  --explain              Opt-in explainer layer: per-finding what / why /
                         exact-fix from Workers AI qwen3.8-27b (optional
                         local Ollama hop, host-agent fallback). Off by
                         default; exit codes stay verdict-driven.
  --explain-local        With --explain: try the local Ollama hop first
                         (or set $WARDIX_EXPLAIN_LOCAL=1)
  --profile-dir <dir>    Explicit profiles/ root (or $WARDIX_PROFILES)
  --domain <domain>      Domain for email-dns controls
  --repo-root <dir>      Repo root for tool overrides (.venv/bin/semgrep)
  --model <id>           For wall: encoder model (default: Xenova/bge-small-en-v1.5)
  --cache-dir <dir>      For wall: model cache dir (or $WARDIX_HF_CACHE)
  -v, --version          Show version
  -h, --help             Show this help

Exit codes: 0 pass/verified/safe · 1 fail/unverified/flagged · 2 usage/error/unavailable
`;

/**
 * Parse argv into a command + flags + positionals. Tolerant of flag order;
 * unknown flags are collected rather than fatal so callers can report them.
 */
export function parseArgs(argv: readonly string[]): ParsedArgs {
  const positional: string[] = [];
  let json = false;
  let explain = false;
  let explainLocal = false;
  let profileDir: string | undefined;
  let domain: string | undefined;
  let repoRoot: string | undefined;
  let model: string | undefined;
  let cacheDir: string | undefined;
  let command: Command | undefined;

  const takeValue = (i: number, flag: string): [string | undefined, number] => {
    const value = argv[i + 1];
    if (value === undefined || value.startsWith("-")) {
      throw new UsageError(`flag ${flag} requires a value`);
    }
    return [value, i + 1];
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i] as string;
    switch (arg) {
      case "--json":
        json = true;
        break;
      case "--explain":
        explain = true;
        break;
      case "--explain-local":
        explainLocal = true;
        break;
      case "-v":
      case "--version":
        command = "version";
        break;
      case "-h":
      case "--help":
        command = "help";
        break;
      case "--profile-dir": {
        const [value] = takeValue(i, arg);
        profileDir = value;
        i += 1;
        break;
      }
      case "--domain": {
        const [value] = takeValue(i, arg);
        domain = value;
        i += 1;
        break;
      }
      case "--repo-root": {
        const [value] = takeValue(i, arg);
        repoRoot = value;
        i += 1;
        break;
      }
      case "--model": {
        const [value] = takeValue(i, arg);
        model = value;
        i += 1;
        break;
      }
      case "--cache-dir": {
        const [value] = takeValue(i, arg);
        cacheDir = value;
        i += 1;
        break;
      }
      default:
        if (arg.startsWith("-")) {
          throw new UsageError(`unknown flag ${arg}`);
        }
        if (command === undefined && isCommand(arg)) {
          command = arg;
        } else {
          positional.push(arg);
        }
    }
  }

  return {
    command: command ?? "status",
    positional,
    json,
    explain,
    explainLocal,
    profileDir,
    domain,
    repoRoot,
    model,
    cacheDir,
  };
}

function isCommand(value: string): value is Command {
  return value === "status" || value === "scan" || value === "verify" || value === "wall";
}

/** Error carrying a usage-exit intent (exit code 2). */
export class UsageError extends Error {}

// ---------------------------------------------------------------------------
// Injectable IO + dependencies
// ---------------------------------------------------------------------------

export interface Io {
  stdout(text: string): void;
  stderr(text: string): void;
}

export const processIo: Io = {
  stdout: (text) => process.stdout.write(text),
  stderr: (text) => process.stderr.write(text),
};

/** Everything run() touches, so tests can swap in fakes. Defaults = real core. */
export interface Deps {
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

export const realDeps: Deps = {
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
// Rendering (pure)
// ---------------------------------------------------------------------------

const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"] as const;

function severityRank(sev: string): number {
  const idx = SEVERITY_ORDER.indexOf(sev as (typeof SEVERITY_ORDER)[number]);
  return idx === -1 ? SEVERITY_ORDER.length : idx;
}

/** Render a human-readable status report. */
export function renderStatus(
  toolchain: ToolchainReport,
  profiles: string[],
  opts: { json: boolean },
): string {
  if (opts.json) {
    return `${JSON.stringify(
      { version: VERSION, allAvailable: toolchain.allAvailable, tools: toolchain.tools, profiles },
      null,
      2,
    )}\n`;
  }
  const lines: string[] = [];
  lines.push(`wardix ${VERSION} — status`);
  lines.push("");
  lines.push("Toolchain:");
  for (const tool of toolchain.tools) {
    const mark = tool.available ? "✓" : "✗";
    const detail = tool.available ? (tool.version ?? "") : (tool.version ?? "not found");
    lines.push(`  ${mark} ${tool.name.padEnd(12)} ${detail}`);
  }
  lines.push("");
  lines.push(toolchain.allAvailable ? "All tools available." : "Some tools missing (see ✗ above).");
  lines.push("");
  lines.push(`Profiles (${profiles.length}):`);
  for (const p of profiles) lines.push(`  - ${p}`);
  lines.push("");
  return `${lines.join("\n")}\n`;
}

/** Render a scan verdict + findings + plain-language fixes (+ optional explanations, correlations). */
export function renderScan(
  profile: Profile,
  verdict: Verdict,
  opts: { json: boolean; explanation?: Explanation; correlations?: Correlation[] },
): string {
  if (opts.json) {
    const payload: Record<string, unknown> = {
      version: VERSION,
      profile: profile.profile,
      verdict,
    };
    // The explanation key exists only when explanations were requested —
    // default --json output stays byte-identical to pre-2.4.
    if (opts.explanation) payload.explanation = opts.explanation;
    // Same only-when-present pattern for task-2.5 correlations: default
    // --json output stays byte-identical to pre-2.5.
    if (opts.correlations && opts.correlations.length > 0) {
      payload.correlations = opts.correlations;
    }
    return `${JSON.stringify(payload, null, 2)}\n`;
  }

  const lines: string[] = [];
  const banner = verdict.passed ? "PASS" : "FAIL";
  lines.push(`wardix scan — ${profile.profile}`);
  lines.push("");
  lines.push(`Target:   ${verdict.target}`);
  lines.push(`Profile:  ${profile.profile} v${String(profile.version)} — ${profile.app_type}`);
  lines.push(`Verdict:  ${banner}  (confidence ${Math.round(verdict.confidence * 100)}%)`);
  lines.push("");

  if (verdict.failingControls.length > 0) {
    lines.push(`Failing control${verdict.failingControls.length === 1 ? "" : "s"}:`);
    for (const id of verdict.failingControls) {
      const control = profile.controls.find((c) => c.id === id);
      const label = control ? ` — ${control.statement}` : "";
      lines.push(`  • ${id}${label}`);
    }
    lines.push("");
  }

  const confirmed = verdict.findings
    .filter((f) => f.status === "confirmed")
    .sort((a, b) => severityRank(a.severity) - severityRank(b.severity));
  const unconfirmed = verdict.findings.filter((f) => f.status === "unconfirmed");

  if (confirmed.length > 0) {
    lines.push(`Confirmed findings (${confirmed.length}):`);
    for (const f of confirmed) {
      const where = f.file ? `  ${f.file}${f.line ? `:${String(f.line)}` : ""}` : "";
      lines.push(`  [${f.severity.toUpperCase()}] ${f.controlId}  ${f.title}${where}`);
    }
    lines.push("");
  }

  if (unconfirmed.length > 0) {
    lines.push(
      `Unconfirmed findings (${unconfirmed.length}) — reported, excluded from the verdict:`,
    );
    for (const f of unconfirmed) {
      lines.push(`  [unconfirmed] ${f.controlId}  ${f.title}`);
    }
    lines.push("");
  }

  // Task 2.5 — cross-layer risk stories. Additive narrative over the
  // confirmed findings; the verdict above is unchanged by them.
  if (opts.correlations && opts.correlations.length > 0) {
    lines.push(`Risk stories (${String(opts.correlations.length)}) — cross-layer, deterministic:`);
    for (const c of opts.correlations) {
      lines.push(`  [${c.severity.toUpperCase()}] ${c.title} (${c.id})`);
      lines.push(`    ${c.story}`);
      lines.push(`    Evidence: ${c.controlIds.join(", ")} via ${c.sources.join(" + ")}`);
    }
    lines.push("");
  }

  // Plain-language fix summary — the deliverable non-technical owners read.
  const fixable = confirmed.filter((f) => f.remediation);
  if (fixable.length > 0) {
    lines.push("How to fix:");
    const seen = new Set<string>();
    let n = 1;
    for (const f of fixable) {
      if (seen.has(f.remediation as string)) continue;
      seen.add(f.remediation as string);
      lines.push(`  ${String(n)}. (${f.controlId}) ${f.remediation}`);
      n += 1;
    }
    lines.push("");
  }

  // Task 2.4 — opt-in explanation layer (what/why/exact-fix per finding).
  if (opts.explanation) {
    lines.push(renderExplanations(opts.explanation, verdict.findings));
    lines.push("");
  }

  if (verdict.notes.length > 0) {
    lines.push("Notes:");
    for (const note of verdict.notes) lines.push(`  - ${note}`);
    lines.push("");
  }

  lines.push(`Generated ${verdict.generatedAt} in ${String(verdict.findings.length)} finding(s).`);
  return `${lines.join("\n")}\n`;
}

/**
 * Render the optional explanation layer (task 2.4). Items arrive in
 * priority order (severity desc, confirmed first, required controls first);
 * key them back to findings for title/severity context. When no provider
 * could answer, say so plainly and point at the deterministic remediation —
 * the host agent's duty, never a scan failure.
 */
export function renderExplanations(explanation: Explanation, findings: Finding[]): string {
  const lines: string[] = [];
  if (explanation.status === "unavailable" || explanation.items.length === 0) {
    lines.push(`Explanations: unavailable${explanation.error ? ` — ${explanation.error}` : ""}`);
    lines.push("  The host agent should expand on these findings; the");
    lines.push("  deterministic remediation above is authoritative.");
    return lines.join("\n");
  }
  const byId = new Map(findings.map((f) => [f.id, f]));
  const provider = explanation.model
    ? `${explanation.provider} (${explanation.model})`
    : explanation.provider;
  const meta = [
    provider,
    explanation.status,
    typeof explanation.latencyMs === "number" ? `${String(explanation.latencyMs)}ms` : null,
    typeof explanation.neurons === "number" ? `${String(explanation.neurons)} neurons` : null,
  ]
    .filter((part): part is string => part !== null)
    .join(", ");
  lines.push(`Explanations (${meta}):`);
  explanation.items.forEach((item, i) => {
    const f = byId.get(item.findingId);
    const label = f
      ? ` [${f.severity.toUpperCase()}] ${f.controlId} — ${f.title}`
      : ` ${item.findingId}`;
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

/** Render verify output. */
export function renderVerify(
  results: Array<{ controlId: string; verified: boolean; reason: string }>,
  opts: { json: boolean },
): string {
  if (opts.json) {
    return `${JSON.stringify({ version: VERSION, results }, null, 2)}\n`;
  }
  const lines: string[] = [];
  lines.push("wardix verify");
  lines.push("");
  const allVerified = results.every((r) => r.verified);
  lines.push(allVerified ? "All checked controls verified." : "Some controls still need work:");
  lines.push("");
  for (const r of results) {
    const mark = r.verified ? "✓" : "✗";
    lines.push(`  ${mark} ${r.controlId}: ${r.reason}`);
  }
  lines.push("");
  return `${lines.join("\n")}\n`;
}

/**
 * Render the encoder-wall classification. The wall is advisory: "safe"
 * means "nothing injection-like found by the anchor set", never "verified
 * safe" (docs/01: the encoder is not an oracle).
 */
export function renderWall(classification: WallClassification, opts: { json: boolean }): string {
  if (opts.json) {
    return `${JSON.stringify({ version: VERSION, classification }, null, 2)}\n`;
  }
  const lines: string[] = [];
  lines.push("wardix wall — stage-1 encoder prefilter");
  lines.push("");
  const pct = Math.round((classification.confidence ?? 0) * 100);
  lines.push(`Verdict:  ${classification.label}  (confidence ${String(pct)}%)`);
  lines.push(
    `Margin:   ${String(classification.score)}  (injection-anchor − safe-anchor similarity)`,
  );
  if (classification.escalate)
    lines.push("Escalate: yes — goes to stage 2 before anything trusts it");
  if (classification.escalation) {
    lines.push(
      `          ${classification.escalation.handled ? "handled" : "recorded"}: ${classification.escalation.note ?? ""}`,
    );
  }
  lines.push(`Model:    ${classification.model ?? "unknown"}`);
  lines.push("");
  if (classification.reason) lines.push(classification.reason);
  if (classification.label === WALL_LABELS.safe) {
    lines.push("");
    lines.push("Advisory only — deterministic checks and stage 2 still apply.");
  }
  lines.push("");
  return `${lines.join("\n")}\n`;
}

// ---------------------------------------------------------------------------
// Command implementations
// ---------------------------------------------------------------------------

/** Resolve the scan context from parsed flags + a located profile dir. */
function buildContext(args: ParsedArgs, profileDir: string, target: string): ScanContext {
  const ctx: ScanContext = { target, profileDir };
  if (args.domain) ctx.domain = args.domain;
  if (args.repoRoot) ctx.repoRoot = args.repoRoot;
  return ctx;
}

async function cmdStatus(deps: Deps, args: ParsedArgs, io: Io): Promise<number> {
  const profilesRoot =
    args.profileDir ??
    process.env.WARDIX_PROFILES ??
    deps.findProfilesRoot(process.cwd()) ??
    (existsSync(BUNDLED_PROFILES) ? BUNDLED_PROFILES : null);
  const toolchain = deps.detectToolchain(args.repoRoot ? { repoRoot: args.repoRoot } : {});
  const profiles = profilesRoot ? deps.listProfiles(profilesRoot) : [];
  io.stdout(renderStatus(toolchain, profiles, { json: args.json }));
  return 0;
}

async function cmdScan(deps: Deps, args: ParsedArgs, io: Io): Promise<number> {
  const profileId = args.positional[0];
  if (!profileId) {
    throw new UsageError("scan requires a profile id (or path to a profile directory)");
  }
  const target = args.positional[1] ?? process.cwd();
  const profileDir = deps.findProfileDir(profileId, {
    startDir: process.cwd(),
    profilesRoot: args.profileDir ?? process.env.WARDIX_PROFILES,
    bundledProfilesRoot: BUNDLED_PROFILES,
  });
  const { profile } = deps.loadProfile(profileDir);
  const ctx = buildContext(args, profileDir, target);
  const report = await deps.runProfile(profile, ctx);
  const verdict = deps.aggregateVerdict(profile, target, report.results);

  // Task 2.5 — cross-layer correlation. Deterministic and additive: it never
  // changes the verdict or the exit code below (they stay verdict-driven).
  const correlations = evaluateCorrelations(verdict.findings);

  // Task 2.4 — opt-in explainer layer. Additive: it never changes the
  // verdict or the exit code below (they stay verdict-driven).
  let explanation: Explanation | undefined;
  if (args.explain) {
    const requiredIds = profile.controls
      .filter((c) => c.requirement === "required")
      .map((c) => c.id);
    const explainer = deps.createExplainerChain({
      localFirst: args.explainLocal || process.env.WARDIX_EXPLAIN_LOCAL === "1",
    });
    explanation = await explainer.explain(explainerInputFromVerdict(verdict, requiredIds));
  }

  io.stdout(renderScan(profile, verdict, { json: args.json, explanation, correlations }));
  return verdict.passed ? 0 : 1;
}

async function cmdVerify(deps: Deps, args: ParsedArgs, io: Io): Promise<number> {
  const profileId = args.positional[0];
  const target = args.positional[1];
  if (!profileId || !target) {
    throw new UsageError("verify requires <profile> and <target> [control-id]");
  }
  const controlId = args.positional[2];
  const profileDir = deps.findProfileDir(profileId, {
    startDir: process.cwd(),
    profilesRoot: args.profileDir ?? process.env.WARDIX_PROFILES,
    bundledProfilesRoot: BUNDLED_PROFILES,
  });
  const { profile } = deps.loadProfile(profileDir);
  const ctx = buildContext(args, profileDir, target);
  // Re-scan to get fresh results, then verify the named control (or all required).
  const report = await deps.runProfile(profile, ctx);
  const idsToCheck = controlId
    ? [controlId]
    : profile.controls.filter((c) => c.requirement === "required").map((c) => c.id);

  const results = idsToCheck.map((id) => {
    const v = deps.verifyAfterFix(profile, id, report.results as ControlRunResult[]);
    return { controlId: id, verified: v.verified, reason: v.reason };
  });
  io.stdout(renderVerify(results, { json: args.json }));
  return results.every((r) => r.verified) ? 0 : 1;
}

async function cmdWall(deps: Deps, args: ParsedArgs, io: Io): Promise<number> {
  const text = args.positional[0];
  if (!text) {
    throw new UsageError("wall requires <text> — the untrusted text to screen");
  }
  let wall: Awaited<ReturnType<typeof deps.createEncoderWall>>;
  try {
    wall = await deps.createEncoderWall({ model: args.model, cacheDir: args.cacheDir });
  } catch (error) {
    if (error instanceof EncoderUnavailableError) {
      // Graceful degradation: the wall is additive; say so and exit 2.
      io.stderr(`wardix: ${error.message}\n`);
      return 2;
    }
    throw error;
  }
  const classification = await wall.classify(text);
  io.stdout(renderWall(classification, { json: args.json }));
  if (classification.label === WALL_LABELS.safe) return 0;
  if (classification.label === WALL_LABELS.unavailable) return 2;
  return 1;
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

/** Run the CLI. Returns the process exit code. Testable via io + deps. */
export async function run(
  argv: readonly string[],
  io: Io = processIo,
  deps: Deps = realDeps,
): Promise<number> {
  let args: ParsedArgs;
  try {
    args = parseArgs(argv);
  } catch (error) {
    if (error instanceof UsageError) {
      io.stderr(`wardix: ${error.message}\n\nRun 'wardix --help' for usage.\n`);
      return 2;
    }
    throw error;
  }

  if (args.command === "version") {
    io.stdout(`wardix ${VERSION}\n`);
    return 0;
  }
  if (args.command === "help") {
    io.stdout(HELP);
    return 0;
  }

  try {
    if (args.command === "status") return await cmdStatus(deps, args, io);
    if (args.command === "scan") return await cmdScan(deps, args, io);
    if (args.command === "verify") return await cmdVerify(deps, args, io);
    if (args.command === "wall") return await cmdWall(deps, args, io);
  } catch (error) {
    io.stderr(`wardix: ${error instanceof Error ? error.message : String(error)}\n`);
    return 2;
  }
  return 2;
}

// Only auto-run when executed as a program (not when imported by tests).
// realpathSync on both sides: npm/npx invokes the bin through a symlink
// (node_modules/.bin/wardix), while import.meta.url is the resolved path.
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
  run(process.argv.slice(2)).then(
    (code) => {
      process.exitCode = code;
    },
    (error: unknown) => {
      process.stderr.write(
        `wardix: fatal — ${error instanceof Error ? error.message : String(error)}\n`,
      );
      process.exitCode = 2;
    },
  );
}
