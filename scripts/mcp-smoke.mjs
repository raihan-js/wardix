// Phase 1 exit gate — MCP half (docs/04 Phase 1: "reachable via CLI and
// MCP"). Boots the built wardix-mcp server over REAL stdio — the same
// transport an agent runtime (OpenCode, Claude Desktop, …) uses — and drives
// a full scan through it: listTools → wardix_status → wardix_scan, then
// asserts a structured, re-verified verdict came back. The CLI half is
// `npm run eval`; together they are the exit evidence.
//
// Usage:  node scripts/mcp-smoke.mjs [--profile <id>] [--target <path>] [--domain <d>]
// Exit:   0 verdict PASS · 1 verdict FAIL (negative controls expect this) · 2 usage/startup error
//
// A real scan shells out to trivy/semgrep/gitleaks/osv-scanner/dig, so give
// the request timeout generous headroom (CI dogfood: ~1m7s end to end).

import { existsSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const serverPath = join(repoRoot, "packages", "mcp", "dist", "index.js");

const argv = process.argv.slice(2);
let profile = "selfhosted-webapp";
let target = ".";
let domain;
for (let i = 0; i < argv.length; i += 1) {
  const arg = argv[i];
  if (arg === "--profile") (profile = argv[i + 1]), (i += 1);
  else if (arg === "--target") (target = argv[i + 1]), (i += 1);
  else if (arg === "--domain") (domain = argv[i + 1]), (i += 1);
  else {
    console.error(`wardix mcp-smoke: unknown argument "${arg}"`);
    process.exit(2);
  }
}

if (!existsSync(serverPath)) {
  console.error(
    `wardix mcp-smoke: built server not found at ${serverPath}\nRun 'npm run build' first.`,
  );
  process.exit(2);
}

const EXPECTED_TOOLS = [
  "wardix_scan",
  "wardix_status",
  "wardix_verdict",
  "wardix_verify",
  "wardix_wall",
];
const REQUEST_TIMEOUT = 300_000;

const transport = new StdioClientTransport({
  command: process.execPath,
  args: [serverPath],
});
const client = new Client({ name: "wardix-mcp-smoke", version: "0.1.0" });

try {
  await client.connect(transport);

  // 1. The tool surface an agent runtime would discover.
  const { tools } = await client.listTools();
  const names = tools.map((t) => t.name);
  const missing = EXPECTED_TOOLS.filter((name) => !names.includes(name));
  if (missing.length > 0) {
    console.error(`wardix mcp-smoke: server missing tools: ${missing.join(", ")}`);
    process.exit(2);
  }
  console.log(`✓ MCP tools exposed: ${names.join(", ")}`);

  // 2. status — engine alive, profiles resolvable from the server's own tree.
  const status = await client.callTool(
    { name: "wardix_status", arguments: { repoRoot } },
    undefined,
    { timeout: REQUEST_TIMEOUT },
  );
  const statusJson = status.structuredContent;
  if (!statusJson || typeof statusJson.version !== "string") {
    console.error("wardix mcp-smoke: wardix_status returned no structured payload");
    process.exit(2);
  }
  console.log(
    `✓ wardix_status: wardix ${statusJson.version}, ${(statusJson.profiles ?? []).length} profile(s) visible`,
  );

  // 3. scan — the full loop over real stdio, exactly as an agent would drive it.
  const scanArgs = { profile, target, repoRoot: repoRoot };
  if (domain !== undefined) scanArgs.domain = domain;
  const scan = await client.callTool({ name: "wardix_scan", arguments: scanArgs }, undefined, {
    timeout: REQUEST_TIMEOUT,
  });
  const structured = scan.structuredContent;
  if (!structured || !structured.verdict || typeof structured.verdict.passed !== "boolean") {
    console.error("wardix mcp-smoke: wardix_scan returned no structured verdict");
    process.exit(2);
  }

  const { verdict, fixes } = structured;
  const confirmed = verdict.findings.filter((f) => f.status === "confirmed").length;
  console.log(
    `✓ wardix_scan via MCP: profile=${String(structured.profile)} verdict=${verdict.passed ? "PASS" : "FAIL"} ` +
      `(confidence ${String(Math.round(verdict.confidence * 100))}%, ${String(confirmed)} confirmed finding(s), ` +
      `${String(verdict.failingControls.length)} failing control(s), ${fixes.length} fix(es) attached)`,
  );
  if (verdict.failingControls.length > 0) {
    console.log(`  failing: ${verdict.failingControls.join(", ")}`);
  }
  if (fixes.length > 0) {
    console.log(`  first fix: ${fixes[0]}`);
  }

  await client.close();
  // Same exit contract as the CLI (roadmap 1.8): 0 pass, 1 fail. A negative
  // control (toy profile vs fixtures/toy-app) is EXPECTED to exit 1.
  process.exit(verdict.passed ? 0 : 1);
} catch (err) {
  console.error(`wardix mcp-smoke: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(2);
}
