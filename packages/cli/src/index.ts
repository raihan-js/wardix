import { fileURLToPath } from "node:url";

// Wardix CLI (Phase 1.5): scan / verify / status. Scaffold: argument parsing
// and status output only — engine wiring lands with packages/core (docs/07).

const HELP = `wardix — anti-attack framework CLI (scaffold)

Usage:
  wardix [command]

Commands:
  status     Show engine status (default)
  scan       Run a profile scan (Phase 1.5)
  verify     Re-run deterministic checks (Phase 1.5)

Options:
  -v, --version  Show version
  -h, --help     Show this help
`;

export function parseArgs(argv: readonly string[]): {
  command: "status" | "scan" | "verify" | "version" | "help";
} {
  for (const arg of argv) {
    if (arg === "--version" || arg === "-v") return { command: "version" };
    if (arg === "--help" || arg === "-h") return { command: "help" };
    if (arg === "scan") return { command: "scan" };
    if (arg === "verify") return { command: "verify" };
  }
  return { command: "status" };
}

export function version(): string {
  return "0.1.0";
}

export function main(argv: readonly string[] = process.argv.slice(2)): void {
  const { command } = parseArgs(argv);
  if (command === "version") {
    process.stdout.write(`wardix ${version()}\n`);
    return;
  }
  if (command === "help") {
    process.stdout.write(HELP);
    return;
  }
  process.stdout.write(
    `wardix ${version()} — scaffold. Command "${command}" is not wired yet; ` +
      "the engine lands in Phase 1 (docs/07).\n",
  );
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  main();
}
