import { describe, expect, it } from "vitest";

import { parseArgs, version } from "../src/index";

describe("cli argument parsing", () => {
  it("parses --version and -v", () => {
    expect(parseArgs(["--version"]).command).toBe("version");
    expect(parseArgs(["-v"]).command).toBe("version");
  });

  it("parses --help and -h", () => {
    expect(parseArgs(["--help"]).command).toBe("help");
    expect(parseArgs(["-h"]).command).toBe("help");
  });

  it("defaults to status", () => {
    expect(parseArgs([]).command).toBe("status");
    expect(parseArgs(["unknown-flag"]).command).toBe("status");
  });

  it("reports a semver version", () => {
    expect(version()).toMatch(/^\d+\.\d+\.\d+$/);
  });
});
