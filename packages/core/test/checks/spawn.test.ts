// Task 1.2 — subprocess executor. Real processes (node is guaranteed by the
// toolchain); no mocks. ENOENT and timeout must be structured results, never
// thrown (a missing binary is a finding, not a crash).

import { describe, expect, it } from "vitest";

import { defaultExecutor, splitCommand, substitute } from "../../src/checks/spawn";

describe("splitCommand", () => {
  it("splits a template into cmd + args", () => {
    expect(splitCommand("trivy fs --format json /path")).toEqual({
      cmd: "trivy",
      args: ["fs", "--format", "json", "/path"],
    });
  });

  it("collapses extra whitespace", () => {
    expect(splitCommand("  gitleaks   detect --no-git  ")).toEqual({
      cmd: "gitleaks",
      args: ["detect", "--no-git"],
    });
  });
});

describe("substitute", () => {
  it("replaces <path> and <domain>", () => {
    expect(substitute("dig TXT <domain> from <path>", { path: "/t", domain: "example.com" })).toBe(
      "dig TXT example.com from /t",
    );
  });

  it("leaves unknown placeholders untouched", () => {
    expect(substitute("cmd <unknown>", { path: "/t" })).toBe("cmd <unknown>");
  });
});

describe("defaultExecutor", () => {
  it("captures stdout and exit code 0", async () => {
    const res = await defaultExecutor(process.execPath, ["-e", "process.stdout.write('ok')"]);
    expect(res.exitCode).toBe(0);
    expect(res.stdout).toBe("ok");
    expect(res.missing).toBeUndefined();
  });

  it("captures a non-zero exit code without throwing", async () => {
    const res = await defaultExecutor(process.execPath, [
      "-e",
      "process.stderr.write('boom'); process.exit(3)",
    ]);
    expect(res.exitCode).toBe(3);
    expect(res.stderr).toBe("boom");
  });

  it("reports a missing binary as missing, not as a throw", async () => {
    const res = await defaultExecutor("wardix-definitely-not-installed", []);
    expect(res.missing).toBe(true);
    expect(res.exitCode).toBeNull();
  });

  it("reports a timeout explicitly", async () => {
    const res = await defaultExecutor(process.execPath, ["-e", "setTimeout(() => {}, 5000)"], {
      timeoutMs: 250,
    });
    expect(res.timedOut).toBe(true);
  });
});
