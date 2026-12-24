// Task 1.1 — loader + pinned citations. The engine loads every criterion
// through here; these tests pin the two committed profiles and the
// citations.yaml that validates `maps:` keys. Also asserts the task-1.1
// exit criterion: the spike-level compiler and the zod schema accept the
// same profiles (scripts/compile-profiles.mjs exits 0 for both).

import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { join } from "node:path";

import { describe, expect, it } from "vitest";

import {
  citationIds,
  loadCitations,
  parseCitationsYaml,
  parseProfileYaml,
} from "../../src/profile/index";
import { findProfileDir, listProfiles, loadProfile } from "../../src/profile/loader";
import {
  DEP_APP,
  PROFILES,
  REPO_ROOT,
  SELFWEB_PROFILE_DIR,
  TOY_PROFILE_DIR,
} from "../helpers/paths";

describe("parseProfileYaml", () => {
  it("parses the toy profile", () => {
    const text = readFileSync(join(TOY_PROFILE_DIR, "profile.yaml"), "utf8");
    const profile = parseProfileYaml(text);
    expect(profile.profile).toBe("toy");
    expect(profile.controls.length).toBeGreaterThanOrEqual(1);
  });

  it("throws on structurally invalid YAML", () => {
    expect(() => parseProfileYaml("profile: 123\n")).toThrowError();
    expect(() => parseProfileYaml("")).toThrowError();
  });
});

describe("loadProfile", () => {
  it("loads the toy profile from disk", () => {
    const { profile, profileDir } = loadProfile(TOY_PROFILE_DIR);
    expect(profile.profile).toBe("toy");
    expect(profileDir).toBe(TOY_PROFILE_DIR);
  });

  it("loads the first real profile (selfhosted-webapp)", () => {
    const { profile } = loadProfile(SELFWEB_PROFILE_DIR);
    expect(profile.profile).toBe("selfhosted-webapp");
    const byId = new Map(profile.controls.map((c) => [c.id, c]));

    // D3 minimal control set, pinned in profiles/selfhosted-webapp/profile.yaml.
    expect([...byId.keys()].sort()).toEqual([
      "SEC-DEP-01",
      "SEC-DF-01",
      "SEC-DF-02",
      "SEC-DNS-01",
      "SEC-DNS-02",
      "SEC-JS-01",
      "SEC-SECRET-01",
    ]);

    // Dependency CVE control: data-driven pass_criteria via fail_severities.
    const dep = byId.get("SEC-DEP-01");
    expect(dep?.check.fail_severities).toEqual(["high", "critical"]);
    expect(dep?.check.command).toContain("trivy fs");

    // gitleaks reports no severity — the control declares it (task 1.2 rule).
    expect(byId.get("SEC-SECRET-01")?.check.severity).toBe("high");

    // DNS controls are optional and carry rule.kind (no command).
    for (const id of ["SEC-DNS-01", "SEC-DNS-02"]) {
      const c = byId.get(id);
      expect(c?.requirement).toBe("optional");
      expect(c?.check.tool).toBe("dns");
      expect(c?.check.rule?.kind).toBeTruthy();
      expect(c?.check.command).toBeUndefined();
    }
    expect(byId.get("SEC-DNS-01")?.check.rule?.kind).toBe("spf-record");
    expect(byId.get("SEC-DNS-02")?.check.rule?.kind).toBe("dmarc-policy");

    // Verdict config is part of the pinned shape.
    expect(profile.verdict?.confidence_thresholds?.pass).toBe(1);
  });

  it("throws when the directory has no profile.yaml", () => {
    expect(() => loadProfile(DEP_APP)).toThrowError(/no profile\.yaml/);
  });
});

describe("listProfiles", () => {
  it("finds both committed profiles", () => {
    const found = listProfiles(PROFILES);
    expect(found).toContain(TOY_PROFILE_DIR);
    expect(found).toContain(SELFWEB_PROFILE_DIR);
  });

  it("returns an empty list for a missing root", () => {
    expect(listProfiles(join(PROFILES, "does-not-exist"))).toEqual([]);
  });
});

describe("findProfileDir", () => {
  it("resolves a committed profile by id from a walk-up startDir", () => {
    // startDir is a subdirectory of the repo; the walk-up must find profiles/.
    const dir = findProfileDir("toy", { startDir: join(REPO_ROOT, "packages", "core") });
    expect(dir).toBe(TOY_PROFILE_DIR);
  });

  it("resolves via an explicit profilesRoot", () => {
    const dir = findProfileDir("selfhosted-webapp", { profilesRoot: PROFILES });
    expect(dir).toBe(SELFWEB_PROFILE_DIR);
  });

  it("accepts a direct path to a profile directory", () => {
    const dir = findProfileDir(TOY_PROFILE_DIR);
    expect(dir).toBe(TOY_PROFILE_DIR);
  });

  it("throws a descriptive error listing what it tried", () => {
    expect(() => findProfileDir("no-such-profile", { startDir: REPO_ROOT })).toThrow(
      /not found[\s\S]*no-such-profile|WARDIX_PROFILES/,
    );
  });

  it("throws for a direct path without profile.yaml", () => {
    expect(() => findProfileDir(join(REPO_ROOT, "fixtures", "toy-app"))).toThrow(
      /no profile\.yaml/,
    );
  });
});

describe("citations (profiles/citations.yaml)", () => {
  it("loads and validates the pinned citations", () => {
    const citations = loadCitations(REPO_ROOT);
    expect(citations.pinned).toMatch(/^\d{4}-\d{2}-\d{2}$/);
    const ids = citationIds(citations);
    for (const expected of ["llm", "asi", "mcp", "atlas", "nistir"]) {
      expect(ids).toContain(expected);
    }
  });

  it("rejects a citations file without taxonomies", () => {
    expect(() => parseCitationsYaml("pinned: 2026-12-24\ntaxonomies: []\n")).toThrowError();
  });

  it("every committed profile's maps: keys are pinned taxonomy ids", () => {
    const ids = new Set(citationIds(loadCitations(REPO_ROOT)));
    for (const dir of listProfiles(PROFILES)) {
      const { profile } = loadProfile(dir);
      for (const control of profile.controls) {
        for (const key of Object.keys(control.maps ?? {})) {
          expect(ids.has(key), `${dir}: control ${control.id} uses unknown maps key "${key}"`).toBe(
            true,
          );
        }
      }
    }
  });
});

describe("compiler and zod agree (task 1.1 exit)", () => {
  it("compile-profiles.mjs accepts both committed profiles", () => {
    const out = execFileSync(
      process.execPath,
      [
        join(REPO_ROOT, "scripts", "compile-profiles.mjs"),
        "profiles/toy",
        "profiles/selfhosted-webapp",
      ],
      { cwd: REPO_ROOT, encoding: "utf8" },
    );
    expect(out).toContain("compile-profiles: done");
  });
});
