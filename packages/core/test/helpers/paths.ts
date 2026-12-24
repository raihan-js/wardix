// Shared test paths. Tests run with vitest's cwd at the repo root, but we
// anchor on this file's location so the suite is cwd-independent.
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));

/** wardix/ repo root (packages/core/test/helpers → up 4). */
export const REPO_ROOT = join(here, "..", "..", "..", "..");

/** Recorded real-tool outputs (test/fixtures/*.json), captured 2026-12-24. */
export const FIXTURES = join(here, "..", "fixtures");

export const PROFILES = join(REPO_ROOT, "profiles");
export const TOY_PROFILE_DIR = join(PROFILES, "toy");
export const SELFWEB_PROFILE_DIR = join(PROFILES, "selfhosted-webapp");
export const TOY_APP = join(REPO_ROOT, "fixtures", "toy-app");
export const TOY_APP_FIXED = join(REPO_ROOT, "fixtures", "toy-app-fixed");
export const DEP_APP = join(REPO_ROOT, "fixtures", "dep-app");

export function fixture(name: string): string {
  return join(FIXTURES, name);
}
