// Task 1.1 — YAML profile loader. Reads profiles/<name>/profile.yaml,
// validates it against ProfileSchema, and returns typed data. The engine
// never hard-codes criteria (AGENTS.md): everything comes through here.

import { existsSync, readdirSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";

import { parse as parseYaml } from "yaml";

import { type Profile, ProfileSchema } from "./schema";

export interface LoadedProfile {
  profile: Profile;
  /** Directory containing profile.yaml and compiled/ (native check artifacts). */
  profileDir: string;
}

/** Parse + validate profile YAML text. Throws ZodError on invalid input. */
export function parseProfileYaml(text: string): Profile {
  const raw: unknown = parseYaml(text);
  return ProfileSchema.parse(raw);
}

/** Load a profile from its directory (profiles/<name>/). */
export function loadProfile(profileDir: string): LoadedProfile {
  const dir = resolve(profileDir);
  const yamlPath = join(dir, "profile.yaml");
  if (!existsSync(yamlPath)) {
    throw new Error(`wardix: no profile.yaml at ${dir}`);
  }
  return { profile: parseProfileYaml(readFileSync(yamlPath, "utf8")), profileDir: dir };
}

/** List profile directories under a profiles/ root (those containing profile.yaml). */
export function listProfiles(profilesRoot: string): string[] {
  const root = resolve(profilesRoot);
  if (!existsSync(root)) return [];
  return readdirSync(root, { withFileTypes: true })
    .filter((entry) => entry.isDirectory() && existsSync(join(root, entry.name, "profile.yaml")))
    .map((entry) => join(root, entry.name))
    .sort();
}

/**
 * Find the nearest profiles/ root at or above startDir (default cwd) that
 * contains at least one profile. Returns null when nothing is found.
 * Used by `wardix status` to list the profiles visible from the current repo.
 */
export function findProfilesRoot(startDir?: string): string | null {
  let dir = resolve(startDir ?? process.cwd());
  for (;;) {
    const candidate = join(dir, "profiles");
    if (existsSync(candidate) && listProfiles(candidate).length > 0) return candidate;
    const parent = dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return null;
}

export interface FindProfileOptions {
  /** Directory to walk up from when searching (default: process.cwd()). */
  startDir?: string;
  /** Extra profiles/ roots to try before the walk-up (e.g. $WARDIX_PROFILES). */
  profilesRoot?: string;
  /**
   * Built-in profiles shipped inside the wrapper package (npm-installed CLI /
   * MCP). Checked LAST — a project's own profiles/ always wins. Wrappers pass
   * their bundled profiles/ root here (scripts/bundle-profiles.mjs).
   */
  bundledProfilesRoot?: string;
}

/**
 * Resolve a profile id (e.g. "selfhosted-webapp") to its directory.
 *
 * Search order:
 *   1. an absolute/relative path that IS a profile directory (contains profile.yaml),
 *   2. opts.profilesRoot/<id>,
 *   3. walking up from startDir (default cwd), checking <dir>/profiles/<id> at
 *      every level — so `wardix scan` works from anywhere inside the repo,
 *   4. opts.bundledProfilesRoot/<id> — the wrapper package's built-in profiles,
 *      the last resort for npm-installed CLIs/MCPs outside any repo.
 *
 * Returns the profile directory; throws a descriptive error listing what was
 * tried when nothing matches.
 */
export function findProfileDir(id: string, opts: FindProfileOptions = {}): string {
  // 1. Direct path to a profile directory.
  if (id.includes("/") || id.includes("\\")) {
    const dir = resolve(id);
    if (existsSync(join(dir, "profile.yaml"))) return dir;
    throw new Error(`wardix: no profile.yaml at ${dir}`);
  }

  const tried: string[] = [];

  // 2. Explicit profiles root.
  if (opts.profilesRoot) {
    const candidate = join(resolve(opts.profilesRoot), id);
    tried.push(candidate);
    if (existsSync(join(candidate, "profile.yaml"))) return candidate;
  }

  // 3. Walk up from startDir looking for profiles/<id>.
  let dir = resolve(opts.startDir ?? process.cwd());
  for (;;) {
    const candidate = join(dir, "profiles", id);
    tried.push(candidate);
    if (existsSync(join(candidate, "profile.yaml"))) return candidate;
    const parent = dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }

  // 4. Built-in profiles shipped with the wrapper package (last resort).
  if (opts.bundledProfilesRoot) {
    const candidate = join(resolve(opts.bundledProfilesRoot), id);
    tried.push(candidate);
    if (existsSync(join(candidate, "profile.yaml"))) return candidate;
  }

  throw new Error(
    `wardix: profile "${id}" not found (tried:\n  ${tried.join("\n  ")}).\n` +
      "Set WARDIX_PROFILES or pass --profile-dir to point at a profiles/ root.",
  );
}
