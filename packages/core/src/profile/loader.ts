// Task 1.1 — YAML profile loader. Reads profiles/<name>/profile.yaml,
// validates it against ProfileSchema, and returns typed data. The engine
// never hard-codes criteria (AGENTS.md): everything comes through here.

import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";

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
