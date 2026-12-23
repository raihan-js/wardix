// Phase 1.1: YAML profile loader + zod validation against
// profiles/schema/profile.schema.json (zod-generated, task 1.1).
// Scaffold: interface + placeholder loader (docs/07 task 1.1).

export interface Profile {
  id: string;
  path: string;
}

export async function loadProfile(path: string): Promise<Profile> {
  // TODO(1.1): read YAML, validate against the profile schema, return typed Profile.
  return { id: path.split("/").pop() ?? path, path };
}
