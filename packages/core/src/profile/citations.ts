// Task 1.1 — version-pinned taxonomy citations (docs/04-ROADMAP.md task 1.1;
// risk 2: MCP Top 10 is beta, NISTIR 8605/8605A are drafts — profiles that
// hard-code taxonomy IDs go stale, so every citation is pinned here and
// profile `maps:` keys are checked against this file).

import { existsSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";

import { parse as parseYaml } from "yaml";
import { z } from "zod";

export const CitationsSchema = z.object({
  /** Date the pins were last verified (ISO). */
  pinned: z.string().regex(/^\d{4}-\d{2}-\d{2}$/, "pinned must be an ISO date"),
  note: z.string().optional(),
  taxonomies: z
    .array(
      z.object({
        /** Key used in profile `maps:` blocks (llm, asi, mcp, atlas, nistir). */
        id: z.string().min(1),
        title: z.string().min(1),
        status: z.enum(["beta", "draft", "as-recorded"]),
        /** What the citation is pinned to (edition, range, deadline). */
        pin: z.string().min(1),
        /** Where the fact was recorded in the planning workspace (no invented URLs). */
        source: z.string().min(1),
      }),
    )
    .min(1),
});

export type Citations = z.infer<typeof CitationsSchema>;

export function parseCitationsYaml(text: string): Citations {
  const raw: unknown = parseYaml(text);
  return CitationsSchema.parse(raw);
}

export function loadCitations(repoRoot: string): Citations {
  const path = join(resolve(repoRoot), "profiles", "citations.yaml");
  if (!existsSync(path)) {
    throw new Error(`wardix: no profiles/citations.yaml at ${repoRoot}`);
  }
  return parseCitationsYaml(readFileSync(path, "utf8"));
}

/** Taxonomy ids that profile `maps:` blocks may use. */
export function citationIds(citations: Citations): string[] {
  return citations.taxonomies.map((t) => t.id);
}
