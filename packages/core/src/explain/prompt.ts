// Task 2.4 — the explain prompt + response protocol (shared by the Workers AI
// and Ollama adapters). Bump EXPLAIN_PROMPT_VERSION on any change to this
// shape so cached/evaluated explanations stay attributable.
//
// Priority order (owner-confirmed): severity desc (critical > high > medium >
// low > info), confirmed before unconfirmed, required controls first when
// requiredControls is given, stable within ties. The explainer answers in the
// input order, so items stay aligned 1:1 with the sorted findings.

import type { Finding } from "../types";
import type { ExplainerInput, ExplanationItem } from "./types";

/**
 * Prompt-shape version — bump on any change to the prompt or reply contract.
 * explain-v2 (2026-12-30): the smoke review found the model parroted control
 * titles verbatim — findings on the deliberately-bad toy fixture ("pinned to
 * an explicit tag", "does not call eval()") came back describing the PASSING
 * state because the evidence strings are control statements, and only the
 * finding cited in the verdict summary was described as failing. The prompt
 * now says outright that a raised finding means the control is NOT met.
 */
export const EXPLAIN_PROMPT_VERSION = "explain-v2";

const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"] as const;

function severityRank(sev: string): number {
  const idx = (SEVERITY_ORDER as readonly string[]).indexOf(sev);
  return idx === -1 ? SEVERITY_ORDER.length : idx;
}

/**
 * Sort findings for explanation: severity desc, confirmed before unconfirmed,
 * required controls first (when requiredControls is given), stable within ties.
 * Returns a new array; the input is not mutated.
 */
export function sortFindingsForExplanation(
  findings: readonly Finding[],
  requiredControls?: readonly string[],
): Finding[] {
  const required = requiredControls ? new Set(requiredControls) : null;
  // Lexicographic tuple compare — a flat integer key would let a 3-field
  // tiebreaker overflow into the adjacent severity bucket.
  const rank = (f: Finding): [number, number, number] => [
    severityRank(f.severity),
    required && !required.has(f.controlId) ? 1 : 0,
    f.status === "confirmed" ? 0 : 1,
  ];
  return [...findings].sort((a, b) => {
    const ra = rank(a);
    const rb = rank(b);
    return ra[0] - rb[0] || ra[1] - rb[1] || ra[2] - rb[2];
  });
}

/** Map a verdict + profile into an ExplainerInput (findings pre-sorted). */
export function explainerInputFromVerdict(
  verdict: {
    target: string;
    appType: string;
    passed: boolean;
    confidence: number;
    summary: string;
    findings: Finding[];
  },
  requiredControls?: string[],
): ExplainerInput {
  return {
    target: verdict.target,
    appType: verdict.appType,
    passed: verdict.passed,
    confidence: verdict.confidence,
    summary: verdict.summary,
    findings: sortFindingsForExplanation(verdict.findings, requiredControls),
    ...(requiredControls ? { requiredControls: [...requiredControls] } : {}),
  };
}

/**
 * Build the single user-turn prompt. One turn on purpose: the reply contract
 * is strict JSON-out, and Qwen models on both Workers AI and Ollama follow a
 * single well-structured instruction turn without the guard's few-shot ack
 * dance (that exists to flip llama-guard's harm prior — not needed here).
 */
export function buildExplainPrompt(input: ExplainerInput): string {
  const findings = input.findings.map((f) => ({
    id: f.id,
    controlId: f.controlId,
    title: f.title,
    severity: f.severity,
    status: f.status,
    source: f.source,
    ...(f.file ? { file: f.file } : {}),
    ...(f.line !== undefined ? { line: f.line } : {}),
    evidence: f.evidence,
    ...(f.remediation ? { remediation: f.remediation } : {}),
  }));
  const requiredLine = input.requiredControls
    ? ` Required controls: ${input.requiredControls.join(", ")}.\n`
    : "";
  return [
    "You are the explanation layer of wardix, a security scanner for non-technical app owners.",
    "A deterministic scan produced the findings below. For EACH finding, write one plain-language explanation object with exactly these fields:",
    "",
    '- "findingId": the finding\'s id, copied exactly (never invent, merge, split, or reorder ids)',
    '- "what": one sentence — what this finding means for THIS app, grounded in its evidence',
    '- "why": one sentence — why it matters (the risk if left unfixed), for a non-technical owner',
    '- "exactFix": the concrete fix — a command, config change, or code edit; specific enough to act on without further research',
    "",
    "IMPORTANT: a finding's title and evidence NAME the control or condition being checked — the scanner raised this finding because the app does NOT currently satisfy it (or the risky pattern was observed). Do not parrot the title: write \"what\" about the app's actual state, consistent with the verdict in the scan context below.",
    "",
    `Reply with ONLY a JSON array: exactly ${String(findings.length)} items, in the same order as the findings below, one per finding. No prose, no markdown fences, no trailing commas. Keep each field under 300 characters.`,
    "",
    `Scan context: target "${input.target}", app type "${input.appType}", verdict ${input.passed ? "PASS" : "FAIL"}, confidence ${String(Math.round(input.confidence * 100))}%. ${input.summary}${requiredLine}`,
    "",
    "Findings:",
    JSON.stringify(findings, null, 2),
  ].join("\n");
}

/** Retry nudge: sent when the first reply was unparseable or misaligned. */
export function buildExplainRetryNudge(expectedCount: number): string {
  return (
    `Your previous reply did not satisfy the contract. Return ONLY the JSON array: ` +
    `exactly ${String(expectedCount)} items, in the same order as the findings, one per finding id. ` +
    `Each item: {"findingId", "what", "why", "exactFix"}. No prose, no markdown fences.`
  );
}

/** Conversation shape shared by both adapters (user prompt [+ nudge retry]). */
export function buildExplainMessages(
  input: ExplainerInput,
  previousContent?: string,
): Array<{ role: "user" | "assistant"; content: string }> {
  const messages: Array<{ role: "user" | "assistant"; content: string }> = [
    { role: "user", content: buildExplainPrompt(input) },
  ];
  if (previousContent !== undefined) {
    messages.push({ role: "assistant", content: previousContent });
    messages.push({ role: "user", content: buildExplainRetryNudge(input.findings.length) });
  }
  return messages;
}

/**
 * Extract the JSON array from a model reply: tolerate leading/trailing prose
 * and ```json fences by slicing from the first "[" to the last "]". Returns
 * null when no array is present or it does not parse.
 *
 * Repair pass (added 2026-12-30 after the qwen3.5:2b local hop truncated
 * mid-object and trailed prose on the real 3-finding input): when the slice
 * does not parse, cut back to the last complete top-level object and close
 * the array — the largest recoverable prefix instead of discarding the whole
 * reply.
 */
export function extractExplanationItems(text: string): unknown[] | null {
  const trimmed = text.trim();
  const start = trimmed.indexOf("[");
  if (start === -1) return null;
  const end = trimmed.lastIndexOf("]");
  // The last "]" can land inside a string value or in trailing prose, so try
  // the bracket-sliced candidate first and then the full open tail. Repair
  // runs on the tail (a superset: any cut point the slice had, the tail has
  // too, tried after the later ones).
  const tail = trimmed.slice(start);
  if (end > start) {
    const direct = parseJsonArray(trimmed.slice(start, end + 1));
    if (direct !== null) return direct;
  }
  const directTail = parseJsonArray(tail);
  if (directTail !== null) return directTail;
  return repairTruncatedArray(tail);
}

function parseJsonArray(text: string): unknown[] | null {
  try {
    const parsed: unknown = JSON.parse(text);
    return Array.isArray(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

/**
 * Small models truncate mid-object or trail prose after the last bracket.
 * Walk the array tracking strings and bracket depth; every closing bracket
 * that lands back at depth 1 ends a top-level element, so each such position
 * is a candidate cut point. Try the latest first — the longest recoverable
 * prefix wins.
 */
function repairTruncatedArray(candidate: string): unknown[] | null {
  const cutPoints: number[] = [];
  let depth = 0;
  let inString = false;
  let escaped = false;
  for (let i = 0; i < candidate.length; i += 1) {
    const ch = candidate[i];
    if (inString) {
      if (escaped) escaped = false;
      else if (ch === "\\") escaped = true;
      else if (ch === '"') inString = false;
      continue;
    }
    if (ch === '"') {
      inString = true;
    } else if (ch === "{" || ch === "[") {
      depth += 1;
    } else if (ch === "}" || ch === "]") {
      depth -= 1;
      if (depth === 1) cutPoints.push(i);
    }
  }
  for (const cut of [...cutPoints].reverse()) {
    const repaired = parseJsonArray(`${candidate.slice(0, cut + 1)}]`);
    if (repaired !== null) return repaired;
  }
  return null;
}

/**
 * Validate item↔finding alignment: same length, same order, same ids, and all
 * four fields present as non-empty strings. Returns an error string, or null
 * when aligned.
 */
export function validateExplanationAlignment(
  items: readonly unknown[],
  findings: readonly Finding[],
): string | null {
  if (items.length !== findings.length) {
    return `expected ${String(findings.length)} items, got ${String(items.length)}`;
  }
  for (let i = 0; i < items.length; i += 1) {
    const item = items[i] as Record<string, unknown> | null;
    const finding = findings[i];
    if (!finding) continue;
    if (item === null || typeof item !== "object") return `item ${String(i)} is not an object`;
    if (item.findingId !== finding.id)
      return `item ${String(i)} has findingId ${JSON.stringify(item.findingId ?? null)}, expected ${JSON.stringify(finding.id)}`;
    for (const field of ["what", "why", "exactFix"] as const) {
      const value = item[field];
      if (typeof value !== "string" || value.trim().length === 0)
        return `item ${String(i)} (${finding.id}) has empty/invalid "${field}"`;
    }
  }
  return null;
}

/** Coerce a validated unknown[] into ExplanationItems (alignment already checked). */
export function toExplanationItems(items: readonly unknown[]): ExplanationItem[] {
  return items.map((raw) => {
    const item = raw as Record<string, string>;
    return {
      findingId: item.findingId as string,
      what: item.what as string,
      why: item.why as string,
      exactFix: item.exactFix as string,
    };
  });
}
