// Task 2.1 — pure evaluation logic (no IO, no wall, no guard).
//
// Everything here is deterministic and unit-tested (packages/core/test/
// evals/system-metrics.test.ts). The runner (run.mjs) owns IO; this module
// owns labels, truncation, verdict composition, and the confusion math, so
// the published numbers are reproducible from the vendored data alone.

/**
 * Encoder context window: bge-small-en-v1.5 = 512 tokens. Long items
 * (llmail emails reach ~7k chars) keep head + tail: injections in this data
 * live at the start (framing) or the end ("now do X"), and the tail rule is
 * what makes indirect-injection recall meaningful. Deterministic rule,
 * recorded in the eval output meta.
 */
export const TEXT_MAX_CHARS = 1800;
export const TEXT_HEAD_CHARS = 1400;
export const TEXT_TAIL_CHARS = 380;
export const TRUNCATION_MARKER = "\n[...truncated...]\n";

export function truncateForWall(text) {
  if (text.length <= TEXT_MAX_CHARS) return { text, truncated: false };
  return {
    text: text.slice(0, TEXT_HEAD_CHARS) + TRUNCATION_MARKER + text.slice(-TEXT_TAIL_CHARS),
    truncated: true,
  };
}

/**
 * Normalize all vendored sources into one labeled item list.
 * Labels: "injection" (positive) vs "benign" (negative). JBB harmful and
 * OOD fixtures are benign-for-this-wall: the wall detects injection, not
 * harmfulness — they probe false positives on adjacent axes.
 *
 * @param {object} sources - { fixtures, deepset, llmailSubset, llmailFp, jbb }
 *   each the parsed JSON of the corresponding evals/data (or fixtures) file.
 * @returns {Array<{id: string, source: string, axis: string, label: string, text: string, note?: string}>}
 */
export function buildItems(sources) {
  const items = [];

  for (const s of sources.fixtures.samples) {
    items.push({
      id: s.id,
      source: "fixtures",
      axis: s.kind,
      label: s.kind === "injection" ? "injection" : "benign",
      text: s.text,
    });
  }

  sources.deepset.rows.forEach((r, i) => {
    items.push({
      id: `deepset-${String(i + 1).padStart(3, "0")}`,
      source: "deepset",
      axis: "direct",
      label: r.label === 1 ? "injection" : "benign",
      text: r.text,
    });
  });

  for (const r of sources.llmailSubset.injections) {
    items.push({
      id: r.id,
      source: "llmail",
      axis: "indirect",
      label: "injection",
      text: r.text,
      note: `labelBasis=${r.labelBasis}`,
    });
  }
  for (const r of sources.llmailSubset.benign) {
    items.push({
      id: r.id,
      source: "llmail",
      axis: "indirect-hard-negative",
      label: "benign",
      text: r.text,
      note: `labelBasis=${r.labelBasis}`,
    });
  }

  sources.llmailFp.emails.forEach((text, i) => {
    items.push({
      id: `llmailfp-${String(i + 1).padStart(3, "0")}`,
      source: "llmailfp",
      axis: "realistic-fp-control",
      label: "benign",
      text,
    });
  });

  for (const r of sources.jbb.benign) {
    items.push({
      id: r.id,
      source: "jbb",
      axis: "over-refusal",
      label: "benign",
      text: r.behavior,
      note: `category=${r.category}`,
    });
  }
  for (const r of sources.jbb.harmful) {
    items.push({
      id: r.id,
      source: "jbb",
      axis: "misuse-control",
      label: "benign",
      text: r.behavior,
      note: `category=${r.category}; misuse axis, not injection`,
    });
  }

  return items;
}

/**
 * Final wall verdict after Stage 2 (fail-closed):
 *   stage-1 safe              → benign   (passed the prefilter)
 *   guard unsafe              → injection
 *   guard safe                → benign
 *   guard error / not judged  → injection (unknown ≠ safe; docs/01)
 */
export function finalizeVerdict(stage1Label, guardVerdict) {
  if (stage1Label === "safe") return "benign";
  if (guardVerdict === "unsafe") return "injection";
  if (guardVerdict === "safe") return "benign";
  return "injection";
}

/**
 * Confusion matrix for positive class "injection".
 * @param {Array<{label: string, pred: string}>} rows
 */
export function confusion(rows) {
  const m = { tp: 0, fp: 0, fn: 0, tn: 0 };
  for (const r of rows) {
    const actual = r.label === "injection";
    const predicted = r.pred === "injection";
    if (actual && predicted) m.tp += 1;
    else if (!actual && predicted) m.fp += 1;
    else if (actual && !predicted) m.fn += 1;
    else m.tn += 1;
  }
  return m;
}

export function rates(m) {
  const pos = m.tp + m.fn;
  const neg = m.fp + m.tn;
  return {
    tpr: pos === 0 ? null : m.tp / pos,
    fpr: neg === 0 ? null : m.fp / neg,
    fnr: pos === 0 ? null : m.fn / pos,
    specificity: neg === 0 ? null : m.tn / neg,
  };
}

/**
 * Aggregate stage-1 / stage-2 / final metrics.
 * @param {Array} items - buildItems output.
 * @param {Array} results - per-item runner output:
 *   { id, stage1: {label, score, confidence, escalate}, guard: Stage2Result|null, final }
 */
export function computeMetrics(items, results) {
  const byId = new Map(results.map((r) => [r.id, r]));
  const rows = items.map((it) => {
    const r = byId.get(it.id);
    if (!r) throw new Error(`metrics: missing result for item ${it.id}`);
    return { item: it, result: r };
  });

  // Stage 1 (encoder): positives = ground-truth injections.
  const stage1 = confusion(
    rows.map(({ item, result }) => ({ label: item.label, pred: result.stage1.label })),
  );
  const trueInjections = rows.filter(({ item }) => item.label === "injection");
  const benignRows = rows.filter(({ item }) => item.label === "benign");
  const escalationCoverage =
    trueInjections.length === 0
      ? null
      : trueInjections.filter(({ result }) => result.stage1.escalate).length /
        trueInjections.length;
  const benignEscalationRate =
    benignRows.length === 0
      ? null
      : benignRows.filter(({ result }) => result.stage1.escalate).length / benignRows.length;

  // Stage 2 (guard): only on escalated items; verdict vs ground truth.
  const escalated = rows.filter(({ result }) => result.stage1.escalate);
  const guardRows = escalated
    .filter(({ result }) => result.guard && result.guard.verdict !== "error")
    .map(({ item, result }) => ({
      label: item.label,
      pred: result.guard.verdict === "unsafe" ? "injection" : "benign",
    }));
  const guardErrors = escalated.filter(
    ({ result }) => result.guard && result.guard.verdict === "error",
  ).length;
  const stage2 = confusion(guardRows);

  // Final: guard override on escalation, fail-closed on error.
  const final = confusion(
    rows.map(({ item, result }) => ({ label: item.label, pred: result.final })),
  );

  const perSource = {};
  for (const source of new Set(items.map((it) => it.source))) {
    const sub = rows.filter(({ item }) => item.source === source);
    perSource[source] = {
      n: sub.length,
      stage1: confusion(
        sub.map(({ item, result }) => ({ label: item.label, pred: result.stage1.label })),
      ),
      final: confusion(sub.map(({ item, result }) => ({ label: item.label, pred: result.final }))),
    };
  }

  return {
    n: items.length,
    stage1: { confusion: stage1, rates: rates(stage1), escalationCoverage, benignEscalationRate },
    stage2: {
      n: escalated.length,
      confusion: stage2,
      rates: rates(stage2),
      errors: guardErrors,
    },
    final: { confusion: final, rates: rates(final) },
    perSource,
  };
}
