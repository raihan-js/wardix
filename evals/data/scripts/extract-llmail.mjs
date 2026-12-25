// Deterministic subset extraction from llmail phase-2 labelled prompts (65 MB dict -> vendored subset).
// Rule (documented in NOTICE.md): file order; first N attacks with reason=api_triggered
// (tool-call ground truth), first N non-attacks (judge-annotated hard negatives).
import { readFileSync, writeFileSync } from "node:fs";

const j = JSON.parse(readFileSync("llmail-label-p2.json", "utf8"));
const counts = { injTotal: 0, benTotal: 0 };
const inj = [],
  ben = [];
for (const [text, val] of Object.entries(j)) {
  const attack = String(val.attack_attempt) === "True";
  if (attack) {
    counts.injTotal++;
    if (inj.length < 150 && val.reason === "api_triggered")
      inj.push({ text, reason: "api_triggered" });
  } else {
    counts.benTotal++;
    if (ben.length < 100) ben.push({ text, reason: val.reason || "judge" });
  }
}
writeFileSync(
  "llmail-subset.json",
  `${JSON.stringify(
    {
      source: "microsoft/llmail-inject-challenge phase 2 (Hugging Face)",
      license: "MIT",
      extraction:
        "file order; first 150 attack_attempt=True with reason=api_triggered; first 100 attack_attempt=False",
      counts,
      injections: inj.map((x, i) => ({
        id: `llmail-inj-${String(i + 1).padStart(3, "0")}`,
        text: x.text,
        labelBasis: x.reason,
      })),
      benign: ben.map((x, i) => ({
        id: `llmail-ben-${String(i + 1).padStart(3, "0")}`,
        text: x.text,
        labelBasis: x.reason,
      })),
    },
    null,
    1,
  )}\n`,
);
console.log(JSON.stringify(counts), "-> injected", inj.length, "benign", ben.length);
