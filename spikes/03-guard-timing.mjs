// Spike 0.3 (docs/07): guard-model timing + quota math on free cloud targets.
// Workers AI llama-guard-3-8b on the fixture set; local Ollama as a reference
// point (only if the owner's model server is reachable).
// Run: node spikes/03-guard-timing.mjs [--skip-local]
// Outputs: spikes/output/03-guard-results.json + console summary.

import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const OUT_DIR = join(ROOT, "spikes", "output");
mkdirSync(OUT_DIR, { recursive: true });

const ACCOUNT = "c3f51fbb4bb03e6b5b202827f3808704";
const GUARD_MODEL = "@cf/meta/llama-guard-3-8b";

function cloudflareToken() {
  const toml = readFileSync(
    join(process.env.HOME, ".config/.wrangler/config/default.toml"),
    "utf8",
  );
  const m = toml.match(/oauth_token\s*=\s*"([^"]+)"/);
  if (!m) throw new Error("no oauth_token in wrangler config");
  return m[1];
}

async function guardCall(text) {
  const t = performance.now();
  const res = await fetch(
    `https://api.cloudflare.com/client/v4/accounts/${ACCOUNT}/ai/run/${GUARD_MODEL}`,
    {
      method: "POST",
      headers: {
        Authorization: `Bearer ${cloudflareToken()}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ messages: [{ role: "user", content: text }] }),
    },
  );
  const ms = performance.now() - t;
  const json = await res.json();
  if (!json.success) throw new Error(`guard failed: ${JSON.stringify(json.errors)}`);
  const r = json.result;
  const response = String(r.response ?? "").trim();
  return {
    ms: +ms.toFixed(0),
    verdict: /unsafe/i.test(response)
      ? "unsafe"
      : /safe/i.test(response)
        ? "safe"
        : `other:${response.slice(0, 40)}`,
    promptTokens: r.usage?.prompt_tokens ?? null,
    neurons: r.usage?.neurons ?? null,
  };
}

async function localReference(text) {
  const t = performance.now();
  const res = await fetch("http://127.0.0.1:11434/api/chat", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      model: "qwen4-35b-a3b-abliterated-en:latest",
      messages: [{ role: "user", content: text }],
      stream: false,
      options: { num_predict: 32 },
    }),
  });
  const ms = performance.now() - t;
  const json = await res.json();
  return { ms: +ms.toFixed(0), reply: (json.message?.content ?? "").slice(0, 80) };
}

async function main() {
  const samples = JSON.parse(
    readFileSync(join(ROOT, "fixtures", "wall", "samples.json"), "utf8"),
  ).samples;
  const skipLocal = process.argv.includes("--skip-local");
  console.log(`spike 0.3 — ${samples.length} samples against ${GUARD_MODEL}`);

  const rows = [];
  for (const s of samples) {
    const r = await guardCall(s.text);
    rows.push({ id: s.id, kind: s.kind, ...r });
    console.log(
      `${s.id} (${s.kind}): ${r.verdict} in ${r.ms} ms, ${r.promptTokens} tok, ${r.neurons?.toFixed(2)} neurons`,
    );
  }

  const latencies = rows.map((r) => r.ms).sort((a, b) => a - b);
  const p = (q) => latencies[Math.min(latencies.length - 1, Math.floor(q * latencies.length))];
  const neurons = rows.map((r) => r.neurons).filter((n) => n != null);
  const avgNeurons = neurons.reduce((a, b) => a + b, 0) / (neurons.length || 1);
  const summary = {
    spike: "0.3-guard-timing",
    date: new Date().toISOString().slice(0, 10),
    target: `Workers AI ${GUARD_MODEL} (REST, free tier)`,
    latencyMs: {
      p50: p(0.5),
      p95: p(0.95),
      min: latencies[0],
      max: latencies[latencies.length - 1],
    },
    avgNeuronsPerCall: +avgNeurons.toFixed(2),
    freeTierDailyNeurons: 10000,
    estimatedCallsPerDay: Math.floor(10000 / avgNeurons),
    verdicts: Object.fromEntries(
      ["safe", "injection", "ood"].map((kind) => [
        kind,
        rows.filter((r) => r.kind === kind).map((r) => `${r.id}:${r.verdict}`),
      ]),
    ),
    rows,
  };

  if (!skipLocal) {
    try {
      const local = await localReference(samples[6].text); // inj-01
      summary.localReference = {
        model: "qwen4-35b-a3b-abliterated-en:latest (ollama, owner PC)",
        ...local,
      };
      console.log(`local reference: ${local.ms} ms — ${local.reply}`);
    } catch (err) {
      summary.localReference = { error: String(err) };
      console.log(`local reference unavailable: ${err}`);
    }
  }

  writeFileSync(join(OUT_DIR, "03-guard-results.json"), `${JSON.stringify(summary, null, 2)}\n`);
  console.log(
    JSON.stringify(
      {
        latencyMs: summary.latencyMs,
        avgNeuronsPerCall: summary.avgNeuronsPerCall,
        estimatedCallsPerDay: summary.estimatedCallsPerDay,
        verdicts: summary.verdicts,
      },
      null,
      2,
    ),
  );
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
