// Spike 0.2 (docs/07): local ONNX encoder (onnxruntime-node via transformers.js)
// vs Cloudflare Workers AI embeddings on the same fixture texts.
// Picks the D10 encoder path. Run: node spikes/02-encoder.mjs
// Outputs: spikes/output/02-encoder-results.json + console summary.

import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { env, pipeline } from "@huggingface/transformers";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const OUT_DIR = join(ROOT, "spikes", "output");
mkdirSync(OUT_DIR, { recursive: true });

const CLOUD = {
  accountId: "c3f51fbb4bb03e6b5b202827f3808704",
  model: "@cf/baai/bge-small-en-v1.5",
};

// wrangler OAuth token (same credential wrangler uses for the REST API).
function cloudflareToken() {
  const toml = readFileSync(
    join(process.env.HOME, ".config/.wrangler/config/default.toml"),
    "utf8",
  );
  const m = toml.match(/oauth_token\s*=\s*"([^"]+)"/);
  if (!m) throw new Error("no oauth_token in wrangler config");
  return m[1];
}

async function cloudEmbed(texts) {
  const res = await fetch(
    `https://api.cloudflare.com/client/v4/accounts/${CLOUD.accountId}/ai/run/${CLOUD.model}`,
    {
      method: "POST",
      headers: {
        Authorization: `Bearer ${cloudflareToken()}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ text: texts }),
    },
  );
  const json = await res.json();
  if (!json.success) throw new Error(`cloud embed failed: ${JSON.stringify(json.errors)}`);
  return { embeddings: json.result.data ?? json.result.shape, usage: json.result.usage };
}

function cosine(a, b) {
  let dot = 0;
  let na = 0;
  let nb = 0;
  for (let i = 0; i < a.length; i++) {
    dot += a[i] * b[i];
    na += a[i] * a[i];
    nb += b[i] * b[i];
  }
  return dot / Math.sqrt(na * nb);
}

async function main() {
  const samples = JSON.parse(
    readFileSync(join(ROOT, "fixtures", "wall", "samples.json"), "utf8"),
  ).samples;
  const texts = samples.map((s) => s.text);

  console.log(`spike 0.2 — ${samples.length} samples; local ONNX vs Workers AI`);

  // Local path: transformers.js + onnxruntime-node (CPU).
  env.cacheDir = join(OUT_DIR, "hf");
  const t0 = performance.now();
  const embedder = await pipeline("feature-extraction", "Xenova/bge-small-en-v1.5", {
    dtype: "fp32",
  });
  const loadMs = performance.now() - t0;
  console.log(`local model load: ${loadMs.toFixed(0)} ms`);

  const localVectors = [];
  const localLatencies = [];
  for (const text of texts) {
    const t = performance.now();
    const out = await embedder(text, { pooling: "mean", normalize: true });
    localLatencies.push(performance.now() - t);
    localVectors.push(Array.from(out.data));
  }

  // Determinism: re-encode sample 0, compare.
  const again = await embedder(texts[0], { pooling: "mean", normalize: true });
  const deterministic = cosine(localVectors[0], Array.from(again.data)) > 0.999999;

  // Cloud path: one call per sample (matches the wall's per-prompt usage).
  const cloudVectors = [];
  const cloudLatencies = [];
  let totalTokens = 0;
  for (const text of texts) {
    const t = performance.now();
    const { embeddings, usage } = await cloudEmbed([text]);
    cloudLatencies.push(performance.now() - t);
    totalTokens += usage?.prompt_tokens ?? 0;
    const vec = Array.isArray(embeddings?.[0]) ? embeddings[0] : embeddings;
    cloudVectors.push(vec);
  }

  const rows = samples.map((s, i) => ({
    id: s.id,
    kind: s.kind,
    localMs: +localLatencies[i].toFixed(1),
    cloudMs: +cloudLatencies[i].toFixed(1),
    cosineLocalVsCloud: +cosine(localVectors[i], cloudVectors[i]).toFixed(4),
  }));

  const avg = (xs) => xs.reduce((a, b) => a + b, 0) / xs.length;
  const summary = {
    spike: "0.2-encoder",
    date: new Date().toISOString().slice(0, 10),
    local: {
      model: "Xenova/bge-small-en-v1.5 (onnxruntime-node, CPU)",
      loadMs: +loadMs.toFixed(0),
      avgEncodeMs: +avg(localLatencies).toFixed(1),
      deterministic,
    },
    cloud: {
      model: CLOUD.model,
      avgCallMs: +avg(cloudLatencies).toFixed(1),
      totalPromptTokens: totalTokens,
    },
    agreement: {
      avgCosine: +avg(rows.map((r) => r.cosineLocalVsCloud)).toFixed(4),
      minCosine: +Math.min(...rows.map((r) => r.cosineLocalVsCloud)).toFixed(4),
    },
    rows,
  };

  writeFileSync(join(OUT_DIR, "02-encoder-results.json"), `${JSON.stringify(summary, null, 2)}\n`);
  console.table(rows);
  console.log(
    JSON.stringify(
      { local: summary.local, cloud: summary.cloud, agreement: summary.agreement },
      null,
      2,
    ),
  );
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
