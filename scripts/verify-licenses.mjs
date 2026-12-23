// Spike 0.1 / task 0.1 / D7 — fetch a Hugging Face model's license and print a
// one-line verdict. Usage: node scripts/verify-licenses.mjs <hf-model-id> [...]
// Manual follow-up per task 0.1: diff the card frontmatter against the LICENSE
// file and the GGUF metadata, then record the result in spikes/RESULTS.md.

const HF_API = "https://huggingface.co/api/models";

async function verify(modelId) {
  const res = await fetch(`${HF_API}/${modelId}`);
  if (!res.ok) {
    return `${modelId}: HTTP ${res.status} (not found or private)`;
  }
  const data = await res.json();
  const tag = (data.tags ?? []).find((t) => t.startsWith("license:"));
  const license = tag ? tag.slice("license:".length) : "none";
  return `${modelId}: license tag "${license}"`;
}

const models = process.argv.slice(2);
if (models.length === 0) {
  console.error("Usage: node scripts/verify-licenses.mjs <hf-model-id> [...]");
  process.exit(1);
}

for (const model of models) {
  console.log(await verify(model));
}
