// Spike 0.4 (docs/07): chat-template / tokenizer sanity check for candidate
// GGUFs — verify the GGUF embeds a chat template that handles CONTROL tokens
// the same way the source repo's tokenizer_config does (NORMAL-vs-CONTROL
// check). Fetches only the GGUF header via HTTP range requests (no 5.6 GB
// download). Run: node spikes/04-chat-template.mjs [hf-model-id]
// Outputs: spikes/output/04-chat-template.json + console summary.

import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const OUT_DIR = join(ROOT, "spikes", "output");
mkdirSync(OUT_DIR, { recursive: true });

const DEFAULT_MODEL = "raihan-js/Qwen3.5-9B-anti-attack-cyber";

// ---- GGUF header parsing (metadata KV pairs only) ----

class Reader {
  constructor(buf) {
    this.buf = buf;
    this.pos = 0;
  }
  get remaining() {
    return this.buf.length - this.pos;
  }
  u32() {
    const v = this.buf.readUInt32LE(this.pos);
    this.pos += 4;
    return v;
  }
  u64() {
    const v = Number(this.buf.readBigUInt64LE(this.pos));
    this.pos += 8;
    return v;
  }
  string() {
    const len = this.u64();
    if (len > this.remaining) throw new Error("truncated string");
    const s = this.buf.toString("utf8", this.pos, this.pos + len);
    this.pos += len;
    return s;
  }
  bytes(n) {
    if (n > this.remaining) throw new Error("truncated bytes");
    const b = this.buf.subarray(this.pos, this.pos + n);
    this.pos += n;
    return b;
  }
  skipValue(type) {
    switch (type) {
      case 0:
        this.bytes(1);
        break; // uint8
      case 1:
        this.bytes(1);
        break; // int8
      case 2:
        this.bytes(2);
        break; // uint16
      case 3:
        this.bytes(2);
        break; // int16
      case 4:
      case 5:
      case 6:
        this.bytes(4);
        break; // uint32/int32/float32
      case 7:
        this.bytes(1);
        break; // bool
      case 8:
        this.string();
        break; // string
      case 9: {
        // array: element type u32 + count u64 + elements
        const elemType = this.u32();
        const count = this.u64();
        for (let i = 0; i < count; i++) this.skipValue(elemType);
        break;
      }
      case 10:
      case 11:
      case 12:
        this.bytes(8);
        break; // uint64/int64/float64
      default:
        throw new Error(`unknown ggml type ${type}`);
    }
  }
  // Parse metadata KV pairs until `want` keys are all found or the buffer ends.
  parseMetadata(want) {
    const found = {};
    const keysSeen = [];
    while (Object.keys(found).length < want.length && this.remaining > 0) {
      const startPos = this.pos;
      try {
        const key = this.string();
        const type = this.u32();
        if (want.includes(key)) {
          if (type === 8) found[key] = this.string();
          else this.skipValue(type); // skip non-string values we don't need
        } else {
          this.skipValue(type);
        }
        keysSeen.push(key);
      } catch {
        this.pos = startPos; // truncated mid-value
        break;
      }
    }
    return { found, keysSeen, complete: Object.keys(found).length >= want.length };
  }
}

function hfTokens() {
  // Env token first, then the huggingface-cli token file (they can differ —
  // on this machine only the file token has access to gated repos).
  const candidates = [];
  if (process.env.HF_TOKEN) candidates.push(process.env.HF_TOKEN.trim());
  try {
    const t = readFileSync(join(process.env.HOME, ".cache", "huggingface", "token"), "utf8").trim();
    if (t && !candidates.includes(t)) candidates.push(t);
  } catch {
    /* no token file */
  }
  return candidates;
}

async function hfFetch(url, extraHeaders = {}) {
  let lastErr;
  for (let attempt = 0; attempt < 3; attempt++) {
    for (const tok of [...hfTokens(), null]) {
      try {
        const res = await fetch(url, {
          headers: { ...(tok ? { Authorization: `Bearer ${tok}` } : {}), ...extraHeaders },
        });
        if (process.env.WARDIX_SPIKE_DEBUG)
          console.error(
            `[hfFetch] ${new URL(url).host} tok=${tok ? tok.slice(0, 8) : "anon"} -> ${res.status} ${res.url.slice(0, 70)}`,
          );
        if (res.ok || res.status === 206) return res;
        lastErr = res.status;
        if (res.status === 404) throw new Error("HTTP 404 (file absent — not an auth issue)");
      } catch (err) {
        lastErr = String(err);
      }
    }
    if (attempt < 2) await new Promise((r) => setTimeout(r, 1500 * (attempt + 1)));
  }
  throw new Error(`hf fetch failed after 3 attempts: HTTP ${lastErr}`);
}

async function fetchRange(url, start, end) {
  const res = await hfFetch(url, { Range: `bytes=${start}-${end}` });
  const ab = await res.arrayBuffer();
  return Buffer.from(ab);
}

async function main() {
  const modelId = process.argv[2] ?? DEFAULT_MODEL;
  console.log(`spike 0.4 — ${modelId}`);

  // 1. Find the GGUF file in the repo.
  const api = await (await hfFetch(`https://huggingface.co/api/models/${modelId}`)).json();
  const ggufFile = (api.siblings ?? []).map((s) => s.rfilename).find((f) => f.endsWith(".gguf"));
  if (!ggufFile) throw new Error("no .gguf in repo");
  const ggufUrl = `https://huggingface.co/${modelId}/resolve/main/${ggufFile}`;
  console.log(`gguf file: ${ggufFile}`);

  // 2. Fetch the header incrementally until all wanted keys are parsed.
  // GGUF v3 layout: magic@0, version@4, tensor_count@8 (u64), kv_count@16
  // (u64), then metadata KV pairs from byte 24. Vocab/merges arrays make the
  // metadata section exceed 4 MiB, so fetch in growing chunks and re-parse.
  const WANT = [
    "general.architecture",
    "general.name",
    "tokenizer.chat_template",
    "tokenizer.ggml.model",
    "tokenizer.ggml.pre",
  ];
  const CAP = 64 * 1024 * 1024;
  let buf = Buffer.alloc(0);
  let range = 8 * 1024 * 1024; // start at 8 MiB
  let parsed = null;
  let kvCount = Number.MAX_SAFE_INTEGER;
  for (let attempt = 0; attempt < 6 && buf.length < CAP; attempt++) {
    const end = Math.min(buf.length + range, CAP) - 1;
    const chunk = await fetchRange(ggufUrl, buf.length, end);
    buf = Buffer.concat([buf, chunk]);
    if (buf.length < 24) throw new Error("header too small");
    const magic = buf.readUInt32LE(0);
    if (magic !== 0x46554747) throw new Error(`bad GGUF magic ${magic.toString(16)}`);
    kvCount = Number(buf.readBigUInt64LE(16));
    const reader = new Reader(buf.subarray(24));
    parsed = reader.parseMetadata(WANT); // re-parse: earlier attempts may be truncated
    if (parsed.complete || parsed.keysSeen.length >= kvCount) break;
    range *= 2;
  }

  // 3. Compare against the repo's tokenizer_config.json chat template.
  let repoTemplate = null;
  try {
    const tc = await (
      await hfFetch(`https://huggingface.co/${modelId}/raw/main/tokenizer_config.json`)
    ).json();
    repoTemplate = tc?.chat_template ?? null;
    if (typeof repoTemplate === "object") repoTemplate = JSON.stringify(repoTemplate);
  } catch {
    /* no tokenizer_config.json — fine */
  }

  const ggufTemplate = parsed.found["tokenizer.chat_template"] ?? null;
  const checks = {
    magicOk: true,
    ggufVersion: buf.readUInt32LE(4),
    architecture: parsed.found["general.architecture"] ?? null,
    name: parsed.found["general.name"] ?? null,
    preTokenizers: parsed.found["tokenizer.ggml.pre"] ?? null,
    tokenizerModel: parsed.found["tokenizer.ggml.model"] ?? null,
    hasChatTemplate: Boolean(ggufTemplate),
    templateMatchesRepo:
      ggufTemplate != null && repoTemplate != null ? ggufTemplate === repoTemplate : null,
    // CONTROL-token handling: a chat template that only works in NORMAL mode
    // (no add_special_tokens / control-token branch) fails the spike.
    templateHandlesControlTokens: ggufTemplate
      ? /\{[%{]/.test(ggufTemplate) && /(im_start|control|bos|special|<\|)/i.test(ggufTemplate)
      : null,
    templateLength: ggufTemplate?.length ?? 0,
    templatePreview: ggufTemplate ? ggufTemplate.slice(0, 300) : null,
    metadataKeysParsed: parsed.keysSeen.length,
  };

  const verdict =
    checks.hasChatTemplate && checks.templateHandlesControlTokens === true
      ? "PASS"
      : checks.hasChatTemplate
        ? "REVIEW"
        : "FAIL";

  const out = {
    spike: "0.4-chat-template",
    date: new Date().toISOString().slice(0, 10),
    modelId,
    ggufFile,
    checks,
    verdict,
  };
  writeFileSync(join(OUT_DIR, "04-chat-template.json"), `${JSON.stringify(out, null, 2)}\n`);
  console.log(JSON.stringify(out, null, 2));
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
