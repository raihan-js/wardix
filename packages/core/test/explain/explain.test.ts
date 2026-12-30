// Task 2.4 — explainer layer tests. The fetch transport is mocked for both
// adapters (no network, no credentials needed beyond an explicit token).
// These lock the fail-soft contract: a dead provider is a STATUS, never an
// exception; items must align 1:1 (id + order) with the findings; the chain
// always terminates at the host-agent fallback.

import { describe, expect, it } from "vitest";
import type { ExplainerInput, ExplanationItem } from "../../src/explain";
import {
  buildExplainPrompt,
  createExplainerChain,
  createHostAgentExplainer,
  DEFAULT_EXPLAIN_MODEL,
  DEFAULT_OLLAMA_HOST,
  DEFAULT_OLLAMA_MODEL,
  EXPLAIN_PROMPT_VERSION,
  explainerInputFromVerdict,
  extractExplanationItems,
  OllamaExplainer,
  sortFindingsForExplanation,
  validateExplanationAlignment,
  WorkersAiExplainer,
} from "../../src/explain";
import type { Finding } from "../../src/types";

// --- fixtures -------------------------------------------------------------

const finding = (id: string, over: Partial<Finding> = {}): Finding => ({
  id,
  controlId: `TOY-${id}`,
  title: `finding ${id}`,
  severity: "high",
  evidence: `evidence for ${id}`,
  source: "trivy",
  status: "confirmed",
  ...over,
});

const input = (findings: Finding[], requiredControls?: string[]): ExplainerInput => ({
  target: "/tmp/app",
  appType: "web",
  passed: false,
  confidence: 1,
  summary: "FAIL — test verdict",
  findings,
  ...(requiredControls ? { requiredControls } : {}),
});

const itemFor = (f: Finding): ExplanationItem => ({
  findingId: f.id,
  what: `what ${f.id}`,
  why: `why ${f.id}`,
  exactFix: `fix ${f.id}`,
});

/** Workers AI success envelope (choices/shape probed live, 2026-12-28). */
const workersAiOk = (content: string, neurons = 12.5) =>
  new Response(
    JSON.stringify({
      success: true,
      result: {
        choices: [{ message: { content, reasoning: null } }],
        usage: { prompt_tokens: 500, completion_tokens: 200, total_tokens: 700, neurons },
      },
    }),
    { status: 200, headers: { "Content-Type": "application/json" } },
  );

const ollamaOk = (content: string) =>
  new Response(
    JSON.stringify({ model: DEFAULT_OLLAMA_MODEL, message: { role: "assistant", content } }),
    {
      status: 200,
      headers: { "Content-Type": "application/json" },
    },
  );

// --- priority sort ---------------------------------------------------------

describe("sortFindingsForExplanation", () => {
  it("orders severity desc, then required-first, then confirmed-first; stable within ties", () => {
    const findings = [
      finding("a", { severity: "high" }), // high, required, confirmed   → 1st among highs
      finding("b", { severity: "critical" }), // critical                             → 1st overall
      finding("c", { severity: "medium", status: "unconfirmed" }), // medium                         → 4th
      finding("d", { severity: "low" }), // low                                  → 5th
      finding("e", { severity: "high", status: "unconfirmed" }), // high, required, unconfirmed→ 2nd among highs
      finding("f", { severity: "high", controlId: "OPT" }), // high, non-required, confirmed  → 3rd among highs
      finding("g", { severity: "high", controlId: "OPT", status: "unconfirmed" }), // high, non-req, unconfirmed → 4th among highs
    ];
    const sorted = sortFindingsForExplanation(findings, ["TOY-a", "TOY-b", "TOY-e"]);
    expect(sorted.map((f) => f.id)).toEqual(["b", "a", "e", "f", "g", "c", "d"]);
  });

  it("is stable within exact ties and does not mutate the input", () => {
    const findings = [
      finding("x", { severity: "low" }),
      finding("y", { severity: "low" }),
      finding("z", { severity: "low" }),
    ];
    expect(sortFindingsForExplanation(findings).map((f) => f.id)).toEqual(["x", "y", "z"]);
    expect(findings.map((f) => f.id)).toEqual(["x", "y", "z"]);
  });

  it("ignores the required-controls layer when none is given", () => {
    const findings = [finding("a", { controlId: "OPT" }), finding("b")];
    expect(sortFindingsForExplanation(findings).map((f) => f.id)).toEqual(["a", "b"]);
  });
});

// --- prompt + protocol helpers ---------------------------------------------

describe("explain prompt protocol", () => {
  it("EXPLAIN_PROMPT_VERSION is pinned", () => {
    expect(EXPLAIN_PROMPT_VERSION).toBe("explain-v2");
  });

  it("prompt states the exact item count and every finding id", () => {
    const prompt = buildExplainPrompt(
      input([finding("f1"), finding("f2", { severity: "critical" })]),
    );
    expect(prompt).toContain("exactly 2 items");
    expect(prompt).toContain('"f1"');
    expect(prompt).toContain('"f2"');
    expect(prompt).toContain("findingId");
    expect(prompt).toContain("exactFix");
  });

  it("prompt says a raised finding means the control is NOT met (explain-v2)", () => {
    // The v1 review found the model parroted control titles verbatim — the
    // evidence strings are control statements, so "pinned to an explicit tag"
    // came back describing the passing state on a failing fixture.
    const prompt = buildExplainPrompt(input([finding("f1")]));
    expect(prompt).toContain("does NOT currently satisfy it");
    expect(prompt).toContain("Do not parrot the title");
  });

  it("extractExplanationItems tolerates fences and surrounding prose", () => {
    expect(extractExplanationItems('[{"a":1}]')).toEqual([{ a: 1 }]);
    expect(extractExplanationItems('```json\n[{"a":1}]\n```')).toEqual([{ a: 1 }]);
    expect(extractExplanationItems('Here you go:\n[{"a":1}]\nHope that helps')).toEqual([{ a: 1 }]);
    expect(extractExplanationItems("no array here")).toBeNull();
    expect(extractExplanationItems("[broken")).toBeNull();
    expect(extractExplanationItems('{"not":"an array"}')).toBeNull();
  });

  it("extractExplanationItems repairs truncated and prose-tailed arrays", () => {
    // Truncated mid-object: keep the largest complete prefix (measured
    // 2026-12-30, qwen3.5:2b local hop on the real 3-finding input).
    expect(extractExplanationItems('[{"a":1},{"b":2},{"c":3')).toEqual([{ a: 1 }, { b: 2 }]);
    // Prose after the array that itself contains "]" — the last-bracket slice
    // lands mid-prose; the repair cuts back to the last complete object.
    expect(extractExplanationItems('[{"a":1}] done (see notes]')).toEqual([{ a: 1 }]);
    // Brackets inside strings must not count as structure.
    expect(extractExplanationItems('[{"what":"a ] b"}')).toEqual([{ what: "a ] b" }]);
    // No complete object to cut back to → still null.
    expect(extractExplanationItems('[{"what":"trunc')).toBeNull();
  });

  it("validateExplanationAlignment checks length, ids, order, and non-empty fields", () => {
    const findings = [finding("f1"), finding("f2")];
    const good = [itemFor(findings[0] as Finding), itemFor(findings[1] as Finding)];
    expect(validateExplanationAlignment(good, findings)).toBeNull();
    expect(validateExplanationAlignment([good[0] as ExplanationItem], findings)).toContain(
      "expected 2",
    );
    expect(
      validateExplanationAlignment(
        [itemFor(findings[1] as Finding), good[0] as ExplanationItem],
        findings,
      ),
    ).toContain("findingId");
    expect(
      validateExplanationAlignment(
        [{ ...good[0], what: "" } as ExplanationItem, good[1] as ExplanationItem],
        findings,
      ),
    ).toContain("what");
  });

  it("explainerInputFromVerdict maps a verdict and pre-sorts findings", () => {
    const verdict = {
      target: "/t",
      appType: "web",
      passed: false,
      confidence: 0.5,
      summary: "FAIL — x",
      findings: [finding("lo", { severity: "low" }), finding("hi", { severity: "critical" })],
    };
    const mapped = explainerInputFromVerdict(verdict, ["TOY-hi"]);
    expect(mapped.findings.map((f) => f.id)).toEqual(["hi", "lo"]);
    expect(mapped.target).toBe("/t");
    expect(mapped.requiredControls).toEqual(["TOY-hi"]);
  });
});

// --- Workers AI adapter ------------------------------------------------------

describe("WorkersAiExplainer", () => {
  const explainerWith = (fetchImpl: typeof globalThis.fetch) =>
    new WorkersAiExplainer({ token: "t", accountId: "acct", fetchImpl });

  it("returns aligned items + usage.neurons on a good reply", async () => {
    const findings = [finding("f1"), finding("f2")];
    const ex = explainerWith(async () => workersAiOk(JSON.stringify(findings.map(itemFor))));
    const result = await ex.explain(input(findings));
    expect(result.status).toBe("ok");
    expect(result.provider).toBe("workers-ai");
    expect(result.model).toBe(DEFAULT_EXPLAIN_MODEL);
    expect(result.items).toEqual(findings.map(itemFor));
    expect(result.neurons).toBe(12.5);
    expect(typeof result.latencyMs).toBe("number");
  });

  it("sends the qwen model route + max_tokens, trims leading newlines", async () => {
    const findings = [finding("f1")];
    let seenUrl = "";
    let seenBody: unknown = null;
    const ex = explainerWith(async (url, init) => {
      seenUrl = String(url);
      seenBody = JSON.parse(String(init?.body));
      return workersAiOk(`\n\n${JSON.stringify([itemFor(findings[0] as Finding)])}`);
    });
    await ex.explain(input(findings));
    expect(seenUrl).toContain("/accounts/acct/ai/run/@cf/qwen/qwen3.8-27b");
    const body = seenBody as {
      messages: unknown[];
      max_tokens: number;
      chat_template_kwargs: { enable_thinking: boolean };
    };
    expect(body.max_tokens).toBe(2048);
    expect(body.messages).toHaveLength(1);
    // Thinking off: the route's default (reasoning_effort "xhigh") eats the
    // max_tokens budget non-deterministically → content null (measured
    // 2026-12-30). The explainer is a formatting task.
    expect(body.chat_template_kwargs).toEqual({ enable_thinking: false });
  });

  it("empty content (no content or reasoning) → unavailable, no retry", async () => {
    let calls = 0;
    const ex = explainerWith(async () => {
      calls += 1;
      return workersAiOk("");
    });
    const result = await ex.explain(input([finding("f1")]));
    expect(result.status).toBe("unavailable");
    expect(result.error).toContain("empty content");
    expect(calls).toBe(1);
  });

  it("content null but reasoning holds the answer → promoted (thinking-off quirk)", async () => {
    const findings = [finding("f1")];
    const ex = explainerWith(
      async () =>
        new Response(
          JSON.stringify({
            success: true,
            result: {
              choices: [
                {
                  message: {
                    content: null,
                    reasoning: JSON.stringify([itemFor(findings[0] as Finding)]),
                  },
                },
              ],
              usage: {
                prompt_tokens: 500,
                completion_tokens: 200,
                total_tokens: 700,
                neurons: 9.5,
              },
            },
          }),
          { status: 200 },
        ),
    );
    const result = await ex.explain(input(findings));
    expect(result.status).toBe("ok");
    expect(result.items).toEqual([itemFor(findings[0] as Finding)]);
    expect(result.neurons).toBe(9.5);
  });

  it("API error (expired wrangler token: code 10000) → unavailable with the API message", async () => {
    const ex = explainerWith(
      async () =>
        new Response(
          JSON.stringify({
            success: false,
            errors: [{ code: 10000, message: "Authentication error" }],
          }),
          { status: 200 },
        ),
    );
    const result = await ex.explain(input([finding("f1")]));
    expect(result.status).toBe("unavailable");
    expect(result.error).toContain("Authentication error");
  });

  it("transport failure → unavailable", async () => {
    const ex = explainerWith(async () => {
      throw new Error("network down");
    });
    const result = await ex.explain(input([finding("f1")]));
    expect(result.status).toBe("unavailable");
    expect(result.error).toContain("network down");
  });

  it("misaligned first reply → one nudge retry → ok on the second", async () => {
    const findings = [finding("f1"), finding("f2")];
    const bodies: string[] = [];
    const ex = explainerWith(async (_url, init) => {
      const body = JSON.parse(String(init?.body)) as {
        messages: Array<{ role: string; content: string }>;
      };
      bodies.push(body.messages.map((m) => m.content).join("\n"));
      if (bodies.length === 1) {
        // Wrong: swapped ids.
        return workersAiOk(
          JSON.stringify([itemFor(findings[1] as Finding), itemFor(findings[0] as Finding)]),
        );
      }
      return workersAiOk(JSON.stringify(findings.map(itemFor)));
    });
    const result = await ex.explain(input(findings));
    expect(result.status).toBe("ok");
    expect(bodies).toHaveLength(2);
    // The retry carries the assistant turn + the "return only the JSON array" nudge.
    expect(bodies[1]).toContain("Return ONLY the JSON array");
  });

  it("misaligned twice → partial CARRYING the best-effort items + the alignment error", async () => {
    const findings = [finding("f1")];
    const ex = explainerWith(async () =>
      workersAiOk(JSON.stringify([{ findingId: "nope", what: "w", why: "y", exactFix: "f" }])),
    );
    const result = await ex.explain(input(findings));
    expect(result.status).toBe("partial");
    // The renderers show items regardless of status — a misaligned answer is
    // still something to show the owner, with the error explaining the gap.
    expect(result.items).toEqual([{ findingId: "nope", what: "w", why: "y", exactFix: "f" }]);
    expect(result.error).toContain("findingId");
  });
});

// --- Ollama adapter ----------------------------------------------------------

describe("OllamaExplainer", () => {
  it("defaults to qwen3.5:2b on the SECOND instance (:11435), stream:false, think:false, num_predict + temperature capped", async () => {
    const findings = [finding("f1")];
    let seenUrl = "";
    let seenBody: Record<string, unknown> = {};
    const ex = new OllamaExplainer({
      fetchImpl: async (url, init) => {
        seenUrl = String(url);
        seenBody = JSON.parse(String(init?.body)) as Record<string, unknown>;
        return ollamaOk(JSON.stringify(findings.map(itemFor)));
      },
    });
    expect(ex.model).toBe(DEFAULT_OLLAMA_MODEL);
    expect(ex.host).toBe(DEFAULT_OLLAMA_HOST);
    expect(DEFAULT_OLLAMA_HOST).toBe("http://127.0.0.1:11435");
    const result = await ex.explain(input(findings));
    expect(result.status).toBe("ok");
    expect(result.provider).toBe("ollama");
    expect(seenUrl).toBe("http://127.0.0.1:11435/api/chat");
    expect(seenBody.stream).toBe(false);
    // think:false — hybrid models default to long think blocks that blow the
    // token/time budget (measured 2026-12-30); non-thinking models ignore it.
    expect(seenBody.think).toBe(false);
    // temperature 0.2 — near-deterministic for a JSON formatting task
    // (Ollama's 0.8 default produced a degenerate "[]" reply once in three
    // measured runs on the real input, 2026-12-30).
    expect(seenBody.options).toEqual({ num_predict: 1500, temperature: 0.2 });
    expect(seenBody.model).toBe("qwen3.5:2b");
  });

  it("connection refused → unavailable (the chain falls through)", async () => {
    const ex = new OllamaExplainer({
      fetchImpl: async () => {
        throw new Error("fetch failed");
      },
    });
    const result = await ex.explain(input([finding("f1")]));
    expect(result.status).toBe("unavailable");
    expect(result.error).toContain("fetch failed");
  });

  it("empty content → typed unavailable error", async () => {
    const ex = new OllamaExplainer({ fetchImpl: async () => ollamaOk("   ") });
    const result = await ex.explain(input([finding("f1")]));
    expect(result.status).toBe("unavailable");
    expect(result.error).toContain("empty content");
  });

  it("unparseable reply → nudge retry once, then partial (same policy as cloud)", async () => {
    let calls = 0;
    let secondBody = "";
    const ex = new OllamaExplainer({
      fetchImpl: async (_url, init) => {
        calls += 1;
        if (calls === 2) secondBody = String((init as RequestInit | undefined)?.body ?? "");
        return ollamaOk("sure! here you go");
      },
    });
    const result = await ex.explain(input([finding("f1")]));
    expect(calls).toBe(2);
    expect(secondBody).toContain("Return ONLY the JSON array");
    expect(result.status).toBe("partial");
    expect(result.items).toEqual([]);
    expect(result.error).toContain("unparseable");
  });

  it("misaligned first reply → nudge retry recovers an aligned answer (ok)", async () => {
    const findings = [finding("f1"), finding("f2")];
    let calls = 0;
    const ex = new OllamaExplainer({
      fetchImpl: async () => {
        calls += 1;
        // First attempt: only one of the two items. Second: aligned.
        if (calls === 1) return ollamaOk(JSON.stringify([itemFor(findings[0] as Finding)]));
        return ollamaOk(JSON.stringify(findings.map(itemFor)));
      },
    });
    const result = await ex.explain(input(findings));
    expect(calls).toBe(2);
    expect(result.status).toBe("ok");
    expect(result.items).toEqual(findings.map(itemFor));
  });

  it("delivery failure is NOT retried (1 call, unavailable)", async () => {
    let calls = 0;
    const ex = new OllamaExplainer({
      fetchImpl: async () => {
        calls += 1;
        throw new Error("connection refused");
      },
    });
    const result = await ex.explain(input([finding("f1")]));
    expect(calls).toBe(1);
    expect(result.status).toBe("unavailable");
  });
});

// --- host-agent fallback + chain ----------------------------------------------

describe("host-agent fallback", () => {
  it("returns unavailable with findings carried, never throws", async () => {
    const ex = createHostAgentExplainer();
    const result = await ex.explain(input([finding("f1"), finding("f2")]));
    expect(result.status).toBe("unavailable");
    expect(result.provider).toBe("host-agent");
    expect(result.items).toEqual([]);
    expect(result.error).toContain("2 finding(s) carried");
  });
});

describe("createExplainerChain", () => {
  const chainWith = (
    workersAiFetch: typeof globalThis.fetch,
    ollamaFetch: typeof globalThis.fetch,
    options: { localFirst?: boolean } = {},
  ) =>
    createExplainerChain({
      localFirst: options.localFirst,
      workersAi: { token: "t", accountId: "acct", fetchImpl: workersAiFetch },
      ollama: { fetchImpl: ollamaFetch },
    });

  it("cloud ok → cloud wins", async () => {
    const findings = [finding("f1")];
    const chain = chainWith(
      async () => workersAiOk(JSON.stringify(findings.map(itemFor))),
      async () => ollamaOk(JSON.stringify(findings.map(itemFor))),
    );
    const result = await chain.explain(input(findings));
    expect(result.status).toBe("ok");
    expect(result.provider).toBe("workers-ai");
  });

  it("cloud down + local ok → the local hop answers (graceful degradation)", async () => {
    const findings = [finding("f1")];
    const chain = chainWith(
      async () => {
        throw new Error("cloud down");
      },
      async () => ollamaOk(JSON.stringify(findings.map(itemFor))),
    );
    const result = await chain.explain(input(findings));
    expect(result.status).toBe("ok");
    expect(result.provider).toBe("ollama");
  });

  it("localFirst puts the local hop ahead of cloud", async () => {
    const findings = [finding("f1")];
    const chain = chainWith(
      async () => workersAiOk(JSON.stringify(findings.map(itemFor))),
      async () => ollamaOk(JSON.stringify(findings.map(itemFor))),
      { localFirst: true },
    );
    const result = await chain.explain(input(findings));
    expect(result.provider).toBe("ollama");
  });

  it("both down + partial → the partial answer survives over the host-agent block", async () => {
    const findings = [finding("f1")];
    const chain = chainWith(
      async () => workersAiOk("totally not json"),
      async () => ollamaOk("also not json"),
    );
    const result = await chain.explain(input(findings));
    expect(result.status).toBe("partial");
  });

  it("everything down → host-agent unavailable with findings carried", async () => {
    const findings = [finding("f1")];
    const chain = chainWith(
      async () => {
        throw new Error("cloud down");
      },
      async () => {
        throw new Error("connection refused");
      },
    );
    const result = await chain.explain(input(findings));
    expect(result.status).toBe("unavailable");
    expect(result.provider).toBe("host-agent");
    expect(result.error).toContain("1 finding(s) carried");
    // Each failed hop's error must be diagnosable from the final result.
    expect(result.error).toContain("cloud down");
    expect(result.error).toContain("connection refused");
  });
});
