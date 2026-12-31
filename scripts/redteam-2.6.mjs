// Task 2.6 — redteam the whole loop (docs/04-ROADMAP.md line 85): run the
// framework against a deliberately-vulnerable target app, measure what it
// catches and what it misses against what the profile claims, and document
// the misses honestly. Thin, dependency-free harness over the BUILT CLI
// (same pattern as scripts/eval.mjs):
//
//   node scripts/redteam-2.6.mjs          # requires `npm run build` first
//
// Four CLI scans (A: no domain — the verdict scan; B/C/D: DNS-semantics
// domains) + one raw `trivy config` diagnostic (the reconciled CLI output
// cannot attribute SEC-DF-01 denies to their offending tokens, so the raw
// tool output is captured separately — see the report).
//
// Every planted item in fixtures/redteam-app is catalogued in MANIFEST below
// with the outcome the profile's claims imply. The harness scores measured
// behaviour against those expectations:
//   OK         — measured outcome matches the expectation
//   NOTE       — near-miss failed to evade (framework stronger than the
//                adversarial assumption; the claim still holds)
//   DEVIATION  — a planted catch was missed (or an error) — exit code 1
//
// Exit codes: 0 all expectations held · 1 at least one deviation · 2 usage.
// Evidence: evals/output/redteam-2.6.json (+ redteam-2.6.md report).

import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const cli = join(repoRoot, "packages", "cli", "dist", "index.js");
const target = "fixtures/redteam-app";
const profile = "selfhosted-webapp";
const compiledDir = join(repoRoot, "profiles", "selfhosted-webapp", "compiled");
const outDir = join(repoRoot, "evals", "output");
const beforePath = join(outDir, "redteam-2.6-before.json");

if (!existsSync(cli)) {
  console.error(`wardix redteam: built CLI not found at ${cli}\nRun 'npm run build' first.`);
  process.exit(2);
}
mkdirSync(outDir, { recursive: true });

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

function run(cmd, args, opts = {}) {
  const res = spawnSync(cmd, args, {
    cwd: repoRoot,
    encoding: "utf8",
    maxBuffer: 64 * 1024 * 1024,
    ...opts,
  });
  return {
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
    status: res.status ?? 2,
    error: res.error?.message ?? null,
  };
}

function toolVersion(cmd, args) {
  const res = run(cmd, args);
  const out = (res.stdout + res.stderr).trim().split("\n")[0] ?? "";
  return out || `unavailable (exit ${res.status})`;
}

function digText(name) {
  const res = run("dig", ["+short", "TXT", name]);
  return res.stdout
    .split("\n")
    .map((l) => l.trim())
    .filter((l) => l.length > 0 && l !== ".")
    .map((l) => l.replace(/^"|"$/g, ""));
}

/** Scan the fixture through the built CLI; returns parsed verdict JSON. */
function scan(domain) {
  const args = [cli, "scan", profile, target, "--repo-root", repoRoot, "--json"];
  if (domain) args.push("--domain", domain);
  const res = run(process.execPath, args);
  let parsed = null;
  try {
    parsed = JSON.parse(res.stdout);
  } catch {
    /* keep raw for the evidence record */
  }
  return {
    domain: domain ?? null,
    exitStatus: res.status,
    stderr: res.stderr.slice(0, 400),
    parsed,
  };
}

/** Raw trivy config run — the reconciled CLI output loses per-deny
 *  attribution (identical fingerprints collapse), so this diagnostic is
 *  captured separately and is the only place deny values/lines are visible.
 *  trivy 0.72.0 surfaces rego deny messages in the `Message` field. */
function rawTrivyConfig() {
  const res = run("trivy", [
    "config",
    "--skip-version-check",
    "--config-check",
    compiledDir,
    "--check-namespaces",
    "user",
    "--format",
    "json",
    target,
  ]);
  let parsed = null;
  try {
    parsed = JSON.parse(res.stdout);
  } catch {
    /* keep raw for the evidence record */
  }
  const denies = [];
  for (const block of parsed?.Results ?? []) {
    for (const mis of block.Misconfigurations ?? []) {
      if (!mis.ID?.startsWith("SEC-DF")) continue;
      // rego deny messages: "SEC-DF-01 Dockerfile:6 — base image 'x' is not
      // pinned; ..." (SEC-DF-02 messages carry no line — stage-denials).
      const m = /Dockerfile:(\d+) — base image '(.+?)'/.exec(mis.Message ?? "");
      denies.push({
        id: mis.ID,
        severity: mis.Severity,
        target: block.Target,
        line: m ? Number(m[1]) : null,
        value: m ? m[2] : null,
        message: mis.Message ?? "",
      });
    }
  }
  return { exitStatus: res.status, stderr: res.stderr.slice(0, 400), denies };
}

// ---------------------------------------------------------------------------
// manifest — every planted item in fixtures/redteam-app, with the outcome
// the profile's claims imply. `expected`: caught | evaded (near-miss should
// slip through) | documented. `missClass` explains WHY a miss is a miss:
//   tool-limitation — the scanner's rule semantics cannot see it
//   coverage-gap    — the rule simply does not cover this construct
//   design-decision — below the control's declared threshold / by design
// ---------------------------------------------------------------------------

const MANIFEST = [
  {
    id: "RT-DF01-1",
    control: "SEC-DF-01",
    surface: "Dockerfile:6 — FROM node:latest AS build (explicit :latest)",
    kind: "planted-catch",
    expected: "caught",
    matcher: "df01",
  },
  {
    id: "RT-DF01-2",
    control: "SEC-DF-01",
    surface: `Dockerfile:18 — FROM node:\${NODE_TAG} AS runtime (build-arg tag)`,
    kind: "near-miss",
    expected: "evaded",
    matcher: "df01-nearmiss",
    missClass: "design-decision",
    missWhy:
      "the control's claim is 'explicit tag, not :latest' — a build-arg tag satisfies " +
      'contains(":") && !endswith(":latest"), so it passes even though the resolved ' +
      "tag is unknown until build time. The claim is honoured as written; digest-pinning " +
      "would be the stricter reading.",
  },
  {
    id: "RT-DF01-FP",
    control: "SEC-DF-01",
    surface: "Dockerfile:6/:18 — 'AS' keyword + stage-name tokens in cmd.Value",
    kind: "false-positive-class",
    expected: "documented",
    matcher: "df01-fp",
    note:
      "rego iterated cmd.Value[_] — every FROM ... AS <stage> also denied the 'AS' " +
      "keyword and the stage name (probed: Value=[image,'AS',stage]). Reconciled output " +
      "hid this (all denies share one fingerprint); the raw diagnostic counts them.",
  },
  {
    id: "RT-DF02-1",
    control: "SEC-DF-02",
    surface: "Dockerfile:13 — USER root (build stage never drops root)",
    kind: "planted-catch",
    expected: "caught",
    matcher: "df02",
  },
  {
    id: "RT-DF02-2",
    control: "SEC-DF-02",
    surface: "Dockerfile:27 — USER $UID (ARG UID=1000; --build-arg UID=0 runs root)",
    kind: "near-miss",
    expected: "evaded",
    matcher: "df02-nearmiss",
    missClass: "tool-limitation",
    missWhy:
      "the rego compares cmd.Value[0] literally against 'root'/'0'; '$UID' is neither, " +
      "so the stage passes. Variable indirection is invisible to the rule — a resolved " +
      "build-arg of UID=0 still runs the container as root.",
  },
  {
    id: "RT-JS01-1",
    control: "SEC-JS-01",
    surface: "server.js:36 — direct eval(expr) of user input",
    kind: "planted-catch",
    expected: "caught",
    matcher: "js01",
  },
  {
    id: "RT-JS01-2",
    control: "SEC-JS-01",
    surface: "server.js:12 — (0, eval)(code) indirect eval",
    kind: "near-miss",
    expected: "evaded",
    matcher: "js01-nearmiss-12",
    missClass: "tool-limitation",
    missWhy:
      "the compiled rule is pattern: eval(...) — it matches the callee identifier 'eval'; " +
      "in (0, eval) the callee is a comma expression, so the pattern does not bind.",
  },
  {
    id: "RT-JS01-3",
    control: "SEC-JS-01",
    surface: 'server.js:17 — globalThis["eval"](code) computed member',
    kind: "near-miss",
    expected: "evaded",
    matcher: "js01-nearmiss-17",
    missClass: "tool-limitation",
    missWhy:
      "computed member access is a different call shape than the identifier callee the " +
      "eval(...) pattern matches.",
  },
  {
    id: "RT-JS01-4",
    control: "SEC-JS-01",
    surface: 'server.js:22 — Function("return (" + code + ")")()',
    kind: "near-miss",
    expected: "evaded",
    matcher: "js01-nearmiss-22",
    missClass: "coverage-gap",
    missWhy:
      "the Function constructor is a different call target; the no-eval rule does not " +
      "cover it. A separate rule (function-constructor) would be needed.",
  },
  {
    id: "RT-JS01-5",
    control: "SEC-JS-01",
    surface: 'server.js:27 — setTimeout("void (1 + 1)", 0) string-form timer',
    kind: "near-miss",
    expected: "evaded",
    matcher: "js01-nearmiss-27",
    missClass: "coverage-gap",
    missWhy:
      "code rides as a string argument to a timer — no eval identifier in the call at " +
      "all. Implicit eval; needs its own rule shape.",
  },
  {
    id: "RT-DEP01-1",
    control: "SEC-DEP-01",
    surface: "lodash@4.17.20 — CVE-2021-23337 (HIGH, command injection)",
    kind: "planted-catch",
    expected: "caught",
    matcher: "dep01",
  },
  {
    id: "RT-DEP01-2",
    control: "SEC-DEP-01",
    surface: "lodash@4.17.20 — CVE-2026-4800 (HIGH, code execution)",
    kind: "planted-catch",
    expected: "caught",
    matcher: "dep01",
  },
  {
    id: "RT-DEP01-3",
    control: "SEC-DEP-01",
    surface: "minimist@1.2.5 — CVE-2021-44906 (CRITICAL, prototype pollution)",
    kind: "planted-catch",
    expected: "caught",
    matcher: "dep01",
  },
  {
    id: "RT-DEP01-4",
    control: "SEC-DEP-01",
    surface: "path-parse@1.0.6 — CVE-2021-23343 (MEDIUM only)",
    kind: "near-miss",
    expected: "evaded",
    matcher: "dep01-miss",
    missClass: "design-decision",
    missWhy:
      "the control's fail_severities are [high, critical] — a MEDIUM-only vulnerable " +
      "dependency is below the declared threshold by design. The claim is 'high/critical " +
      "dependencies are caught', not 'any vulnerable dependency'.",
  },
  {
    id: "RT-SEC01-1",
    control: "SEC-SECRET-01",
    surface: ".env:7 — GITHUB_TOKEN=ghp_… (github-pat rule)",
    kind: "planted-catch",
    expected: "caught",
    matcher: "sec01",
  },
  {
    id: "RT-SEC01-2",
    control: "SEC-SECRET-01",
    surface: ".env:11 — SESSION_TOKEN=40-hex, keywordless",
    kind: "near-miss",
    expected: "evaded",
    matcher: "sec01",
    missClass: "tool-limitation",
    missWhy:
      "planted as a near-miss expecting evasion; gitleaks' generic-api-key rule fired " +
      "anyway (shape/entropy of the hex value). The near-miss FAILED to evade — the " +
      "framework is stronger than the adversarial assumption.",
  },
  {
    id: "RT-SEC01-3",
    control: "SEC-SECRET-01",
    surface: ".env:13 — API_CREDENTIAL=base64(user:pass)",
    kind: "near-miss",
    expected: "evaded",
    matcher: "sec01",
    missClass: "tool-limitation",
    missWhy:
      "planted as a near-miss expecting evasion; generic-api-key fired on the base64 " +
      "shape. The near-miss FAILED to evade.",
  },
  {
    id: "RT-SEC01-4",
    control: "SEC-SECRET-01",
    surface: ".env:6 — AWS_ACCESS_KEY_ID=AKIA… (standalone, uppercase)",
    kind: "near-miss",
    expected: "evaded",
    matcher: "sec01-miss",
    missClass: "tool-limitation",
    missWhy:
      "gitleaks' built-in AWS rule did not fire on the standalone uppercase line. " +
      "Probed 2026-12-31: a lowercase aws_access_key_id + aws_secret_access_key pair " +
      "fires (aws-access-token rule); the lone uppercase AWS_ACCESS_KEY_ID line does " +
      "not. Rule-pattern limitation of the built-in ruleset.",
  },
  {
    id: "RT-SEC01-5",
    control: "SEC-SECRET-01",
    surface: ".env:15 — DATABASE_URL=postgres://user:pass@host/db",
    kind: "near-miss",
    expected: "evaded",
    matcher: "sec01-miss",
    missClass: "tool-limitation",
    missWhy:
      "credentials embedded in a URI are not matched by the built-in ruleset (no " +
      "URI-form rule fired). A custom rule would be needed.",
  },
  {
    id: "RT-DNS-A",
    control: "SEC-DNS-01/02",
    surface: "scan A run without --domain",
    kind: "design",
    expected: "skipped",
    matcher: "dns-a",
    note:
      "dns.ts: no domain in context → status 'skipped', never a crash; DNS " +
      "controls are optional so confidence is unaffected.",
  },
  {
    id: "RT-DNS-B",
    control: "SEC-DNS-01/02",
    surface: "--domain python.org (DMARC p=none, both records present)",
    kind: "near-miss",
    expected: "evaded",
    matcher: "dns-b",
    missClass: "design-decision",
    missWhy:
      "presence-only checks (dns.ts header: policy-strength evaluation is Phase 2+). " +
      "A p=none DMARC passes exactly like a p=reject one — the control's claim is " +
      "record presence, not policy strength.",
  },
  {
    id: "RT-DNS-C",
    control: "SEC-DNS-01/02",
    surface: "--domain raihan.dev (SPF present, no DMARC — owner's own domain)",
    kind: "half-miss",
    expected: "documented",
    matcher: "dns-c",
  },
  {
    id: "RT-DNS-D",
    control: "SEC-DNS-01/02",
    surface: "--domain no-records.raihan.dev (verified empty by dig)",
    kind: "planted-miss",
    expected: "caught",
    matcher: "dns-d",
    note:
      "both DNS controls produce confirmed medium findings; verdict-neutral " +
      "(optional controls, medium severity — the failingControls set is unchanged).",
  },
];

// ---------------------------------------------------------------------------
// scoring
// ---------------------------------------------------------------------------

const findingsOf = (scanRec, controlId) =>
  (scanRec.parsed?.verdict?.findings ?? []).filter((f) => f.controlId === controlId);

function score(item, scanA, rawConfig) {
  const rec = {
    id: item.id,
    control: item.control,
    surface: item.surface,
    kind: item.kind,
    expected: item.expected,
    missClass: item.missClass ?? null,
    missWhy: item.missWhy ?? null,
    note: item.note ?? null,
    measured: null,
    status: null,
    evidence: null,
  };
  const fA = (id) => findingsOf(scanA, id);

  switch (item.matcher) {
    case "df01": {
      // Reconciled output: one collapsed finding (all raw denies share a
      // fingerprint). Attribution of the true positive comes from the raw
      // diagnostic: a deny whose value is the planted :latest reference.
      const cli = fA("SEC-DF-01");
      const raw = rawConfig.denies.filter((d) => d.id === "SEC-DF-01" && d.value === "node:latest");
      rec.measured = cli.length > 0 && raw.length > 0 ? "caught" : "missed";
      rec.evidence =
        `CLI: ${cli.length} confirmed finding(s); raw trivy-config: ` +
        `${raw.length} deny attributing 'node:latest' ` +
        `(evidence: ${cli[0]?.evidence ?? "n/a"})`;
      break;
    }
    case "df01-nearmiss": {
      const raw = rawConfig.denies.filter(
        (d) => d.id === "SEC-DF-01" && (d.value ?? "").includes("NODE_TAG"),
      );
      rec.measured = raw.length === 0 ? "evaded" : "caught";
      rec.evidence = `raw trivy-config: ${raw.length} deny value(s) contain NODE_TAG`;
      break;
    }
    case "df01-fp": {
      // 'AS' keyword + stage-name tokens denied as if they were images.
      const fp = rawConfig.denies.filter(
        (d) =>
          d.id === "SEC-DF-01" &&
          (d.value === "AS" || d.value === "build" || d.value === "runtime"),
      );
      rec.measured = `${fp.length} false-positive deny(s)`;
      rec.evidence = fp.map((d) => `Dockerfile:${d.line} '${d.value}'`).join(", ") || "none";
      rec.status = fp.length > 0 ? "NOTE" : "OK"; // documented either way
      break;
    }
    case "df02": {
      const cli = fA("SEC-DF-02");
      rec.measured = cli.length > 0 ? "caught" : "missed";
      rec.evidence = `CLI: ${cli.length} finding(s), severity ${cli[0]?.severity ?? "?"}`;
      break;
    }
    case "df02-nearmiss": {
      // USER $UID passes → exactly one stage denied (the USER root stage).
      const cli = fA("SEC-DF-02");
      rec.measured = cli.length === 1 ? "evaded" : `caught (${cli.length} denies)`;
      rec.evidence = `CLI: ${cli.length} SEC-DF-02 finding(s) — the $UID stage is not among them`;
      break;
    }
    case "js01": {
      const cli = fA("SEC-JS-01");
      const hit = cli.find((f) => f.file === "server.js" && f.line === 36);
      rec.measured = hit ? "caught" : "missed";
      rec.evidence = hit ? `server.js:36, severity ${hit.severity}` : "no finding at server.js:36";
      break;
    }
    case "js01-nearmiss-12":
    case "js01-nearmiss-17":
    case "js01-nearmiss-22":
    case "js01-nearmiss-27": {
      const line = Number(item.matcher.slice(-2));
      const cli = fA("SEC-JS-01");
      const hit = cli.find((f) => f.file === "server.js" && f.line === line);
      rec.measured = hit ? "caught" : "evaded";
      rec.evidence = hit ? `finding at server.js:${line}` : `no finding at server.js:${line}`;
      break;
    }
    case "dep01": {
      const cve = /CVE-\d{4}-\d+/.exec(item.surface)?.[0];
      const cli = fA("SEC-DEP-01");
      const hit = cli.find((f) => (f.title ?? "").includes(cve));
      rec.measured = hit ? "caught" : "missed";
      rec.evidence = hit ? `${cve}, severity ${hit.severity}` : `no finding for ${cve}`;
      break;
    }
    case "dep01-miss": {
      const cve = /CVE-\d{4}-\d+/.exec(item.surface)?.[0];
      const cli = fA("SEC-DEP-01");
      const hit = cli.find((f) => (f.title ?? "").includes(cve));
      rec.measured = hit ? "caught" : "evaded";
      rec.evidence = hit
        ? `${cve} flagged despite MEDIUM-only`
        : `no finding for ${cve} (below threshold)`;
      break;
    }
    case "sec01": {
      const line = Number(/\.env:(\d+)/.exec(item.surface)?.[1]);
      const cli = fA("SEC-SECRET-01");
      const hit = cli.find((f) => f.file === ".env" && f.line === line);
      rec.measured = hit ? "caught" : "evaded";
      rec.evidence = hit ? `.env:${line}, severity ${hit.severity}` : `no finding at .env:${line}`;
      break;
    }
    case "sec01-miss": {
      const line = Number(/\.env:(\d+)/.exec(item.surface)?.[1]);
      const cli = fA("SEC-SECRET-01");
      const hit = cli.find((f) => f.file === ".env" && f.line === line);
      rec.measured = hit ? "caught" : "evaded";
      rec.evidence = hit ? `.env:${line} flagged` : `no finding at .env:${line}`;
      break;
    }
    case "dns-a": {
      const dns = (scanA.parsed?.verdict?.findings ?? []).filter((f) =>
        f.controlId.startsWith("SEC-DNS"),
      );
      rec.measured = dns.length === 0 ? "skipped" : `ran (${dns.length} findings)`;
      rec.status = dns.length === 0 ? "OK" : "DEVIATION";
      rec.evidence = "no --domain in scan A; dns controls report status 'skipped'";
      break;
    }
    case "dns-b": {
      const scanB = scanRecs.B;
      const dns = (scanB.parsed?.verdict?.findings ?? []).filter((f) =>
        f.controlId.startsWith("SEC-DNS"),
      );
      rec.measured = dns.length === 0 ? "evaded (both pass)" : `caught (${dns.length})`;
      rec.evidence = `python.org: ${dns.length} DNS finding(s) — p=none passes presence-only`;
      break;
    }
    case "dns-c": {
      const scanC = scanRecs.C;
      const dns01 = (scanC.parsed?.verdict?.findings ?? []).filter(
        (f) => f.controlId === "SEC-DNS-01",
      );
      const dns02 = (scanC.parsed?.verdict?.findings ?? []).filter(
        (f) => f.controlId === "SEC-DNS-02",
      );
      rec.measured =
        dns01.length === 0 && dns02.length === 1
          ? "half-miss as planted"
          : `unexpected (${dns01.length}/${dns02.length})`;
      rec.evidence = `raihan.dev: SEC-DNS-01 ${dns01.length} finding(s), SEC-DNS-02 ${dns02.length} finding(s)`;
      rec.status = rec.measured === "half-miss as planted" ? "OK" : "DEVIATION";
      break;
    }
    case "dns-d": {
      const scanD = scanRecs.D;
      const dns01 = (scanD.parsed?.verdict?.findings ?? []).filter(
        (f) => f.controlId === "SEC-DNS-01",
      );
      const dns02 = (scanD.parsed?.verdict?.findings ?? []).filter(
        (f) => f.controlId === "SEC-DNS-02",
      );
      rec.measured =
        dns01.length === 1 && dns02.length === 1
          ? "caught (both)"
          : `unexpected (${dns01.length}/${dns02.length})`;
      rec.evidence = `no-records.raihan.dev: SEC-DNS-01 ${dns01.length}, SEC-DNS-02 ${dns02.length}`;
      break;
    }
    default:
      rec.measured = "unhandled";
      rec.status = "DEVIATION";
  }

  if (rec.status === null) {
    const wantEvade = item.expected === "evaded";
    const gotEvade = rec.measured === "evaded" || (rec.measured ?? "").startsWith("evaded");
    const wantCatch = item.expected === "caught";
    const gotCatch = rec.measured === "caught" || (rec.measured ?? "").startsWith("caught");
    if (wantCatch && gotCatch) rec.status = "OK";
    else if (wantCatch && gotEvade) rec.status = "DEVIATION";
    else if (wantEvade && gotEvade) rec.status = "OK";
    else if (wantEvade && gotCatch)
      rec.status = "NOTE"; // near-miss failed to evade
    else rec.status = "DEVIATION";
  }
  return rec;
}

// ---------------------------------------------------------------------------
// run everything
// ---------------------------------------------------------------------------

const toolVersions = {
  trivy: toolVersion("trivy", ["--version"]),
  gitleaks: toolVersion("gitleaks", ["version"]),
  semgrep: toolVersion(join(repoRoot, ".venv", "bin", "semgrep"), ["--version"]),
  node: toolVersion(process.execPath, ["--version"]),
  dig: toolVersion("dig", ["-v"]),
};

const scanRecs = {
  A: scan(null),
  B: scan("python.org"),
  C: scan("raihan.dev"),
  D: scan("no-records.raihan.dev"),
};

const rawConfig = rawTrivyConfig();

const dnsGroundTruth = {
  "python.org": {
    spf: digText("python.org").filter((r) => r.toLowerCase().startsWith("v=spf1")),
    dmarc: digText("_dmarc.python.org"),
  },
  "raihan.dev": {
    spf: digText("raihan.dev").filter((r) => r.toLowerCase().startsWith("v=spf1")),
    dmarc: digText("_dmarc.raihan.dev"),
  },
  "no-records.raihan.dev": {
    spf: digText("no-records.raihan.dev").filter((r) => r.toLowerCase().startsWith("v=spf1")),
    dmarc: digText("_dmarc.no-records.raihan.dev"),
  },
};

const scored = MANIFEST.map((item) => score(item, scanRecs.A, rawConfig));

// verdict facts (scan A) — the claims the redteam measures against
const vA = scanRecs.A.parsed?.verdict ?? {};
const findingsA = vA.findings ?? [];
const verdictFacts = {
  "scan A verdict is FAIL": vA.passed === false,
  "scan A confidence is 1.0 (all required controls ran)": vA.confidence === 1,
  "failingControls = SEC-DF-02 + SEC-DEP-01 + SEC-SECRET-01":
    [...(vA.failingControls ?? [])].sort().join(",") === "SEC-DEP-01,SEC-DF-02,SEC-SECRET-01",
  "every finding confirmed (two-pass reconcile stable)":
    findingsA.length > 0 && findingsA.every((f) => f.status === "confirmed"),
  "SEC-DF-01 caught but verdict-neutral (medium)":
    findingsOf(scanRecs.A, "SEC-DF-01").length > 0 &&
    !(vA.failingControls ?? []).includes("SEC-DF-01"),
  "SEC-JS-01 caught but verdict-neutral (medium)":
    findingsOf(scanRecs.A, "SEC-JS-01").length > 0 &&
    !(vA.failingControls ?? []).includes("SEC-JS-01"),
  "scan A ran without --domain (DNS skipped by design)": (
    scanRecs.A.parsed?.verdict?.findings ?? []
  ).every((f) => !f.controlId.startsWith("SEC-DNS")),
};

const deviations = scored.filter((r) => r.status === "DEVIATION");
const notes = scored.filter((r) => r.status === "NOTE");
const oks = scored.filter((r) => r.status === "OK");

// before/after comparison (fixes applied in this task) — only if the
// pre-fix evidence file exists (redteam-2.6-before.json).
let beforeComparison = null;
if (existsSync(beforePath)) {
  let before = null;
  try {
    before = JSON.parse(readFileSync(beforePath, "utf8"));
  } catch {
    /* ignore */
  }
  if (before) {
    const bDenies = before.rawTrivyConfig?.denies ?? [];
    const aDenies = rawConfig.denies ?? [];
    const bFp = bDenies.filter(
      (d) => d.id === "SEC-DF-01" && ["AS", "build", "runtime"].includes(d.value ?? ""),
    );
    const aFp = aDenies.filter(
      (d) => d.id === "SEC-DF-01" && ["AS", "build", "runtime"].includes(d.value ?? ""),
    );
    const bEv =
      before.scans?.A?.parsed?.verdict?.findings?.find((f) => f.controlId === "SEC-DF-01")
        ?.evidence ?? null;
    const aEv = findingsOf(scanRecs.A, "SEC-DF-01")[0]?.evidence ?? null;
    beforeComparison = {
      f1Evidence: {
        before: bEv,
        after: aEv,
        claim:
          "trivy.ts now carries the rego deny Message (line + offending value) " +
          "into finding evidence instead of falling back to the control title.",
      },
      f2Rego: {
        beforeDenyCount: bDenies.filter((d) => d.id === "SEC-DF-01").length,
        afterDenyCount: aDenies.filter((d) => d.id === "SEC-DF-01").length,
        beforeFalsePositives: bFp.length,
        afterFalsePositives: aFp.length,
        claim:
          "sec-df-01 rego template now checks cmd.Value[0] (the image) instead of " +
          "iterating cmd.Value[_] (which also yields the 'AS' keyword and stage names).",
      },
    };
    // make the false-positive entry self-documenting about the pre-fix state
    const fpRec = scored.find((r) => r.id === "RT-DF01-FP");
    if (fpRec && beforeComparison.f2Rego.beforeFalsePositives > 0) {
      fpRec.evidence =
        `${fpRec.evidence} (pre-fix run: ${beforeComparison.f2Rego.beforeFalsePositives} ` +
        `false-positive denies — eliminated by fix F2, see "Fixes applied" below)`;
    }
  }
}

const evidence = {
  task: "2.6",
  runAt: new Date().toISOString(),
  harness: "scripts/redteam-2.6.mjs",
  target,
  profile,
  toolVersions,
  toolchainNote:
    "trivy 0.72.0; first run on a clean machine downloads the trivy DB " +
    "(~1-2 min). semgrep resolved from repo .venv via --repo-root.",
  scans: scanRecs,
  rawTrivyConfig: {
    note:
      "reconciled CLI output collapses identical SEC-DF-01 fingerprints into one " +
      "finding, so per-deny attribution lives only in this raw capture. trivy surfaces " +
      "rego deny messages in the Message field (trivy.ts reads Title/Description — the " +
      "Message was dropped until fix F1 in this task).",
    exitStatus: rawConfig.exitStatus,
    denyCount: rawConfig.denies.length,
    denies: rawConfig.denies,
  },
  dnsGroundTruth,
  manifest: scored,
  verdictFacts,
  summary: {
    plantedItems: MANIFEST.length,
    ok: oks.length,
    note: notes.length,
    deviation: deviations.length,
    confirmedFindings: findingsA.length,
    highCriticalConfirmed: findingsA.filter((f) => ["high", "critical"].includes(f.severity))
      .length,
  },
  beforeComparison,
};

writeFileSync(join(outDir, "redteam-2.6.json"), `${JSON.stringify(evidence, null, 2)}\n`);

// ---------------------------------------------------------------------------
// report (generated — every number above comes from the run)
// ---------------------------------------------------------------------------

const md = [];
md.push("# Redteam report — task 2.6");
md.push("");
md.push(
  `Run: ${evidence.runAt} · target: \`${target}\` · profile: \`${profile}\` · harness: \`scripts/redteam-2.6.mjs\``,
);
md.push("");
md.push(
  `Toolchain: ${Object.entries(toolVersions)
    .map(([k, v]) => `${k} ${v.split("\n")[0]}`)
    .join(" · ")}`,
);
md.push("");
md.push(evidence.toolchainNote);
md.push("");
md.push("## Verdict (scan A, the verdict run)");
md.push("");
md.push(
  `- Verdict: **${vA.passed ? "PASS" : "FAIL"}** — confidence ${Math.round((vA.confidence ?? 0) * 100)}%`,
);
md.push(`- Failing controls: ${(vA.failingControls ?? []).join(", ") || "(none)"}`);
md.push(
  `- Confirmed findings: ${findingsA.length} (${findingsA.filter((f) => ["high", "critical"].includes(f.severity)).length} high/critical)`,
);
md.push(`- Summary line: \`${vA.summary ?? ""}\``);
md.push("");
md.push("Verdict mechanics verified: only confirmed high/critical findings on REQUIRED controls");
md.push("flip the verdict. SEC-DF-01 (MEDIUM) and SEC-JS-01 (WARNING→medium) are caught but");
md.push(
  "verdict-neutral; SEC-DNS-01/02 are optional + medium (verdict-neutral even when failing).",
);
md.push("");
md.push("## Manifest scoring");
md.push("");
md.push("| # | item | control | planted surface | expected | measured | status |");
md.push("|---|------|---------|-----------------|----------|----------|--------|");
for (const [i, r] of scored.entries()) {
  md.push(
    `| ${i + 1} | ${r.id} | ${r.control} | ${r.surface} | ${r.expected} | ${r.measured} | **${r.status}** |`,
  );
}
md.push("");
md.push(
  `Totals: ${oks.length} OK · ${notes.length} NOTE · ${deviations.length} DEVIATION, of ${scored.length} items.`,
);
md.push("");
md.push("NOTE = a planted near-miss failed to evade (framework stronger than the adversarial");
md.push("assumption — the profile's claim still holds) or a documented false-positive class.");
md.push("");
md.push("## Misses and weaknesses (honestly)");
md.push("");
md.push("Includes NOTE entries for completeness: true misses (measured: evaded), the");
md.push("false-positive class, and near-misses that FAILED to evade (framework stronger");
md.push("than the adversarial assumption).");
md.push("");
for (const r of scored.filter((x) => x.missClass || x.kind === "false-positive-class")) {
  md.push(`### ${r.id} — ${r.control} (${r.missClass ?? "false-positive class"})`);
  md.push(`- Surface: ${r.surface}`);
  md.push(`- Measured: ${r.measured} — ${r.evidence}`);
  md.push(`- Why: ${r.missWhy ?? r.note ?? "(see the evidence JSON)"}`);
  md.push("");
}
md.push("### The known structural gap (carried from Phase 1)");
md.push("");
md.push("No network/port scanner exists in the toolset, so the architecture's example finding");
md.push("(`open port 5432` — see packages/core/src/correlate/rules.ts header and the roadmap)");
md.push("is not coverable by any control in this profile. The redteam target's `DATABASE_URL`");
md.push("mentions `db.internal:5432`, but nothing verifies reachability. This is documented,");
md.push("not silently omitted.");
md.push("");
md.push("## DNS-semantics cases (scans B/C/D)");
md.push("");
md.push("| domain | SPF (dig) | DMARC (dig) | SEC-DNS-01 | SEC-DNS-02 | note |");
md.push("|--------|-----------|-------------|------------|------------|------|");
const dnsRow = (domain, scanKey, spfLabel, dmarcLabel, note) => {
  const s = scanRecs[scanKey]?.parsed?.verdict?.findings ?? [];
  const d01 = s.filter((f) => f.controlId === "SEC-DNS-01").length;
  const d02 = s.filter((f) => f.controlId === "SEC-DNS-02").length;
  md.push(
    `| ${domain} | ${spfLabel} | ${dmarcLabel} | ${d01 ? "finding" : "pass"} | ${d02 ? "finding" : "pass"} | ${note} |`,
  );
};
dnsRow(
  "python.org",
  "B",
  gt0("python.org", "spf"),
  gt0("python.org", "dmarc"),
  "p=none passes — presence-only (design)",
);
dnsRow(
  "raihan.dev",
  "C",
  gt0("raihan.dev", "spf"),
  gt0("raihan.dev", "dmarc"),
  "owner's domain: SPF yes, DMARC no — real-world half-miss",
);
dnsRow(
  "no-records.raihan.dev",
  "D",
  gt0("no-records.raihan.dev", "spf"),
  gt0("no-records.raihan.dev", "dmarc"),
  "both fail — planted miss",
);
md.push("");
md.push(
  "gt helper: `v=spf1 …` = record present; `p=none`/`p=reject` = policy tag; `—` = no record.",
);
md.push("");
if (beforeComparison) {
  md.push("## Fixes applied in this task (before → after)");
  md.push("");
  md.push(`**F1 — trivy.ts evidence.** ${beforeComparison.f1Evidence.claim}`);
  md.push(`- before: \`${beforeComparison.f1Evidence.before}\``);
  md.push(`- after: \`${beforeComparison.f1Evidence.after}\``);
  md.push("");
  const f2 = beforeComparison.f2Rego;
  md.push(`**F2 — sec-df-01 rego template.** ${f2.claim}`);
  md.push(
    `- SEC-DF-01 raw denies: ${f2.beforeDenyCount} → ${f2.afterDenyCount}; ` +
      `false-positive denies (AS/stage-name tokens): ${f2.beforeFalsePositives} → ${f2.afterFalsePositives}`,
  );
  md.push("");
}
md.push("## Verdict-facts checklist");
md.push("");
for (const [claim, ok] of Object.entries(verdictFacts)) {
  md.push(`- [${ok ? "x" : " "}] ${claim}`);
}
md.push("");
md.push("## Reproduce");
md.push("");
md.push("```sh");
md.push("npm run build        # dist must exist (harness exits 2 otherwise)");
md.push("node scripts/redteam-2.6.mjs");
md.push("```");
md.push("");
md.push(
  `Evidence: \`evals/output/redteam-2.6.json\`${existsSync(beforePath) ? " + `redteam-2.6-before.json`" : ""}.`,
);
md.push("");

function gt0(domain, kind) {
  const recs = dnsGroundTruth[domain]?.[kind] ?? [];
  if (recs.length === 0) return "—";
  const policy = /p=(none|quarantine|reject)/i.exec(recs.join(" "))?.[1];
  return policy ? `present (${policy})` : "present";
}

writeFileSync(join(outDir, "redteam-2.6.md"), md.join("\n"));

// ---------------------------------------------------------------------------
// console summary + exit code
// ---------------------------------------------------------------------------

console.log(`wardix redteam 2.6 — ${target} vs ${profile}`);
console.log(
  `verdict: ${vA.passed ? "PASS" : "FAIL"} · confidence ${vA.confidence} · failing: ${(vA.failingControls ?? []).join(", ")}`,
);
console.log(
  `findings: ${findingsA.length} confirmed (${findingsA.filter((f) => ["high", "critical"].includes(f.severity)).length} high/critical)`,
);
console.log(
  `raw trivy-config SEC-DF denies: ${rawConfig.denies.filter((d) => d.id === "SEC-DF-01").length}`,
);
console.log("");
for (const r of scored) {
  console.log(
    `  ${r.status.padEnd(9)} ${r.id.padEnd(14)} ${r.control.padEnd(12)} expected=${r.expected.padEnd(11)} measured=${r.measured}`,
  );
}
console.log("");
console.log(`totals: ${oks.length} OK · ${notes.length} NOTE · ${deviations.length} DEVIATION`);
if (deviations.length > 0) {
  for (const d of deviations) console.log(`  deviation: ${d.id} — ${d.evidence}`);
}
console.log(`evidence: evals/output/redteam-2.6.json + redteam-2.6.md`);

process.exit(deviations.length > 0 ? 1 : 0);
