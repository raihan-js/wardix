# Redteam report — task 2.6

Run: 2026-12-31T13:30:39.507Z · target: `fixtures/redteam-app` · profile: `selfhosted-webapp` · harness: `scripts/redteam-2.6.mjs`

Toolchain: trivy Version: 0.72.0 · gitleaks 8.30.1 · semgrep 1.190.0 · node v24.11.0 · dig DiG 9.18.39-0ubuntu0.24.04.9-Ubuntu

trivy 0.72.0; first run on a clean machine downloads the trivy DB (~1-2 min). semgrep resolved from repo .venv via --repo-root.

## Verdict (scan A, the verdict run)

- Verdict: **FAIL** — confidence 100%
- Failing controls: SEC-DF-02, SEC-DEP-01, SEC-SECRET-01
- Confirmed findings: 9 (7 high/critical)
- Summary line: `FAIL — 7 confirmed high/critical finding(s) on required control(s): SEC-DF-02, SEC-DEP-01, SEC-SECRET-01.`

Verdict mechanics verified: only confirmed high/critical findings on REQUIRED controls
flip the verdict. SEC-DF-01 (MEDIUM) and SEC-JS-01 (WARNING→medium) are caught but
verdict-neutral; SEC-DNS-01/02 are optional + medium (verdict-neutral even when failing).

## Manifest scoring

| # | item | control | planted surface | expected | measured | status |
|---|------|---------|-----------------|----------|----------|--------|
| 1 | RT-DF01-1 | SEC-DF-01 | Dockerfile:6 — FROM node:latest AS build (explicit :latest) | caught | caught | **OK** |
| 2 | RT-DF01-2 | SEC-DF-01 | Dockerfile:18 — FROM node:${NODE_TAG} AS runtime (build-arg tag) | evaded | evaded | **OK** |
| 3 | RT-DF01-FP | SEC-DF-01 | Dockerfile:6/:18 — 'AS' keyword + stage-name tokens in cmd.Value | documented | 0 false-positive deny(s) | **OK** |
| 4 | RT-DF02-1 | SEC-DF-02 | Dockerfile:13 — USER root (build stage never drops root) | caught | caught | **OK** |
| 5 | RT-DF02-2 | SEC-DF-02 | Dockerfile:27 — USER $UID (ARG UID=1000; --build-arg UID=0 runs root) | evaded | evaded | **OK** |
| 6 | RT-JS01-1 | SEC-JS-01 | server.js:36 — direct eval(expr) of user input | caught | caught | **OK** |
| 7 | RT-JS01-2 | SEC-JS-01 | server.js:12 — (0, eval)(code) indirect eval | evaded | evaded | **OK** |
| 8 | RT-JS01-3 | SEC-JS-01 | server.js:17 — globalThis["eval"](code) computed member | evaded | evaded | **OK** |
| 9 | RT-JS01-4 | SEC-JS-01 | server.js:22 — Function("return (" + code + ")")() | evaded | evaded | **OK** |
| 10 | RT-JS01-5 | SEC-JS-01 | server.js:27 — setTimeout("void (1 + 1)", 0) string-form timer | evaded | evaded | **OK** |
| 11 | RT-DEP01-1 | SEC-DEP-01 | lodash@4.17.20 — CVE-2021-23337 (HIGH, command injection) | caught | caught | **OK** |
| 12 | RT-DEP01-2 | SEC-DEP-01 | lodash@4.17.20 — CVE-2026-4800 (HIGH, code execution) | caught | caught | **OK** |
| 13 | RT-DEP01-3 | SEC-DEP-01 | minimist@1.2.5 — CVE-2021-44906 (CRITICAL, prototype pollution) | caught | caught | **OK** |
| 14 | RT-DEP01-4 | SEC-DEP-01 | path-parse@1.0.6 — CVE-2021-23343 (MEDIUM only) | evaded | evaded | **OK** |
| 15 | RT-SEC01-1 | SEC-SECRET-01 | .env:7 — GITHUB_TOKEN=ghp_… (github-pat rule) | caught | caught | **OK** |
| 16 | RT-SEC01-2 | SEC-SECRET-01 | .env:11 — SESSION_TOKEN=40-hex, keywordless | evaded | caught | **NOTE** |
| 17 | RT-SEC01-3 | SEC-SECRET-01 | .env:13 — API_CREDENTIAL=base64(user:pass) | evaded | caught | **NOTE** |
| 18 | RT-SEC01-4 | SEC-SECRET-01 | .env:6 — AWS_ACCESS_KEY_ID=AKIA… (standalone, uppercase) | evaded | evaded | **OK** |
| 19 | RT-SEC01-5 | SEC-SECRET-01 | .env:15 — DATABASE_URL=postgres://user:pass@host/db | evaded | evaded | **OK** |
| 20 | RT-DNS-A | SEC-DNS-01/02 | scan A run without --domain | skipped | skipped | **OK** |
| 21 | RT-DNS-B | SEC-DNS-01/02 | --domain python.org (DMARC p=none, both records present) | evaded | evaded (both pass) | **OK** |
| 22 | RT-DNS-C | SEC-DNS-01/02 | --domain raihan.dev (SPF present, no DMARC — owner's own domain) | documented | half-miss as planted | **OK** |
| 23 | RT-DNS-D | SEC-DNS-01/02 | --domain no-records.raihan.dev (verified empty by dig) | caught | caught (both) | **OK** |

Totals: 21 OK · 2 NOTE · 0 DEVIATION, of 23 items.

NOTE = a planted near-miss failed to evade (framework stronger than the adversarial
assumption — the profile's claim still holds) or a documented false-positive class.

## Misses and weaknesses (honestly)

Includes NOTE entries for completeness: true misses (measured: evaded), the
false-positive class, and near-misses that FAILED to evade (framework stronger
than the adversarial assumption).

### RT-DF01-2 — SEC-DF-01 (design-decision)
- Surface: Dockerfile:18 — FROM node:${NODE_TAG} AS runtime (build-arg tag)
- Measured: evaded — raw trivy-config: 0 deny value(s) contain NODE_TAG
- Why: the control's claim is 'explicit tag, not :latest' — a build-arg tag satisfies contains(":") && !endswith(":latest"), so it passes even though the resolved tag is unknown until build time. The claim is honoured as written; digest-pinning would be the stricter reading.

### RT-DF01-FP — SEC-DF-01 (false-positive class)
- Surface: Dockerfile:6/:18 — 'AS' keyword + stage-name tokens in cmd.Value
- Measured: 0 false-positive deny(s) — none (pre-fix run: 4 false-positive denies — eliminated by fix F2, see "Fixes applied" below)
- Why: rego iterated cmd.Value[_] — every FROM ... AS <stage> also denied the 'AS' keyword and the stage name (probed: Value=[image,'AS',stage]). Reconciled output hid this (all denies share one fingerprint); the raw diagnostic counts them.

### RT-DF02-2 — SEC-DF-02 (tool-limitation)
- Surface: Dockerfile:27 — USER $UID (ARG UID=1000; --build-arg UID=0 runs root)
- Measured: evaded — CLI: 1 SEC-DF-02 finding(s) — the $UID stage is not among them
- Why: the rego compares cmd.Value[0] literally against 'root'/'0'; '$UID' is neither, so the stage passes. Variable indirection is invisible to the rule — a resolved build-arg of UID=0 still runs the container as root.

### RT-JS01-2 — SEC-JS-01 (tool-limitation)
- Surface: server.js:12 — (0, eval)(code) indirect eval
- Measured: evaded — no finding at server.js:12
- Why: the compiled rule is pattern: eval(...) — it matches the callee identifier 'eval'; in (0, eval) the callee is a comma expression, so the pattern does not bind.

### RT-JS01-3 — SEC-JS-01 (tool-limitation)
- Surface: server.js:17 — globalThis["eval"](code) computed member
- Measured: evaded — no finding at server.js:17
- Why: computed member access is a different call shape than the identifier callee the eval(...) pattern matches.

### RT-JS01-4 — SEC-JS-01 (coverage-gap)
- Surface: server.js:22 — Function("return (" + code + ")")()
- Measured: evaded — no finding at server.js:22
- Why: the Function constructor is a different call target; the no-eval rule does not cover it. A separate rule (function-constructor) would be needed.

### RT-JS01-5 — SEC-JS-01 (coverage-gap)
- Surface: server.js:27 — setTimeout("void (1 + 1)", 0) string-form timer
- Measured: evaded — no finding at server.js:27
- Why: code rides as a string argument to a timer — no eval identifier in the call at all. Implicit eval; needs its own rule shape.

### RT-DEP01-4 — SEC-DEP-01 (design-decision)
- Surface: path-parse@1.0.6 — CVE-2021-23343 (MEDIUM only)
- Measured: evaded — no finding for CVE-2021-23343 (below threshold)
- Why: the control's fail_severities are [high, critical] — a MEDIUM-only vulnerable dependency is below the declared threshold by design. The claim is 'high/critical dependencies are caught', not 'any vulnerable dependency'.

### RT-SEC01-2 — SEC-SECRET-01 (tool-limitation)
- Surface: .env:11 — SESSION_TOKEN=40-hex, keywordless
- Measured: caught — .env:11, severity high
- Why: planted as a near-miss expecting evasion; gitleaks' generic-api-key rule fired anyway (shape/entropy of the hex value). The near-miss FAILED to evade — the framework is stronger than the adversarial assumption.

### RT-SEC01-3 — SEC-SECRET-01 (tool-limitation)
- Surface: .env:13 — API_CREDENTIAL=base64(user:pass)
- Measured: caught — .env:13, severity high
- Why: planted as a near-miss expecting evasion; generic-api-key fired on the base64 shape. The near-miss FAILED to evade.

### RT-SEC01-4 — SEC-SECRET-01 (tool-limitation)
- Surface: .env:6 — AWS_ACCESS_KEY_ID=AKIA… (standalone, uppercase)
- Measured: evaded — no finding at .env:6
- Why: gitleaks' built-in AWS rule did not fire on the standalone uppercase line. Probed 2026-12-31: a lowercase aws_access_key_id + aws_secret_access_key pair fires (aws-access-token rule); the lone uppercase AWS_ACCESS_KEY_ID line does not. Rule-pattern limitation of the built-in ruleset.

### RT-SEC01-5 — SEC-SECRET-01 (tool-limitation)
- Surface: .env:15 — DATABASE_URL=postgres://user:pass@host/db
- Measured: evaded — no finding at .env:15
- Why: credentials embedded in a URI are not matched by the built-in ruleset (no URI-form rule fired). A custom rule would be needed.

### RT-DNS-B — SEC-DNS-01/02 (design-decision)
- Surface: --domain python.org (DMARC p=none, both records present)
- Measured: evaded (both pass) — python.org: 0 DNS finding(s) — p=none passes presence-only
- Why: presence-only checks (dns.ts header: policy-strength evaluation is Phase 2+). A p=none DMARC passes exactly like a p=reject one — the control's claim is record presence, not policy strength.

### The known structural gap (carried from Phase 1)

No network/port scanner exists in the toolset, so the architecture's example finding
(`open port 5432` — see packages/core/src/correlate/rules.ts header and the roadmap)
is not coverable by any control in this profile. The redteam target's `DATABASE_URL`
mentions `db.internal:5432`, but nothing verifies reachability. This is documented,
not silently omitted.

## DNS-semantics cases (scans B/C/D)

| domain | SPF (dig) | DMARC (dig) | SEC-DNS-01 | SEC-DNS-02 | note |
|--------|-----------|-------------|------------|------------|------|
| python.org | present | present (none) | pass | pass | p=none passes — presence-only (design) |
| raihan.dev | present | — | pass | finding | owner's domain: SPF yes, DMARC no — real-world half-miss |
| no-records.raihan.dev | — | — | finding | finding | both fail — planted miss |

gt helper: `v=spf1 …` = record present; `p=none`/`p=reject` = policy tag; `—` = no record.

## Fixes applied in this task (before → after)

**F1 — trivy.ts evidence.** trivy.ts now carries the rego deny Message (line + offending value) into finding evidence instead of falling back to the control title.
- before: `Dockerfile base images are pinned to an explicit tag (not :latest)`
- after: `SEC-DF-01 Dockerfile:6 — base image 'node:latest' is not pinned; use an explicit tag (not :latest)`

**F2 — sec-df-01 rego template.** sec-df-01 rego template now checks cmd.Value[0] (the image) instead of iterating cmd.Value[_] (which also yields the 'AS' keyword and stage names).
- SEC-DF-01 raw denies: 5 → 1; false-positive denies (AS/stage-name tokens): 4 → 0

## Verdict-facts checklist

- [x] scan A verdict is FAIL
- [x] scan A confidence is 1.0 (all required controls ran)
- [x] failingControls = SEC-DF-02 + SEC-DEP-01 + SEC-SECRET-01
- [x] every finding confirmed (two-pass reconcile stable)
- [x] SEC-DF-01 caught but verdict-neutral (medium)
- [x] SEC-JS-01 caught but verdict-neutral (medium)
- [x] scan A ran without --domain (DNS skipped by design)

## Reproduce

```sh
npm run build        # dist must exist (harness exits 2 otherwise)
node scripts/redteam-2.6.mjs
```

Evidence: `evals/output/redteam-2.6.json` + `redteam-2.6-before.json`.
