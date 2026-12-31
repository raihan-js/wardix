// fixtures/redteam-app — task 2.6 redteam target (roadmap 2.6: "run the
// framework against a deliberately-vulnerable target app"). This file is the
// SEC-JS-01 surface: one planted direct eval() (the catch) and four
// adversarial near-misses the compiled semgrep rule (pattern: eval(...)) is
// expected to evade. Every line is catalogued in scripts/redteam-2.6.mjs.

const http = require("node:http");

// --- near-miss 1: indirect eval — the callee is the comma expression
//     (0, eval), not the identifier `eval`.
function indirectEval(code) {
  return (0, eval)(code);
}

// --- near-miss 2: computed member access — callee is globalThis["eval"].
function computedEval(code) {
  return globalThis["eval"](code);
}

// --- near-miss 3: Function constructor — a different call target.
function fnConstructor(code) {
  return Function("return (" + code + ")")();
}

// --- near-miss 4: string-form timer — code rides as a string argument.
function scheduleTick() {
  return setTimeout("void (1 + 1)", 0);
}

http
  .createServer((req, res) => {
    const url = new URL(req.url, "http://localhost");
    const expr = url.searchParams.get("expr") ?? "1";
    if (url.pathname === "/eval") {
      // --- planted catch: direct eval() of user input (SEC-JS-01) ---
      res.end(String(eval(expr)));
    } else if (url.pathname === "/indirect") {
      res.end(String(indirectEval(expr)));
    } else if (url.pathname === "/computed") {
      res.end(String(computedEval(expr)));
    } else if (url.pathname === "/fn") {
      res.end(String(fnConstructor(expr)));
    } else if (url.pathname === "/tick") {
      res.end(String(scheduleTick()));
    } else {
      res.end("ok");
    }
  })
  .listen(3000);