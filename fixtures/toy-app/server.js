// Toy app — Phase 0.5 semgrep compile target (docs/07 spike 0.5).
// Deliberately BAD: eval() on a string built from user input.
// The compiled TOY-JS-01 semgrep rule must FLAG this file.
const { exec } = require("child_process");

function handleRequest(req) {
  // BAD: user input interpreted as code
  return eval(req.query.expr);
}

module.exports = { handleRequest };
