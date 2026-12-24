// Fixed variant — the compiled TOY-JS-01 semgrep rule must come back CLEAN.
// eval() replaced with JSON.parse.
function handleRequest(req) {
  return JSON.parse(req.query.expr);
}

module.exports = { handleRequest };
