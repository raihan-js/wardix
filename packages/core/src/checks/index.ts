import type { Finding } from "../types";

// Phase 1.2: subprocess runners (trivy / osv-scanner / gitleaks / dns tools)
// with JSON/SARIF parsers. Scaffold: interface only (docs/07 task 1.2).

export interface CheckRunner {
  readonly id: string;
  run(target: string): Promise<Finding[]>;
}
