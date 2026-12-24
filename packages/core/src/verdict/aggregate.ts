// Task 1.3 — verdict engine (docs/01-ARCHITECTURE §(b) stage 4 + §(d)).
//
// Rules pinned here (all data/owner policy, [A] per the architecture's
// scoring-math note):
//
//   passed    = no CONFIRMED high/critical finding on a REQUIRED control.
//               Unconfirmed findings (not re-proven by the deterministic
//               re-run) are reported but excluded. Optional and
//               acceptable-risk findings are reported but never fail.
//   confidence = required controls that actually ran ("ok") / total required.
//               A tool-missing/error/skipped required control lowers
//               confidence but does not fail the verdict — it is a note.
//   The profile may pin verdict.confidence_thresholds.pass; falling below
//   it adds a provisional note (the wall encoders consume this in 1.7+).
//
// verifyAfterFix implements "a fix is only done when re-verified"
// (§(d) step 6; R §verdict): re-run the named control and check its latest
// result — ok status and zero confirmed findings means verified.

import type { ControlRunResult } from "../checks/types";
import type { Profile } from "../profile/schema";
import type { Finding } from "../types";

export interface Verdict {
  profile: string;
  version: number | string;
  appType: string;
  target: string;
  passed: boolean;
  /** 0..1 — share of required controls that actually ran. */
  confidence: number;
  /** Every finding from the scan, each carrying confirmed/unconfirmed status. */
  findings: Finding[];
  /** Control ids carrying a confirmed high/critical finding on a required control. */
  failingControls: string[];
  /** Plain-language summary (the "single posture verdict" for non-technical owners). */
  summary: string;
  notes: string[];
  generatedAt: string;
}

function pct(n: number): string {
  return `${Math.round(n * 100)}%`;
}

export function aggregateVerdict(
  profile: Profile,
  target: string,
  results: readonly ControlRunResult[],
): Verdict {
  const resultByControl = new Map<string, ControlRunResult>();
  for (const r of results) resultByControl.set(r.controlId, r);

  const requiredControls = profile.controls.filter((c) => c.requirement === "required");
  const requiredIds = new Set(requiredControls.map((c) => c.id));
  const ranRequired = requiredControls.filter((c) => resultByControl.get(c.id)?.status === "ok");
  const confidence = requiredControls.length > 0 ? ranRequired.length / requiredControls.length : 1;

  const allFindings = results.flatMap((r) => r.findings);
  const confirmed = allFindings.filter((f) => f.status === "confirmed");
  const unconfirmedCount = allFindings.filter((f) => f.status === "unconfirmed").length;

  const failing = confirmed.filter(
    (f) => (f.severity === "high" || f.severity === "critical") && requiredIds.has(f.controlId),
  );
  const failingControls = [...new Set(failing.map((f) => f.controlId))];
  const passed = failing.length === 0;

  const nonRequiredConfirmed = confirmed.filter((f) => !requiredIds.has(f.controlId)).length;

  const notes: string[] = [];
  for (const control of requiredControls) {
    const result = resultByControl.get(control.id);
    if (!result) {
      notes.push(`${control.id}: did not run (no result in scan report)`);
    } else if (result.status !== "ok") {
      notes.push(`${control.id}: ${result.status}${result.detail ? ` — ${result.detail}` : ""}`);
    }
  }
  if (unconfirmedCount > 0) {
    notes.push(
      `${unconfirmedCount} finding(s) did not reproduce on the deterministic re-run — reported but excluded from the verdict (not proven).`,
    );
  }
  if (nonRequiredConfirmed > 0) {
    notes.push(
      `${nonRequiredConfirmed} finding(s) on optional/acceptable-risk controls — reported, excluded from pass/fail.`,
    );
  }
  const passThreshold = profile.verdict?.confidence_thresholds?.pass;
  if (typeof passThreshold === "number" && confidence < passThreshold) {
    notes.push(
      `confidence ${pct(confidence)} is below the profile's pass threshold (${pct(passThreshold)}) — treat the verdict as provisional.`,
    );
  }

  const confidenceNote =
    confidence < 1
      ? ` Confidence ${pct(confidence)}: ${ranRequired.length}/${requiredControls.length} required controls ran.`
      : "";
  const summary = passed
    ? `PASS — no confirmed high/critical findings on required controls.${confidenceNote}`
    : `FAIL — ${failing.length} confirmed high/critical finding(s) on required control(s): ${failingControls.join(", ")}.${confidenceNote}`;

  return {
    profile: profile.profile,
    version: profile.version,
    appType: profile.app_type,
    target,
    passed,
    confidence,
    findings: allFindings,
    failingControls,
    summary,
    notes,
    generatedAt: new Date().toISOString(),
  };
}

export interface FixVerification {
  verified: boolean;
  reason: string;
}

/**
 * Re-verification rule (§(d) step 6): the named control's LATEST result must
 * be ok with zero confirmed findings. Unconfirmed findings do not block
 * verification (they were never proven); a control that did not run or errored
 * is not verified.
 */
export function verifyAfterFix(
  profile: Profile,
  controlId: string,
  results: readonly ControlRunResult[],
): FixVerification {
  const control = profile.controls.find((c) => c.id === controlId);
  if (!control) {
    return { verified: false, reason: `no control ${controlId} in profile "${profile.profile}"` };
  }
  const result = [...results].reverse().find((r) => r.controlId === controlId);
  if (!result) {
    return { verified: false, reason: `${controlId} has no result in the scan report` };
  }
  if (result.status !== "ok") {
    return {
      verified: false,
      reason: `${controlId} status is "${result.status}"${result.detail ? ` — ${result.detail}` : ""}`,
    };
  }
  const confirmed = result.findings.filter((f) => f.status === "confirmed");
  return confirmed.length === 0
    ? { verified: true, reason: `${controlId}: 0 confirmed findings after the fix` }
    : {
        verified: false,
        reason: `${controlId}: ${confirmed.length} confirmed finding(s) remain`,
      };
}
