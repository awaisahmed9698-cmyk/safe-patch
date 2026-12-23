import type {
  ConfidenceScoreResult,
  ConfidenceTier,
  PatchContext,
  PluginResult,
  SafePatchPlugin,
  VulnerabilityFinding,
} from "../../core/types.js";

interface PostFixSignal {
  readonly passed: boolean;
  readonly targetResolved: boolean;
  readonly introducedCount: number;
}

interface ReplaySignal {
  readonly ruleId: string;
  readonly passed: boolean;
  readonly beforePatchedVulnerable: boolean;
  readonly afterPatchedBlocked: boolean;
}

interface RegressionSignal {
  readonly passed: boolean;
  readonly failedTests: number;
}

interface RetrySignal {
  readonly patchId: string;
  readonly failedCheck: "post-fix" | "exploit-replay" | "regression";
  readonly outcome: "retry" | "passed" | "retry-cap-reached";
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function parsePostFix(value: unknown): PostFixSignal[] {
  if (!Array.isArray(value)) return [];
  return value.flatMap((item) => isRecord(item) &&
    typeof item["passed"] === "boolean" &&
    typeof item["targetResolved"] === "boolean" &&
    typeof item["introducedCount"] === "number"
    ? [{ passed: item["passed"], targetResolved: item["targetResolved"], introducedCount: item["introducedCount"] }]
    : []);
}

function parseReplay(value: unknown): ReplaySignal[] {
  if (!Array.isArray(value)) return [];
  return value.flatMap((item) => isRecord(item) &&
    typeof item["ruleId"] === "string" &&
    typeof item["passed"] === "boolean" &&
    typeof item["beforePatchedVulnerable"] === "boolean" &&
    typeof item["afterPatchedBlocked"] === "boolean"
    ? [{
      ruleId: item["ruleId"],
      passed: item["passed"],
      beforePatchedVulnerable: item["beforePatchedVulnerable"],
      afterPatchedBlocked: item["afterPatchedBlocked"],
    }]
    : []);
}

function parseRegression(value: unknown): RegressionSignal[] {
  if (!Array.isArray(value)) return [];
  return value.flatMap((item) => isRecord(item) &&
    typeof item["passed"] === "boolean" &&
    typeof item["failedTests"] === "number"
    ? [{ passed: item["passed"], failedTests: item["failedTests"] }]
    : []);
}

function parseRetries(value: unknown): RetrySignal[] {
  if (!Array.isArray(value)) return [];
  return value.flatMap((item) => isRecord(item) &&
    typeof item["patchId"] === "string" &&
    (item["failedCheck"] === "post-fix" || item["failedCheck"] === "exploit-replay" || item["failedCheck"] === "regression") &&
    (item["outcome"] === "retry" || item["outcome"] === "passed" || item["outcome"] === "retry-cap-reached")
    ? [{ patchId: item["patchId"], failedCheck: item["failedCheck"], outcome: item["outcome"] }]
    : []);
}

function parseFindings(value: unknown): VulnerabilityFinding[] {
  if (!Array.isArray(value)) return [];
  return value.flatMap((item) => isRecord(item) &&
    typeof item["ruleId"] === "string" &&
    typeof item["severity"] === "string" &&
    typeof item["filePath"] === "string" &&
    typeof item["startLine"] === "number" &&
    typeof item["endLine"] === "number" &&
    typeof item["message"] === "string" &&
    typeof item["scannerSource"] === "string"
    ? [item as unknown as VulnerabilityFinding]
    : []);
}

export function confidenceTier(score: number): ConfidenceTier {
  if (score >= 90) return "verified-high";
  if (score >= 70) return "review-recommended";
  return "blocked-low";
}

export function calculateConfidenceScore(
  postFix: readonly PostFixSignal[],
  replay: readonly ReplaySignal[],
  regression: readonly RegressionSignal[],
  retryCount: number,
): { readonly score: number; readonly reasons: readonly string[] } {
  let score = 50;
  const reasons: string[] = [];
  if (postFix.length === 0) {
    reasons.push("Post-fix rescans unavailable: -15");
    score -= 15;
  } else if (postFix.every((signal) => signal.passed && signal.targetResolved && signal.introducedCount === 0)) {
    reasons.push("Post-fix rescans resolved targets and introduced zero findings: +20");
    score += 20;
  } else {
    reasons.push("Post-fix rescan did not fully pass: -20");
    score -= 20;
  }

  if (replay.length === 0) {
    reasons.push("Exploit replay proofs unavailable: -15");
    score -= 15;
  } else if (replay.every((signal) => signal.passed && signal.beforePatchedVulnerable && signal.afterPatchedBlocked)) {
    reasons.push("Exploit replay proved vulnerable-before and blocked-after: +20");
    score += 20;
  } else {
    reasons.push("Exploit replay proof is incomplete or failed: -25");
    score -= 25;
  }

  if (regression.length === 0) {
    reasons.push("Regression suite results unavailable: -15");
    score -= 15;
  } else if (regression.every((signal) => signal.passed && signal.failedTests === 0)) {
    reasons.push("Regression suites passed with no failures: +15");
    score += 15;
  } else {
    reasons.push("Regression suites failed: -30");
    score -= 30;
  }

  if (retryCount > 0) {
    const penalty = Math.min(15, retryCount * 5);
    reasons.push(`${retryCount} retry attempt(s): -${penalty}`);
    score -= penalty;
  } else {
    reasons.push("No retries required: +10");
    score += 10;
  }

  return { score: Math.max(0, Math.min(100, score)), reasons };
}

export const confidenceScorerPlugin: SafePatchPlugin = {
  id: "13-confidence-scorer",
  name: "13-confidence-scorer",
  async run(context: PatchContext): Promise<PluginResult> {
    const findings = parseFindings(context.data["vulnerabilityFindings"]);
    const postFix = parsePostFix(context.data["postFixScanResults"]);
    const replay = parseReplay(context.data["exploitReplayResults"]);
    const regression = parseRegression(context.data["regressionTestResults"]);
    const retries = parseRetries(context.data["retryAttemptRecords"]);
    if (findings.length === 0) return { ok: false, error: "vulnerabilityFindings is required" };

    const results: ConfidenceScoreResult[] = [];
    for (const finding of findings) {
      const patchId = `${finding.ruleId}|${finding.filePath}|${finding.startLine}`;
      const patchRetries = retries.filter((retry) => retry.patchId === patchId || retry.patchId === `${finding.ruleId}-${finding.filePath}-${finding.startLine}`);
      const replayForFinding = replay.filter((signal) => signal.ruleId === finding.ruleId);
      const calculated = calculateConfidenceScore(postFix, replayForFinding, regression, patchRetries.length);
      const criticalReplayFailed = finding.severity === "critical" && replayForFinding.length > 0 &&
        replayForFinding.some((signal) => !signal.passed || !signal.beforePatchedVulnerable || !signal.afterPatchedBlocked);
      const regressionFailed = regression.some((signal) => !signal.passed || signal.failedTests > 0);
      const blockPrCreation = criticalReplayFailed || regressionFailed;
      const resultReasons = [...calculated.reasons];
      if (blockPrCreation) {
        resultReasons.push("PR creation blocked by critical exploit replay or failed regression tests");
      }
      results.push({
        patchId,
        score: blockPrCreation ? Math.min(calculated.score, 69) : calculated.score,
        tier: blockPrCreation ? "blocked-low" : confidenceTier(calculated.score),
        blockPrCreation,
        reasons: Object.freeze(resultReasons),
      });
    }

    context.data["confidenceScoreResults"] = results;
    context.data["blockPrCreation"] = results.some((result) => result.blockPrCreation);
    return results.some((result) => result.blockPrCreation)
      ? { ok: false, error: "Confidence gate blocked PR creation" }
      : { ok: true, output: `Calculated ${results.length} confidence score(s)` };
  },
};
