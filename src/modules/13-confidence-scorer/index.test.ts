import assert from "node:assert/strict";
import { test } from "node:test";
import type { PatchContext, VulnerabilityFinding } from "../../core/types.js";
import { calculateConfidenceScore, confidenceScorerPlugin, confidenceTier } from "./index.js";

test("confidence tiers have clear boundaries", () => {
  assert.equal(confidenceTier(90), "verified-high");
  assert.equal(confidenceTier(89), "review-recommended");
  assert.equal(confidenceTier(70), "review-recommended");
  assert.equal(confidenceTier(69), "blocked-low");
});

test("fully passing signals calculate a deterministic verified-high score", () => {
  const result = calculateConfidenceScore(
    [{ passed: true, targetResolved: true, introducedCount: 0 }],
    [{ ruleId: "RULE-1", passed: true, beforePatchedVulnerable: true, afterPatchedBlocked: true }],
    [{ passed: true, failedTests: 0 }],
    0,
  );
  assert.equal(result.score, 100);
});

test("critical replay failure blocks PR creation", async () => {
  const finding: VulnerabilityFinding = {
    ruleId: "RULE-1",
    severity: "critical",
    filePath: "src/a.js",
    startLine: 10,
    endLine: 10,
    message: "critical sink",
    scannerSource: "semgrep",
  };
  const context: PatchContext = {
    cwd: "/tmp",
    args: [],
    env: {},
    data: {
      vulnerabilityFindings: [finding],
      postFixScanResults: [{ passed: true, targetResolved: true, introducedCount: 0 }],
      exploitReplayResults: [{ ruleId: "RULE-1", passed: false, beforePatchedVulnerable: true, afterPatchedBlocked: false }],
      regressionTestResults: [{ passed: true, failedTests: 0 }],
      retryAttemptRecords: [],
    },
  };
  const result = await confidenceScorerPlugin.run(context);
  assert.equal(result.ok, false);
  assert.equal(context.data["blockPrCreation"], true);
  const scores = context.data["confidenceScoreResults"] as readonly { readonly blockPrCreation: boolean; readonly score: number }[];
  assert.equal(scores[0]?.blockPrCreation, true);
  assert.equal((scores[0]?.score ?? 100) < 70, true);
});

test("failed regression suite blocks PR creation", async () => {
  const finding: VulnerabilityFinding = {
    ruleId: "RULE-2",
    severity: "high",
    filePath: "src/b.js",
    startLine: 20,
    endLine: 20,
    message: "sink",
    scannerSource: "semgrep",
  };
  const context: PatchContext = {
    cwd: "/tmp",
    args: [],
    env: {},
    data: {
      vulnerabilityFindings: [finding],
      postFixScanResults: [{ passed: true, targetResolved: true, introducedCount: 0 }],
      exploitReplayResults: [{ ruleId: "RULE-2", passed: true, beforePatchedVulnerable: true, afterPatchedBlocked: true }],
      regressionTestResults: [{ passed: false, failedTests: 2 }],
    },
  };
  await confidenceScorerPlugin.run(context);
  assert.equal(context.data["blockPrCreation"], true);
});
