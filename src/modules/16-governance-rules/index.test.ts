import assert from "node:assert/strict";
import { test } from "node:test";
import type { GovernancePolicy, PatchContext, RootCauseGroup, VulnerabilityFinding } from "../../core/types.js";
import { evaluateGovernance, governanceRulesPlugin, parsePolicyDocument } from "./index.js";

const policy: GovernancePolicy = {
  protectedPaths: ["infra/protected"],
  protectedBranches: ["main"],
  autoPrSeverities: ["medium", "low"],
  humanApprovalSeverities: ["critical", "high"],
  minimumConfidenceBySeverity: { critical: 90, high: 80, medium: 70 },
  excludedRules: ["RULE-X"],
  excludedPaths: ["fixtures"],
  maxPrBatch: 10,
};

const finding: VulnerabilityFinding = {
  ruleId: "RULE-A",
  severity: "medium",
  filePath: "src/a.ts",
  startLine: 10,
  endLine: 10,
  message: "sink",
  scannerSource: "semgrep",
};

const group: RootCauseGroup = {
  rootCauseKey: "rule:RULE-A",
  rootCauseKind: "rule",
  findingCount: 1,
  filePaths: ["src/a.ts"],
  findingIds: ["RULE-A|src/a.ts|10"],
  masterPr: false,
};

test("parses RAM YAML-like policy and object policy", () => {
  assert.equal(parsePolicyDocument(policy)?.maxPrBatch, 10);
  const parsed = parsePolicyDocument("protectedPaths:\n  - infra/protected\nautoPrSeverities:\n  - high\n");
  assert.equal(parsed !== undefined, true);
  assert.deepEqual(parsed?.protectedPaths, ["infra/protected"]);
});

test("auto-PR, human approval, and protected policy decisions", () => {
  const approved = evaluateGovernance(policy, group, [finding], [{
    patchId: "RULE-A|src/a.ts|10",
    score: 75,
    tier: "review-recommended",
    blockPrCreation: false,
    reasons: [],
  }], "feature/x", 1);
  assert.equal(approved.state, "approved-for-pr");

  const protectedDecision = evaluateGovernance(policy, group, [finding], [], "main", 1);
  assert.equal(protectedDecision.state, "blocked-by-policy");
  assert.equal(protectedDecision.reasons.includes("protected branch"), true);
});

test("excluded rules and batch limits block policy decisions", () => {
  const excluded = { ...group, rootCauseKey: "rule:RULE-X", findingIds: ["RULE-X|src/a.ts|10"] };
  const decision = evaluateGovernance(policy, excluded, [{ ...finding, ruleId: "RULE-X" }], [], "feature/x", 11);
  assert.equal(decision.state, "blocked-by-policy");
  assert.equal(decision.reasons.includes("excluded rule"), true);
  assert.equal(decision.reasons.includes("max PR batch exceeded"), true);
});

test("plugin stores governance decisions in PatchContext", async () => {
  const context: PatchContext = {
    cwd: "/tmp",
    args: [],
    env: { SAFE_PATCH_BRANCH: "feature/x" },
    data: {
      safepatchPolicy: policy,
      rootCauseGroups: [group],
      vulnerabilityFindings: [finding],
      confidenceScoreResults: [{
        patchId: "RULE-A|src/a.ts|10",
        score: 75,
        tier: "review-recommended",
        blockPrCreation: false,
        reasons: [],
      }],
    },
  };
  const result = await governanceRulesPlugin.run(context);
  assert.equal(result.ok, true);
  assert.equal(Array.isArray(context.data["governanceDecisions"]), true);
});
