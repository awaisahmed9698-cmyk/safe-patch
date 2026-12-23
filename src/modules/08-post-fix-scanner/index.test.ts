import assert from "node:assert/strict";
import { test } from "node:test";
import type { PatchContext, PostFixScanResult, VulnerabilityFinding } from "../../core/types.js";
import {
  evaluatePostFix,
  parseJsonBuffer,
  postFixScannerPlugin,
  semgrepFindingIds,
  trivyFindingIds,
} from "./index.js";

test("parses Semgrep and Trivy JSON finding identifiers", () => {
  assert.deepEqual(semgrepFindingIds({
    results: [{ check_id: "RULE-A" }, { check_id: "RULE-B" }],
  }), ["RULE-A", "RULE-B"]);
  assert.deepEqual(trivyFindingIds({
    Results: [{ Vulnerabilities: [{ VulnerabilityID: "CVE-1" }, { VulnerabilityID: "CVE-2" }] }],
  }), ["CVE-1", "CVE-2"]);
  assert.equal(parseJsonBuffer("{bad") === undefined, true);
});

test("target resolution and introduced finding checks", () => {
  assert.deepEqual(
    evaluatePostFix("semgrep", "RULE-A", ["RULE-B"], ["RULE-A", "RULE-C"]),
    {
      scanner: "semgrep",
      targetRuleId: "RULE-A",
      targetResolved: true,
      introducedCount: 1,
      findingCount: 1,
      passed: false,
    } satisfies PostFixScanResult,
  );
  assert.equal(evaluatePostFix("trivy", "CVE-1", [], ["CVE-1"]).passed, true);
});

test("plugin evaluates RAM reports and stores typed results", async () => {
  const finding: VulnerabilityFinding = {
    ruleId: "RULE-A",
    severity: "high",
    filePath: "src/a.js",
    startLine: 1,
    endLine: 1,
    message: "unsafe",
    scannerSource: "semgrep",
  };
  const context: PatchContext = {
    cwd: "/tmp",
    args: [],
    env: {},
    data: {
      vulnerabilityFindings: [finding],
      targetRuleId: "RULE-A",
      generatedPatches: [{ filePath: "src/a.js", replacementText: "function safe() { return 1; }" }],
      semgrepReport: JSON.stringify({ results: [] }),
      trivyReport: JSON.stringify({ Results: [] }),
    },
  };
  const result = await postFixScannerPlugin.run(context);
  assert.equal(result.ok, true);
  assert.equal(Array.isArray(context.data["postFixScanResults"]), true);
  assert.equal((context.data["postFixScanResults"] as readonly PostFixScanResult[]).length, 2);
});
