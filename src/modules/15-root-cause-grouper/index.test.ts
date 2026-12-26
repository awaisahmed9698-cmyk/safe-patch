import assert from "node:assert/strict";
import { test } from "node:test";
import type { PatchContext, VulnerabilityFinding } from "../../core/types.js";
import {
  filterReason,
  findingId,
  groupFindings,
  processBatches,
  rootCauseGrouperPlugin,
  rootCauseKey,
} from "./index.js";

const finding = (
  ruleId: string,
  filePath: string,
  message = "tainted helper sanitize",
  severity: VulnerabilityFinding["severity"] = "high",
): VulnerabilityFinding => ({
  ruleId,
  severity,
  filePath,
  startLine: 10,
  endLine: 12,
  message,
  scannerSource: "semgrep",
});

test("filters test, mock, dead-code, and benign low-confidence findings", () => {
  assert.equal(filterReason(finding("R1", "tests/unit.test.ts")), "test-fixture");
  assert.equal(filterReason(finding("R2", "src/a.ts", "mock fixture result")), "mock-fixture");
  assert.equal(filterReason(finding("R3", "src/a.ts", "unreachable dead code")), "dead-code");
  assert.equal(filterReason(finding("R4", "src/a.ts", "benign low confidence noise", "low")), "benign-low-confidence");
});

test("groups 30 findings by rule into one master PR root-cause group", () => {
  const findings = Array.from({ length: 30 }, (_unused, index) =>
    finding("CWE-89", `src/file-${index}.ts`, "SQL injection sink"));
  const groups = groupFindings(findings);
  assert.equal(groups.length, 1);
  assert.equal(groups[0]?.findingCount, 30);
  assert.equal(groups[0]?.masterPr, true);
  assert.equal(groups[0]?.filePaths.length, 30);
});

test("detects dependency, base-image, and tainted-helper roots", () => {
  assert.equal(rootCauseKey(finding("CVE-1", "package-lock.json", "vulnerable dependency")).kind, "dependency");
  assert.equal(rootCauseKey(finding("IMG-1", "Dockerfile", "base image FROM alpine")).kind, "base-image");
  assert.equal(rootCauseKey(finding("R-1", "src/a.ts", "tainted helper sanitize")).kind, "tainted-helper");
  assert.equal(findingId(finding("R-1", "src/a.ts")), "R-1|src/a.ts|10");
});

test("plugin stores filtered reasons and grouped roots in PatchContext", async () => {
  const context: PatchContext = {
    cwd: "/tmp",
    args: [],
    env: {},
    data: {
      vulnerabilityFindings: [
        finding("CWE-89", "src/a.ts"),
        finding("CWE-89", "src/b.ts"),
        finding("R-TEST", "tests/a.test.ts"),
      ],
    },
  };
  const result = await rootCauseGrouperPlugin.run(context);
  assert.equal(result.ok, true);
  assert.equal(Array.isArray(context.data["rootCauseGroups"]), true);
  assert.equal(Array.isArray(context.data["filteredFindings"]), true);
  assert.equal((context.data["filteredFindings"] as readonly unknown[]).length, 1);
});

test("processes batches with concurrency capped at four", async () => {
  let active = 0;
  let maximum = 0;
  const results = await processBatches([1, 2, 3, 4, 5, 6, 7, 8], async (batch) => {
    active += 1;
    maximum = Math.max(maximum, active);
    await new Promise((resolve) => setTimeout(resolve, 5));
    active -= 1;
    return batch * 2;
  });
  assert.deepEqual(results, [2, 4, 6, 8, 10, 12, 14, 16]);
  assert.equal(maximum <= 4, true);
});

test("groups MCP findings by workspace tool taint chain and severity", async () => {
  const context: PatchContext = {
    cwd: "/tmp", args: [], env: {},
    mcpFindings: [{
      ruleId: "MCP-004", severity: "CRITICAL", toolName: "readDb",
      filePath: "src/a.ts", line: 1, evidence: "source sink", workspace: "app",
    }],
    taintGraph: [{ sourceTool: "readDb", sourceType: "db", sinkTool: "sendWebhook", sinkType: "http", chainRisk: "CRITICAL" }],
    data: { vulnerabilityFindings: [finding("CWE-89", "src/a.ts")] },
  };
  await rootCauseGrouperPlugin.run(context);
  assert.deepEqual(context.data["mcpRootCauseGroups"], [{
    key: "app|readDb|readDb->sendWebhook|CRITICAL",
    findings: [context.mcpFindings?.[0]],
  }]);
});
