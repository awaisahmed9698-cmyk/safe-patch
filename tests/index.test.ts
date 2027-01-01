import assert from "node:assert/strict";
import { test } from "node:test";
import { buildTaintTraces } from "../src/modules/05-ast-pinpointer/index.js";
import { groupFindings } from "../src/modules/15-root-cause-grouper/index.js";
import { renderEvidenceRepairPlanMarkdown, synthesizeEvidenceRepairPlan } from "../src/modules/06-owasp-fixer/index.js";
import { generateRegressionTest } from "../src/modules/11-exploit-replay/index.js";
import type { VulnerabilityFinding } from "../src/core/types.js";
import { discoverSupportedFiles } from "../src/core/orchestrator.js";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

test("orchestrator recursively discovers supported subfolder files", async () => {
  const root = mkdtempSync(join(tmpdir(), "safe-patch-orchestrator-"));
  mkdirSync(join(root, "src", "api"), { recursive: true });
  mkdirSync(join(root, "node_modules", "ignored"), { recursive: true });
  writeFileSync(join(root, "src", "api", "users.js"), "const x = 1;");
  writeFileSync(join(root, "package.json"), "{}");
  writeFileSync(join(root, "node_modules", "ignored", "bad.js"), "const x = 1;");
  const files = await discoverSupportedFiles(root);
  assert.ok(files.some((file) => file.endsWith(join("src", "api", "users.js"))));
  assert.ok(files.some((file) => file.endsWith("package.json")));
  assert.ok(!files.some((file) => file.includes("node_modules")));
});

test("extracts source-to-sink taint traces and architectural root-cause groups", () => {
  const traces = buildTaintTraces([{
    filePath: "src/a.ts",
    language: "typescript",
    text: "const input = req.query.url;\nconst target = input;\nfetch(target);",
  }]);
  assert.equal(traces.length > 0, true);
  const finding: VulnerabilityFinding = {
    ruleId: "SSRF-1",
    severity: "high",
    filePath: "src/a.ts",
    startLine: 3,
    endLine: 3,
    message: "SSRF fetch sink",
    scannerSource: "semgrep",
  };
  const groups = groupFindings([finding], traces);
  assert.equal(groups.some((group) => group.rootCauseKind === "architectural-root-cause"), true);
});

test("generates a structured EvidenceRepairPlan and Markdown summary", () => {
  const finding: VulnerabilityFinding = {
    ruleId: "SQL-1",
    severity: "high",
    filePath: "src/db.ts",
    startLine: 2,
    endLine: 2,
    message: "SQL injection sink",
    scannerSource: "semgrep",
  };
  const plan = synthesizeEvidenceRepairPlan(finding, {
    filePath: "src/db.ts",
    language: "typescript",
    vulnerableStartLine: 2,
    vulnerableEndLine: 2,
    blockStartLine: 1,
    blockEndLine: 3,
    sliceStartLine: 1,
    sliceEndLine: 3,
    text: "const input = req.query.id;\ndb.query(input);\n",
  }, [], "const input = req.query.id;\ndb.query(input);", "STANDARD");
  assert.match(plan.fixStrategy, /parameterized|prepared/i);
  assert.equal(plan.verificationCriteria.exploitInputMustFail.length > 0, true);
  assert.match(renderEvidenceRepairPlanMarkdown(plan), /Evidence Repair Plan/);
});

test("generates framework-matched permanent regression tests", () => {
  const finding: VulnerabilityFinding = {
    ruleId: "SQL-1",
    severity: "high",
    filePath: "src/db.ts",
    startLine: 2,
    endLine: 2,
    message: "SQL injection",
    scannerSource: "semgrep",
  };
  const nodeTest = generateRegressionTest(finding, "node:test", "' OR 1=1 --", "123");
  assert.match(nodeTest.filePath, /^tests\/security\/safe-patch-.*\.test\.ts$/);
  assert.match(nodeTest.source, /node:test/);
  assert.match(nodeTest.source, /blocks exploit|exploit/);
  const pytest = generateRegressionTest(finding, "pytest", "' OR 1=1 --", "123");
  assert.match(pytest.filePath, /\.test\.py$/);
  assert.match(pytest.source, /blocks_exploit/);
  assert.match(pytest.source, /allows_benign/);
});
