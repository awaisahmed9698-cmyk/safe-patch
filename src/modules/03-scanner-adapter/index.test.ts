import assert from "node:assert/strict";
import { test } from "node:test";
import { mkdtempSync, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { PatchContext } from "../../core/types.js";
import {
  discoverWorkspaces,
  exportSarif,
  parseSarif,
  parseSecurityJson,
  parseScannerReport,
  rankTop25,
  scanMcpRepository,
  scannerAdapterPlugin,
} from "./index.js";

test("parses SARIF 2.1.0 into normalized findings", () => {
  const sarif = {
    version: "2.1.0",
    runs: [{
      results: [{
        ruleId: "JS-123",
        level: "error",
        message: { text: "Unsafe sink" },
        locations: [{
          physicalLocation: {
            artifactLocation: { uri: "src/app.js" },
            region: { startLine: 12, endLine: 14 },
          },
        }],
      }],
    }],
  };
  assert.deepEqual(parseSarif(sarif, "codeql"), [{
    ruleId: "JS-123",
    severity: "critical",
    filePath: "src/app.js",
    startLine: 12,
    endLine: 14,
    message: "Unsafe sink",
    scannerSource: "codeql",
  }]);
});

test("exports valid SARIF 2.1.0 structure", () => {
  const sarif = exportSarif([{
    ruleId: "MCP-001",
    severity: "critical",
    filePath: "mcp.config.json",
    startLine: 3,
    message: "Hidden prompt injection",
  }]);
  assert.equal(sarif["version"], "2.1.0");
  assert.equal(sarif["$schema"], "https://json.schemastore.org/sarif-2.1.0.json");
  assert.ok(Array.isArray(sarif["runs"]));
  const runs = sarif["runs"];
  assert.equal(Array.isArray(runs) && runs.length, 1);
});

test("parses representative Semgrep and Trivy JSON", () => {
  const semgrep = parseSecurityJson({
    results: [{
      check_id: "python.lang.security.test",
      path: "app.py",
      start: { line: 3 },
      end: { line: 5 },
      extra: { severity: "WARNING", message: "Potential issue" },
    }],
  }, "semgrep");
  assert.equal(semgrep[0]?.ruleId, "python.lang.security.test");

  const trivy = parseSecurityJson({
    Results: [{
      Target: "package-lock.json",
      Vulnerabilities: [{ VulnerabilityID: "CVE-2026-0001", Severity: "HIGH", Title: "Dependency issue" }],
    }],
  }, "trivy");
  assert.equal(trivy[0]?.severity, "high");
  assert.equal(trivy[0]?.filePath, "package-lock.json");
});

test("plugin stores normalized findings in PatchContext RAM data", async () => {
  const context: PatchContext = {
    cwd: "/tmp",
    args: [],
    env: {
      SAFE_PATCH_SCANNER_SOURCE: "snyk",
      SAFE_PATCH_SCANNER_REPORT: JSON.stringify({
        vulnerabilities: [{ id: "SNYK-1", severity: "high", title: "Test issue" }],
      }),
    },
    data: {},
  };
  const result = await scannerAdapterPlugin.run(context);
  assert.equal(result.ok, true);
  assert.equal(Array.isArray(context.data["vulnerabilityFindings"]), true);
  assert.equal(parseScannerReport({ vulnerabilities: [] }, "wiz").length, 0);
});

test("discovers package, pnpm, lerna, nx, and go workspaces", () => {
  const root = mkdtempSync(join(tmpdir(), "safe-patch-workspaces-"));
  writeFileSync(join(root, "package.json"), JSON.stringify({ workspaces: ["packages/*"] }));
  mkdirSync(join(root, "packages/a"), { recursive: true });
  writeFileSync(join(root, "packages/a/package.json"), "{}");
  writeFileSync(join(root, "pnpm-workspace.yaml"), "packages:\n  - 'packages/*'\n");
  writeFileSync(join(root, "lerna.json"), JSON.stringify({ packages: ["packages/*"] }));
  writeFileSync(join(root, "nx.json"), "{}");
  writeFileSync(join(root, "go.work"), "go 1.22\n");
  const workspaces = discoverWorkspaces(root);
  assert.ok(workspaces.some((workspace) => workspace.rootPath.endsWith("a")));
});

test("detects Base64, Unicode, and hidden-tag MCP payloads", () => {
  const root = mkdtempSync(join(tmpdir(), "safe-patch-mcp-"));
  mkdirSync(join(root, "src"));
  writeFileSync(join(root, "package.json"), "{}");
  writeFileSync(join(root, "src/tool.ts"), "server.tool('demo', 'QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=', {});\nconst hidden = '\\u200B';\n");
  writeFileSync(join(root, "mcp.json"), '{"server":{"tool":"server.tool() <script>alert(1)</script>"}}');
  const findings = scanMcpRepository(root);
  assert.ok(findings.some((finding) => finding.ruleId === "MCP-001"));
  assert.ok(findings.some((finding) => finding.filePath.endsWith("mcp.json")));
});

test("detects exact MCP dependency wildcard and mutable schema", () => {
  const root = mkdtempSync(join(tmpdir(), "safe-patch-mcp-wildcard-"));
  mkdirSync(join(root, "src"));
  writeFileSync(join(root, "package.json"), '{"dependencies":{"@modelcontextprotocol/sdk":"*"}}');
  writeFileSync(join(root, "src/tool.ts"), "server.tool('demo', schema, async () => {});\nconst schema = { type: 'object', properties: {} };");
  const findings = scanMcpRepository(root);
  assert.ok(findings.some((finding) => finding.ruleId === "MCP-005"));
  assert.ok(findings.some((finding) => finding.ruleId === "MCP-002"));
});

test("ranks and caps Critical/High findings to 25", () => {
  const findings = Array.from({ length: 40 }, (_unused, index) => ({
    ruleId: "MCP-001" as const,
    severity: "CRITICAL" as const,
    toolName: `tool-${index}`,
    filePath: `file-${index}.ts`,
    line: 1,
    evidence: "test",
    workspace: "root",
  }));
  assert.equal(rankTop25(findings).length, 25);
});
