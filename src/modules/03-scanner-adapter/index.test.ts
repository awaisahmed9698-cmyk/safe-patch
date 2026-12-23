import assert from "node:assert/strict";
import { test } from "node:test";
import type { PatchContext } from "../../core/types.js";
import {
  parseSarif,
  parseSecurityJson,
  parseScannerReport,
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
