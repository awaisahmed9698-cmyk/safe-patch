import assert from "node:assert/strict";
import { test } from "node:test";
import type { ExecutiveAuditReport, PatchContext } from "../../core/types.js";
import { allModulesRegisteredInOrder } from "../../core/orchestrator.js";
import {
  createMinimalPdf,
  executiveReportPlugin,
  owaspMappings,
  sha256,
} from "./index.js";

test("all 18 modules are registered in order", () => {
  assert.equal(allModulesRegisteredInOrder(), true);
});

test("minimal PDF buffer starts with PDF header", () => {
  const pdf = createMinimalPdf(["Safe Patch", "CISO Report"]);
  const header = new TextDecoder("ascii").decode(pdf.subarray(0, 8));
  assert.equal(header, "%PDF-1.4");
  assert.equal(pdf.length > 100, true);
});

test("OWASP mappings and SHA-256 attestation helpers are deterministic", () => {
  assert.deepEqual(owaspMappings([{ ruleId: "SQL-1", message: "SQL injection" }]), ["A03:2021 Injection"]);
  assert.equal(sha256("safe-patch").length, 64);
  assert.equal(sha256("safe-patch"), sha256("safe-patch"));
});

test("plugin stores structured JSON, PDF, and ZDR attestation in PatchContext", async () => {
  const context: PatchContext = {
    cwd: "/tmp",
    args: [],
    env: {},
    data: {
      reportId: "SP-TEST",
      generatedAt: "2026-01-01T00:00:00.000Z",
      exploitReplayResults: [{ ruleId: "SQL-1", beforePatchedVulnerable: true, afterPatchedBlocked: true }],
      confidenceScoreResults: [{ score: 95, tier: "verified-high" }],
      vulnerabilityFindings: [{ ruleId: "SQL-1", message: "SQL injection", severity: "critical" }],
      rootCauseGroups: [{ rootCauseKey: "rule:SQL-1", findingCount: 30 }],
      governanceDecisions: [{ rootCauseKey: "rule:SQL-1", state: "approved-for-pr" }],
    },
  };
  const result = await executiveReportPlugin.run(context);
  assert.equal(result.ok, true);
  const report = context.data["executiveAuditReport"] as ExecutiveAuditReport;
  assert.equal(report.brand, "Safe Patch");
  assert.equal(report.jsonReport.includes("A03:2021 Injection"), true);
  assert.equal(report.zdrAttestation.ramOnly, true);
  assert.equal(report.zdrAttestation.secretScanClean, true);
  assert.equal(new TextDecoder("ascii").decode(report.pdfBuffer.subarray(0, 8)), "%PDF-1.4");
});
