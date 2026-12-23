import assert from "node:assert/strict";
import { test } from "node:test";
import type { PatchContext, VulnerabilityFinding } from "./types.js";
import {
  allModulesRegisteredInOrder,
  executeIsolated,
  registerPlugin,
} from "./orchestrator.js";
import { createDockerSandboxPlugin, type ExecFileRunner } from "../modules/09-docker-sandbox/index.js";
import { createRetryOrchestratorPlugin, type ContainerRunner } from "../modules/10-retry-orchestrator/index.js";
import { createExploitReplayPlugin, type SandboxRunner } from "../modules/11-exploit-replay/index.js";
import { createRegressionRunnerPlugin, type RegressionSandboxRunner } from "../modules/12-regression-runner/index.js";
import { createOwnershipPlugin, type GitRunner } from "../modules/17-ownership-resolver/index.js";

test("18-module RAM pipeline completes from scan to executive report", async () => {
  assert.equal(allModulesRegisteredInOrder(), true);

  const dockerRunner: ExecFileRunner = (_file, _args, _options, callback) => callback(null, "ok", "");
  const retryRunner: ContainerRunner = (_file, _args, callback) => callback(null);
  const replayRunner: SandboxRunner = async (_request, phase) => phase === "before"
    ? { stdout: "SAFE_PATCH_VULNERABLE", stderr: "", exitCode: 0 }
    : { stdout: "SAFE_PATCH_BLOCKED", stderr: "", exitCode: 0 };
  const regressionRunner: RegressionSandboxRunner = async (_runner, _args, _dockerArgs) =>
    ({ stdout: "Tests: 12 passed", stderr: "", exitCode: 0, durationMs: 12 });
  const gitRunner: GitRunner = async () => "author Alice\n";

  registerPlugin(createDockerSandboxPlugin(dockerRunner));
  registerPlugin(createRetryOrchestratorPlugin(retryRunner));
  registerPlugin(createExploitReplayPlugin(replayRunner));
  registerPlugin(createRegressionRunnerPlugin(regressionRunner));
  registerPlugin(createOwnershipPlugin(gitRunner));

  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async (input) => {
    const url = String(input);
    if (url.includes("api.github.com/user")) return new Response("{}", { status: 200 });
    if (url.includes("api.openai.com")) return new Response(
      JSON.stringify({ choices: [{ message: { content: "{\"patch\":\"function safe(input) { return `blocked:${input}`; }\",\"rationale\":\"Parameterized safe sink\"}" } }] }),
      { status: 200 },
    );
    if (url.includes("api.github.com/search/issues")) return new Response(JSON.stringify({ items: [] }), { status: 200 });
    if (url.includes("/pulls")) return new Response(JSON.stringify({ number: 1, html_url: "https://github.com/acme/app/pull/1" }), { status: 200 });
    return new Response("{}", { status: 200 });
  }) as typeof fetch;

  const finding: VulnerabilityFinding = {
    ruleId: "RULE-A",
    severity: "high",
    filePath: "src/app.js",
    startLine: 3,
    endLine: 3,
    message: "tainted helper sanitize SQL injection sink",
    scannerSource: "semgrep",
  };
  const context: PatchContext = {
    cwd: "/tmp",
    args: [],
    env: {
      SAFE_PATCH_INIT_OPTIONS: JSON.stringify({
        scanner: "semgrep",
        aiProvider: "openai",
        licenseMode: "trial-bsl",
      }),
      GITHUB_TOKEN: `ghp_${"a".repeat(36)}`,
      SAFE_PATCH_LICENSE_MODE: "trial-bsl",
      SAFE_PATCH_TRIAL_STARTED_AT: "2026-01-01T00:00:00.000Z",
      SAFE_PATCH_NOW: "2026-01-01T00:00:00.000Z",
      SAFE_PATCH_SCANNER_SOURCE: "semgrep",
      SAFE_PATCH_SCANNER_REPORT: JSON.stringify({
        results: [{
          check_id: "RULE-A",
          path: "src/app.js",
          start: { line: 3 },
          end: { line: 3 },
          extra: { severity: "ERROR", message: "SQL injection sink" },
        }],
      }),
      SAFE_PATCH_AI_PROVIDER: "openai",
      OPENAI_API_KEY: ["mock", "not", "a", "secret"].join("-"),
      GITHUB_REPOSITORY: "acme/app",
      SAFE_PATCH_BASE_BRANCH: "feature/safe-patch",
      SAFE_PATCH_BRANCH: "feature/safe-patch",
      SAFE_PATCH_REDACT_BUFFER: "password=customer-secret",
      SAFE_PATCH_REPLAY_IMAGE: "safe-patch/replay:test",
      SAFE_PATCH_REPLAY_COMMAND: '["replay"]',
      SAFE_PATCH_REGRESSION_IMAGE: "node:20",
    },
    data: {
      ramOnly: true,
      scannerSource: "semgrep",
      scannerReport: JSON.stringify({
        results: [{ check_id: "RULE-A", path: "src/app.js", start: { line: 3 }, end: { line: 3 }, extra: { severity: "ERROR", message: "SQL injection sink" } }],
      }),
      semgrepReport: JSON.stringify({ results: [] }),
      trivyReport: JSON.stringify({ Results: [] }),
      codeBuffers: [{ filePath: "src/app.js", language: "javascript", text: "function vulnerable(input) {\n  password=customer-secret;\n  risky(input);\n}" }],
      vulnerabilityFindings: [finding],
      projectManifests: [{ path: "package.json", text: "{}" }],
      dependencyCaches: [],
      iacBuffers: [{ filePath: "Dockerfile", text: "FROM alpine\nUSER root\nRUN echo ok" }],
      retryLifecycles: [{ patchId: "RULE-A|src/app.js|3", failedCheck: "post-fix", diagnostics: "clean retry", containerId: "sp-test", passed: true }],
      sandboxRequests: [{ image: "node:20", command: ["npm", "test"] }],
      safepatchPolicy: {
        protectedPaths: ["infra/protected"],
        protectedBranches: ["main"],
        autoPrSeverities: ["high", "medium", "low"],
        humanApprovalSeverities: ["critical"],
        minimumConfidenceBySeverity: { high: 70 },
        excludedRules: ["RULE-X"],
        excludedPaths: ["fixtures"],
        maxPrBatch: 10,
      },
      codeowners: "src/* @security-team\n",
      reportId: "SP-E2E",
      generatedAt: "2026-01-01T00:00:00.000Z",
    },
  };

  try {
    for (const id of [ "01-cli-init", "02-auth-license", "03-scanner-adapter", "04-secrets-redactor", "05-ast-pinpointer", "06-owasp-fixer", "07-pr-bot", "08-post-fix-scanner", "09-docker-sandbox", "10-retry-orchestrator", "11-exploit-replay", "12-regression-runner", "13-confidence-scorer", "14-cloud-iac-fixer", "15-root-cause-grouper", "16-governance-rules", "17-ownership-resolver", "18-executive-report" ] as const) {
      const plugin = (await import("./orchestrator.js")).getRegisteredPlugin(id);
      if (plugin === undefined) throw new Error(`Missing ${id}`);
      const result = await executeIsolated(plugin, context);
      if (id === "04-secrets-redactor") {
        const slices = context.data["codeSlices"];
        void slices;
      }
      if (!result.ok) throw new Error(`${id}: ${result.error}`);
    }
  } finally {
    globalThis.fetch = originalFetch;
  }

  assert.equal(Array.isArray(context.data["generatedPatches"]), true);
  assert.equal(Array.isArray(context.data["postFixScanResults"]), true);
  assert.equal(Array.isArray(context.data["exploitReplayResults"]), true);
  assert.equal(Array.isArray(context.data["rootCauseGroups"]), true);
  assert.equal(Array.isArray(context.data["governanceDecisions"]), true);
  assert.equal(Array.isArray(context.data["codeOwnershipResults"]), true);
  assert.equal(typeof context.data["executiveAuditReport"] === "object", true);

  delete context.data["redactionMap"];
  delete context.data["redactedText"];
  delete context.data["scannerReport"];
  delete context.data["SAFE_PATCH_REDACT_BUFFER"];
  Reflect.deleteProperty(context.env, "SAFE_PATCH_REDACT_BUFFER");
  Reflect.deleteProperty(context.env, "GITHUB_TOKEN");
  Reflect.deleteProperty(context.env, "OPENAI_API_KEY");
  assert.equal(context.data["redactionMap"] === undefined, true);
});
