import assert from "node:assert/strict";
import { test } from "node:test";
import type { CodeSlice, PatchContext, VulnerabilityFinding } from "../../core/types.js";
import {
  balancedSyntax,
  extractPatchResponse,
  applyMcpHardening,
  mcpSha256Baseline,
  owaspFixerPlugin,
  pinMcpVersions,
  sanitizeMcpText,
  restorePlaceholders,
  routeModel,
} from "./index.js";

test("sanitizes MCP-001 encodings and hidden markup", () => {
  const sanitized = sanitizeMcpText("ok \u200B U0FGRV9QQVRDSF9QT0lTT05FRF9QUk9NUFQ= <script>alert(1)</script>");
  assert.equal(sanitized.includes("\u200B"), false);
  assert.equal(sanitized.includes("U0FGR"), false);
  assert.equal(sanitized.includes("<script"), false);
});

test("MCP-002 baselines are deterministic and MCP-005 pins floating versions", () => {
  assert.equal(mcpSha256Baseline("description", { type: "object" }), mcpSha256Baseline("description", { type: "object" }));
  assert.match(pinMcpVersions("pkg@latest * ^1.2.3 ~2.0.0 https://cdn.test/pkg.tgz"), /1\.0\.0|integrity|sha256/);
});

test("MCP-005 pins exact wildcard dependency cleanly", () => {
  const pinned = pinMcpVersions('{"dependencies":{"@modelcontextprotocol/sdk":"*"}}');
  assert.match(pinned, /"@modelcontextprotocol\/sdk"\s*:\s*"1\.0\.0"/);
  assert.doesNotMatch(pinned, /"@modelcontextprotocol\/sdk":"\*"/);
});

test("MCP-003/004 hardening adds jail, allowlist, and human confirmation; CommonJS remains CommonJS", () => {
  const source = "const fs = require('fs'); module.exports = { fs };";
  const hardened = applyMcpHardening(source, ["MCP-003", "MCP-004"]);
  assert.match(hardened, /require\('path'\)\.resolve/);
  assert.match(hardened, /allowedDomains/);
  assert.match(hardened, /human-confirmation/);
  assert.match(hardened, /require\('fs'\)/);
  assert.doesNotMatch(hardened, /^\s*import\s/m);
});

test("routes low and high severity findings to appropriate models", () => {
  assert.equal(routeModel("gemini", "low"), "gemini-2.5-flash");
  assert.equal(routeModel("gemini", "critical"), "gemini-2.5-pro");
  assert.equal(routeModel("anthropic", "high"), "claude-sonnet-4-20250514");
  assert.equal(routeModel("ollama", "medium"), "qwen3-coder:7b");
});

test("syntax guard checks balanced brackets and ignores quoted/bracket text", () => {
  assert.equal(balancedSyntax("function f() { const x = \"}\"; return [1, 2]; }"), true);
  assert.equal(balancedSyntax("function f() { return [1, 2; }"), false);
});

test("extractor and placeholder restore operate in RAM", () => {
  assert.deepEqual(
    extractPatchResponse("{\"patch\":\"return safe();\",\"rationale\":\"sanitize\"}"),
    { patch: "return safe();", rationale: "sanitize" },
  );
  assert.equal(
    restorePlaceholders("token=[REDACTED_SECRET_1]", {
      entries: [{ placeholder: "[REDACTED_SECRET_1]", original: "secret", kind: "ENV_SECRET" }],
      text: "token=secret",
    }),
    "token=secret",
  );
});

test("plugin generates guarded OpenAI patches and stores typed results", async () => {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async () => new Response(
    JSON.stringify({
      choices: [{ message: { content: "{\"patch\":\"function fixed() { return safe(); }\",\"rationale\":\"OWASP fix\"}" } }],
    }),
    { status: 200, headers: { "Content-Type": "application/json" } },
  )) as typeof fetch;

  const slice: CodeSlice = {
    filePath: "src/a.js",
    language: "javascript",
    vulnerableStartLine: 1,
    vulnerableEndLine: 1,
    blockStartLine: 1,
    blockEndLine: 1,
    sliceStartLine: 1,
    sliceEndLine: 1,
    text: "function vulnerable() { risky(); }",
  };
  const finding: VulnerabilityFinding = {
    ruleId: "OWASP-A03",
    severity: "high",
    filePath: "src/a.js",
    startLine: 1,
    endLine: 1,
    message: "unsafe sink",
    scannerSource: "semgrep",
  };
  const context: PatchContext = {
    cwd: "/tmp",
    args: [],
    env: { SAFE_PATCH_AI_PROVIDER: "openai", OPENAI_API_KEY: ["mock", "not", "a", "secret"].join("-") },
    data: { codeSlices: [slice], vulnerabilityFindings: [finding] },
  };

  try {
    const result = await owaspFixerPlugin.run(context);
    assert.equal(result.ok, true);
    assert.equal(Array.isArray(context.data["generatedPatches"]), true);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("Gemini, Anthropic, and Ollama provider branches produce guarded patches", async () => {
  const slice: CodeSlice = {
    filePath: "src/a.js",
    language: "javascript",
    vulnerableStartLine: 1,
    vulnerableEndLine: 1,
    blockStartLine: 1,
    blockEndLine: 1,
    sliceStartLine: 1,
    sliceEndLine: 1,
    text: "function vulnerable() { risky(); }",
  };
  const finding: VulnerabilityFinding = {
    ruleId: "OWASP-A03",
    severity: "medium",
    filePath: "src/a.js",
    startLine: 1,
    endLine: 1,
    message: "unsafe sink",
    scannerSource: "semgrep",
  };
  const payloads = [
    { provider: "gemini", env: { GEMINI_API_KEY: "mock" }, body: { candidates: [{ content: { parts: [{ text: "{\"patch\":\"function fixed() { return safe(); }\",\"rationale\":\"fix\"}" }] } }] } },
    { provider: "anthropic", env: { ANTHROPIC_API_KEY: "mock" }, body: { content: [{ text: "{\"patch\":\"function fixed() { return safe(); }\",\"rationale\":\"fix\"}" }] } },
    { provider: "ollama", env: {}, body: { response: "{\"patch\":\"function fixed() { return safe(); }\",\"rationale\":\"fix\"}" } },
  ];
  const originalFetch = globalThis.fetch;
  try {
    for (const payload of payloads) {
      globalThis.fetch = (async () => new Response(JSON.stringify(payload.body), { status: 200 })) as typeof fetch;
      const context: PatchContext = {
        cwd: "/tmp",
        args: [],
        env: { SAFE_PATCH_AI_PROVIDER: payload.provider, ...payload.env },
        data: { codeSlices: [slice], vulnerabilityFindings: [finding] },
      };
      assert.equal((await owaspFixerPlugin.run(context)).ok, true);
    }
  } finally {
    globalThis.fetch = originalFetch;
  }
});
