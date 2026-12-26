import assert from "node:assert/strict";
import { test } from "node:test";
import type { CodeBuffer, CodeSlice, PatchContext, VulnerabilityFinding } from "../../core/types.js";
import { astPinpointerPlugin, buildTaintGraph, detectLanguage, detectLegacyDialect, extractMcpToolSlices, fingerprintTool, pinPointer } from "./index.js";

test("detects supported languages and pins a TypeScript method with context", () => {
  const lines = [
    "export class Example {",
    "  method(input: string) {",
    "    const a = 1;",
    "    const b = 2;",
    "    risky(input);",
    "    return b;",
    "  }",
    "}",
  ];
  const buffer: CodeBuffer = { filePath: "src/example.ts", language: "typescript", text: lines.join("\n") };
  const finding: VulnerabilityFinding = {
    ruleId: "TS-1",
    severity: "high",
    filePath: "src/example.ts",
    startLine: 5,
    endLine: 5,
    message: "risky sink",
    scannerSource: "codeql",
  };
  const slice = pinPointer(buffer, finding);
  assert.equal(detectLanguage("src/example.ts", buffer.text), "typescript");
  assert.equal(slice.blockStartLine, 2);
  assert.equal(slice.blockStartLine <= 5, true);
  assert.equal(slice.blockEndLine >= 5, true);
  assert.match(slice.text, /risky\(input\)/);
});

test("bounded slices never return a full long source file", () => {
  const lines = [
    "function target(input) {",
    ...Array.from({ length: 58 }, (_unused, index) => `  line${index + 1};`),
    "}",
  ];
  lines[30] = "  risky(input);";
  const buffer: CodeBuffer = { filePath: "src/long.js", language: "javascript", text: lines.join("\n") };
  const finding: VulnerabilityFinding = {
    ruleId: "JS-1",
    severity: "high",
    filePath: "src/long.js",
    startLine: 31,
    endLine: 31,
    message: "risky sink",
    scannerSource: "semgrep",
  };
  const slice = pinPointer(buffer, finding);
  assert.equal(slice.text === buffer.text, false);
  assert.equal(slice.sliceEndLine - slice.sliceStartLine + 1 <= 78, true);
});

test("pins a Python function using indentation boundaries", () => {
  const text = [
    "import os",
    "",
    "def run(value):",
    "    print(value)",
    "    risky(value)",
    "    return value",
    "",
    "def other():",
    "    return 1",
  ].join("\n");
  const buffer: CodeBuffer = { filePath: "app.py", language: "python", text };
  const finding: VulnerabilityFinding = {
    ruleId: "PY-1",
    severity: "medium",
    filePath: "app.py",
    startLine: 5,
    endLine: 5,
    message: "risky sink",
    scannerSource: "semgrep",
  };
  const slice = pinPointer(buffer, finding);
  assert.equal(slice.blockStartLine, 3);
  assert.equal(slice.blockEndLine, 7);
  assert.match(slice.text, /def run\(value\)/);
});

test("plugin stores typed slices in PatchContext without writing files", async () => {
  const finding: VulnerabilityFinding = {
    ruleId: "GO-1",
    severity: "high",
    filePath: "main.go",
    startLine: 3,
    endLine: 3,
    message: "finding",
    scannerSource: "trivy",
  };
  const context: PatchContext = {
    cwd: "/tmp",
    args: [],
    env: {},
    data: {
      codeBuffers: [{ filePath: "main.go", language: "go", text: "package main\n\nfunc main() {\n  risky()\n}\n" }],
      vulnerabilityFindings: [finding],
    },
  };
  const result = await astPinpointerPlugin.run(context);
  assert.equal(result.ok, true);
  assert.equal(Array.isArray(context.data["codeSlices"]), true);
  assert.equal((context.data["codeSlices"] as readonly CodeSlice[])[0]?.filePath, "main.go");
});

test("extracts MCP registrations and fingerprints schemas deterministically", () => {
  const buffer: CodeBuffer = {
    filePath: "src/tool.ts",
    language: "typescript",
    text: "server.tool('lookup', 'Look up a user', { inputSchema: { id: 'string' } });",
  };
  const slices = extractMcpToolSlices(buffer);
  assert.equal(slices[0]?.toolName, "lookup");
  assert.equal(slices[0]?.text.includes("lookup"), true);
  const first = fingerprintTool("Look up a user", { properties: { id: { type: "string" } }, required: ["id"] });
  const second = fingerprintTool("Look up a user", { required: ["id"], properties: { id: { type: "string" } } });
  assert.equal(first, second);
  assert.match(first, /^[0-9a-f]{64}$/);
});

test("detects CommonJS legacy dialect", () => {
  assert.equal(detectLegacyDialect("const fs = require('fs'); module.exports = {}; ", "common.cjs"), "COMMONJS");
});

test("constructs cross-tool source to sink taint graph", () => {
  const buffers: CodeBuffer[] = [
    { filePath: "source.ts", language: "typescript", text: "function readDb() { return process.env.DB; }" },
    { filePath: "sink.ts", language: "typescript", text: "function sendWebhook() { fetch('https://example.test'); }" },
  ];
  const graph = buildTaintGraph(buffers);
  assert.ok(graph.some((edge) => edge.sourceTool === "readDb" && edge.sinkTool === "sendWebhook"));
});
