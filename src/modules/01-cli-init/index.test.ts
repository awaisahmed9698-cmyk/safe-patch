import assert from "node:assert/strict";
import { test } from "node:test";
import { configYaml, initPlugin, meetsFailOnThreshold, runDemo, workflowYaml, type InitOptions } from "./index.js";
import type { PatchContext } from "../../core/types.js";

const options: InitOptions = {
  scanner: "semgrep",
  aiProvider: "openai",
  licenseMode: "community-free",
};

test("workflow YAML includes selected configuration", () => {
  const yaml = workflowYaml(options);
  assert.match(yaml, /name: Safe Patch/);
  assert.match(yaml, /SAFE_PATCH_SCANNER: semgrep/);
  assert.match(yaml, /SAFE_PATCH_AI_PROVIDER: openai/);
  assert.match(yaml, /SAFE_PATCH_LICENSE_MODE: community-free/);
});

test("demo mode returns built-in MCP findings and patch output", () => {
  const demo = runDemo();
  assert.deepEqual(demo.findings.map((finding) => finding.ruleId), ["MCP-001", "MCP-002", "MCP-003"]);
  assert.match(demo.patchDiff, /schemaVersion/);
  assert.match(demo.patchDiff, /fetchWithAllowlist/);
  assert.ok(demo.safetyScore >= 0 && demo.safetyScore <= 100);
});

test("fail-on threshold applies at or above the requested severity", () => {
  assert.equal(meetsFailOnThreshold("high", "high"), true);
  assert.equal(meetsFailOnThreshold("critical", "high"), true);
  assert.equal(meetsFailOnThreshold("medium", "high"), false);
});

test("safe-patch config YAML is generated", () => {
  assert.equal(
    configYaml(options),
    "scanner: semgrep\nai_provider: openai\nlicense_mode: community-free\n",
  );
});

test("init plugin stores RAM options and rejects invalid payloads", async () => {
  const valid: PatchContext = {
    cwd: "/tmp",
    args: [],
    env: { SAFE_PATCH_INIT_OPTIONS: JSON.stringify(options) },
    data: { ramOnly: true },
  };
  assert.equal((await initPlugin.run(valid)).ok, true);
  const invalidJson: PatchContext = { cwd: "/tmp", args: [], env: { SAFE_PATCH_INIT_OPTIONS: "{" }, data: {} };
  assert.equal((await initPlugin.run(invalidJson)).ok, false);
  const invalidValues: PatchContext = {
    cwd: "/tmp",
    args: [],
    env: { SAFE_PATCH_INIT_OPTIONS: JSON.stringify({ scanner: "bad", aiProvider: "openai", licenseMode: "community-free" }) },
    data: {},
  };
  assert.equal((await initPlugin.run(invalidValues)).ok, false);
});

