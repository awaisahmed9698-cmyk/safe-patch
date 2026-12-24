import assert from "node:assert/strict";
import { test } from "node:test";
import { configYaml, initPlugin, workflowYaml, type InitOptions } from "./index.js";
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

