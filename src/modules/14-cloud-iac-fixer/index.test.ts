import assert from "node:assert/strict";
import { test } from "node:test";
import type { PatchContext } from "../../core/types.js";
import {
  assetType,
  exposurePriority,
  redactIacSecrets,
  routeIacModel,
  unifiedDiff,
  validateIacStructure,
  createCloudIacPlugin,
} from "./index.js";

test("classifies IaC asset types", () => {
  assert.equal(assetType("Dockerfile", "FROM alpine"), "dockerfile");
  assert.equal(assetType("main.tf", "resource \"aws_s3_bucket\" \"x\" {}"), "terraform");
  assert.equal(assetType("deploy.yaml", "apiVersion: v1\nkind: Pod"), "kubernetes");
  assert.equal(assetType("iam.json", "{\"Statement\":[],\"Action\":\"*\"}"), "iam");
});

test("internet exposure and privileged assets receive critical priority", () => {
  assert.equal(exposurePriority("cidr_blocks = [\"0.0.0.0/0\"]"), "internet-critical");
  assert.equal(exposurePriority("privileged: true"), "internet-critical");
  assert.equal(exposurePriority("resource \"aws_s3_bucket\" \"x\" {}"), "high");
});

test("secrets are redacted and smart routing selects deep models", () => {
  assert.doesNotMatch(redactIacSecrets("password = \"customer-secret\""), /customer-secret/);
  assert.equal(routeIacModel("anthropic", "internet-critical"), "claude-sonnet-4-20250514");
  assert.equal(routeIacModel("openai", "standard"), "gpt-5-mini");
});

test("IaC structure guards accept supported formats", () => {
  assert.equal(validateIacStructure("dockerfile", "FROM alpine\nRUN echo ok"), true);
  assert.equal(validateIacStructure("kubernetes", "apiVersion: v1\nkind: Pod"), true);
  assert.equal(validateIacStructure("terraform", "resource \"aws_s3_bucket\" \"x\" {}"), true);
  assert.equal(validateIacStructure("iam", "{\"Statement\":[],\"Action\":\"*\"}"), true);
});

test("plugin stores RAM cloud/IaC fixes and unified diffs", async () => {
  const plugin = createCloudIacPlugin(async () => ({ ok: true }));
  const context: PatchContext = {
    cwd: "/tmp",
    args: [],
    env: {},
    data: {
      iacBuffers: [
        { filePath: "Dockerfile", text: "FROM alpine\nUSER root\nRUN echo ok" },
        { filePath: "main.tf", text: "resource \"aws_security_group\" \"x\" {\n cidr_blocks = [\"0.0.0.0/0\"]\n}" },
      ],
      vulnerabilityFindings: [],
    },
  };
  const result = await plugin.run(context);
  assert.equal(result.ok, true);
  assert.equal(Array.isArray(context.data["cloudIacFixResults"]), true);
  assert.match(unifiedDiff("Dockerfile", "USER root", "USER 65532"), /\+\+\+ b\/Dockerfile/);
});

test("external validator failures are returned cleanly", async () => {
  const plugin = createCloudIacPlugin(async () => { throw new Error("validator unavailable"); });
  const context: PatchContext = {
    cwd: "/tmp",
    args: [],
    env: { SAFE_PATCH_IAC_VALIDATOR_FILE: "validator" },
    data: { iacBuffers: [{ filePath: "Dockerfile", text: "FROM alpine\nRUN echo ok" }] },
  };
  assert.equal((await plugin.run(context)).ok, false);
});
