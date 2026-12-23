import assert from "node:assert/strict";
import { test } from "node:test";
import type { PatchContext, RedactionMap } from "../../core/types.js";
import { redactText, restoreRedactions, secretsRedactorPlugin, shannonEntropy } from "./index.js";

test("redacts keys, JWTs, private keys, PII, and env secrets deterministically", () => {
  const input = [
    "API_KEY=supersecretvalue",
    `github=gh${"p"}_${"abcdefghijklmnopqrstuvwxyz123456"}`,
    "jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOjEyMzQ1Njc4OTB9.signaturevalue",
    "email=user@example.com",
    "phone=555-123-4567",
    "-----BEGIN PRIVATE KEY-----",
    "private-data",
    "-----END PRIVATE KEY-----",
  ].join("\n");
  const result = redactText(input);
  assert.doesNotMatch(result.redactedText, /supersecretvalue|ghp_|eyJ|user@example\.com|555-123-4567|private-data/);
  assert.match(result.redactedText, /\[REDACTED_[A-Z0-9_]+_1\]/);
  assert.equal(result.map.entries.length > 0, true);
});

test("redaction placeholders are reversible in RAM", () => {
  const result = redactText(`OPENAI_API_KEY=${"sk"}-${"abcdefghijklmnopqrst"}`);
  const restored = restoreRedactions(result.redactedText, result.map);
  assert.match(restored, /OPENAI_API_KEY=sk-/);
  assert.equal(result.map.text, `OPENAI_API_KEY=${"sk"}-${"abcdefghijklmnopqrst"}`);
});

test("entropy helper is stable and plugin stores redaction data in context", async () => {
  assert.equal(shannonEntropy(""), 0);
  assert.equal(shannonEntropy("aaaaaaaa"), 0);
  const context: PatchContext = {
    cwd: "/tmp",
    args: [],
    env: { SAFE_PATCH_REDACT_BUFFER: `AWS=${"AKIA"}${"IOSFODNN7EXAMPLE"}` },
    data: {},
  };
  const pluginResult = await secretsRedactorPlugin.run(context);
  assert.equal(pluginResult.ok, true);
  assert.equal(typeof context.data["redactedText"], "string");
  assert.equal(typeof context.data["redactionMap"] === "object", true);

  const map = context.data["redactionMap"] as RedactionMap;
  assert.equal(map.entries.length > 0, true);
});
