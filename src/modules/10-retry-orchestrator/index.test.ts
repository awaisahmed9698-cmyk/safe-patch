import assert from "node:assert/strict";
import { test } from "node:test";
import type { PatchContext, RetryAttemptRecord } from "../../core/types.js";
import {
  destroyContainerArgs,
  createRetryOrchestratorPlugin,
  lifecycleOutcome,
  MAX_RETRY_ATTEMPTS,
  runContainerDestroy,
  sanitizeRetryDiagnostics,
  type ContainerRunner,
} from "./index.js";

test("retry cap is strict at three attempts", () => {
  assert.equal(MAX_RETRY_ATTEMPTS, 3);
  assert.equal(lifecycleOutcome(3, false), "retry-cap-reached");
  assert.equal(lifecycleOutcome(2, false), "retry");
  assert.equal(lifecycleOutcome(1, true), "passed");
});

test("failure diagnostics are bounded and secrets are redacted", () => {
  const text = `Authorization: Bearer secret token=${"x".repeat(40)} ${"diagnostic ".repeat(500)}`;
  const sanitized = sanitizeRetryDiagnostics(text);
  assert.doesNotMatch(sanitized, /Bearer secret|token=x+/);
  assert.equal(sanitized.length <= 4000, true);
  assert.match(sanitized, /\[REDACTED\]/);
});

test("container destroy uses force removal and --rm lifecycle args", () => {
  assert.deepEqual(destroyContainerArgs("sp-abc"), ["rm", "--force", "sp-abc"]);
});

test("mocked container destroy reports clean lifecycle destruction", async () => {
  let observedFile = "";
  let observedArgs: readonly string[] = [];
  const runner: ContainerRunner = (file, args, callback) => {
    observedFile = file;
    observedArgs = args;
    callback(null);
  };
  assert.equal(await runContainerDestroy("sp-123", runner), true);
  assert.equal(observedFile, "docker");
  assert.deepEqual(observedArgs, ["rm", "--force", "sp-123"]);
});

test("plugin records bounded attempts and cleans every failed lifecycle", async () => {
  const runner: ContainerRunner = (_file, _args, callback) => callback(null);
  const plugin = createRetryOrchestratorPlugin(runner);
  const context: PatchContext = {
    cwd: "/tmp",
    args: [],
    env: {},
    data: {
      retryLifecycles: [
        { patchId: "patch-a", failedCheck: "post-fix", diagnostics: "check failed token=secret", containerId: "sp-a", passed: false },
        { patchId: "patch-a", failedCheck: "exploit-replay", diagnostics: "replay failed", containerId: "sp-b", passed: false },
        { patchId: "patch-a", failedCheck: "regression", diagnostics: "regression failed", containerId: "sp-c", passed: false },
        { patchId: "patch-a", failedCheck: "post-fix", diagnostics: "fourth attempt", containerId: "sp-d", passed: false },
      ],
    },
  };
  const result = await plugin.run(context);
  assert.equal(result.ok, true);
  const records = context.data["retryAttemptRecords"] as readonly RetryAttemptRecord[];
  assert.equal(records.length, 3);
  assert.equal(records[2]?.outcome, "retry-cap-reached");
  assert.equal(records.every((record) => record.containerDestroyed), true);
});
