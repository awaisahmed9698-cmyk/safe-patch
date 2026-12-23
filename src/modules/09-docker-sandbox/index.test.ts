import assert from "node:assert/strict";
import { test } from "node:test";
import type { PatchContext } from "../../core/types.js";
import {
  buildDockerArgs,
  createDockerSandboxPlugin,
  dockerSandboxPlugin,
  readOnlyMount,
  REQUIRED_DOCKER_FLAGS,
  runDockerExecFile,
  verifyHostProtectionFlags,
  type ExecFileRunner,
} from "./index.js";

test("builds Docker arguments with every required host-protection flag", () => {
  const args = buildDockerArgs({
    image: "node:20",
    command: ["npm", "test"],
    mounts: [
      { hostPath: "/repo", containerPath: "/workspace" },
      { hostPath: "/npm-cache", containerPath: "/root/.npm" },
    ],
  });
  for (const flag of REQUIRED_DOCKER_FLAGS) {
    if (flag === "/tmp:rw,noexec,nosuid,size=64m") continue;
    assert.equal(args.includes(flag), true, `missing ${flag}`);
  }
  assert.equal(args.includes("--tmpfs"), true);
  assert.equal(args.includes("/tmp:rw,noexec,nosuid,size=64m"), true);
  assert.equal(args.includes("/repo:/workspace:ro"), true);
  assert.equal(args.includes("/npm-cache:/root/.npm:ro"), true);
  assert.equal(verifyHostProtectionFlags(args), true);
});

test("read-only mounts include ro suffix including dependency caches", () => {
  assert.equal(readOnlyMount("/repo/node_modules", "/workspace/node_modules"), "/repo/node_modules:/workspace/node_modules:ro");
  assert.equal(readOnlyMount("/repo/.venv", "/workspace/.venv"), "/repo/.venv:/workspace/.venv:ro");
});

test("host-protection verification rejects missing or writable mounts", () => {
  const args = buildDockerArgs({ image: "node:20", command: ["node", "-v"] });
  assert.equal(verifyHostProtectionFlags(args.filter((arg) => arg !== "--rm")), false);
  assert.equal(verifyHostProtectionFlags(["run", "--volume", "/repo:/workspace", "node:20"]), false);
});

test("execFile runner is mocked and receives shell false", async () => {
  let observedFile = "";
  let observedArgs: readonly string[] = [];
  let observedShell: boolean | undefined;
  const runner: ExecFileRunner = (
    file,
    args,
    options,
    callback,
  ) => {
    observedFile = file;
    observedArgs = args;
    observedShell = options.shell;
    callback(null, "sandbox output", "");
  };
  const result = await runDockerExecFile(
    { image: "alpine:3", command: ["true"], mounts: [{ hostPath: "/repo", containerPath: "/repo" }] },
    "/tmp",
    runner,
  );
  assert.equal(observedFile, "docker");
  assert.equal(observedShell, false);
  assert.equal(observedArgs.includes("--network=none"), true);
  assert.equal(result.stdout, "sandbox output");
});

test("plugin stores typed sandbox execution results", async () => {
  const runner: ExecFileRunner = (_file, _args, _options, callback) => {
    callback(null, "ok", "");
  };
  const plugin = createDockerSandboxPlugin(runner);
  const context: PatchContext = {
    cwd: "/tmp",
    args: [],
    env: {},
    data: { sandboxRequests: [{ image: "alpine:3", command: ["true"] }] },
  };
  const result = await plugin.run(context);
  assert.equal(result.ok, true);
  assert.equal(Array.isArray(context.data["sandboxExecutionResults"]), true);
});
