import assert from "node:assert/strict";
import { test } from "node:test";
import type { PatchContext, RegressionTestResult } from "../../core/types.js";
import {
  buildRegressionDockerArgs,
  createRegressionRunnerPlugin,
  detectRegressionRunner,
  parseTestCounts,
  verifyRegressionDockerArgs,
  type RegressionSandboxRunner,
} from "./index.js";

test("auto-detects supported project runners", () => {
  assert.equal(detectRegressionRunner([{ path: "package.json", text: "{}" }]), "npm test");
  assert.equal(detectRegressionRunner([{ path: "pyproject.toml", text: "[tool.pytest]" }]), "pytest");
  assert.equal(detectRegressionRunner([{ path: "go.mod", text: "module example" }]), "go test");
  assert.equal(detectRegressionRunner([{ path: "pom.xml", text: "<project/>" }]), "mvn test");
  assert.equal(detectRegressionRunner([{ path: "app.csproj", text: "<Project/>" }]), "dotnet test");
});

test("Docker args enforce air-gap, read-only root, tmpfs, and read-only caches", () => {
  const args = buildRegressionDockerArgs("node:20", "npm test", [
    { hostPath: "/repo/node_modules", containerPath: "/workspace/node_modules" },
    { hostPath: "/repo/.venv", containerPath: "/workspace/.venv" },
  ]);
  assert.equal(args.includes("--read-only"), true);
  assert.equal(args.includes("--network=none"), true);
  assert.equal(args.includes("--rm"), true);
  assert.equal(args.includes("/tmp:rw,noexec,nosuid,size=64m"), true);
  assert.equal(args.includes("/repo/node_modules:/workspace/node_modules:ro"), true);
  assert.equal(args.includes("/repo/.venv:/workspace/.venv:ro"), true);
  assert.equal(verifyRegressionDockerArgs(args), true);
  assert.equal(verifyRegressionDockerArgs(args.filter((arg) => arg !== "--rm")), false);
});

test("test count parsing supports common suite output", () => {
  assert.deepEqual(parseTestCounts("Tests: 12 passed, 2 failed"), { totalTests: 12, failedTests: 2 });
  assert.deepEqual(parseTestCounts("3 passed"), { totalTests: 3, failedTests: 0 });
});

test("mocked sandbox runner stores typed regression result", async () => {
  const sandbox: RegressionSandboxRunner = async (runner, _args, dockerArgs) => {
    assert.equal(runner, "npm test");
    assert.equal(verifyRegressionDockerArgs(dockerArgs), true);
    return { stdout: "Tests: 12 passed", stderr: "", exitCode: 0, durationMs: 123 };
  };
  const context: PatchContext = {
    cwd: "/tmp",
    args: [],
    env: {},
    data: {
      projectManifests: [{ path: "package.json", text: "{}" }],
      dependencyCaches: [{ hostPath: "/repo/node_modules", containerPath: "/workspace/node_modules" }],
    },
  };
  const plugin = createRegressionRunnerPlugin(sandbox);
  const result = await plugin.run(context);
  assert.equal(result.ok, true);
  assert.deepEqual(context.data["regressionTestResults"], [{
    passed: true,
    totalTests: 12,
    failedTests: 0,
    runnerUsed: "npm test",
    durationMs: 123,
  }] satisfies readonly RegressionTestResult[]);
});
