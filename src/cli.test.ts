import assert from "node:assert/strict";
import { spawnSync, type SpawnSyncReturns } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";

const cliPath = fileURLToPath(new URL("./cli.js", import.meta.url));
const packagePath = fileURLToPath(new URL("../package.json", import.meta.url));

function runCli(...args: string[]): SpawnSyncReturns<string> {
  return spawnSync(process.execPath, [cliPath, ...args], { encoding: "utf8" }) as SpawnSyncReturns<string>;
}

test("--help and -h exit successfully and print usage", () => {
  for (const flag of ["--help", "-h", "help"]) {
    const result = runCli(flag);
    assert.equal(result.status, 0);
    assert.match(result.stdout, /init|scan|run|--help|--version/);
  }
});

test("--version and -v print package.json version and exit successfully", () => {
  const packageJson = JSON.parse(readFileSync(packagePath, "utf8")) as { readonly version: string };
  for (const flag of ["--version", "-v"]) {
    const result = runCli(flag);
    assert.equal(result.status, 0);
    assert.equal(result.stdout.trim(), packageJson.version);
  }
});

test("unknown commands exit unsuccessfully and print usage", () => {
  const result = runCli("unknown");
  assert.equal(result.status, 1);
  assert.match(result.stderr, /Unknown command or option/);
});

test("--demo mode runs without a repository", () => {
  const result = runCli("scan", "--demo");
  assert.equal(result.status, 0);
  assert.match(result.stdout, /MCP-001/);
  assert.match(result.stdout, /MCP-002/);
  assert.match(result.stdout, /MCP-003/);
  assert.match(result.stdout, /Safety score/);
});

test("--fail-on gates scan exit status", () => {
  const root = mkdtempSync(join(tmpdir(), "safe-patch-gate-"));
  writeFileSync(join(root, "app.js"), 'const secret = "hardcoded-value";\n');
  const gated = runCli("scan", root, "--format", "json", "--fail-on", "medium");
  assert.equal(gated.status, 1);
  const notGated = runCli("scan", root, "--format", "json", "--fail-on", "critical");
  assert.equal(notGated.status, 0);
});
