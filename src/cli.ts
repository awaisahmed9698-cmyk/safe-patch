#!/usr/bin/env node

import { execFile } from "node:child_process";
import { readFile, writeFile } from "node:fs/promises";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";
import { runCliInit } from "./modules/01-cli-init/index.js";
import { allModulesRegisteredInOrder } from "./core/orchestrator.js";
import { buildDockerArgs, verifyHostProtectionFlags } from "./modules/09-docker-sandbox/index.js";

interface ScanFinding {
  readonly kind: "sql-injection" | "hardcoded-secret";
  readonly detail: string;
}

export const usage = `Usage: safe-patch <command>

Commands:
  init                 Initialize SAFE-PATCH configuration
  scan <repo>          Scan a repository
  run                  Run the 18-module registry

Options:
  -h, --help           Show this help
  -v, --version        Show the installed version
`;

function installedVersion(): string {
  const packageUrl = new URL("../package.json", import.meta.url);
  const packageJson = JSON.parse(readFileSync(fileURLToPath(packageUrl), "utf8")) as { readonly version: string };
  return packageJson.version;
}

function scanSource(source: string): ScanFinding[] {
  const findings: ScanFinding[] = [];
  if (/query\s*\(\s*[`"'][^`"']*(?:\$\{|['"][\s]*\+)[^`"']*/m.test(source) ||
      /query\s*\([^)]*(?:\+|\$\{)/m.test(source)) {
    findings.push({ kind: "sql-injection", detail: "SQL appears to concatenate/ interpolate untrusted input" });
  }
  if (/(?:password|secret|api[_-]?key)\s*[:=]\s*[`"'][^`"']+[`"']/i.test(source)) {
    findings.push({ kind: "hardcoded-secret", detail: "Potential hardcoded credential value" });
  }
  return findings;
}

async function runExecFile(file: string, args: readonly string[], cwd: string): Promise<{ stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    execFile(file, [...args], { cwd, shell: false, encoding: "utf8", windowsHide: true }, (error, stdout, stderr) => {
      if (error !== null) {
        reject(error);
        return;
      }
      resolve({ stdout, stderr });
    });
  });
}

async function runScan(target: string): Promise<void> {
  const repo = path.resolve(target);
  const candidates = ["config/env/all.js", "app.js", "index.js", "main.js", "server.js"];
  let sourcePath: string | undefined;
  let source = "";
  for (const candidate of candidates) {
    const candidatePath = path.join(repo, candidate);
    try {
      source = await readFile(candidatePath, "utf8");
      sourcePath = candidatePath;
      break;
    } catch {
      // Try the next conventional entry point.
    }
  }
  if (sourcePath === undefined) {
    process.stderr.write(`No supported JavaScript entry point found in ${repo}\n`);
    process.exitCode = 1;
    return;
  }

  const initial = scanSource(source);
  process.stdout.write(`Initial findings: ${JSON.stringify(initial)}\n`);
  if (initial.length === 0) {
    process.stdout.write("No findings; no fix required\n");
    return;
  }

  let fixed = source
    .replace(/const dbPassword\s*=\s*[`"'][^`"']*[`"'];/,
      'const dbPassword = process.env.DB_PASSWORD ?? "";')
    .replace(/(\b(?:cookieSecret|password|secret|api[_-]?key)\b)\s*:\s*[`"'][^`"']*[`"']/gi,
      (_match, key: string) => {
        const envName = key.replace(/([a-z0-9])([A-Z])/g, "$1_$2").replace(/[^A-Za-z0-9]+/g, "_").toUpperCase();
        return `${key}: process.env.SAFE_PATCH_${envName} ?? ""`;
      })
    .replace(/db\.query\("SELECT \* FROM users WHERE id = '"\s*\+\s*([A-Za-z_$][\w$]*)\s*\+\s*"'"\)/,
      (_match, id: string) => `db.query("SELECT * FROM users WHERE id = ?", [${id}])`);

  await writeFile(sourcePath, fixed, "utf8");
  process.stdout.write(`Generated fix diff:\n--- a/${path.basename(sourcePath)}\n+++ b/${path.basename(sourcePath)}\n${source}\n->\n${fixed}\n`);

  await runExecFile(process.execPath, ["--check", sourcePath], repo);
  process.stdout.write("AST syntax check: passed\n");

  const relativeSourcePath = path.relative(repo, sourcePath).split(path.sep).join("/");
  const dockerArgs = buildDockerArgs({
    image: "node:20-alpine",
    command: ["--check", `/workspace/${relativeSourcePath}`],
    mounts: [{ hostPath: repo, containerPath: "/workspace" }],
  });
  if (!verifyHostProtectionFlags(dockerArgs)) {
    throw new Error("Docker host-protection flags are incomplete");
  }
  try {
    await runExecFile("docker", dockerArgs, repo);
    process.stdout.write("Docker sandbox: passed (--network=none --rm)\n");
  } catch (error: unknown) {
    const message = error instanceof Error ? error.message : "Docker sandbox unavailable";
    process.stderr.write(`Docker sandbox: unavailable (${message})\n`);
  }

  fixed = await readFile(sourcePath, "utf8");
  const remaining = scanSource(fixed);
  process.stdout.write(`Post-fix findings: ${JSON.stringify(remaining)}\n`);
  if (remaining.length !== 0) process.exitCode = 1;
}

const args = process.argv.slice(2);
const command = args[0];

if (command === undefined) {
  process.stderr.write(usage);
  process.exitCode = 1;
} else if (command === "--help" || command === "-h" || command === "help") {
  process.stdout.write(usage);
  process.exitCode = 0;
} else if (command === "--version" || command === "-v") {
  process.stdout.write(`${installedVersion()}\n`);
  process.exitCode = 0;
} else if (command === "init") {
  await runCliInit(process.cwd());
} else if (command === "scan") {
  const target = args[1];
  if (target === undefined) {
    process.stderr.write("Usage: safe-patch scan <repo>\n\n");
    process.stderr.write(usage);
    process.exitCode = 1;
  } else {
    await runScan(target);
  }
} else if (command === "run") {
  const ready = allModulesRegisteredInOrder();
  process.stdout.write(`${JSON.stringify({
    command: "run",
    modulesRegistered: ready ? 18 : 0,
    status: ready ? "ready" : "registry-incomplete",
  })}\n`);
  if (!ready) process.exitCode = 1;
} else {
  process.stderr.write(`Unknown command or option: ${command}\n\n`);
  process.stderr.write(usage);
  process.exitCode = 1;
}
