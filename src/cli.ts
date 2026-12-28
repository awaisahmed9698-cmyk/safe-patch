#!/usr/bin/env node

import { execFile } from "node:child_process";
import { readFile, writeFile } from "node:fs/promises";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";
import { runCliInit } from "./modules/01-cli-init/index.js";
import { meetsFailOnThreshold, runDemo, type GateSeverity } from "./modules/01-cli-init/index.js";
import { allModulesRegisteredInOrder } from "./core/orchestrator.js";
import { buildDockerArgs, verifyHostProtectionFlags } from "./modules/09-docker-sandbox/index.js";
import { exportSarif } from "./modules/03-scanner-adapter/index.js";

interface ScanFinding {
  readonly kind: "sql-injection" | "hardcoded-secret";
  readonly detail: string;
  readonly severity: "high" | "medium";
}

type OutputFormat = "human" | "json" | "sarif";

export const usage = `Usage: safe-patch <command>

Commands:
  init                 Initialize SAFE-PATCH configuration
  scan [repo]          Scan a repository
  run                  Run the 18-module registry

Options:
  --demo               Run built-in 10-second demonstration
  --format <format>    Output format: human, json, or sarif
  --output <file>      Write formatted output to a file
  --fail-on <severity> Exit 1 when findings meet low, medium, high, or critical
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
    findings.push({ kind: "sql-injection", detail: "SQL appears to concatenate/ interpolate untrusted input", severity: "high" });
  }
  if (/(?:password|secret|api[_-]?key)\s*[:=]\s*[`"'][^`"']+[`"']/i.test(source)) {
    findings.push({ kind: "hardcoded-secret", detail: "Potential hardcoded credential value", severity: "medium" });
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

async function writeFormattedOutput(format: OutputFormat, outputPath: string | undefined, value: unknown): Promise<void> {
  const text = `${JSON.stringify(value, null, 2)}\n`;
  if (outputPath !== undefined) {
    await writeFile(outputPath, text, "utf8");
    process.stdout.write(`Wrote ${format} output to ${outputPath}\n`);
  } else {
    process.stdout.write(text);
  }
}

function isOutputFormat(value: string): value is OutputFormat {
  return value === "human" || value === "json" || value === "sarif";
}

function isGateSeverity(value: string): value is GateSeverity {
  return value === "low" || value === "medium" || value === "high" || value === "critical";
}

async function runScan(target: string, format: OutputFormat, outputPath: string | undefined, failOn: GateSeverity | undefined): Promise<void> {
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
  if (format !== "human") {
    const exported = initial.map((finding, index) => ({
      ruleId: finding.kind,
      severity: finding.severity,
      filePath: path.relative(repo, sourcePath).split(path.sep).join("/"),
      startLine: index + 1,
      endLine: index + 1,
      message: finding.detail,
    }));
    await writeFormattedOutput(format, outputPath, format === "sarif" ? exportSarif(exported) : { findings: exported });
  }
  if (failOn !== undefined && initial.some((finding) => meetsFailOnThreshold(finding.severity, failOn))) {
    process.exitCode = 1;
  }
  if (format !== "human") return;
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

function optionValue(name: string): string | undefined {
  const index = args.indexOf(name);
  return index >= 0 ? args[index + 1] : undefined;
}

const formatValue = optionValue("--format") ?? "human";
const outputPath = optionValue("--output");
const failOnValue = optionValue("--fail-on");

if (args.includes("--demo") && (command === undefined || command === "--demo" || command === "scan")) {
  const demo = runDemo();
  if (!isOutputFormat(formatValue)) {
    process.stderr.write(`Invalid --format: ${formatValue}\n`);
    process.exitCode = 1;
  } else if (failOnValue !== undefined && !isGateSeverity(failOnValue)) {
    process.stderr.write(`Invalid --fail-on: ${failOnValue}\n`);
    process.exitCode = 1;
  } else if (formatValue !== "human") {
    const findings = demo.findings.map((finding) => ({
      ruleId: finding.ruleId,
      severity: finding.severity,
      filePath: finding.filePath,
      startLine: finding.startLine,
      endLine: finding.startLine,
      message: finding.message,
    }));
    await writeFormattedOutput(formatValue, outputPath, formatValue === "sarif"
      ? exportSarif(findings)
      : { findings, patchDiff: demo.patchDiff, safetyScore: demo.safetyScore });
  } else {
    process.stdout.write("SAFE-PATCH 10-second demo\n\nDetected findings:\n");
    for (const finding of demo.findings) {
      process.stdout.write(`${finding.severity.toUpperCase()} ${finding.ruleId} ${finding.filePath}:${finding.startLine} — ${finding.message}\n`);
    }
    process.stdout.write(`\nGenerated safe patch diff:\n${demo.patchDiff}\n\nSafety score: ${demo.safetyScore}/100\n`);
  }
  if (failOnValue !== undefined && isGateSeverity(failOnValue) &&
      demo.findings.some((finding) => meetsFailOnThreshold(finding.severity, failOnValue))) {
    process.exitCode = 1;
  }
} else if (command === undefined) {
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
  if (!isOutputFormat(formatValue)) {
    process.stderr.write(`Invalid --format: ${formatValue}\n`);
    process.exitCode = 1;
  } else if (failOnValue !== undefined && !isGateSeverity(failOnValue)) {
    process.stderr.write(`Invalid --fail-on: ${failOnValue}\n`);
    process.exitCode = 1;
  } else {
  const target = args.find((argument) => argument !== "scan" && argument !== "--demo" && argument !== "--format" && argument !== "--output" && argument !== "--fail-on" && argument !== formatValue && argument !== outputPath && argument !== failOnValue);
  if (target === undefined) {
    process.stderr.write("Usage: safe-patch scan [repo]\n\n");
    process.stderr.write(usage);
    process.exitCode = 1;
  } else {
    await runScan(target, formatValue, outputPath, failOnValue as GateSeverity | undefined);
  }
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
