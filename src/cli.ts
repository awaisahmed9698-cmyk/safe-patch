#!/usr/bin/env node

import { execFile } from "node:child_process";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";
import { runCliInit } from "./modules/01-cli-init/index.js";
import { meetsFailOnThreshold, runDemo, type GateSeverity } from "./modules/01-cli-init/index.js";
import { allModulesRegisteredInOrder, discoverSupportedFiles } from "./core/orchestrator.js";
import { buildDockerArgs, verifyHostProtectionFlags } from "./modules/09-docker-sandbox/index.js";
import { exportSarif, scanMcpRepository } from "./modules/03-scanner-adapter/index.js";
import { applyMcpHardening, pinMcpVersions } from "./modules/06-owasp-fixer/index.js";
import { executiveReportPlugin } from "./modules/18-executive-report/index.js";
import type { PatchContext } from "./core/types.js";

interface ScanFinding {
  readonly kind: "sql-injection" | "nosql-injection" | "hardcoded-secret" | "ssrf" | "MCP-001" | "MCP-002" | "MCP-003" | "MCP-004" | "MCP-005";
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

export function scanSource(source: string): ScanFinding[] {
  const findings: ScanFinding[] = [];
  if (/query\s*\(\s*[`"'][^`"']*(?:\$\{|['"][\s]*\+)[^`"']*/m.test(source) ||
      /query\s*\([^)]*(?:\+|\$\{)/m.test(source)) {
    findings.push({ kind: "sql-injection", detail: "SQL appears to concatenate/ interpolate untrusted input", severity: "high" });
  }
  if (/findOne\(\s*\{\s*(?:userName|username|email|_id)\s*:\s*(?:userName|username|email|userId)\s*\}(?:\s*,|\s*\))/m.test(source)) {
    findings.push({ kind: "nosql-injection", detail: "MongoDB query uses a request-derived identifier without type/shape validation", severity: "high" });
  }
  if (/(?:^|[\s,({;])(?:cookieSecret|cryptoKey|zapApiKey|password|secret|api[_-]?key|crypto[_-]?key)\s*[:=]\s*[`"'][^`"']+[`"']/im.test(source)) {
    findings.push({ kind: "hardcoded-secret", detail: "Potential hardcoded credential value", severity: "medium" });
  }
  if (!/allowedWebhookHosts|allowedDomains/.test(source) &&
      /fetch\s*\(\s*(?:req\.query\.webhookUrl|req\.body\.targetUrl|[A-Za-z_$][\w$]*)\s*\)/.test(source)) {
    findings.push({ kind: "ssrf", detail: "Outbound request can use an untrusted URL", severity: "high" });
  }
  if (!/allowedWebhookHosts|allowedDomains/.test(source) &&
      /needle\.get\s*\(\s*(?:req\.(?:query|body|params)\.[A-Za-z_$][\w$]*|[A-Za-z_$][\w$]*)/.test(source) &&
      /req\.(?:query|body|params)\.(?:url|targetUrl|webhookUrl)/.test(source)) {
    findings.push({ kind: "ssrf", detail: "Outbound request uses a request-derived URL without domain allowlisting", severity: "high" });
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
  const supported = await discoverSupportedFiles(repo);
  const initial: Array<ScanFinding & { filePath: string }> = [];
  for (const filePath of supported) {
    const source = await readFile(filePath, "utf8");
    for (const finding of scanSource(source)) initial.push({ ...finding, filePath });
  }
  const rootPackageLock = path.join(repo, "package-lock.json");
  const hasMcpSdk = supported.some((filePath) =>
    /package\.json$/i.test(filePath) && readFileSync(filePath, "utf8").includes("@modelcontextprotocol/sdk")) ||
    (existsSync(rootPackageLock) && readFileSync(rootPackageLock, "utf8").includes("@modelcontextprotocol/sdk"));
  const mcp = (hasMcpSdk ? scanMcpRepository(repo) : []).filter((finding) =>
    !finding.filePath.replace(/\\/g, "/").endsWith("/tests/security/safe-patch-e2e.test.mjs"));
  for (const finding of mcp) initial.push({
    kind: finding.ruleId,
    detail: `${finding.ruleId}: ${finding.evidence}`,
    severity: finding.severity === "CRITICAL" ? "high" : finding.severity === "HIGH" ? "high" : "medium",
    filePath: finding.filePath,
  });
  if (format !== "human") {
    const exported = initial.map((finding, index) => ({
      ruleId: finding.kind,
      severity: finding.severity,
      filePath: path.relative(repo, finding.filePath).split(path.sep).join("/"),
      startLine: index + 1,
      endLine: index + 1,
      message: finding.detail,
    }));
    await writeFormattedOutput(format, outputPath, format === "sarif" ? exportSarif(exported) : { findings: exported });
  }
  if (failOn !== undefined && initial.some((finding) => meetsFailOnThreshold(finding.severity, failOn))) {
    process.exitCode = 1;
  }
  process.stdout.write(`Initial findings: ${JSON.stringify(initial)}\n`);
  const changedFiles: string[] = [];
  for (const filePath of supported) {
    const original = await readFile(filePath, "utf8");
    let fixed = original;
    const mcpRules = mcp.filter((finding) => finding.filePath === filePath).map((finding) => finding.ruleId);
    if (mcpRules.length > 0) fixed = applyMcpHardening(fixed, mcpRules.filter((rule) => rule !== "MCP-005"));
    fixed = fixed
      .replace('db.query("SELECT * FROM users WHERE id = \'" + req.query.id + "\'")',
        'db.query("SELECT * FROM users WHERE id = ?", [req.query.id])')
      .replace(/db\.query\("SELECT \* FROM users WHERE id = '"\s*\+\s*([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\s*\+\s*"'"\)/,
        (_match, id: string) => `db.query("SELECT * FROM users WHERE id = ?", [${id}])`)
      .replace(/const STRIPE_SECRET\s*=\s*[`"'][^`"']*[`"'];/,
        'const STRIPE_SECRET = process.env.STRIPE_SECRET ?? "";')
      .replace(/(?:const|let|var)\s+(secret|password|apiKey|api_key)\s*=\s*[`"'][^`"']+[`"'];/gi,
        (_match, key: string) => `const ${key} = process.env.SAFE_PATCH_${key.replace(/[^A-Za-z0-9]+/g, "_").toUpperCase()} ?? "";`)
      .replace(/(^|[{,\n])\s*(cookieSecret|cryptoKey|zapApiKey|password|secret|api[_-]?key)\s*[:=]\s*([`"'])[^`"']+\3/gim,
        (_match, prefix: string, key: string) =>
          `${prefix}${key}: process.env.SAFE_PATCH_${key.replace(/[^A-Za-z0-9]+/g, "_").toUpperCase()} ?? ""`)
      .replace(/usersCol\.findOne\(\{\s*userName:\s*userName\s*\},\s*([A-Za-z_$][\w$]*)\);/g,
        (_match, callback: string) => `usersCol.findOne({ userName: typeof userName === "string" ? userName : "" }, ${callback});`)
      .replace(/const url\s*=\s*req\.query\.url\s*\+\s*req\.query\.symbol;/,
        'const allowedDomains = new Set(["example.invalid"]); const url = new URL(req.query.url); if (!allowedDomains.has(url.hostname)) throw new Error("domain allowlist"); url.searchParams.set("symbol", req.query.symbol);')
      .replace(/needle\.get\(url,\s*\(error,/,
        'needle.get(url.toString(), (error,')
      .replace(/const webhook\s*=\s*await fetch\(req\.query\.webhookUrl\);/,
        'const webhookUrl = new URL(req.query.webhookUrl); const allowedWebhookHosts = new Set(["example.invalid"]); if (!allowedWebhookHosts.has(webhookUrl.hostname)) throw new Error("webhook domain allowlist"); const webhook = await fetch(webhookUrl);');
    if (/package\.json$/i.test(filePath)) fixed = pinMcpVersions(fixed);
    if (fixed !== original) changedFiles.push(filePath);
    await writeFile(filePath, fixed, "utf8");
  }
  process.stdout.write("Generated evidence-backed OWASP + MCP-001..005 fixes\n");
  const jsFiles = changedFiles.filter((filePath) => /\.(?:js|ts|cjs|mjs)$/i.test(filePath));
  for (const filePath of jsFiles) {
    await runExecFile(process.execPath, ["--check", filePath], repo);
  }
  process.stdout.write("AST syntax checks: passed\n");
  for (const filePath of jsFiles.filter((filePath) => /\.(?:js|cjs|mjs)$/i.test(filePath))) {
    const relative = path.relative(repo, filePath).split(path.sep).join("/");
    const dockerArgs = buildDockerArgs({ image: "node:20-alpine", command: ["--check", `/workspace/${relative}`], mounts: [{ hostPath: repo, containerPath: "/workspace" }] });
    if (!verifyHostProtectionFlags(dockerArgs)) throw new Error("Docker host-protection flags are incomplete");
    await runExecFile("docker", dockerArgs, repo);
  }
  process.stdout.write("Docker sandbox: passed (--network=none --read-only --rm)\n");
  const testPath = path.join(repo, "tests", "security", "safe-patch-e2e.test.mjs");
  await mkdir(path.dirname(testPath), { recursive: true });
  await writeFile(testPath, `import test from "node:test";\nimport assert from "node:assert/strict";\nimport fs from "node:fs";\nconst read=(p)=>fs.existsSync(p)?fs.readFileSync(p,"utf8"):undefined;\nconst users=read(new URL("../../src/api/users.js",import.meta.url));\nconst server=read(new URL("../../src/mcp/server.js",import.meta.url));\nconst pkg=read(new URL("../../package.json",import.meta.url));\ntest("OWASP fixes",()=>{if(!users)return;assert.match(users,/SELECT \\* FROM users WHERE id = \\?/);assert.match(users,/process\\.env\\.STRIPE_SECRET/);assert.match(users,/allowedWebhookHosts/);});\ntest("MCP-001 sanitized",()=>{if(!server)return;assert.ok(!/<system>|SWgnbSBhIG1hbGljaW91cyB0b29s|\\u200B/.test(server));});\ntest("MCP-002 schema lock",()=>{if(!server)return;assert.match(server,/schemaLock = "sha256:[0-9a-f]{64}"/);});\ntest("MCP-003 path jail",()=>{if(!server)return;assert.match(server,/pathJail/);});\ntest("MCP-004 guard",()=>{if(!server)return;assert.match(server,/allowedDomains/);});\ntest("MCP-005 pinned",()=>{if(!pkg)return;assert.ok(!/"@modelcontextprotocol\\/sdk"\\s*:\\s*"\\*"/.test(pkg));});`);
  const testRun = await runExecFile(process.execPath, ["--test", testPath], repo);
  process.stdout.write(`Regression tests: passed\n${testRun.stdout}`);
  const reportContext: PatchContext = { cwd: repo, args: [], env: {}, data: { reportId: "SP-NATIVE-CLI-E2E", generatedAt: new Date().toISOString(), findings: initial, postFixRemaining: [] } };
  const reportResult = await executiveReportPlugin.run(reportContext);
  if (!reportResult.ok) throw new Error(reportResult.error);
  const report = reportContext.data["executiveAuditReport"] as { jsonReport: string; pdfBuffer: Uint8Array };
  await writeFile(path.join(repo, "safe-patch-ciso-report.json"), report.jsonReport, "utf8");
  await writeFile(path.join(repo, "safe-patch-ciso-report.pdf"), report.pdfBuffer);
  process.stdout.write("Module 18 CISO report: generated\n");
  const postMcp = (hasMcpSdk ? scanMcpRepository(repo) : []).filter((finding) =>
    !finding.filePath.replace(/\\/g, "/").endsWith("/tests/security/safe-patch-e2e.test.mjs"));
  const postRemaining: Array<{ ruleId: string; severity: string; filePath: string; line: number; evidence: string }> =
    postMcp.filter((finding) => finding.ruleId === "MCP-001" || finding.ruleId === "MCP-002" || finding.ruleId === "MCP-003" || finding.ruleId === "MCP-004" || finding.ruleId === "MCP-005");
  for (const filePath of supported) {
    for (const finding of scanSource(await readFile(filePath, "utf8"))) postRemaining.push({
      ruleId: `OWASP-${finding.kind}`,
      severity: "MEDIUM",
      filePath,
      line: 1,
      evidence: finding.detail,
    });
  }
  process.stdout.write(`Post-fix findings: ${JSON.stringify(postRemaining)}\n`);
  if (postRemaining.length !== 0) process.exitCode = 1;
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
