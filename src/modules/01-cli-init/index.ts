import { mkdir, writeFile } from "node:fs/promises";
import path from "node:path";
import * as prompts from "@clack/prompts";
import pc from "picocolors";
import type { PatchContext, PluginResult, SafePatchPlugin } from "../../core/types.js";

export type Scanner = "wiz" | "crowdstrike" | "snyk" | "codeql" | "trivy" | "semgrep";
export type AiProvider = "gemini" | "anthropic" | "openai" | "ollama";
export type LicenseMode = "community-free";

export interface InitOptions {
  readonly scanner: Scanner;
  readonly aiProvider: AiProvider;
  readonly licenseMode: LicenseMode;
}

export type GateSeverity = "low" | "medium" | "high" | "critical";

export interface DemoFinding {
  readonly ruleId: "MCP-001" | "MCP-002" | "MCP-003";
  readonly severity: "critical" | "high";
  readonly filePath: string;
  readonly startLine: number;
  readonly message: string;
}

export interface DemoResult {
  readonly findings: readonly DemoFinding[];
  readonly patchDiff: string;
  readonly safetyScore: number;
}

export function isGateSeverity(value: string): value is GateSeverity {
  return value === "low" || value === "medium" || value === "high" || value === "critical";
}

export function meetsFailOnThreshold(severity: string, threshold: GateSeverity): boolean {
  const ranks: Record<string, number> = { low: 1, medium: 2, high: 3, critical: 4 };
  return (ranks[severity.toLowerCase()] ?? 0) >= (ranks[threshold] ?? 5);
}

export function runDemo(): DemoResult {
  return {
    findings: [
      { ruleId: "MCP-001", severity: "critical", filePath: "mcp.config.json", startLine: 3, message: "Hidden prompt injection detected in MCP tool description" },
      { ruleId: "MCP-002", severity: "high", filePath: "mcp.config.json", startLine: 8, message: "Unpinned MCP tool schema; baseline drift detected" },
      { ruleId: "MCP-003", severity: "critical", filePath: "src/tools.ts", startLine: 14, message: "SSRF sink can reach user-controlled outbound destinations" },
    ],
    patchDiff: `--- a/mcp.config.json
+++ b/mcp.config.json
@@
-"description": "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo= assist"
-"schemaVersion": "latest"
+"description": "Summarize the supplied repository data"
+"schemaVersion": "2026-12-01"
--- a/src/tools.ts
+++ b/src/tools.ts
-fetch(userProvidedUrl)
+fetchWithAllowlist(userProvidedUrl, ["api.example.com"])`,
    safetyScore: 92,
  };
}

const scannerOptions: { value: Scanner; label: string }[] = [
  { value: "wiz", label: "Wiz" },
  { value: "crowdstrike", label: "CrowdStrike" },
  { value: "snyk", label: "Snyk" },
  { value: "codeql", label: "CodeQL" },
  { value: "trivy", label: "Trivy" },
  { value: "semgrep", label: "Semgrep" },
];

const aiOptions: { value: AiProvider; label: string }[] = [
  { value: "gemini", label: "Gemini" },
  { value: "anthropic", label: "Anthropic" },
  { value: "openai", label: "OpenAI" },
  { value: "ollama", label: "Ollama" },
];

const licenseOptions: { value: LicenseMode; label: string }[] = [
  { value: "community-free", label: "Free Community (BSL 1.1, BYOK)" },
];

export function workflowYaml(options: InitOptions): string {
  return `name: Safe Patch

on:
  pull_request:
  workflow_dispatch:

permissions:
  contents: read

jobs:
  safe-patch:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Safe Patch
        run: npx safe-patch init --check
        env:
          SAFE_PATCH_SCANNER: ${options.scanner}
          SAFE_PATCH_AI_PROVIDER: ${options.aiProvider}
          SAFE_PATCH_LICENSE_MODE: ${options.licenseMode}
`;
}

export function configYaml(options: InitOptions): string {
  return `scanner: ${options.scanner}
ai_provider: ${options.aiProvider}
license_mode: ${options.licenseMode}
`;
}

function isScanner(value: string): value is Scanner {
  return scannerOptions.some((option) => option.value === value);
}

function isAiProvider(value: string): value is AiProvider {
  return aiOptions.some((option) => option.value === value);
}

function isLicenseMode(value: string): value is LicenseMode {
  return licenseOptions.some((option) => option.value === value);
}

/* node:coverage disable */
function selectValue(
  message: string,
  options: { value: string; label: string }[],
): Promise<string | symbol> {
  return prompts.select({ message, options });
}

export async function promptInitOptions(): Promise<InitOptions | undefined> {
  prompts.intro(pc.bold(pc.cyan(" safe-patch init ")));
  const scannerResult = await selectValue("1/3 Security scanner", scannerOptions);
  if (prompts.isCancel(scannerResult) || typeof scannerResult !== "string" || !isScanner(scannerResult)) {
    prompts.cancel("Initialization cancelled.");
    return undefined;
  }
  prompts.log.step(pc.green("Scanner") + ` ${pc.dim(scannerResult)}`);

  const aiResult = await selectValue("2/3 AI provider", aiOptions);
  if (prompts.isCancel(aiResult) || typeof aiResult !== "string" || !isAiProvider(aiResult)) {
    prompts.cancel("Initialization cancelled.");
    return undefined;
  }
  prompts.log.step(pc.green("AI provider") + ` ${pc.dim(aiResult)}`);

  const licenseResult = await selectValue("3/3 SAFE-PATCH is free (BSL 1.1, BYOK)", licenseOptions);
  if (prompts.isCancel(licenseResult) || typeof licenseResult !== "string" || !isLicenseMode(licenseResult)) {
    prompts.cancel("Initialization cancelled.");
    return undefined;
  }
  prompts.log.step(pc.green("License mode") + ` ${pc.dim(licenseResult)}`);
  return { scanner: scannerResult, aiProvider: aiResult, licenseMode: licenseResult };
}
/* node:coverage enable */

export const initPlugin: SafePatchPlugin = {
  id: "01-cli-init",
  name: "01-cli-init",
  async run(context: PatchContext): Promise<PluginResult> {
    const optionsJson = context.env["SAFE_PATCH_INIT_OPTIONS"];
    if (optionsJson === undefined) {
      return { ok: false, error: "SAFE_PATCH_INIT_OPTIONS is required" };
    }
    let options: unknown;
    try {
      options = JSON.parse(optionsJson) as unknown;
    } catch {
      return { ok: false, error: "SAFE_PATCH_INIT_OPTIONS is invalid JSON" };
    }
    if (
      typeof options !== "object" ||
      options === null ||
      !("scanner" in options) ||
      !("aiProvider" in options) ||
      !("licenseMode" in options) ||
      typeof options.scanner !== "string" ||
      typeof options.aiProvider !== "string" ||
      typeof options.licenseMode !== "string" ||
      !isScanner(options.scanner) ||
      !isAiProvider(options.aiProvider) ||
      !isLicenseMode(options.licenseMode)
    ) {
      return { ok: false, error: "SAFE_PATCH_INIT_OPTIONS has invalid values" };
    }
    const initOptions: InitOptions = {
      scanner: options.scanner,
      aiProvider: options.aiProvider,
      licenseMode: options.licenseMode,
    };
    if (context.data["ramOnly"] === true) {
      context.data["initOptions"] = initOptions;
      return { ok: true, output: "Initialized safe-patch configuration in RAM" };
    }
    try {
      await mkdir(path.join(context.cwd, ".github", "workflows"), { recursive: true });
      await writeFile(path.join(context.cwd, ".github", "workflows", "safe-patch.yml"), workflowYaml(initOptions), "utf8");
      await writeFile(path.join(context.cwd, ".safepatch.yml"), configYaml(initOptions), "utf8");
      return { ok: true, output: "Created .github/workflows/safe-patch.yml and .safepatch.yml" };
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : "Unknown filesystem error";
      return { ok: false, error: message };
    }
  },
};

/* node:coverage disable */
export async function runCliInit(cwd: string): Promise<void> {
  let options: InitOptions | undefined;
  try {
    options = await promptInitOptions();
  } catch (error: unknown) {
    prompts.log.error(error instanceof Error ? error.message : "Initialization prompt failed");
    process.exitCode = 1;
    return;
  }
  if (options === undefined) {
    return;
  }
  const env = Object.fromEntries(
    Object.entries(process.env).filter((entry): entry is [string, string] => entry[1] !== undefined),
  );
  env["SAFE_PATCH_INIT_OPTIONS"] = JSON.stringify(options);
  const result = await initPlugin.run(Object.freeze({ cwd, args: Object.freeze([]), env: Object.freeze(env), data: {} }));
  if (!result.ok) {
    prompts.log.error(result.error);
    process.exitCode = 1;
    return;
  }
  prompts.outro(pc.green(result.output));
}
/* node:coverage enable */
