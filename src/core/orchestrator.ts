import { execFile } from "node:child_process";
import { readdir } from "node:fs/promises";
import path from "node:path";
import { initPlugin } from "../modules/01-cli-init/index.js";
import { authLicensePlugin } from "../modules/02-auth-license/index.js";
import { scannerAdapterPlugin } from "../modules/03-scanner-adapter/index.js";
import { secretsRedactorPlugin } from "../modules/04-secrets-redactor/index.js";
import { astPinpointerPlugin } from "../modules/05-ast-pinpointer/index.js";
import { owaspFixerPlugin } from "../modules/06-owasp-fixer/index.js";
import { prBotPlugin } from "../modules/07-pr-bot/index.js";
import { postFixScannerPlugin } from "../modules/08-post-fix-scanner/index.js";
import { dockerSandboxPlugin } from "../modules/09-docker-sandbox/index.js";
import { retryOrchestratorPlugin } from "../modules/10-retry-orchestrator/index.js";
import { exploitReplayPlugin } from "../modules/11-exploit-replay/index.js";
import { regressionRunnerPlugin } from "../modules/12-regression-runner/index.js";
import { confidenceScorerPlugin } from "../modules/13-confidence-scorer/index.js";
import { cloudIacFixerPlugin } from "../modules/14-cloud-iac-fixer/index.js";
import { rootCauseGrouperPlugin } from "../modules/15-root-cause-grouper/index.js";
import { governanceRulesPlugin } from "../modules/16-governance-rules/index.js";
import { ownershipResolverPlugin } from "../modules/17-ownership-resolver/index.js";
import { executiveReportPlugin } from "../modules/18-executive-report/index.js";
import type { ExecResult, ModuleId, PatchContext, PluginResult, SafePatchPlugin } from "./types.js";

const registeredPlugins = new Map<ModuleId, SafePatchPlugin>([
  [initPlugin.id, initPlugin],
  [authLicensePlugin.id, authLicensePlugin],
  [scannerAdapterPlugin.id, scannerAdapterPlugin],
  [secretsRedactorPlugin.id, secretsRedactorPlugin],
  [astPinpointerPlugin.id, astPinpointerPlugin],
  [owaspFixerPlugin.id, owaspFixerPlugin],
  [prBotPlugin.id, prBotPlugin],
  [postFixScannerPlugin.id, postFixScannerPlugin],
  [dockerSandboxPlugin.id, dockerSandboxPlugin],
  [retryOrchestratorPlugin.id, retryOrchestratorPlugin],
  [exploitReplayPlugin.id, exploitReplayPlugin],
  [regressionRunnerPlugin.id, regressionRunnerPlugin],
  [confidenceScorerPlugin.id, confidenceScorerPlugin],
  [cloudIacFixerPlugin.id, cloudIacFixerPlugin],
  [rootCauseGrouperPlugin.id, rootCauseGrouperPlugin],
  [governanceRulesPlugin.id, governanceRulesPlugin],
  [ownershipResolverPlugin.id, ownershipResolverPlugin],
  [executiveReportPlugin.id, executiveReportPlugin],
]);

export const MODULE_IDS_IN_ORDER: readonly ModuleId[] = Object.freeze([
  "01-cli-init",
  "02-auth-license",
  "03-scanner-adapter",
  "04-secrets-redactor",
  "05-ast-pinpointer",
  "06-owasp-fixer",
  "07-pr-bot",
  "08-post-fix-scanner",
  "09-docker-sandbox",
  "10-retry-orchestrator",
  "11-exploit-replay",
  "12-regression-runner",
  "13-confidence-scorer",
  "14-cloud-iac-fixer",
  "15-root-cause-grouper",
  "16-governance-rules",
  "17-ownership-resolver",
  "18-executive-report",
]);

export function allModulesRegisteredInOrder(): boolean {
  const ids = [...registeredPlugins.keys()];
  if (ids.length !== MODULE_IDS_IN_ORDER.length) return false;
  for (let index = 0; index < MODULE_IDS_IN_ORDER.length; index += 1) {
    if (ids[index] !== MODULE_IDS_IN_ORDER[index]) return false;
  }

  return true;
}

export async function discoverSupportedFiles(root: string): Promise<string[]> {
  const supported: string[] = [];
  async function walk(dir: string): Promise<void> {
    const entries = await readdir(dir, { withFileTypes: true });
    for (const entry of entries) {
      if (entry.name === ".git" || entry.name === "node_modules") continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) await walk(full);
      else if (/^package\.json$|^mcp\.json$|\.(?:js|ts|cjs|mjs)$/i.test(entry.name)) supported.push(full);
    }
  }
  await walk(root);
  return supported;
}

export async function executeIsolated(
  plugin: SafePatchPlugin,
  context: PatchContext,
): Promise<PluginResult> {
  return plugin.run({
    ...context,
    cwd: context.cwd,
    args: Object.freeze([...context.args]),
    env: Object.freeze({ ...context.env }),
    data: context.data,
  });
}

export function registerPlugin(plugin: SafePatchPlugin): void {
  registeredPlugins.set(plugin.id, plugin);
}

export function getRegisteredPlugin(id: ModuleId): SafePatchPlugin | undefined {
  return registeredPlugins.get(id);
}

export function execFileBuffer(
  file: string,
  args: readonly string[],
  options: Readonly<{ cwd: string; env: Readonly<Record<string, string>> }>,
): Promise<ExecResult> {
  return new Promise((resolve, reject) => {
    execFile(
      file,
      [...args],
      {
        cwd: options.cwd,
        env: { ...options.env },
        shell: false,
        encoding: "utf8",
        windowsHide: true,
      },
      (error, stdout, stderr) => {
        if (error !== null) {
          reject(error);
          return;
        }
        resolve({ stdout, stderr, exitCode: 0 });
      },
    );
  });
}
