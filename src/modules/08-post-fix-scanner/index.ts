import { execFile } from "node:child_process";
import type {
  PatchContext,
  PluginResult,
  PostFixScanResult,
  SafePatchPlugin,
  VulnerabilityFinding,
} from "../../core/types.js";

type JsonRecord = Record<string, unknown>;

function isRecord(value: unknown): value is JsonRecord {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function parseFindings(value: unknown): VulnerabilityFinding[] {
  if (!Array.isArray(value)) return [];
  const findings: VulnerabilityFinding[] = [];
  for (const item of value) {
    if (
      isRecord(item) &&
      typeof item["ruleId"] === "string" &&
      typeof item["severity"] === "string" &&
      typeof item["filePath"] === "string" &&
      typeof item["startLine"] === "number" &&
      typeof item["endLine"] === "number" &&
      typeof item["message"] === "string" &&
      typeof item["scannerSource"] === "string"
    ) {
      findings.push(item as unknown as VulnerabilityFinding);
    }
  }
  return findings;
}

export function semgrepFindingIds(payload: unknown): string[] {
  if (!isRecord(payload) || !Array.isArray(payload["results"])) return [];
  const ids: string[] = [];
  for (const result of payload["results"]) {
    if (isRecord(result) && typeof result["check_id"] === "string") ids.push(result["check_id"]);
  }
  return ids;
}

export function trivyFindingIds(payload: unknown): string[] {
  if (!isRecord(payload) || !Array.isArray(payload["Results"])) return [];
  const ids: string[] = [];
  for (const result of payload["Results"]) {
    if (!isRecord(result) || !Array.isArray(result["Vulnerabilities"])) continue;
    for (const vulnerability of result["Vulnerabilities"]) {
      if (isRecord(vulnerability) && typeof vulnerability["VulnerabilityID"] === "string") {
        ids.push(vulnerability["VulnerabilityID"]);
      }
    }
  }
  return ids;
}

export function parseJsonBuffer(buffer: string): JsonRecord | undefined {
  try {
    const parsed = JSON.parse(buffer) as unknown;
    return isRecord(parsed) ? parsed : undefined;
  } catch {
    return undefined;
  }
}

export function execFileBuffer(
  file: string,
  args: readonly string[],
  input: string,
  cwd: string,
): Promise<string> {
  return new Promise((resolve, reject) => {
    const child = execFile(
      file,
      [...args],
      { cwd, shell: false, encoding: "utf8", windowsHide: true },
      (error, stdout) => {
        if (error !== null && stdout.length === 0) {
          reject(error);
          return;
        }
        resolve(stdout);
      },
    );
    child.stdin?.end(input, "utf8");
  });
}

function parseArgs(value: string | undefined): string[] {
  if (value === undefined) return [];
  try {
    const parsed = JSON.parse(value) as unknown;
    return Array.isArray(parsed) ? parsed.flatMap((item) => typeof item === "string" ? [item] : []) : [];
  } catch {
    return [];
  }
}

function patchBuffer(context: PatchContext): string {
  const patches = context.data["generatedPatches"];
  if (!Array.isArray(patches)) return "";
  return patches.flatMap((patch) => {
    if (!isRecord(patch) || typeof patch["filePath"] !== "string" || typeof patch["replacementText"] !== "string") return [];
    return [`// FILE: ${patch["filePath"]}\n${patch["replacementText"]}`];
  }).join("\n\n");
}

export function evaluatePostFix(
  scanner: "semgrep" | "trivy",
  targetRuleId: string,
  postFindingIds: readonly string[],
  baselineIds: readonly string[],
): PostFixScanResult {
  const baseline = new Set(baselineIds);
  const introduced = postFindingIds.filter((id) => !baseline.has(id));
  const targetResolved = !postFindingIds.includes(targetRuleId);
  return {
    scanner,
    targetRuleId,
    targetResolved,
    introducedCount: introduced.length,
    findingCount: postFindingIds.length,
    passed: targetResolved && introduced.length === 0,
  };
}

export const postFixScannerPlugin: SafePatchPlugin = {
  id: "08-post-fix-scanner",
  name: "08-post-fix-scanner",
  async run(context: PatchContext): Promise<PluginResult> {
    const findings = parseFindings(context.data["vulnerabilityFindings"]);
    const targetRuleId = typeof context.data["targetRuleId"] === "string"
      ? context.data["targetRuleId"]
      : findings[0]?.ruleId;
    if (targetRuleId === undefined) return { ok: false, error: "A target ruleId is required" };

    const semgrepFile = context.env["SAFE_PATCH_SEMGREP_COMMAND"] ?? "semgrep";
    const trivyFile = context.env["SAFE_PATCH_TRIVY_COMMAND"] ?? "trivy";
    const semgrepArgs = parseArgs(context.env["SAFE_PATCH_SEMGREP_ARGS"]);
    const trivyArgs = parseArgs(context.env["SAFE_PATCH_TRIVY_ARGS"]);
    const semgrepDefaultArgs = semgrepArgs.length > 0 ? semgrepArgs : ["scan", "--json", "--config", "auto", "-"];
    const trivyDefaultArgs = trivyArgs.length > 0 ? trivyArgs : ["fs", "--format", "json", "--quiet", "-"];
    const input = patchBuffer(context);

    const providedSemgrep = typeof context.data["semgrepReport"] === "string" ? context.data["semgrepReport"] : undefined;
    const providedTrivy = typeof context.data["trivyReport"] === "string" ? context.data["trivyReport"] : undefined;
    let semgrepBuffer: string;
    let trivyBuffer: string;
    try {
      semgrepBuffer = providedSemgrep ?? await execFileBuffer(semgrepFile, semgrepDefaultArgs, input, context.cwd);
      trivyBuffer = providedTrivy ?? await execFileBuffer(trivyFile, trivyDefaultArgs, input, context.cwd);
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : "Post-fix scanner execution failed";
      return { ok: false, error: message };
    }

    const semgrepPayload = parseJsonBuffer(semgrepBuffer);
    const trivyPayload = parseJsonBuffer(trivyBuffer);
    const semgrepIds = semgrepPayload === undefined ? [] : semgrepFindingIds(semgrepPayload);
    const trivyIds = trivyPayload === undefined ? [] : trivyFindingIds(trivyPayload);
    const baselineIds = findings.map((finding) => finding.ruleId);
    const results = [
      evaluatePostFix("semgrep", targetRuleId, semgrepIds, baselineIds),
      evaluatePostFix("trivy", targetRuleId, trivyIds, baselineIds),
    ];
    context.data["postFixScanResults"] = results;
    return results.every((result) => result.passed)
      ? { ok: true, output: `Post-fix scan passed; target ${targetRuleId} resolved with zero new findings` }
      : { ok: false, error: `Post-fix scan failed for ${targetRuleId}` };
  },
};
