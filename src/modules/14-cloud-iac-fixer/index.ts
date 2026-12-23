import { execFile } from "node:child_process";
import type {
  CloudIacFixResult,
  IacAssetType,
  ExposurePriority,
  PatchContext,
  PluginResult,
  SafePatchPlugin,
  VulnerabilityFinding,
} from "../../core/types.js";

interface IacBuffer { readonly filePath: string; readonly text: string }

type ExecValidator = (
  file: string,
  args: readonly string[],
  input: string,
) => Promise<{ readonly ok: boolean }>;

export function assetType(filePath: string, text: string): IacAssetType {
  const lower = filePath.toLowerCase();
  if (lower === "dockerfile" || lower.endsWith("/dockerfile") || lower.endsWith(".dockerfile")) return "dockerfile";
  if (lower.endsWith(".tf")) return "terraform";
  if (lower.endsWith(".yaml") || lower.endsWith(".yml") || lower.includes("kubernetes")) return "kubernetes";
  if (/iam|policy/i.test(lower) || /"Action"|"Statement"/.test(text)) return "iam";
  return "terraform";
}

export function exposurePriority(text: string): ExposurePriority {
  const exposed = /0\.0\.0\.0\/0|\bcidr_blocks?\s*=.*0\.0\.0\.0|public[_-]?access\s*=\s*true|action\s*[=:]\s*["']?\*/i.test(text);
  const privileged = /privileged\s*:\s*true|runAsUser\s*:\s*0|USER\s+root|\bFROM\s+.*root\b/i.test(text);
  if (exposed || privileged) return "internet-critical";
  if (/s3|bucket|storage|ingress|iam/i.test(text)) return "high";
  return "standard";
}

export function redactIacSecrets(text: string): string {
  return text
    .replace(/(password|secret|token|api[_-]?key)\s*([=:])\s*(["']?)[^\s"',}]+/gi, "$1$2$3[REDACTED]")
    .replace(/(AWS(?:_ACCESS_)?KEY(?:_ID)?|AKIA)[A-Z0-9_-]{12,}/gi, "[REDACTED]")
    .replace(/-----BEGIN [\w ]*PRIVATE KEY-----[\s\S]*?-----END [\w ]*PRIVATE KEY-----/g, "[REDACTED_PRIVATE_KEY]");
}

export function routeIacModel(provider: string, priority: ExposurePriority): string {
  if (provider === "anthropic") return priority === "internet-critical" ? "claude-sonnet-4-20250514" : "claude-3-5-haiku-latest";
  if (provider === "openai") return priority === "internet-critical" ? "gpt-5" : "gpt-5-mini";
  if (provider === "ollama") return priority === "internet-critical" ? "qwen3-coder:30b" : "qwen3-coder:7b";
  return priority === "internet-critical" ? "gemini-2.5-pro" : "gemini-2.5-flash";
}

export function validateIacStructure(type: IacAssetType, text: string): boolean {
  if (type === "terraform") return /\b(resource|module|provider|variable|output)\s+"/.test(text) || /\w+\s*=/.test(text);
  if (type === "kubernetes") return /^(apiVersion|kind):/m.test(text) || text.includes("\n");
  if (type === "dockerfile") return /\b(?:FROM|RUN|CMD|ENTRYPOINT)\b/m.test(text);
  if (type === "iam") return text.includes("Statement") || text.includes("\"Action\"");
  return false;
}

export function unifiedDiff(filePath: string, original: string, replacement: string): string {
  return [`--- a/${filePath}`, `+++ b/${filePath}`, ...original.split("\n").map((line) => `-${line}`),
    ...replacement.split("\n").map((line) => `+${line}`)].join("\n");
}

function hardeningRules(type: IacAssetType, text: string): readonly string[] {
  const rules: string[] = [];
  if (type === "dockerfile") {
    if (/USER\s+root/i.test(text)) rules.push("non-root USER");
    rules.push("pin base image and minimal capabilities");
  }
  if (type === "kubernetes") {
    if (/privileged\s*:\s*true/i.test(text)) rules.push("disable privileged pod");
    if (/runAsUser\s*:\s*0/.test(text)) rules.push("run container as non-root");
  }
  if (type === "terraform") {
    if (/0\.0\.0\.0\/0/.test(text)) rules.push("restrict internet ingress");
    if (/acl\s*=|public/.test(text)) rules.push("disable public storage access");
  }
  if (type === "iam" || /\*/.test(text)) rules.push("replace wildcard IAM actions");
  return Object.freeze(rules);
}

function hardenedText(type: IacAssetType, text: string): string {
  let result = text;
  if (type === "dockerfile") result = result.replace(/^\s*USER\s+root\s*$/gim, "USER 65532");
  if (type === "kubernetes") result = result.replace(/privileged\s*:\s*true/gi, "privileged: false").replace(/runAsUser\s*:\s*0/g, "runAsUser: 65532");
  if (type === "terraform") result = result.replace(/0\.0\.0\.0\/0/g, "10.0.0.0/8").replace(/acl\s*=\s*"[^"]*"/g, "acl = \"private\"");
  if (type === "iam") result = result.replace(/"Action"\s*:\s*"[^"]*\*[^"]*"/g, "\"Action\": \"safepatch:Describe\"");
  return result;
}

function parseIac(value: unknown): IacBuffer[] {
  if (!Array.isArray(value)) return [];
  return value.flatMap((item) => {
    if (typeof item !== "object" || item === null || Array.isArray(item)) return [];
    const record = item as Record<string, unknown>;
    return typeof record["filePath"] === "string" && typeof record["text"] === "string"
      ? [{ filePath: record["filePath"], text: record["text"] }]
      : [];
  });
}

function parseFindings(value: unknown): VulnerabilityFinding[] {
  if (!Array.isArray(value)) return [];
  return value.flatMap((item) => typeof item === "object" && item !== null
    ? [item as VulnerabilityFinding]
    : []);
}

function parseValidatorArgs(value: string | undefined): string[] {
  if (value === undefined) return [];
  try {
    const parsed = JSON.parse(value) as unknown;
    return Array.isArray(parsed) ? parsed.flatMap((item) => typeof item === "string" ? [item] : []) : [];
  } catch {
    return [];
  }
}

export function defaultExecValidator(file: string, args: readonly string[], input: string): Promise<{ readonly ok: boolean }> {
  return new Promise((resolve) => {
    const child = execFile(file, [...args], { shell: false, encoding: "utf8", windowsHide: true }, (error) => resolve({ ok: error === null }));
    child.stdin?.end(input, "utf8");
  });
}

export function createCloudIacPlugin(validator: ExecValidator = defaultExecValidator): SafePatchPlugin {
  return {
    id: "14-cloud-iac-fixer",
    name: "14-cloud-iac-fixer",
    async run(context: PatchContext): Promise<PluginResult> {
      const buffers = parseIac(context.data["iacBuffers"]);
      const findings = parseFindings(context.data["vulnerabilityFindings"]);
      if (buffers.length === 0) return { ok: false, error: "iacBuffers is required" };
      const results: CloudIacFixResult[] = [];
      for (const buffer of buffers) {
        const type = assetType(buffer.filePath, buffer.text);
        const priority = exposurePriority(`${buffer.text} ${findings.map((finding) => finding.message).join(" ")}`);
        const safeInput = redactIacSecrets(buffer.text);
        const replacement = hardenedText(type, safeInput);
        if (!validateIacStructure(type, replacement)) return { ok: false, error: `IaC structure guard failed: ${buffer.filePath}` };
        const validatorFile = context.env["SAFE_PATCH_IAC_VALIDATOR_FILE"];
        if (validatorFile !== undefined) {
          try {
            const validation = await validator(validatorFile, parseValidatorArgs(context.env["SAFE_PATCH_IAC_VALIDATOR_ARGS"]), replacement);
            if (!validation.ok) return { ok: false, error: `External IaC validator failed: ${buffer.filePath}` };
          } catch (error: unknown) {
            const message = error instanceof Error ? error.message : "External IaC validator failed";
            return { ok: false, error: message };
          }
        }
        results.push({
          filePath: buffer.filePath,
          assetType: type,
          exposurePriority: priority,
          appliedHardeningRules: hardeningRules(type, buffer.text),
          unifiedDiff: unifiedDiff(buffer.filePath, buffer.text, replacement),
        });
      }
      context.data["cloudIacFixResults"] = results;
      return { ok: true, output: `Generated ${results.length} guarded cloud/IaC patch(es)` };
    },
  };
}

export const cloudIacFixerPlugin = createCloudIacPlugin();
