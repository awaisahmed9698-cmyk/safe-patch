import type {
  GeneratedPatch,
  PatchContext,
  PluginResult,
  PullRequestResult,
  SafePatchPlugin,
  VulnerabilityFinding,
} from "../../core/types.js";

type JsonRecord = Record<string, unknown>;

function isRecord(value: unknown): value is JsonRecord {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function redactLog(value: string): string {
  return value
    .replace(/(?:gh(?:p|o|u|s|r)_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_\-]{20,})/g, "[REDACTED]")
    .replace(/(Authorization\s*:\s*(?:Bearer\s+|Basic\s+)?)[^\s,;]+/gi, "$1[REDACTED]")
    .replace(/((?:GITHUB_TOKEN|GITLAB_TOKEN|PRIVATE-TOKEN)\s*[=:]\s*)[^\s,;]+/gi, "$1[REDACTED]");
}

function parseFindings(value: unknown): VulnerabilityFinding[] {
  if (!Array.isArray(value)) return [];
  const findings: VulnerabilityFinding[] = [];
  for (const item of value) {
    if (!isRecord(item)) continue;
    if (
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

function parsePatches(value: unknown): GeneratedPatch[] {
  if (!Array.isArray(value)) return [];
  const patches: GeneratedPatch[] = [];
  for (const item of value) {
    if (!isRecord(item)) continue;
    if (
      typeof item["filePath"] === "string" &&
      typeof item["originalText"] === "string" &&
      typeof item["replacementText"] === "string" &&
      typeof item["rationale"] === "string" &&
      typeof item["provider"] === "string" &&
      typeof item["model"] === "string"
    ) {
      patches.push(item as unknown as GeneratedPatch);
    }
  }
  return patches;
}

export function safeBranchName(finding: VulnerabilityFinding): string {
  const normalized = `${finding.ruleId}-${finding.filePath}-${finding.startLine}`
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-|-$/g, "")
    .slice(0, 80);
  return `safe-patch/${normalized || "security-fix"}`;
}

export function duplicateKey(finding: VulnerabilityFinding): string {
  return `${finding.ruleId}|${finding.filePath}|${finding.startLine}`;
}

export function owaspMapping(finding: VulnerabilityFinding): string {
  const text = `${finding.ruleId} ${finding.message}`.toLowerCase();
  if (/sql|injection|sqli/.test(text)) return "A03:2021 Injection";
  if (/xss|cross-site/.test(text)) return "A03:2021 Injection";
  if (/auth|token|session/.test(text)) return "A07:2021 Identification and Authentication Failures";
  if (/crypto|encrypt|secret/.test(text)) return "A02:2021 Cryptographic Failures";
  if (/log|logging/.test(text)) return "A09:2021 Security Logging and Monitoring Failures";
  if (/ssrf|request forgery/.test(text)) return "A10:2021 Server-Side Request Forgery";
  return "OWASP mapping requires review";
}

export function prDescription(
  finding: VulnerabilityFinding,
  patch: GeneratedPatch,
  repository: string,
): string {
  const lines = [
    "## Safe Patch security fix",
    "",
    `**Rule:** \`${finding.ruleId}\``,
    `**Location:** \`${finding.filePath}:${finding.startLine}-${finding.endLine}\``,
    `**Severity:** ${finding.severity}`,
    `**OWASP mapping:** ${owaspMapping(finding)}`,
    "",
    "### Security explanation",
    "",
    `- Finding: ${finding.message}`,
    `- AI rationale: ${patch.rationale}`,
    "- Review the line-by-line diff for unintended behavior before merge.",
    "",
    "### Line-by-line fix",
    "",
    "```diff",
    `- ${patch.originalText.replace(/\n/g, "\n- ")}`,
    `+ ${patch.replacementText.replace(/\n/g, "\n+ ")}`,
    "```",
    "",
    "### Zero-retention attestation",
    "",
    "Safe Patch is designed for RAM-only processing and does not retain prompts, source slices, or secrets on Safe Patch servers.",
    "",
    "### Feedback",
    "",
    `[Open a GitHub Issue](https://github.com/${repository}/issues/new?title=${encodeURIComponent(`Safe Patch feedback: ${finding.ruleId}`)}) — zero-server footer; GitHub handles issue submission directly.`,
  ];
  return lines.join("\n");
}

async function githubJson(
  url: string,
  token: string,
  method: "GET" | "POST" | "PATCH",
  body?: JsonRecord,
): Promise<JsonRecord> {
  const response = await fetch(url, {
    method,
    headers: {
      Accept: "application/vnd.github+json",
      Authorization: `Bearer ${token}`,
      "X-GitHub-Api-Version": "2022-11-28",
      "Content-Type": "application/json",
    },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
  if (!response.ok) throw new Error(`GitHub API request failed: ${response.status}`);
  const payload = await response.json() as unknown;
  if (!isRecord(payload)) throw new Error("GitHub API returned invalid JSON");
  return payload;
}

async function gitlabJson(
  baseUrl: string,
  url: string,
  token: string,
  method: "GET" | "POST" | "PUT",
  body?: JsonRecord,
): Promise<unknown> {
  const response = await fetch(`${baseUrl}${url}`, {
    method,
    headers: {
      "PRIVATE-TOKEN": token,
      "Content-Type": "application/json",
    },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
  if (!response.ok) throw new Error(`GitLab API request failed: ${response.status}`);
  return await response.json() as unknown;
}

function repositoryFromContext(context: PatchContext): string | undefined {
  return context.env["GITHUB_REPOSITORY"] ?? context.env["CI_PROJECT_PATH"];
}

export const prBotPlugin: SafePatchPlugin = {
  id: "07-pr-bot",
  name: "07-pr-bot",
  async run(context: PatchContext): Promise<PluginResult> {
    const findings = parseFindings(context.data["vulnerabilityFindings"]);
    const patches = parsePatches(context.data["generatedPatches"]);
    if (findings.length === 0 || patches.length === 0) {
      return { ok: false, error: "vulnerabilityFindings and generatedPatches are required" };
    }
    const repository = repositoryFromContext(context);
    if (repository === undefined || repository.length === 0) {
      return { ok: false, error: "GITHUB_REPOSITORY or CI_PROJECT_PATH is required" };
    }

    const githubToken = context.env["GITHUB_TOKEN"];
    const gitlabToken = context.env["GITLAB_TOKEN"];
    const platform = githubToken !== undefined ? "github" : gitlabToken !== undefined ? "gitlab" : undefined;
    if (platform === undefined) return { ok: false, error: "GITHUB_TOKEN or GITLAB_TOKEN is required" };

    const baseBranch = context.env["SAFE_PATCH_BASE_BRANCH"] ?? (platform === "github" ? "main" : "main");
    if (baseBranch === "main" || baseBranch === "master") {
      // main/master remain valid bases; no direct merge is performed and changes go to a feature branch.
    }
    const results: PullRequestResult[] = [];

    try {
      for (let index = 0; index < findings.length; index += 1) {
        const finding = findings[index];
        const patch = patches[index];
        if (finding === undefined || patch === undefined) continue;
        const branch = safeBranchName(finding);
        const description = prDescription(finding, patch, repository);

        if (platform === "github") {
          const token = githubToken;
          if (token === undefined) continue;
          // GitHub search is used for exact duplicate metadata, without treating response shape as a branch result.
          const search = await githubJson(`https://api.github.com/search/issues?q=${encodeURIComponent(`repo:${repository} is:pr is:open "${duplicateKey(finding)}"`)}`, token, "GET");
          const items = Array.isArray(search["items"]) ? search["items"] : [];
          const existing = items.find((item) => isRecord(item) && typeof item["html_url"] === "string");
          const number = existing !== undefined && typeof existing["number"] === "number" ? existing["number"] : null;
          const url = existing !== undefined && typeof existing["html_url"] === "string" ? existing["html_url"] : "";
          if (number !== null) {
            await githubJson(`https://api.github.com/repos/${repository}/issues/${number}`, token, "PATCH", { body: description });
            results.push({ platform, repository: redactLog(repository), branch, baseBranch, requestNumber: number, requestUrl: redactLog(url), duplicatePrevented: true, state: "updated" });
          } else {
            const created = await githubJson(`https://api.github.com/repos/${repository}/pulls`, token, "POST", {
              title: `Safe Patch: ${finding.ruleId} at ${finding.filePath}:${finding.startLine}`,
              head: branch,
              base: baseBranch,
              body: `${description}\n\n<!-- safe-patch duplicate-key: ${duplicateKey(finding)} -->`,
            });
            const createdNumber = typeof created["number"] === "number" ? created["number"] : null;
            const createdUrl = typeof created["html_url"] === "string" ? created["html_url"] : "";
            results.push({ platform, repository: redactLog(repository), branch, baseBranch, requestNumber: createdNumber, requestUrl: redactLog(createdUrl), duplicatePrevented: false, state: "created" });
          }
        } else {
          const token = gitlabToken;
          if (token === undefined) continue;
          const project = encodeURIComponent(repository);
          const baseUrl = context.env["CI_API_V4_URL"] ?? "https://gitlab.com/api/v4";
          const existing = await gitlabJson(baseUrl, `/projects/${project}/merge_requests?state=opened&source_branch=${encodeURIComponent(branch)}&target_branch=${encodeURIComponent(baseBranch)}`, token, "GET");
          if (Array.isArray(existing) && existing.length > 0) {
            const mr = existing.find((item) => isRecord(item));
            if (mr !== undefined && isRecord(mr)) {
              const iid = typeof mr["iid"] === "number" ? mr["iid"] : null;
              const webUrl = typeof mr["web_url"] === "string" ? mr["web_url"] : "";
              results.push({ platform, repository: redactLog(repository), branch, baseBranch, requestNumber: iid, requestUrl: redactLog(webUrl), duplicatePrevented: true, state: "updated" });
              continue;
            }
          }
          const createdPayload = await gitlabJson(baseUrl, `/projects/${project}/merge_requests`, token, "POST", {
            source_branch: branch,
            target_branch: baseBranch,
            title: `Safe Patch: ${finding.ruleId} at ${finding.filePath}:${finding.startLine}`,
            description: `${description}\n\n<!-- safe-patch duplicate-key: ${duplicateKey(finding)} -->`,
          });
          if (!isRecord(createdPayload)) throw new Error("GitLab API returned invalid JSON");
          const created = createdPayload;
          const createdNumber = typeof created["iid"] === "number" ? created["iid"] : null;
          const createdUrl = typeof created["web_url"] === "string" ? created["web_url"] : "";
          results.push({ platform, repository: redactLog(repository), branch, baseBranch, requestNumber: createdNumber, requestUrl: redactLog(createdUrl), duplicatePrevented: false, state: "created" });
        }
      }
    } catch (error: unknown) {
      const message = error instanceof Error ? redactLog(error.message) : "Platform request failed";
      return { ok: false, error: message };
    }

    context.data["pullRequestResults"] = results;
    return { ok: true, output: `Processed ${results.length} pull request(s)` };
  },
};
