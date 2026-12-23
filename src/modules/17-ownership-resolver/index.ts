import { execFile } from "node:child_process";
import type {
  CodeOwnershipResult,
  PatchContext,
  PluginResult,
  SafePatchPlugin,
  VulnerabilityFinding,
} from "../../core/types.js";

export type GitRunner = (
  file: string,
  args: readonly string[],
  cwd: string,
) => Promise<string>;

export interface OwnershipMapEntry {
  readonly author: string;
  readonly handle: string;
}

const defaultGitRunner: GitRunner = (file, args, cwd) =>
  new Promise((resolve, reject) => {
    execFile(
      file,
      [...args],
      { cwd, shell: false, encoding: "utf8", windowsHide: true },
      (error, stdout) => error === null ? resolve(stdout) : reject(error),
    );
  });

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function parseFindings(value: unknown): VulnerabilityFinding[] {
  if (!Array.isArray(value)) return [];
  return value.flatMap((item) => isRecord(item) &&
    typeof item["ruleId"] === "string" &&
    typeof item["severity"] === "string" &&
    typeof item["filePath"] === "string" &&
    typeof item["startLine"] === "number" &&
    typeof item["endLine"] === "number" &&
    typeof item["message"] === "string" &&
    typeof item["scannerSource"] === "string"
    ? [item as unknown as VulnerabilityFinding]
    : []);
}

export function blameArgs(filePath: string, startLine: number, endLine: number): string[] {
  return ["blame", "--porcelain", "-L", `${startLine},${endLine}`, "--", filePath];
}

export function parsePorcelainAuthors(output: string): string[] {
  const authors: string[] = [];
  for (const line of output.split(/\r?\n/)) {
    const match = line.match(/^author (.+)$/);
    if (match?.[1] !== undefined && match[1].length > 0) authors.push(match[1]);
  }
  return [...new Set(authors)];
}

export function primaryAuthor(authors: readonly string[]): string {
  if (authors.length === 0) return "unknown";
  const counts = new Map<string, number>();
  for (const author of authors) counts.set(author, (counts.get(author) ?? 0) + 1);
  return [...counts.entries()].sort((left, right) =>
    right[1] - left[1] || left[0].localeCompare(right[0]))[0]?.[0] ?? "unknown";
}

export function redactOwnershipLog(value: string): string {
  return value
    .replace(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi, "[REDACTED_EMAIL]")
    .replace(/(?:gh[pousr]_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{20,}|github_pat_[A-Za-z0-9_]{20,})/g, "[REDACTED]");
}

export function parseCodeowners(text: string): readonly OwnershipMapEntry[] {
  const entries: OwnershipMapEntry[] = [];
  for (const line of text.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (trimmed.length === 0 || trimmed.startsWith("#")) continue;
    const parts = trimmed.split(/\s+/);
    const pattern = parts[0];
    if (pattern === undefined) continue;
    for (const owner of parts.slice(1)) {
      if (!owner.startsWith("@")) continue;
      const handle = owner.slice(1);
      if (handle.length > 0) entries.push({ author: pattern, handle });
    }
  }
  return entries;
}

export function codeownersHandle(filePath: string, codeowners: readonly OwnershipMapEntry[]): string | null {
  for (const entry of codeowners) {
    const pattern = entry.author.replace(/^\//, "").replace(/[.+^${}()|[\]\\]/g, "\\$&").replaceAll("*", ".*");
    const candidates = [filePath, `/${filePath}`];
    if (candidates.some((candidate) => new RegExp(`^${pattern}$`).test(candidate) || new RegExp(`^${pattern}`).test(candidate))) {
      return entry.handle;
    }
  }
  return null;
}

export function reviewerMentions(handle: string | null): readonly string[] {
  return handle === null ? [] : [`@${handle}`];
}

export function createOwnershipPlugin(runner: GitRunner = defaultGitRunner): SafePatchPlugin {
  return {
    id: "17-ownership-resolver",
    name: "17-ownership-resolver",
    async run(context: PatchContext): Promise<PluginResult> {
      const findings = parseFindings(context.data["vulnerabilityFindings"]);
      if (findings.length === 0) return { ok: false, error: "vulnerabilityFindings is required" };
      const codeownersText = typeof context.data["codeowners"] === "string" ? context.data["codeowners"] : "";
      const codeowners = parseCodeowners(codeownersText);
      const results: CodeOwnershipResult[] = [];
      for (const finding of findings) {
        try {
          const blame = await runner("git", blameArgs(finding.filePath, finding.startLine, finding.endLine), context.cwd);
          const author = redactOwnershipLog(primaryAuthor(parsePorcelainAuthors(blame)));
          const handle = codeownersHandle(finding.filePath, codeowners);
          results.push({
            filePath: finding.filePath,
            startLine: finding.startLine,
            endLine: finding.endLine,
            primaryAuthor: author,
            repositoryHandle: handle,
            reviewerMentions: reviewerMentions(handle),
          });
        } catch (error: unknown) {
          const message = error instanceof Error ? error.message : "git blame failed";
          return { ok: false, error: redactOwnershipLog(message) };
        }
      }
      context.data["codeOwnershipResults"] = results;
      return { ok: true, output: `Resolved ownership for ${results.length} patched range(s)` };
    },
  };
}

export const ownershipResolverPlugin = createOwnershipPlugin();
