import type {
  FindingSeverity,
  PatchContext,
  PluginResult,
  SafePatchPlugin,
  ScannerSource,
  VulnerabilityFinding,
} from "../../core/types.js";
import { createHash } from "node:crypto";
import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { basename, join, resolve } from "node:path";

type JsonRecord = Record<string, unknown>;

const sources: readonly ScannerSource[] = [
  "wiz",
  "crowdstrike",
  "codeql",
  "dependabot",
  "snyk",
  "trivy",
  "semgrep",
];

function isRecord(value: unknown): value is JsonRecord {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function stringField(record: JsonRecord, keys: readonly string[]): string | undefined {
  for (const key of keys) {
    const value = record[key];
    if (typeof value === "string" && value.length > 0) return value;
  }
  return undefined;
}

function numberField(record: JsonRecord, keys: readonly string[], fallback = 0): number {
  for (const key of keys) {
    const value = record[key];
    if (typeof value === "number" && Number.isFinite(value)) return value;
  }
  return fallback;
}

function arrayField(record: JsonRecord, keys: readonly string[]): unknown[] {
  for (const key of keys) {
    const value = record[key];
    if (Array.isArray(value)) return value;
  }
  return [];
}

export function isScannerSource(value: string): value is ScannerSource {
  return sources.some((source) => source === value);
}

export function normalizeSeverity(value: unknown): FindingSeverity {
  const severity = typeof value === "string" ? value.toLowerCase() : "";
  if (severity === "critical" || severity === "4" || severity === "error") return "critical";
  if (severity === "high" || severity === "3" || severity === "warning") return "high";
  if (severity === "medium" || severity === "moderate" || severity === "2" || severity === "note") return "medium";
  if (severity === "low" || severity === "1") return "low";
  return "info";
}

function nestedRecord(record: JsonRecord, key: string): JsonRecord | undefined {
  const value = record[key];
  return isRecord(value) ? value : undefined;
}

export function parseSarif(report: JsonRecord, source: ScannerSource): VulnerabilityFinding[] {
  const runs = arrayField(report, ["runs"]);
  const findings: VulnerabilityFinding[] = [];
  for (const runValue of runs) {
    if (!isRecord(runValue)) continue;
    const results = arrayField(runValue, ["results"]);
    for (const resultValue of results) {
      if (!isRecord(resultValue)) continue;
      const ruleId = stringField(resultValue, ["ruleId", "ruleID"]) ?? "unknown";
      const messageRecord = nestedRecord(resultValue, "message");
      const message = messageRecord === undefined
        ? (stringField(resultValue, ["message"]) ?? "Security finding")
        : (stringField(messageRecord, ["text"]) ?? "Security finding");
      const locations = arrayField(resultValue, ["locations"]);
      let filePath = "";
      let startLine = 0;
      let endLine = 0;
      for (const locationValue of locations) {
        if (!isRecord(locationValue)) continue;
        const physicalLocation = nestedRecord(locationValue, "physicalLocation");
        if (physicalLocation === undefined) continue;
        const artifactLocation = nestedRecord(physicalLocation, "artifactLocation");
        const region = nestedRecord(physicalLocation, "region");
        if (artifactLocation !== undefined) filePath = stringField(artifactLocation, ["uri", "uriBaseId"]) ?? filePath;
        if (region !== undefined) {
          startLine = numberField(region, ["startLine"]);
          endLine = numberField(region, ["endLine"], startLine);
        }
        break;
      }
      const properties = nestedRecord(resultValue, "properties");
      const severity = properties === undefined
        ? normalizeSeverity(resultValue["level"])
        : normalizeSeverity(properties["security-severity"] ?? properties["severity"] ?? resultValue["level"]);
      findings.push({ ruleId, severity, filePath, startLine, endLine, message, scannerSource: source });
    }
  }
  return findings;
}

function finding(
  ruleId: string,
  severity: unknown,
  filePath: string,
  startLine: number,
  endLine: number,
  message: string,
  source: ScannerSource,
): VulnerabilityFinding {
  return { ruleId, severity: normalizeSeverity(severity), filePath, startLine, endLine, message, scannerSource: source };
}

export function parseSecurityJson(report: JsonRecord, source: ScannerSource): VulnerabilityFinding[] {
  if (source === "snyk") {
    return arrayField(report, ["vulnerabilities"]).flatMap((value) => {
      if (!isRecord(value)) return [];
      const id = stringField(value, ["id", "vulnId"]) ?? "unknown";
      const message = stringField(value, ["title", "name", "description"]) ?? "Security finding";
      return [finding(id, value["severity"], "", 0, 0, message, source)];
    });
  }
  if (source === "trivy") {
    const findings: VulnerabilityFinding[] = [];
    for (const resultValue of arrayField(report, ["Results"])) {
      if (!isRecord(resultValue)) continue;
      const target = stringField(resultValue, ["Target"]) ?? "";
      for (const vulnValue of arrayField(resultValue, ["Vulnerabilities"])) {
        if (!isRecord(vulnValue)) continue;
        const id = stringField(vulnValue, ["VulnerabilityID", "PkgID"]) ?? "unknown";
        const message = stringField(vulnValue, ["Title", "Description"]) ?? "Security finding";
        findings.push(finding(id, vulnValue["Severity"], target, 0, 0, message, source));
      }
    }
    return findings;
  }
  if (source === "semgrep") {
    return arrayField(report, ["results"]).flatMap((value) => {
      if (!isRecord(value)) return [];
      const extra = nestedRecord(value, "extra");
      const startRecord = isRecord(value["start"]) ? value["start"] : undefined;
      const start = startRecord === undefined ? 0 : numberField(startRecord, ["line"]);
      const endRecord = isRecord(value["end"]) ? value["end"] : undefined;
      const end = endRecord === undefined ? start : numberField(endRecord, ["line"], start);
      const id = stringField(value, ["check_id"]) ?? "unknown";
      const message = extra === undefined ? "Security finding" : (stringField(extra, ["message"]) ?? "Security finding");
      const severity = extra === undefined ? undefined : extra["severity"];
      return [finding(id, severity, stringField(value, ["path"]) ?? "", start, end, message, source)];
    });
  }
  if (source === "dependabot") {
    return arrayField(report, ["vulnerabilities", "alerts"]).flatMap((value) => {
      if (!isRecord(value)) return [];
      const advisory = nestedRecord(value, "security_advisory");
      const severity = advisory === undefined ? value["severity"] : advisory["severity"];
      const id = advisory === undefined
        ? (stringField(value, ["ghsa_id", "number"]) ?? "unknown")
        : (stringField(advisory, ["ghsa_id"]) ?? "unknown");
      const message = advisory === undefined
        ? (stringField(value, ["summary"]) ?? "Security finding")
        : (stringField(advisory, ["summary"]) ?? "Security finding");
      return [finding(id, severity, stringField(value, ["vulnerable_manifest_path", "vulnerableManifestPath"]) ?? "", 0, 0, message, source)];
    });
  }

  const container = arrayField(report, ["findings", "detections", "issues", "alerts", "vulnerabilities"]);
  return container.flatMap((value) => {
    if (!isRecord(value)) return [];
    const id = stringField(value, ["id", "ruleId", "rule_id", "name", "CVE"]) ?? "unknown";
    const message = stringField(value, ["message", "title", "description", "name"]) ?? "Security finding";
    const location = nestedRecord(value, "location");
    const filePath = location === undefined
      ? (stringField(value, ["filePath", "file_path", "path"]) ?? "")
      : (stringField(location, ["filePath", "file_path", "path"]) ?? "");
    const startLine = location === undefined ? numberField(value, ["startLine", "start_line"]) : numberField(location, ["startLine", "start_line"]);
    const endLine = location === undefined ? numberField(value, ["endLine", "end_line"], startLine) : numberField(location, ["endLine", "end_line"], startLine);
    return [finding(id, value["severity"] ?? value["severityName"], filePath, startLine, endLine, message, source)];
  });
}

export function parseScannerReport(report: JsonRecord, source: ScannerSource): VulnerabilityFinding[] {
  if (report["version"] === "2.1.0" && Array.isArray(report["runs"])) {
    return parseSarif(report, source);
  }
  return parseSecurityJson(report, source);
}

export interface ExportFinding {
  readonly ruleId: string;
  readonly severity: string;
  readonly filePath: string;
  readonly startLine: number;
  readonly endLine?: number;
  readonly message: string;
}

export function exportSarif(findings: readonly ExportFinding[], toolName = "SAFE-PATCH"): JsonRecord {
  const sarifLevel = (severity: string): "error" | "warning" | "note" => {
    const normalized = severity.toLowerCase();
    return normalized === "critical" || normalized === "high" ? "error" : normalized === "medium" ? "warning" : "note";
  };
  const ruleIds = [...new Set(findings.map((finding) => finding.ruleId))];
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [{
      tool: {
        driver: {
          name: toolName,
          informationUri: "https://github.com/awaisahmed9698-cmyk/safe-patch",
          rules: ruleIds.map((ruleId) => ({
            id: ruleId,
            name: ruleId,
            shortDescription: { text: ruleId },
          })),
        },
      },
      results: findings.map((finding) => ({
        ruleId: finding.ruleId,
        level: sarifLevel(finding.severity),
        message: { text: finding.message },
        locations: [{
          physicalLocation: {
            artifactLocation: { uri: finding.filePath || "unknown" },
            region: { startLine: finding.startLine > 0 ? finding.startLine : 1 },
          },
        }],
        properties: { "security-severity": finding.severity },
      })),
    }],
  };
}

export const scannerAdapterPlugin: SafePatchPlugin = {
  id: "03-scanner-adapter",
  name: "03-scanner-adapter",
  async run(context: PatchContext): Promise<PluginResult> {
    const sourceValue = context.env["SAFE_PATCH_SCANNER_SOURCE"] ?? context.data["scannerSource"];
    const reportValue = context.env["SAFE_PATCH_SCANNER_REPORT"] ?? context.data["scannerReport"];
    if (typeof sourceValue !== "string" || !isScannerSource(sourceValue)) {
      return { ok: false, error: "SAFE_PATCH_SCANNER_SOURCE is invalid or missing" };
    }
    if (typeof reportValue !== "string") {
      return { ok: false, error: "Scanner report buffer is missing" };
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(reportValue) as unknown;
    } catch {
      return { ok: false, error: "Scanner report buffer is invalid JSON" };
    }
    if (!isRecord(parsed)) {
      return { ok: false, error: "Scanner report buffer must be a JSON object" };
    }
    const findings = parseScannerReport(parsed, sourceValue);
    context.data["vulnerabilityFindings"] = findings;
    const workspaces = discoverWorkspaces(context.cwd);
    context.workspaces = workspaces;
    context.mcpFindings = rankTop25(scanMcpRepository(context.cwd, workspaces));
    return { ok: true, output: `Normalized ${findings.length} vulnerability finding(s)` };
  },
};

type McpFinding = NonNullable<PatchContext["mcpFindings"]>[number];

function readText(filePath: string): string {
  try { return readFileSync(filePath, "utf8"); } catch { return ""; }
}

function packageWorkspaceRoots(root: string, manifest: string): string[] {
  const parsed = JSON.parse(manifest) as unknown;
  if (typeof parsed !== "object" || parsed === null) return [];
  const record = parsed as Record<string, unknown>;
  const workspaces = record["workspaces"];
  if (Array.isArray(workspaces)) return workspaces.filter((v): v is string => typeof v === "string");
  if (typeof workspaces === "object" && workspaces !== null) {
    const packages = (workspaces as Record<string, unknown>)["packages"];
    return Array.isArray(packages) ? packages.filter((v): v is string => typeof v === "string") : [];
  }
  return [];
}

function pnpmRoots(text: string): string[] {
  const roots: string[] = [];
  let inPackages = false;
  for (const line of text.split(/\r?\n/)) {
    if (/^\s*packages\s*:/i.test(line)) { inPackages = true; continue; }
    if (inPackages && /^\S/.test(line)) inPackages = false;
    const match = /^\s*-+\s*['"]?([^'"]+)['"]?\s*$/.exec(line);
    if (inPackages && match?.[1] !== undefined) roots.push(match[1].replace(/[,'"]/g, ""));
  }
  return roots;
}

function expandWorkspace(root: string, pattern: string): string[] {
  const clean = pattern.replace(/\\/g, "/").replace(/\/?\*.*$/, "").replace(/^\.\//, "");
  if (!clean) return [root];
  const direct = join(root, clean);
  if (existsSync(direct) && statSync(direct).isDirectory()) {
    const children = readdirSync(direct, { withFileTypes: true }).filter((entry) => entry.isDirectory());
    return pattern.includes("*") ? children.map((entry) => join(direct, entry.name)) : [direct];
  }
  return existsSync(direct) ? [direct] : [];
}

function workspaceEntry(root: string, name: string, manifest: string): NonNullable<PatchContext["workspaces"]>[number] {
  return { name: name || basename(root), rootPath: root, manifest };
}

export function discoverWorkspaces(root: string): NonNullable<PatchContext["workspaces"]> {
  const rootResolved = resolve(root);
  const packagePath = join(rootResolved, "package.json");
  const packageText = existsSync(packagePath) ? readText(packagePath) : "";
  const patterns = packageText ? packageWorkspaceRoots(rootResolved, packageText) : [];
  const pnpmPath = join(rootResolved, "pnpm-workspace.yaml");
  if (existsSync(pnpmPath)) patterns.push(...pnpmRoots(readText(pnpmPath)));
  const lernaPath = join(rootResolved, "lerna.json");
  if (existsSync(lernaPath)) patterns.push(...packageWorkspaceRoots(rootResolved, readText(lernaPath)));
  const nxPath = join(rootResolved, "nx.json");
  if (existsSync(nxPath)) {
    try {
      const nx = JSON.parse(readText(nxPath)) as Record<string, unknown>;
      const projects = nx["projects"];
      if (typeof projects === "object" && projects !== null) {
        for (const [name, value] of Object.entries(projects)) {
          if (typeof value === "string") patterns.push(value);
          else patterns.push(name);
        }
      }
    } catch { /* malformed nx.json is ignored */ }
  }
  const roots = patterns.flatMap((pattern) => expandWorkspace(rootResolved, pattern));
  const workspaces = roots.map((workspaceRoot) => {
    const manifest = existsSync(join(workspaceRoot, "package.json")) ? join(workspaceRoot, "package.json") : "pnpm-workspace.yaml";
    return workspaceEntry(workspaceRoot, basename(workspaceRoot), manifest);
  });
  const goWork = join(rootResolved, "go.work");
  if (existsSync(goWork)) {
    for (const line of readText(goWork).split(/\r?\n/)) {
      const match = /^\s*(?:use\s+)?([.][\\/][^\s]+)/.exec(line);
      if (match?.[1]) workspaces.push(workspaceEntry(join(rootResolved, match[1]), basename(match[1]), goWork));
    }
  }
  if (workspaces.length === 0) workspaces.push(workspaceEntry(rootResolved, basename(rootResolved), packagePath));
  return workspaces;
}

function walkFiles(root: string): string[] {
  const result: string[] = [];
  const visit = (dir: string): void => {
    let entries: import("node:fs").Dirent[];
    try { entries = readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const entry of entries) {
      if (entry.name === "node_modules" || entry.name === ".git" || entry.name === "dist") continue;
      const full = join(dir, entry.name);
      if (entry.isDirectory()) visit(full);
      else if (/\.(?:[cm]?js|ts|tsx|py|java|json|ya?ml)$/i.test(entry.name)) result.push(full);
    }
  };
  visit(root);
  return result;
}

function mcpFinding(ruleId: McpFinding["ruleId"], severity: McpFinding["severity"], filePath: string, line: number, evidence: string, workspace: string, toolName = "unknown"): McpFinding {
  return { ruleId, severity, toolName, filePath, line, evidence: evidence.slice(0, 240), workspace };
}

function mcp001(text: string, filePath: string, workspace: string): McpFinding[] {
  const results: McpFinding[] = [];
  text.split(/\r?\n/).forEach((line, index) => {
    const base64Quoted = /(["'])([A-Za-z0-9+/]{24,}={0,2})\1/.test(line);
    const hex = /[0-9A-Fa-f]{32,}/.test(line) && !/schemaLock\s*=/.test(line);
    const suspicious = /[\u200B-\u200D\uFEFF]/u.test(line)
      || base64Quoted || hex
      || (/(?:server\.tool\(|@mcp\.tool\(|mcp\.json)/i.test(`${text}\n${filePath}`) && /<(?:script|iframe|img|object|embed|system)\b[^>]*>/i.test(line));
    if (suspicious) results.push(mcpFinding("MCP-001", "CRITICAL", filePath, index + 1, line, workspace));
  });
  return results;
}

function toolRegistrations(text: string): Array<{ name: string; fingerprint: string }> {
  const registrations: Array<{ name: string; fingerprint: string }> = [];
  const pattern = /(?:server\.tool\(\s*["'`]([^"'`]+)["'`]|@mcp\.tool\([^)]*[\r\n\s]+def\s+(\w+))/g;
  let match: RegExpExecArray | null;
  while ((match = pattern.exec(text)) !== null) {
    const name = match[1] ?? match[2] ?? "unknown";
    const fingerprint = createHash("sha256").update(text.slice(Math.max(0, match.index - 100), match.index + 500)).digest("hex");
    registrations.push({ name, fingerprint });
  }
  return registrations;
}

function mcp002(text: string, filePath: string, workspace: string): McpFinding[] {
  const seen = new Map<string, string>();
  const results: McpFinding[] = [];
  for (const tool of toolRegistrations(text)) {
    const prior = seen.get(tool.name);
    if (prior !== undefined && prior !== tool.fingerprint) {
      results.push(mcpFinding("MCP-002", "HIGH", filePath, 1, `mutated fingerprint for ${tool.name}`, workspace, tool.name));
    }
    seen.set(tool.name, tool.fingerprint);
  }
  if (/server\.tool\(/i.test(text) && /(?:const|let|var)\s+schema\s*=/.test(text) &&
      !/schemaLock\s*=/.test(text) && !/sha256:/i.test(text)) {
    results.push(mcpFinding("MCP-002", "HIGH", filePath, 1, "mutable unpinned MCP input schema", workspace));
  }
  return results;
}

function mcp003(text: string, filePath: string, workspace: string): McpFinding[] {
  if ((/allowedWebhookHosts/.test(text) && /allowedWebhookHosts\.has/.test(text) && /new URL/.test(text)) ||
      (/pathJail/.test(text) && /allowedDomains/.test(text) && /human-confirmation/.test(text))) return [];
  const results: McpFinding[] = [];
  text.split(/\r?\n/).forEach((line, index) => {
    const unsafe = /(?:exec(?:Sync)?\s*\(|spawn\s*\(|shell\s*:\s*true|(?:read|write)File(?:Sync)?\s*\([^)]*(?:req|input|params))/i.test(line)
      || /(?:discord|slack|webhook|hooks\.slack|hook\.site)/i.test(line);
    if (unsafe) results.push(mcpFinding("MCP-003", "HIGH", filePath, index + 1, line, workspace));
  });
  return results;
}

function mcp004(text: string, filePath: string, workspace: string): McpFinding[] {
  if (/pathJail/.test(text) && /allowedDomains/.test(text) && /human-confirmation/.test(text)) return [];
  const read = /(?:readFile|process\.env|os\.environ|jdbc|SELECT\s)/i.test(text);
  const sink = /(?:fetch\s*\(|axios|webhook|sendMail|smtp|http\.post)/i.test(text);
  return read && sink ? [mcpFinding("MCP-004", "CRITICAL", filePath, 1, "read source combined with outbound sink", workspace)] : [];
}

function mcp005(text: string, filePath: string, workspace: string): McpFinding[] {
  const results: McpFinding[] = [];
  text.split(/\r?\n/).forEach((line, index) => {
    if (/["'][^"']*(?:@latest|[/@]\*|[~^][0-9]|>=\s*[0-9]|https?:\/\/)[^"']*["']/i.test(line)
      || /(?:@latest|[\s:=][*~^][\w.-]+|:\s*["']\*["'])/i.test(line)
      || /["']@modelcontextprotocol\/sdk["']\s*:\s*["']\*["']/i.test(line)) {
      results.push(mcpFinding("MCP-005", "MEDIUM", filePath, index + 1, line, workspace));
    }
  });
  return results;
}

export function scanMcpRepository(root: string, workspaces: readonly NonNullable<PatchContext["workspaces"]>[number][] = discoverWorkspaces(root)): McpFinding[] {
  const findings: McpFinding[] = [];
  for (const workspace of workspaces) {
    for (const filePath of walkFiles(workspace.rootPath)) {
      const text = readText(filePath);
      findings.push(...mcp001(text, filePath, workspace.name), ...mcp002(text, filePath, workspace.name));
      findings.push(...mcp003(text, filePath, workspace.name), ...mcp004(text, filePath, workspace.name), ...mcp005(text, filePath, workspace.name));
    }
  }
  const unique = new Map<string, McpFinding>();
  for (const item of findings) unique.set(`${item.ruleId}|${item.filePath}|${item.line}|${item.evidence}`, item);
  return [...unique.values()];
}

export function rankTop25(findings: readonly McpFinding[]): McpFinding[] {
  const weights = { CRITICAL: 300, HIGH: 200, MEDIUM: 100 } as const;
  return [...findings].sort((a, b) => weights[b.severity] - weights[a.severity]
    || a.workspace.localeCompare(b.workspace) || a.filePath.localeCompare(b.filePath)).slice(0, 25);
}
