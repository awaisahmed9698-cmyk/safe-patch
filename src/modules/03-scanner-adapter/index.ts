import type {
  FindingSeverity,
  PatchContext,
  PluginResult,
  SafePatchPlugin,
  ScannerSource,
  VulnerabilityFinding,
} from "../../core/types.js";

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
    return { ok: true, output: `Normalized ${findings.length} vulnerability finding(s)` };
  },
};
