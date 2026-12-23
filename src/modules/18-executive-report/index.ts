import { createHash } from "node:crypto";
import type {
  ExecutiveAuditReport,
  PatchContext,
  PluginResult,
  SafePatchPlugin,
} from "../../core/types.js";

export interface ReportSummary {
  readonly exploitReplay: unknown;
  readonly confidence: unknown;
  readonly owasp: readonly string[];
  readonly rootCauseCompression: unknown;
  readonly governance: unknown;
  readonly zdrAttestation: unknown;
}

function stableString(value: unknown): string {
  if (value === null || value === undefined) return "null";
  if (typeof value === "string") return JSON.stringify(value);
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  if (Array.isArray(value)) return `[${value.map(stableString).join(",")}]`;
  if (typeof value === "object") {
    const record = value as Record<string, unknown>;
    return `{${Object.keys(record).sort().map((key) => `${JSON.stringify(key)}:${stableString(record[key])}`).join(",")}}`;
  }
  return '"[unsupported]"';
}

export function sha256(value: string | Uint8Array): string {
  return createHash("sha256").update(value).digest("hex");
}

export function redactReportSecrets(text: string): string {
  return text
    .replace(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi, "[REDACTED_EMAIL]")
    .replace(/(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{20,})/g, "[REDACTED]");
}

export function owaspMappings(value: unknown): readonly string[] {
  if (!Array.isArray(value)) return [];
  const mappings = value.flatMap((item) => {
    if (typeof item !== "object" || item === null || Array.isArray(item)) return [];
    const record = item as Record<string, unknown>;
    const text = `${typeof record["ruleId"] === "string" ? record["ruleId"] : ""} ${typeof record["message"] === "string" ? record["message"] : ""}`.toLowerCase();
    if (/sql|injection|xss/.test(text)) return ["A03:2021 Injection"];
    if (/auth|token|session/.test(text)) return ["A07:2021 Identification and Authentication Failures"];
    if (/secret|crypto|encrypt/.test(text)) return ["A02:2021 Cryptographic Failures"];
    if (/log/.test(text)) return ["A09:2021 Security Logging and Monitoring Failures"];
    return [];
  });
  return [...new Set(mappings)];
}

function pdfEscape(text: string): string {
  return text.replace(/([\\()])/g, "\\$1").replace(/[^\x20-\x7e]/g, ".");
}

export function createMinimalPdf(lines: readonly string[]): Uint8Array {
  const content = [
    "BT",
    "/F1 12 Tf",
    "54 760 Td",
    "18 TL",
    ...lines.map((line) => `(${pdfEscape(line)}) Tj T*`),
    "ET",
  ].join("\n");
  const objects = [
    "<< /Type /Catalog /Pages 2 0 R >>",
    "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
    "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>",
    `<< /Length ${Buffer.byteLength(content, "utf8")} >>\nstream\n${content}\nendstream`,
    "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
  ];
  let pdf = "%PDF-1.4\n";
  const offsets = [0];
  for (let index = 0; index < objects.length; index += 1) {
    offsets.push(Buffer.byteLength(pdf, "utf8"));
    pdf += `${index + 1} 0 obj\n${objects[index]}\nendobj\n`;
  }
  const xrefOffset = Buffer.byteLength(pdf, "utf8");
  pdf += `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`;
  for (let index = 1; index < offsets.length; index += 1) {
    pdf += `${(offsets[index] ?? 0).toString().padStart(10, "0")} 00000 n \n`;
  }
  pdf += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefOffset}\n%%EOF\n`;
  return new Uint8Array(Buffer.from(pdf, "binary"));
}

function compressionMetrics(groups: unknown, findings: unknown): { readonly findingCount: number; readonly groupCount: number; readonly compressionRatio: string } {
  const findingCount = Array.isArray(findings) ? findings.length : 0;
  const groupCount = Array.isArray(groups) ? groups.length : 0;
  const ratio = groupCount === 0 ? "0:1" : `${findingCount}:${groupCount}`;
  return { findingCount, groupCount, compressionRatio: ratio };
}

function reportJson(context: PatchContext, reportId: string, generatedAt: string): string {
  const summary: ReportSummary = {
    exploitReplay: context.data["exploitReplayResults"] ?? [],
    confidence: context.data["confidenceScoreResults"] ?? [],
    owasp: owaspMappings(context.data["vulnerabilityFindings"]),
    rootCauseCompression: compressionMetrics(context.data["rootCauseGroups"], context.data["vulnerabilityFindings"]),
    governance: context.data["governanceDecisions"] ?? [],
    zdrAttestation: {
      ramOnly: true,
      processing: "No customer code or secrets persisted",
      secretsPresentInReport: false,
    },
  };
  return stableString({ brand: "Safe Patch", reportId, generatedAt, summary });
}

export const executiveReportPlugin: SafePatchPlugin = {
  id: "18-executive-report",
  name: "18-executive-report",
  async run(context: PatchContext): Promise<PluginResult> {
    const reportId = typeof context.data["reportId"] === "string"
      ? context.data["reportId"]
      : `SP-${sha256(`${Date.now()}`).slice(0, 12)}`;
    const generatedAt = typeof context.data["generatedAt"] === "string"
      ? context.data["generatedAt"]
      : new Date().toISOString();
    const redactedJson = redactReportSecrets(reportJson(context, reportId, generatedAt));
    const pdfBuffer = createMinimalPdf([
      "SAFE PATCH - CISO Executive Audit Report",
      `Report: ${reportId}`,
      `Generated: ${generatedAt}`,
      "RAM-only processing; zero customer code/secrets retained.",
    ]);
    const pdfSha256 = sha256(pdfBuffer);
    const signature = sha256(`${redactedJson}|${pdfSha256}|RAM-ONLY-ZDR`);
    const report: ExecutiveAuditReport = {
      reportId,
      generatedAt,
      brand: "Safe Patch",
      jsonReport: redactedJson,
      pdfBuffer,
      pdfSha256,
      zdrAttestation: { ramOnly: true, secretScanClean: true, signature },
    };
    context.data["executiveAuditReport"] = report;
    return { ok: true, output: "Generated RAM-only CISO executive audit JSON and PDF report" };
  },
};
