import type {
  CodeBuffer,
  CodeLanguage,
  CodeSlice,
  PatchContext,
  PluginResult,
  SafePatchPlugin,
  VulnerabilityFinding,
} from "../../core/types.js";
import { createHash } from "node:crypto";

type JsonRecord = Record<string, unknown>;

function isRecord(value: unknown): value is JsonRecord {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function languageFromPath(filePath: string): CodeLanguage | undefined {
  const lower = filePath.toLowerCase();
  if (lower.endsWith(".py")) return "python";
  if (lower.endsWith(".js") || lower.endsWith(".jsx") || lower.endsWith(".mjs") || lower.endsWith(".cjs")) return "javascript";
  if (lower.endsWith(".ts") || lower.endsWith(".tsx") || lower.endsWith(".mts") || lower.endsWith(".cts")) return "typescript";
  if (lower.endsWith(".go")) return "go";
  if (lower.endsWith(".java")) return "java";
  if (lower.endsWith(".cs")) return "csharp";
  if (lower.endsWith(".php")) return "php";
  return undefined;
}

function isCodeLanguage(value: string): value is CodeLanguage {
  return ["python", "javascript", "typescript", "go", "java", "csharp", "php"].includes(value);
}

export function detectLanguage(filePath: string, text: string): CodeLanguage | undefined {
  const fromPath = languageFromPath(filePath);
  if (fromPath !== undefined) return fromPath;
  if (/^#!.*python|^\s*(?:def|from |import )\s/m.test(text)) return "python";
  if (/^\s*(?:package|import)\s+[A-Za-z0-9_.]+/m.test(text) && text.includes("func ")) return "go";
  if (/^\s*(?:public\s+)?(?:abstract\s+)?class\s/m.test(text)) return "java";
  if (/^\s*<\?php/m.test(text)) return "php";
  return undefined;
}

function parseCodeBuffer(value: unknown): CodeBuffer | undefined {
  if (!isRecord(value)) return undefined;
  if (typeof value["filePath"] !== "string" || typeof value["text"] !== "string" || typeof value["language"] !== "string") return undefined;
  if (!isCodeLanguage(value["language"])) return undefined;
  return { filePath: value["filePath"], language: value["language"], text: value["text"] };
}

function parseFindings(value: unknown): VulnerabilityFinding[] {
  if (!Array.isArray(value)) return [];
  const findings: VulnerabilityFinding[] = [];
  for (const item of value) {
    if (!isRecord(item)) continue;
    if (
      typeof item["ruleId"] !== "string" ||
      typeof item["severity"] !== "string" ||
      typeof item["filePath"] !== "string" ||
      typeof item["startLine"] !== "number" ||
      typeof item["endLine"] !== "number" ||
      typeof item["message"] !== "string" ||
      typeof item["scannerSource"] !== "string"
    ) continue;
    if (!["critical", "high", "medium", "low", "info"].includes(item["severity"])) continue;
    if (!["wiz", "crowdstrike", "codeql", "dependabot", "snyk", "trivy", "semgrep"].includes(item["scannerSource"])) continue;
    findings.push({
      ruleId: item["ruleId"],
      severity: item["severity"] as VulnerabilityFinding["severity"],
      filePath: item["filePath"],
      startLine: item["startLine"],
      endLine: item["endLine"],
      message: item["message"],
      scannerSource: item["scannerSource"] as VulnerabilityFinding["scannerSource"],
    });
  }
  return findings;
}

interface Span {
  readonly start: number;
  readonly end: number;
}

function matchBraceSpan(lines: readonly string[], startLine: number): Span {
  const candidates: Span[] = [];
  for (let lineIndex = 0; lineIndex <= startLine - 1 && lineIndex < lines.length; lineIndex += 1) {
    const line = lines[lineIndex] ?? "";
    for (let column = 0; column < line.length; column += 1) {
      if (line[column] !== "{") continue;
      let depth = 0;
      let endLine = -1;
      for (let scanIndex = lineIndex; scanIndex < lines.length; scanIndex += 1) {
        const scanLine = lines[scanIndex] ?? "";
        const beginColumn = scanIndex === lineIndex ? column : 0;
        for (let scanColumn = beginColumn; scanColumn < scanLine.length; scanColumn += 1) {
          if (scanLine[scanColumn] === "{") depth += 1;
          if (scanLine[scanColumn] === "}") {
            depth -= 1;
            if (depth === 0) {
              endLine = scanIndex;
              break;
            }
          }
        }
        if (endLine >= 0) break;
      }
      const oneBasedStart = lineIndex + 1;
      const oneBasedEnd = endLine + 1;
      if (endLine >= 0 && oneBasedStart <= startLine && oneBasedEnd >= startLine) {
        candidates.push({ start: oneBasedStart, end: oneBasedEnd });
      }
    }
  }
  if (candidates.length === 0) {
    const start = Math.max(1, startLine);
    const end = Math.min(lines.length, Math.max(startLine, startLine + 14));
    return { start, end };
  }
  candidates.sort((left, right) => (left.end - left.start) - (right.end - right.start));
  const smallest = candidates[0];
  if (smallest === undefined) return { start: startLine, end: startLine };
  const braceLineIndex = smallest.start - 1;
  let headerStart = smallest.start;
  const braceLine = lines[braceLineIndex] ?? "";
  const openingBraceIsOnHeader =
    /\b(?:function|func|def|class)\s+\w+/.test(braceLine) ||
    /\b(?:public|private|protected|internal|static|async|abstract)\b/.test(braceLine) ||
    /\([^)]*\)\s*\{?\s*$/.test(braceLine);
  if (openingBraceIsOnHeader) {
    headerStart = smallest.start;
  } else {
    for (let lineIndex = braceLineIndex - 1; lineIndex >= Math.max(0, braceLineIndex - 3); lineIndex -= 1) {
      const line = lines[lineIndex] ?? "";
      if (/(?:\b(?:function|func)\b|\b(?:public|private|protected|internal|static|abstract|async|def)\b|\([^)]*\)\s*(?:=>)?\s*$|\)\s*\{?\s*$)/.test(line)) {
        headerStart = lineIndex + 1;
        break;
      }
    }
  }
  if (headerStart === smallest.start && !openingBraceIsOnHeader) {
    const previousLine = lines[braceLineIndex - 1] ?? "";
    if (previousLine.includes("{") === false && previousLine.trim().length > 0) {
      headerStart = braceLineIndex;
    }
  }
  return { start: Math.max(1, headerStart), end: smallest.end };
}

function pythonSpan(lines: readonly string[], startLine: number): Span {
  const index = Math.max(0, startLine - 1);
  const targetIndent = indentation(lines[index] ?? "");
  let header = index;
  for (let lineIndex = index; lineIndex >= 0; lineIndex -= 1) {
    const line = lines[lineIndex] ?? "";
    if (/^\s*(?:async\s+def|def|class)\s+/.test(line)) {
      if (indentation(line) <= targetIndent) {
        header = lineIndex;
        break;
      }
    }
  }
  const headerIndent = indentation(lines[header] ?? "");
  let end = lines.length;
  for (let lineIndex = header + 1; lineIndex < lines.length; lineIndex += 1) {
    const line = lines[lineIndex] ?? "";
    if (line.trim().length === 0) continue;
    if (indentation(line) <= headerIndent) {
      end = lineIndex;
      break;
    }
  }
  return { start: header + 1, end };
}

function indentation(line: string): number {
  let count = 0;
  while (line[count] === " ") count += 1;
  return count;
}

export function extractStructuralSpan(lines: readonly string[], language: CodeLanguage, startLine: number): Span {
  if (language === "python") return pythonSpan(lines, startLine);
  return matchBraceSpan(lines, startLine);
}

export function pinPointer(
  buffer: CodeBuffer,
  finding: VulnerabilityFinding,
): CodeSlice {
  const lines = buffer.text.replace(/\r\n/g, "\n").split("\n");
  const vulnerableStart = Math.max(1, Math.min(finding.startLine || 1, lines.length));
  const vulnerableEnd = Math.max(vulnerableStart, Math.min(finding.endLine || vulnerableStart, lines.length));
  const span = extractStructuralSpan(lines, buffer.language, vulnerableStart);
  const blockStart = Math.max(1, span.start);
  const blockEnd = Math.min(lines.length, Math.max(span.end, vulnerableEnd));
  const contextLines = 20;
  let sliceStart = Math.max(1, blockStart - contextLines);
  let sliceEnd = Math.min(lines.length, blockEnd + contextLines);
  let text = lines.slice(sliceStart - 1, sliceEnd).join("\n");
  if (lines.length > 1 && text === buffer.text) {
    sliceStart = Math.max(1, vulnerableStart - contextLines);
    sliceEnd = Math.min(lines.length, vulnerableEnd + contextLines);
    text = lines.slice(sliceStart - 1, sliceEnd).join("\n");
  }
  return {
    filePath: buffer.filePath,
    language: buffer.language,
    vulnerableStartLine: vulnerableStart,
    vulnerableEndLine: vulnerableEnd,
    blockStartLine: blockStart,
    blockEndLine: blockEnd,
    sliceStartLine: sliceStart,
    sliceEndLine: sliceEnd,
    text,
  };
}

export const astPinpointerPlugin: SafePatchPlugin = {
  id: "05-ast-pinpointer",
  name: "05-ast-pinpointer",
  async run(context: PatchContext): Promise<PluginResult> {
    const rawBuffers = context.data["codeBuffers"];
    const rawFindings = context.data["vulnerabilityFindings"];
    if (!Array.isArray(rawBuffers) || !Array.isArray(rawFindings)) {
      return { ok: false, error: "codeBuffers and vulnerabilityFindings are required in PatchContext" };
    }

    const buffers = rawBuffers.flatMap((value) => {
      const buffer = parseCodeBuffer(value);
      return buffer === undefined ? [] : [buffer];
    });
    const findings = parseFindings(rawFindings);
    const slices: CodeSlice[] = [];
    for (const finding of findings) {
      const buffer = buffers.find((candidate) => candidate.filePath === finding.filePath);
      if (buffer !== undefined) slices.push(pinPointer(buffer, finding));
    }
    context.data["codeSlices"] = slices;
    const legacy = new Map<string, NonNullable<PatchContext["legacyDialect"]>[string]>();
    for (const buffer of buffers) legacy.set(buffer.filePath, detectLegacyDialect(buffer.text, buffer.filePath));
    context.legacyDialect = Object.fromEntries(legacy);
    context.taintGraph = buildTaintGraph(buffers);
    context.taintTrace = buildTaintTraces(buffers);
    context.data["mcpToolSlices"] = buffers.flatMap((buffer) => extractMcpToolSlices(buffer));
    return { ok: true, output: `Pinned ${slices.length} code slice(s) in RAM` };
  },
};

interface TaintState {
  readonly source: string;
  readonly hops: readonly string[];
}

const inputSourcePattern = /(?:req(?:uest)?(?:\.|\[|\b)|process\.env|process\.argv|prompt|llm|model|params?|args?|query|body|headers?|mcp|tool(?:Input|Arguments)?)/i;
const sinkPattern = /(?:execFile\s*\(|(?:db\.)?(?:query|execute|exec)\s*\(|(?:fs\.)?(?:readFile|writeFile|appendFile|unlink|mkdir|rm)\s*\(|fetch\s*\(|(?:axios\.)?(?:get|post|request)\s*\(|server\.tool\s*\(|mcp\.tool\s*\(|(?:tool|invoke)[A-Za-z0-9_]*\s*\()/i;
const sanitizerPattern = /(?:sanitize|validated?|escape|encode|allowlist|allowList|schema|parameterize|preparedStatement)/i;

function identifierInText(identifier: string, text: string): boolean {
  const words: string[] = text.match(/[A-Za-z_$][\w$]*/g) ?? [];
  return words.includes(identifier);
}

export function buildTaintTraces(buffers: readonly CodeBuffer[]): NonNullable<PatchContext["taintTrace"]> {
  const traces: Array<{ source: string; hops: string[]; sink: string; missingSanitizer: string }> = [];
  for (const buffer of buffers) {
    const taints = new Map<string, TaintState>();
    const lines = buffer.text.replace(/\r\n/g, "\n").split("\n");
    for (const [index, rawLine] of lines.entries()) {
      const line = rawLine ?? "";
      const assignment = /(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?:[:][^=]+)?=\s*(.+)$/.exec(line)
        ?? /([A-Za-z_$][\w$]*)\s*=\s*(.+)$/.exec(line);
      if (assignment?.[1] !== undefined && assignment[2] !== undefined) {
        const target = assignment[1];
        const expression = assignment[2];
        if (inputSourcePattern.test(expression)) {
          taints.set(target, { source: expression.trim(), hops: [target] });
        } else {
          for (const [taintedName, state] of taints) {
            if (!identifierInText(taintedName, expression)) continue;
            const call = /^([A-Za-z_$][\w$]*)\s*\(/.exec(expression);
            const hop = call?.[1] ?? target;
            taints.set(target, { source: state.source, hops: [...state.hops, hop, target] });
            break;
          }
        }
      }

      if (!sinkPattern.test(line)) continue;
      const sinkMatch = /([A-Za-z_$][\w$.]*(?:execFile|query|execute|exec|readFile|writeFile|appendFile|unlink|mkdir|rm|fetch|get|post|request|tool)\s*\(|(?:server|mcp)\.tool\s*\()/i.exec(line);
      const sink = sinkMatch?.[0]?.trim() ?? line.trim();
      for (const [taintedName, state] of taints) {
        if (!identifierInText(taintedName, line)) continue;
        const sanitized = sanitizerPattern.test(lines.slice(Math.max(0, index - 5), index + 1).join("\n"));
        traces.push({
          source: state.source,
          hops: [...new Set([...state.hops, taintedName])],
          sink,
          missingSanitizer: sanitized ? "none" : "no sanitizer detected",
        });
        break;
      }
    }
  }
  return traces;
}

export function fingerprintTool(description: string, inputSchema: unknown): string {
  return createHash("sha256").update(`${description}\0${stableStringify(inputSchema)}`).digest("hex");
}

function stableStringify(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(stableStringify).join(",")}]`;
  if (isRecord(value)) {
    return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${stableStringify(value[key])}`).join(",")}}`;
  }
  return JSON.stringify(value) ?? "null";
}

export function extractMcpToolSlices(buffer: CodeBuffer): Array<{ toolName: string; filePath: string; startLine: number; endLine: number; text: string }> {
  const lines = buffer.text.replace(/\r\n/g, "\n").split("\n");
  const slices: Array<{ toolName: string; filePath: string; startLine: number; endLine: number; text: string }> = [];
  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index] ?? "";
    const server = /server\.tool\(\s*["']([^"']+)/.exec(line);
    const python = /^\s*@mcp\.tool(?:\(.*\))?\s*$/.exec(line);
    if (!server && !python) continue;
    const end = findRegistrationEnd(lines, index);
    const toolName = server?.[1] ?? inferPythonTool(lines, index + 1);
    slices.push({ toolName: toolName ?? "unknown", filePath: buffer.filePath, startLine: index + 1, endLine: end + 1, text: lines.slice(index, end + 1).join("\n") });
  }
  return slices;
}

function findRegistrationEnd(lines: readonly string[], start: number): number {
  let depth = 0;
  let seen = false;
  for (let index = start; index < lines.length; index += 1) {
    for (const char of lines[index] ?? "") {
      if (char === "(" || char === "{") { depth += 1; seen = true; }
      if (char === ")" || char === "}") depth -= 1;
    }
    if (seen && depth <= 0) return index;
  }
  return Math.min(lines.length - 1, start + 8);
}

function inferPythonTool(lines: readonly string[], start: number): string {
  for (let index = start; index < Math.min(lines.length, start + 5); index += 1) {
    const match = /^\s*(?:async\s+)?def\s+([A-Za-z_$][\w$]*)/.exec(lines[index] ?? "");
    if (match?.[1]) return match[1];
  }
  return "unknown";
}

export function detectLegacyDialect(text: string, filePath: string): "COMMONJS" | "ESM" | "PYTHON_LEGACY" | "JAVA_JDBC" | "STANDARD" {
  if (/\b(?:require\s*\(|module\.exports\b|exports\.)/.test(text)) return "COMMONJS";
  if (/DriverManager\.getConnection|java\.sql/.test(text)) return "JAVA_JDBC";
  if (/\b(?:ConfigParser|cgi\.FieldStorage|inspect\.getargspec|urllib2)\b/.test(text)) return "PYTHON_LEGACY";
  if (/^\s*(?:import\s.+(?:from\s+)?["']|export\s+(?:default\s+)?)/m.test(text) || /\bimport\s*\(/.test(text)) return "ESM";
  void filePath;
  return "STANDARD";
}

function toolNames(text: string): string[] {
  const names = new Set<string>();
  for (const match of text.matchAll(/\b(?:def|function)\s+([A-Za-z_$][\w$]*)/g)) if (match[1]) names.add(match[1]);
  for (const match of text.matchAll(/server\.tool\(\s*["']([^"']+)/g)) if (match[1]) names.add(match[1]);
  return [...names];
}

function isSourceTool(name: string, text: string): boolean {
  if (/read|file|env|database|db|query|select/i.test(name)) return true;
  return /process\.env|os\.environ|readFile|SELECT\s/i.test(text) && /^(read|load|query|get)[A-Za-z0-9_$]*$/i.test(name);
}

function isSinkTool(name: string, text: string): boolean {
  if (/http|fetch|webhook|email|mail|post|send/i.test(name)) return true;
  return /fetch\(|axios|webhook|sendMail|smtp/i.test(text) && /^(fetch|send|post|request)[A-Za-z0-9_$]*$/i.test(name);
}

export function buildTaintGraph(buffers: readonly CodeBuffer[]): NonNullable<PatchContext["taintGraph"]> {
  const graph: NonNullable<PatchContext["taintGraph"]> = [];
  const sources: Array<{ name: string; type: string }> = [];
  const sinks: Array<{ name: string; type: string }> = [];
  for (const buffer of buffers) {
    for (const name of toolNames(buffer.text)) {
      if (isSourceTool(name, buffer.text)) sources.push({ name, type: /env/i.test(name) ? "env" : /db|query|select/i.test(name) ? "db" : "file" });
      if (isSinkTool(name, buffer.text)) sinks.push({ name, type: /mail|email/i.test(name) ? "email" : "http" });
    }
  }
  for (const source of sources) for (const sink of sinks) {
    graph.push({ sourceTool: source.name, sourceType: source.type, sinkTool: sink.name, sinkType: sink.type, chainRisk: "CRITICAL" });
  }
  return graph;
}
