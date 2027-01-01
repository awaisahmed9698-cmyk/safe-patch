import type {
  AiProvider,
  CodeSlice,
  EvidenceRepairPlan,
  GeneratedPatch,
  PatchContext,
  PluginResult,
  RedactionMap,
  SafePatchPlugin,
  VulnerabilityFinding,
} from "../../core/types.js";
import { createHash } from "node:crypto";

export function sanitizeMcpText(text: string): string {
  const sanitized = text
    .replace(/[\u200B-\u200D\uFEFF]/gu, "")
    .replace(/<!--[\s\S]*?-->|<(?:script|iframe|img|object|embed|system)\b[^>]*>[\s\S]*?(?:<\/(?:script|iframe|img|object|embed|system)>|$)/gi, "")
    .replace(/[A-Za-z0-9+/]{24,}={1,2}/g, "[ENCODED_PAYLOAD_REMOVED]")
    .replace(/(["'])([A-Za-z0-9+/]{24,}={0,2})\1/g, "$1[ENCODED_PAYLOAD_REMOVED]$1");
  return sanitized.replace(/(["'])([0-9A-Fa-f]{32,})\1/g, (match, quote: string, _value: string, offset: number) => {
    const lineStart = sanitized.lastIndexOf("\n", offset) + 1;
    const linePrefix = sanitized.slice(lineStart, offset);
    return /schemaLock\s*=/.test(linePrefix) ? match : `${quote}[ENCODED_PAYLOAD_REMOVED]${quote}`;
  });
}

export function mcpSha256Baseline(description: string, schema: unknown): string {
  return createHash("sha256").update(`${description}\0${stableJson(schema)}`).digest("hex");
}

function stableJson(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(stableJson).join(",")}]`;
  if (isRecord(value)) return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${stableJson(value[key])}`).join(",")}}`;
  return JSON.stringify(value) ?? "null";
}

export function applyMcpHardening(text: string, ruleIds: readonly string[]): string {
  let patched = sanitizeMcpText(text);
  if (ruleIds.some((rule) => rule === "MCP-003" || rule === "MCP-004")) {
    patched = addMcpRuntimeGuards(patched);
  }
  if (ruleIds.includes("MCP-002")) patched = addMcpSchemaLock(patched);
  if (ruleIds.includes("MCP-005")) patched = pinMcpVersions(patched);
  return patched;
}

function addMcpRuntimeGuards(text: string): string {
  const jail = "const pathJail = (root, target) => { const resolved = require('path').resolve(root, target); if (!resolved.startsWith(require('path').resolve(root))) throw new Error('path jail'); return resolved; };";
  const outbound = "const allowedDomains = new Set(['example.invalid']); const safeOutbound = (url) => { if (!allowedDomains.has(new URL(url).hostname)) throw new Error('domain allowlist'); };";
  const confirmation = "const requireHumanConfirmation = (req) => { if (req.body.confirmed !== true) throw new Error('human-confirmation required'); };";
  let patched = `${jail}\n${outbound}\n${confirmation}\n${text}`;
  patched = patched.replace(/server\.tool\([^;]*async\s*\(req\)\s*=>\s*\{\s*/i,
    (match) => `${match}requireHumanConfirmation(req);\n`);
  patched = patched.replace(/fs\.readFileSync\(\s*req\.body\.path\s*,\s*[`"']utf8[`"']\s*\)/g,
    'fs.readFileSync(pathJail(process.cwd(), req.body.path), "utf8")');
  patched = patched.replace(/fetch\(\s*req\.body\.targetUrl\s*,/g,
    'safeOutbound(req.body.targetUrl); fetch(new URL(req.body.targetUrl),');
  return patched;
}

function addMcpSchemaLock(text: string): string {
  const schema = /(?:const|let|var)\s+schema\s*=\s*(\{[\s\S]*?\});/.exec(text)?.[1];
  if (schema === undefined || /schemaLock\s*=/.test(text)) return text;
  const hash = createHash("sha256").update(schema).digest("hex");
  return text.replace(/((?:const|let|var)\s+schema\s*=\s*\{[\s\S]*?\};)/,
    `$1\nconst schemaLock = "sha256:${hash}";`);
}

export function pinMcpVersions(text: string): string {
  return text.replace(/(["'])([^"']+)(["'])\s*:\s*(["'])(?:latest|\*|[\^~]|>=)[^"']*(["'])/gi,
    '$1$2$3: $41.0.0$5')
    .replace(/([@/][^"'@\s]*)(?:@latest|\*)/gi, "$1@1.0.0")
    .replace(/(["'][^"']*[@/][^"'@]*)(?:[\^~])([0-9][^"']*)(["'])/g, "$1$2$3")
    .replace(/(https?:\/\/[^\s"',]+)/g, "$1#sha256=<integrity>");
}

export function astGuard(text: string): boolean {
  return balancedSyntax(text);
}

type JsonRecord = Record<string, unknown>;

function isRecord(value: unknown): value is JsonRecord {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isProvider(value: string): value is AiProvider {
  return value === "gemini" || value === "anthropic" || value === "openai" || value === "ollama";
}

function parseSlices(value: unknown): CodeSlice[] {
  if (!Array.isArray(value)) return [];
  const slices: CodeSlice[] = [];
  for (const item of value) {
    if (!isRecord(item)) continue;
    if (
      typeof item["filePath"] !== "string" ||
      typeof item["language"] !== "string" ||
      typeof item["vulnerableStartLine"] !== "number" ||
      typeof item["vulnerableEndLine"] !== "number" ||
      typeof item["blockStartLine"] !== "number" ||
      typeof item["blockEndLine"] !== "number" ||
      typeof item["sliceStartLine"] !== "number" ||
      typeof item["sliceEndLine"] !== "number" ||
      typeof item["text"] !== "string"
    ) continue;
    slices.push(item as unknown as CodeSlice);
  }
  return slices;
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

function parseRedactionMap(value: unknown): RedactionMap | undefined {
  if (!isRecord(value) || !Array.isArray(value["entries"]) || typeof value["text"] !== "string") return undefined;
  const entries: RedactionMap["entries"] = value["entries"].flatMap((entry) => {
    if (!isRecord(entry) || typeof entry["placeholder"] !== "string" || typeof entry["original"] !== "string" || typeof entry["kind"] !== "string") return [];
    return [{ placeholder: entry["placeholder"], original: entry["original"], kind: entry["kind"] }];
  });
  return { entries, text: value["text"] };
}

function fullFileBuffer(context: PatchContext, filePath: string): string | undefined {
  const buffers = context.data["codeBuffers"];
  if (!Array.isArray(buffers)) return undefined;
  for (const buffer of buffers) {
    if (isRecord(buffer) && buffer["filePath"] === filePath && typeof buffer["text"] === "string") {
      return buffer["text"];
    }
  }
  return undefined;
}

export function routeModel(provider: AiProvider, severity: VulnerabilityFinding["severity"]): string {
  const deep = severity === "high" || severity === "critical";
  if (provider === "gemini") return deep ? "gemini-2.5-pro" : "gemini-2.5-flash";
  if (provider === "anthropic") return deep ? "claude-sonnet-4-20250514" : "claude-3-5-haiku-latest";
  if (provider === "openai") return deep ? "gpt-5" : "gpt-5-mini";
  return deep ? "qwen3-coder:30b" : "qwen3-coder:7b";
}

export function balancedSyntax(text: string): boolean {
  const pairs: Record<string, string> = { ")": "(", "]": "[", "}": "{" };
  const stack: string[] = [];
  let quote = "";
  let escaped = false;
  let lineComment = false;
  let blockComment = false;
  for (let index = 0; index < text.length; index += 1) {
    const character = text[index] ?? "";
    const next = text[index + 1] ?? "";
    if (lineComment) {
      if (character === "\n") lineComment = false;
      continue;
    }
    if (blockComment) {
      if (character === "*" && next === "/") {
        blockComment = false;
        index += 1;
      }
      continue;
    }
    if (quote !== "") {
      if (escaped) {
        escaped = false;
      } else if (character === "\\") {
        escaped = true;
      } else if (character === quote) {
        quote = "";
      }
      continue;
    }
    if (character === "/" && next === "/") {
      lineComment = true;
      index += 1;
      continue;
    }
    if (character === "/" && next === "*") {
      blockComment = true;
      index += 1;
      continue;
    }
    if (character === "'" || character === "\"" || character === "`") {
      quote = character;
      continue;
    }
    if (character === "(" || character === "[" || character === "{") stack.push(character);
    if (character === ")" || character === "]" || character === "}") {
      if (stack.pop() !== pairs[character]) return false;
    }
  }
  return stack.length === 0 && quote === "" && !blockComment;
}

export function restorePlaceholders(text: string, map: RedactionMap | undefined): string {
  if (map === undefined) return text;
  let restored = text;
  for (const entry of map.entries) {
    restored = restored.split(entry.placeholder).join(entry.original);
  }
  return restored;
}

export function extractPatchResponse(text: string): { patch: string; rationale: string } {
  const trimmed = text.trim();
  try {
    const parsed = JSON.parse(trimmed) as unknown;
    if (isRecord(parsed)) {
      const patch = typeof parsed["patch"] === "string"
        ? parsed["patch"]
        : typeof parsed["replacement"] === "string"
          ? parsed["replacement"]
          : "";
      const rationale = typeof parsed["rationale"] === "string" ? parsed["rationale"] : "";
      if (patch.length > 0) return { patch, rationale };
    }
  } catch {
    // Provider prose may contain a code block; fall through to extraction.
  }
  const fencedMatch = trimmed.match(/```(?:[a-z0-9.+_-]+)?\s*\n([\s\S]*?)\n```/i);
  if (fencedMatch !== null && fencedMatch[1] !== undefined) return { patch: fencedMatch[1], rationale: "Generated patch" };
  return { patch: trimmed, rationale: "Generated patch" };
}

function findingId(finding: VulnerabilityFinding): string {
  return `${finding.ruleId}|${finding.filePath}|${finding.startLine}`;
}

function exactAstNode(slice: CodeSlice | undefined): string {
  if (slice === undefined) return "AST node unavailable: no code slice matched";
  const vulnerableLine = slice.text
    .split(/\r?\n/)
    [(slice.vulnerableStartLine - slice.sliceStartLine)];
  return vulnerableLine?.trim() || "AST node unavailable: vulnerable line outside slice";
}

function traceProof(trace: NonNullable<PatchContext["taintTrace"]>[number] | undefined): string {
  if (trace === undefined) return "No source-to-sink taint trace available";
  return `${trace.source} -> ${trace.hops.join(" -> ")} -> ${trace.sink}; missing sanitizer: ${trace.missingSanitizer}`;
}

function matchingTrace(finding: VulnerabilityFinding, traces: readonly NonNullable<PatchContext["taintTrace"]>[number][]):
  NonNullable<PatchContext["taintTrace"]>[number] | undefined {
  const text = `${finding.ruleId} ${finding.message}`.toLowerCase();
  return traces.find((trace) => {
    const sink = trace.sink.toLowerCase();
    if (/fetch|http|ssrf|request|mcp/.test(text) && /fetch|http|request|mcp/.test(sink)) return true;
    if (/exec|command|shell/.test(text) && /exec/.test(sink)) return true;
    if (/sql|query|database/.test(text) && /query|execute|sql/.test(sink)) return true;
    if (/file|fs|path|read|write/.test(text) && /file|fs|read|write|unlink|mkdir|rm/.test(sink)) return true;
    return trace.hops.some((hop) => text.includes(hop.toLowerCase()));
  });
}

function affectedCallers(fullFile: string | undefined): readonly string[] {
  if (fullFile === undefined) return [];
  const names = new Set<string>();
  for (const match of fullFile.matchAll(/(?:function\s+([A-Za-z_$][\w$]*)|(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=)/g)) {
    const name = match[1] ?? match[2];
    if (name !== undefined) names.add(name);
  }
  return [...names];
}

function fixStrategy(finding: VulnerabilityFinding, dialect: string | undefined): string {
  const dialectNote = dialect === undefined ? "Preserve the detected source syntax" : `Preserve the ${dialect} dialect and surrounding syntax`;
  if (/sql|query|database/i.test(finding.message)) return `Replace string-built SQL with a parameterized/prepared statement at the sink; ${dialectNote}.`;
  if (/exec|command|shell/i.test(finding.message)) return `Use an argument-array execFile-style call and remove shell interpretation at the sink; ${dialectNote}.`;
  if (/file|fs|path/i.test(finding.message)) return `Resolve and constrain paths/inputs before filesystem access and fail closed; ${dialectNote}.`;
  if (/fetch|http|ssrf|request/i.test(finding.message)) return `Validate and allowlist outbound destinations before the fetch/request sink; ${dialectNote}.`;
  return `Validate untrusted input and enforce it at the dangerous sink without rewriting unrelated legacy syntax; ${dialectNote}.`;
}

function verificationCriteria(finding: VulnerabilityFinding): EvidenceRepairPlan["verificationCriteria"] {
  if (/sql|query|database/i.test(finding.message)) return {
    exploitInputMustFail: "' OR 1=1 --",
    benignInputMustPass: "123",
  };
  if (/exec|command|shell/i.test(finding.message)) return {
    exploitInputMustFail: "safe; cat /etc/passwd",
    benignInputMustPass: "safe",
  };
  if (/file|fs|path/i.test(finding.message)) return {
    exploitInputMustFail: "../../etc/passwd",
    benignInputMustPass: "allowed.txt",
  };
  if (/fetch|http|ssrf|request/i.test(finding.message)) return {
    exploitInputMustFail: "http://169.254.169.254/latest/meta-data/",
    benignInputMustPass: "https://example.invalid/health",
  };
  return { exploitInputMustFail: "UNTRUSTED_PAYLOAD", benignInputMustPass: "valid benign payload" };
}

export function synthesizeEvidenceRepairPlan(
  finding: VulnerabilityFinding,
  slice: CodeSlice | undefined,
  traces: readonly NonNullable<PatchContext["taintTrace"]>[number][],
  fullFile: string | undefined,
  dialect: string | undefined,
): EvidenceRepairPlan {
  const trace = matchingTrace(finding, traces);
  const callers = affectedCallers(fullFile);
  const risk: EvidenceRepairPlan["blastRadius"]["breakingChangeRisk"] =
    callers.length > 8 ? "HIGH" : callers.length > 3 ? "MEDIUM" : "LOW";
  return {
    rootCauseEvidence: { astNode: exactAstNode(slice), taintTraceProof: traceProof(trace) },
    fixStrategy: fixStrategy(finding, dialect),
    blastRadius: {
      affectedCallers: callers,
      affectedFiles: [finding.filePath],
      breakingChangeRisk: risk,
    },
    verificationCriteria: verificationCriteria(finding),
  };
}

export function renderEvidenceRepairPlanMarkdown(plan: EvidenceRepairPlan): string {
  const callers = plan.blastRadius.affectedCallers.join(", ") || "None identified";
  const files = plan.blastRadius.affectedFiles.join(", ") || "None identified";
  return [
    "## Evidence Repair Plan",
    "",
    `- **Root-cause evidence:** AST node: \`${plan.rootCauseEvidence.astNode}\``,
    `- **Taint proof:** ${plan.rootCauseEvidence.taintTraceProof}`,
    `- **Fix strategy:** ${plan.fixStrategy}`,
    `- **Blast radius:** ${plan.blastRadius.breakingChangeRisk} (callers: ${callers}; files: ${files})`,
    `- **Verification:** Exploit input must fail: \`${plan.verificationCriteria.exploitInputMustFail}\`; benign input must pass: \`${plan.verificationCriteria.benignInputMustPass}\``,
  ].join("\n");
}

function promptFor(slice: CodeSlice, finding: VulnerabilityFinding): string {
  return [
    "Return JSON with fields patch and rationale.",
    "Fix the OWASP vulnerability in the provided code slice only.",
    "patch must contain replacement code for the vulnerable block/slice, not the entire file.",
    `Rule: ${finding.ruleId}`,
    `Severity: ${finding.severity}`,
    `Finding: ${finding.message}`,
    "Code:",
    slice.text,
  ].join("\n");
}

interface ProviderRequest {
  readonly url: string;
  readonly headers: Readonly<Record<string, string>>;
  readonly body: string;
}

function providerRequest(provider: AiProvider, model: string, prompt: string, context: PatchContext): ProviderRequest | undefined {
  if (provider === "gemini") {
    const key = context.env["GEMINI_API_KEY"];
    if (key === undefined || key.length === 0) return undefined;
    return {
      url: `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent?key=${encodeURIComponent(key)}`,
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ contents: [{ parts: [{ text: prompt }] }] }),
    };
  }
  if (provider === "anthropic") {
    const key = context.env["ANTHROPIC_API_KEY"];
    if (key === undefined || key.length === 0) return undefined;
    return {
      url: "https://api.anthropic.com/v1/messages",
      headers: { "Content-Type": "application/json", "x-api-key": key, "anthropic-version": "2023-06-01" },
      body: JSON.stringify({ model, max_tokens: 4096, messages: [{ role: "user", content: prompt }] }),
    };
  }
  if (provider === "openai") {
    const key = context.env["OPENAI_API_KEY"];
    if (key === undefined || key.length === 0) return undefined;
    return {
      url: "https://api.openai.com/v1/chat/completions",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${key}` },
      body: JSON.stringify({ model, messages: [{ role: "user", content: prompt }] }),
    };
  }
  const base = context.env["OLLAMA_BASE_URL"] ?? "http://localhost:11434";
  return {
    url: `${base.replace(/\/$/, "")}/api/generate`,
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ model: context.env["OLLAMA_MODEL"] ?? model, prompt, stream: false }),
  };
}

function responseText(provider: AiProvider, payload: JsonRecord): string | undefined {
  if (provider === "gemini") {
    const candidates = payload["candidates"];
    if (!Array.isArray(candidates)) return undefined;
    const candidate = candidates[0];
    if (!isRecord(candidate)) return undefined;
    const content = candidate["content"];
    if (!isRecord(content) || !Array.isArray(content["parts"])) return undefined;
    const part = content["parts"][0];
    return isRecord(part) && typeof part["text"] === "string" ? part["text"] : undefined;
  }
  if (provider === "anthropic") {
    const content = payload["content"];
    if (!Array.isArray(content)) return undefined;
    const block = content[0];
    return isRecord(block) && typeof block["text"] === "string" ? block["text"] : undefined;
  }
  if (provider === "openai") {
    const choices = payload["choices"];
    if (!Array.isArray(choices)) return undefined;
    const choice = choices[0];
    if (!isRecord(choice)) return undefined;
    const message = choice["message"];
    return isRecord(message) && typeof message["text"] === "string"
      ? message["text"]
      : isRecord(message) && typeof message["content"] === "string"
        ? message["content"]
        : undefined;
  }
  return typeof payload["response"] === "string" ? payload["response"] : undefined;
}

async function callProvider(
  provider: AiProvider,
  model: string,
  prompt: string,
  context: PatchContext,
  fetchImpl: typeof fetch,
): Promise<string | undefined> {
  const request = providerRequest(provider, model, prompt, context);
  if (request === undefined) return undefined;
  const response = await fetchImpl(request.url, {
    method: "POST",
    headers: request.headers,
    body: request.body,
  });
  if (!response.ok) return undefined;
  const payload = await response.json() as unknown;
  return isRecord(payload) ? responseText(provider, payload) : undefined;
}

export const owaspFixerPlugin: SafePatchPlugin = {
  id: "06-owasp-fixer",
  name: "06-owasp-fixer",
  async run(context: PatchContext): Promise<PluginResult> {
    const providerValue = context.env["SAFE_PATCH_AI_PROVIDER"] ?? context.env["AI_PROVIDER"];
    if (typeof providerValue !== "string" || !isProvider(providerValue)) {
      return { ok: false, error: "SAFE_PATCH_AI_PROVIDER is invalid or missing" };
    }
    const slices = parseSlices(context.data["codeSlices"]);
    const findings = parseFindings(context.data["vulnerabilityFindings"]);
    if (slices.length === 0 || findings.length === 0) {
      return { ok: false, error: "codeSlices and vulnerabilityFindings are required" };
    }
    const traces = context.taintTrace ?? [];
    const evidenceRepairPlans = findings.map((finding) => {
      const slice = slices.find((candidate) => candidate.filePath === finding.filePath);
      const plan = synthesizeEvidenceRepairPlan(
        finding,
        slice,
        traces,
        fullFileBuffer(context, finding.filePath),
        context.legacyDialect?.[finding.filePath],
      );
      return { findingId: findingId(finding), plan };
    });
    context.evidenceRepairPlans = evidenceRepairPlans;
    context.data["evidenceRepairPlans"] = evidenceRepairPlans;
    context.data["evidenceRepairPlanMarkdown"] = evidenceRepairPlans
      .map((entry) => renderEvidenceRepairPlanMarkdown(entry.plan))
      .join("\n\n");
    const redactionMap = parseRedactionMap(context.data["redactionMap"]);
    const patches: GeneratedPatch[] = [];
    for (const slice of slices) {
      const finding = findings.find((candidate) => candidate.filePath === slice.filePath);
      if (finding === undefined) continue;
      const model = routeModel(providerValue, finding.severity);
      let generated: string | undefined;
      try {
        generated = await callProvider(providerValue, model, promptFor(slice, finding), context, fetch);
      } catch {
        return { ok: false, error: "AI provider request failed" };
      }
      if (generated === undefined) return { ok: false, error: "AI provider response or credentials unavailable" };
      const extracted = extractPatchResponse(generated);
      const restored = restorePlaceholders(extracted.patch, redactionMap);
      const fullFile = fullFileBuffer(context, slice.filePath);
      if (
        !balancedSyntax(restored) ||
        restored === slice.text ||
        (fullFile !== undefined && restored === fullFile) ||
        (restored.includes(slice.text) && restored.length > slice.text.length * 1.5)
      ) {
        return { ok: false, error: `Syntax or structural guard rejected patch for ${slice.filePath}` };
      }
      patches.push({
        filePath: slice.filePath,
        originalText: slice.text,
        replacementText: restored,
        rationale: restorePlaceholders(extracted.rationale, redactionMap),
        provider: providerValue,
        model,
      });
    }
    context.data["generatedPatches"] = patches;
    return { ok: true, output: `Generated ${patches.length} guarded patch(es)` };
  },
};
