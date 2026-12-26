import type {
  FilteredFinding,
  PatchContext,
  PluginResult,
  RootCauseGroup,
  SafePatchPlugin,
  VulnerabilityFinding,
} from "../../core/types.js";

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

export function filterReason(finding: VulnerabilityFinding): FilteredFinding["reason"] | undefined {
  const path = finding.filePath.toLowerCase();
  const text = `${finding.ruleId} ${finding.message}`.toLowerCase();
  if (/(__tests__|\/test|\/tests|\.test\.|\.spec\.|fixture)/.test(path)) return "test-fixture";
  if (/mock|fixture/.test(text)) return "mock-fixture";
  if (/dead code|unreachable/.test(text)) return "dead-code";
  if (/benign|low confidence|noise/.test(text) && finding.severity === "low") return "benign-low-confidence";
  return undefined;
}

export function rootCauseKey(finding: VulnerabilityFinding): { readonly key: string; readonly kind: RootCauseGroup["rootCauseKind"] } {
  const text = `${finding.ruleId} ${finding.message}`.toLowerCase();
  const helper = text.match(/(?:tainted|shared)\s+(?:helper|function)\s+([a-z0-9_.]+)/);
  if (helper?.[1] !== undefined) return { key: `helper:${helper[1]}`, kind: "tainted-helper" };
  if (/base image|from\s+[a-z0-9_.-]+/.test(text)) return { key: "base-image", kind: "base-image" };
  if (/dependency|package|cve-|snyk/.test(text)) return { key: `dependency:${finding.ruleId}`, kind: "dependency" };
  return { key: `rule:${finding.ruleId}`, kind: "rule" };
}

export function findingId(finding: VulnerabilityFinding): string {
  return `${finding.ruleId}|${finding.filePath}|${finding.startLine}`;
}

export function mcpBatchKey(finding: NonNullable<PatchContext["mcpFindings"]>[number], taintTool: string = ""): string {
  return `${finding.workspace}|${finding.toolName}|${taintTool}|${finding.severity}`;
}

export async function processBatches<T, R>(
  batches: readonly T[],
  worker: (batch: T) => Promise<R>,
  concurrency = 4,
): Promise<R[]> {
  const results: R[] = [];
  let next = 0;
  async function runWorker(): Promise<void> {
    while (next < batches.length) {
      const index = next;
      next += 1;
      const batch = batches[index];
      if (batch !== undefined) results[index] = await worker(batch);
    }
  }
  const workers = Array.from({ length: Math.min(Math.max(1, concurrency), 4, batches.length || 1) }, () => runWorker());
  await Promise.all(workers);
  return results;
}

export function groupMcpFindings(context: PatchContext): Array<{ key: string; findings: unknown[] }> {
  const groups = new Map<string, unknown[]>();
  const findings = context.mcpFindings ?? [];
  for (const finding of findings) {
    const chain = (context.taintGraph ?? []).find((edge) => edge.sourceTool === finding.toolName || edge.sinkTool === finding.toolName);
    const taint = chain === undefined ? "none" : `${chain.sourceTool}->${chain.sinkTool}`;
    const key = mcpBatchKey(finding, taint);
    groups.set(key, [...(groups.get(key) ?? []), finding]);
  }
  return [...groups.entries()].map(([key, items]) => ({ key, findings: items }));
}

export function groupFindings(findings: readonly VulnerabilityFinding[]): RootCauseGroup[] {
  const groups = new Map<string, {
    readonly kind: RootCauseGroup["rootCauseKind"];
    readonly findings: VulnerabilityFinding[];
  }>();
  for (const finding of findings) {
    const root = rootCauseKey(finding);
    const existing = groups.get(root.key);
    if (existing === undefined) groups.set(root.key, { kind: root.kind, findings: [finding] });
    else existing.findings.push(finding);
  }
  return [...groups.entries()].map(([key, group]) => ({
    rootCauseKey: key,
    rootCauseKind: group.kind,
    findingCount: group.findings.length,
    filePaths: Object.freeze([...new Set(group.findings.map((finding) => finding.filePath))]),
    findingIds: Object.freeze(group.findings.map(findingId)),
    masterPr: group.findings.length > 1,
  }));
}

export const rootCauseGrouperPlugin: SafePatchPlugin = {
  id: "15-root-cause-grouper",
  name: "15-root-cause-grouper",
  async run(context: PatchContext): Promise<PluginResult> {
    const findings = parseFindings(context.data["vulnerabilityFindings"]);
    if (findings.length === 0) return { ok: false, error: "vulnerabilityFindings is required" };
    const filtered: FilteredFinding[] = [];
    const actionable: VulnerabilityFinding[] = [];
    for (const finding of findings) {
      const reason = filterReason(finding);
      if (reason === undefined) actionable.push(finding);
      else filtered.push({ finding, reason });
    }
    const groups = groupFindings(actionable);
    const mcpGroups = groupMcpFindings(context);
    context.data["filteredFindings"] = filtered;
    context.data["rootCauseGroups"] = groups;
    context.data["mcpRootCauseGroups"] = mcpGroups;
    return { ok: true, output: `Grouped ${actionable.length} actionable finding(s) into ${groups.length} root-cause group(s)` };
  },
};
