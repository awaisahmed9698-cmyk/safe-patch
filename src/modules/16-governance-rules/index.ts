import type {
  FindingSeverity,
  GovernanceDecision,
  GovernancePolicy,
  PatchContext,
  PluginResult,
  RootCauseGroup,
  SafePatchPlugin,
  VulnerabilityFinding,
  ConfidenceScoreResult,
} from "../../core/types.js";

const severities: readonly FindingSeverity[] = ["critical", "high", "medium", "low", "info"];

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function stringArray(value: unknown): string[] {
  return Array.isArray(value)
    ? value.flatMap((item) => typeof item === "string" ? [item] : [])
    : [];
}

function severityArray(value: unknown): FindingSeverity[] {
  return Array.isArray(value)
    ? value.flatMap((item) => typeof item === "string" && severities.includes(item as FindingSeverity)
      ? [item as FindingSeverity]
      : [])
    : [];
}

export function parseGovernancePolicy(value: unknown): GovernancePolicy | undefined {
  if (!isRecord(value)) return undefined;
  const minimumValue = isRecord(value["minimumConfidenceBySeverity"])
    ? value["minimumConfidenceBySeverity"]
    : {};
  const minimumConfidenceBySeverity: Partial<Record<FindingSeverity, number>> = {};
  for (const severity of severities) {
    const entry = minimumValue[severity];
    if (typeof entry === "number" && Number.isFinite(entry)) minimumConfidenceBySeverity[severity] = entry;
  }
  const maxPrBatch = typeof value["maxPrBatch"] === "number" && value["maxPrBatch"] > 0
    ? value["maxPrBatch"]
    : 10;
  return {
    protectedPaths: stringArray(value["protectedPaths"]),
    protectedBranches: stringArray(value["protectedBranches"]),
    autoPrSeverities: severityArray(value["autoPrSeverities"]),
    humanApprovalSeverities: severityArray(value["humanApprovalSeverities"]),
    minimumConfidenceBySeverity,
    excludedRules: stringArray(value["excludedRules"]),
    excludedPaths: stringArray(value["excludedPaths"]),
    maxPrBatch,
  };
}

function parseYamlPolicy(text: string): GovernancePolicy | undefined {
  const allowedSections = new Set([
    "protectedPaths", "protectedBranches", "autoPrSeverities",
    "humanApprovalSeverities", "excludedRules", "excludedPaths",
  ]);
  const policies: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
  let current: string | undefined;
  for (const line of text.split(/\r?\n/)) {
    const section = line.match(/^([a-zA-Z][\w]*):\s*$/);
    if (section?.[1] !== undefined) {
      current = allowedSections.has(section[1]) ? section[1] : undefined;
      if (current !== undefined) policies[current] = [];
      continue;
    }
    const list = line.match(/^\s+-\s+(.+)$/);
    if (current !== undefined && list?.[1] !== undefined) {
      const sectionValue = policies[current];
      if (Array.isArray(sectionValue)) sectionValue.push(list[1]);
      else policies[current] = [list[1]];
    }
  }
  return parseGovernancePolicy(policies);
}

export function parsePolicyDocument(value: unknown): GovernancePolicy | undefined {
  if (typeof value === "string") return parseYamlPolicy(value);
  return parseGovernancePolicy(value);
}

function parseGroups(value: unknown): RootCauseGroup[] {
  if (!Array.isArray(value)) return [];
  return value.flatMap((item) => isRecord(item) &&
    typeof item["rootCauseKey"] === "string" &&
    typeof item["findingCount"] === "number"
    ? [item as unknown as RootCauseGroup]
    : []);
}

function parseFindings(value: unknown): VulnerabilityFinding[] {
  if (!Array.isArray(value)) return [];
  return value.flatMap((item) => isRecord(item) &&
    typeof item["ruleId"] === "string" &&
    typeof item["severity"] === "string" &&
    typeof item["filePath"] === "string"
    ? [item as unknown as VulnerabilityFinding]
    : []);
}

function parseScores(value: unknown): ConfidenceScoreResult[] {
  if (!Array.isArray(value)) return [];
  return value.flatMap((item) => isRecord(item) &&
    typeof item["patchId"] === "string" &&
    typeof item["score"] === "number"
    ? [item as unknown as ConfidenceScoreResult]
    : []);
}

function matchesPath(path: string, patterns: readonly string[]): boolean {
  return patterns.some((pattern) => path.includes(pattern.replaceAll("*", "")));
}

function groupSeverity(group: RootCauseGroup, findings: readonly VulnerabilityFinding[]): FindingSeverity {
  const matching = findings.filter((finding) => group.findingIds.some((id) => id.startsWith(`${finding.ruleId}|${finding.filePath}|`)));
  const ranked = ["critical", "high", "medium", "low", "info"] as const;
  return ranked.find((severity) => matching.some((finding) => finding.severity === severity)) ?? "info";
}

export function evaluateGovernance(
  policy: GovernancePolicy,
  group: RootCauseGroup,
  findings: readonly VulnerabilityFinding[],
  scores: readonly ConfidenceScoreResult[],
  branch: string,
  batchSize: number,
): GovernanceDecision {
  const reasons: string[] = [];
  if (matchesPath(branch, policy.protectedBranches)) {
    reasons.push("protected branch");
  }
  if (group.filePaths.some((path) => matchesPath(path, policy.protectedPaths))) reasons.push("protected path");
  if (group.filePaths.some((path) => matchesPath(path, policy.excludedPaths))) reasons.push("excluded path");
  const severity = groupSeverity(group, findings);
  if (policy.excludedRules.some((rule) => group.findingIds.some((id) => id.startsWith(`${rule}|`)))) reasons.push("excluded rule");
  if (batchSize > policy.maxPrBatch) reasons.push("max PR batch exceeded");
  const minimum = policy.minimumConfidenceBySeverity[severity];
  const score = scores.find((candidate) => group.findingIds.some((id) => candidate.patchId === id))?.score;
  if (minimum !== undefined && (score === undefined || score < minimum)) reasons.push("minimum confidence not met");
  if (reasons.length > 0) return {
    rootCauseKey: group.rootCauseKey,
    state: "blocked-by-policy",
    reasons: Object.freeze(reasons),
  };
  if (policy.humanApprovalSeverities.includes(severity)) return {
    rootCauseKey: group.rootCauseKey,
    state: "requires-human-approval",
    reasons: Object.freeze([`${severity} severity requires human approval`]),
  };
  if (policy.autoPrSeverities.includes(severity)) return {
    rootCauseKey: group.rootCauseKey,
    state: "approved-for-pr",
    reasons: Object.freeze([`${severity} severity is approved for auto-PR`]),
  };
  return {
    rootCauseKey: group.rootCauseKey,
    state: "requires-human-approval",
    reasons: Object.freeze(["no matching severity auto-PR policy"]),
  };
}

export const governanceRulesPlugin: SafePatchPlugin = {
  id: "16-governance-rules",
  name: "16-governance-rules",
  async run(context: PatchContext): Promise<PluginResult> {
    const policy = parsePolicyDocument(context.data["safepatchPolicy"]);
    if (policy === undefined) return { ok: false, error: "valid safepatchPolicy is required" };
    const groups = parseGroups(context.data["rootCauseGroups"]);
    const findings = parseFindings(context.data["vulnerabilityFindings"]);
    const scores = parseScores(context.data["confidenceScoreResults"]);
    if (groups.length === 0) return { ok: false, error: "rootCauseGroups is required" };
    const branch = context.env["SAFE_PATCH_BRANCH"] ?? "main";
    const decisions = groups.map((group) => evaluateGovernance(policy, group, findings, scores, branch, groups.length));
    context.data["governanceDecisions"] = decisions;
    return { ok: true, output: `Evaluated ${decisions.length} governance decision(s)` };
  },
};
