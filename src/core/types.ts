export type PluginResult =
  | { ok: true; output: string }
  | { ok: false; error: string };

export type ModuleId =
  | "01-cli-init"
  | "02-auth-license"
  | "03-scanner-adapter"
  | "04-secrets-redactor"
  | "05-ast-pinpointer"
  | "06-owasp-fixer"
  | "07-pr-bot"
  | "08-post-fix-scanner"
  | "09-docker-sandbox"
  | "10-retry-orchestrator"
  | "11-exploit-replay"
  | "12-regression-runner"
  | "13-confidence-scorer"
  | "14-cloud-iac-fixer"
  | "15-root-cause-grouper"
  | "16-governance-rules"
  | "17-ownership-resolver"
  | "18-executive-report";

export interface PatchContext {
  readonly cwd: string;
  readonly args: readonly string[];
  readonly env: Readonly<Record<string, string>>;
  data: Record<string, unknown>;
  workspaces?: Array<{ name: string; rootPath: string; manifest: string }>;
  mcpFindings?: Array<{
    ruleId: "MCP-001" | "MCP-002" | "MCP-003" | "MCP-004" | "MCP-005";
    severity: "CRITICAL" | "HIGH" | "MEDIUM";
    toolName: string;
    filePath: string;
    line: number;
    evidence: string;
    workspace: string;
  }>;
  taintGraph?: Array<{
    sourceTool: string;
    sourceType: string;
    sinkTool: string;
    sinkType: string;
    chainRisk: "CRITICAL" | "HIGH";
  }>;
  taintTrace?: Array<{
    source: string;
    hops: string[];
    sink: string;
    missingSanitizer: string;
  }>;
  evidenceRepairPlans?: Array<{
    findingId: string;
    plan: EvidenceRepairPlan;
  }>;
  legacyDialect?: Record<string, "COMMONJS" | "ESM" | "PYTHON_LEGACY" | "JAVA_JDBC" | "STANDARD">;
  severityBatches?: Array<{ batchId: string; workspace: string; priorityScore: number; findings: unknown[] }>;
}

export type FindingSeverity = "critical" | "high" | "medium" | "low" | "info";

export type ScannerSource =
  | "wiz"
  | "crowdstrike"
  | "codeql"
  | "dependabot"
  | "snyk"
  | "trivy"
  | "semgrep";

export interface VulnerabilityFinding {
  readonly ruleId: string;
  readonly severity: FindingSeverity;
  readonly filePath: string;
  readonly startLine: number;
  readonly endLine: number;
  readonly message: string;
  readonly scannerSource: ScannerSource;
}

export interface RedactionEntry {
  readonly placeholder: string;
  readonly original: string;
  readonly kind: string;
}

export interface RedactionMap {
  readonly entries: readonly RedactionEntry[];
  readonly text: string;
}

export type CodeLanguage = "python" | "javascript" | "typescript" | "go" | "java" | "csharp" | "php";

export interface CodeBuffer {
  readonly filePath: string;
  readonly language: CodeLanguage;
  readonly text: string;
}

export interface CodeSlice {
  readonly filePath: string;
  readonly language: CodeLanguage;
  readonly vulnerableStartLine: number;
  readonly vulnerableEndLine: number;
  readonly blockStartLine: number;
  readonly blockEndLine: number;
  readonly sliceStartLine: number;
  readonly sliceEndLine: number;
  readonly text: string;
}

export type AiProvider = "gemini" | "anthropic" | "openai" | "ollama";

export interface GeneratedPatch {
  readonly filePath: string;
  readonly originalText: string;
  readonly replacementText: string;
  readonly rationale: string;
  readonly provider: AiProvider;
  readonly model: string;
}

export interface EvidenceRepairPlan {
  readonly rootCauseEvidence: {
    readonly astNode: string;
    readonly taintTraceProof: string;
  };
  readonly fixStrategy: string;
  readonly blastRadius: {
    readonly affectedCallers: readonly string[];
    readonly affectedFiles: readonly string[];
    readonly breakingChangeRisk: "LOW" | "MEDIUM" | "HIGH";
  };
  readonly verificationCriteria: {
    readonly exploitInputMustFail: string;
    readonly benignInputMustPass: string;
  };
}

export interface PullRequestResult {
  readonly platform: "github" | "gitlab";
  readonly repository: string;
  readonly branch: string;
  readonly baseBranch: string;
  readonly requestNumber: number | null;
  readonly requestUrl: string;
  readonly duplicatePrevented: boolean;
  readonly state: "created" | "updated";
}

export interface PostFixScanResult {
  readonly scanner: "semgrep" | "trivy";
  readonly targetRuleId: string;
  readonly targetResolved: boolean;
  readonly introducedCount: number;
  readonly findingCount: number;
  readonly passed: boolean;
}

export interface SandboxExecutionResult {
  readonly image: string;
  readonly command: readonly string[];
  readonly exitCode: number;
  readonly stdout: string;
  readonly stderr: string;
  readonly flags: readonly string[];
}

export interface RetryAttemptRecord {
  readonly patchId: string;
  readonly attempt: number;
  readonly failedCheck: "post-fix" | "exploit-replay" | "regression";
  readonly sanitizedDiagnostics: string;
  readonly containerDestroyed: boolean;
  readonly outcome: "retry" | "passed" | "retry-cap-reached";
}

export interface ExploitReplayResult {
  readonly ruleId: string;
  readonly filePath: string;
  readonly payload: string;
  readonly beforePatchedVulnerable: boolean;
  readonly afterPatchedBlocked: boolean;
  readonly passed: boolean;
}

export type RegressionRunner = "npm test" | "pytest" | "go test" | "mvn test" | "dotnet test";

export interface RegressionTestResult {
  readonly passed: boolean;
  readonly totalTests: number;
  readonly failedTests: number;
  readonly runnerUsed: RegressionRunner;
  readonly durationMs: number;
}

export type ConfidenceTier = "verified-high" | "review-recommended" | "blocked-low";

export interface ConfidenceScoreResult {
  readonly patchId: string;
  readonly score: number;
  readonly tier: ConfidenceTier;
  readonly blockPrCreation: boolean;
  readonly reasons: readonly string[];
}

export type IacAssetType = "dockerfile" | "kubernetes" | "terraform" | "iam";
export type ExposurePriority = "internet-critical" | "high" | "standard";

export interface CloudIacFixResult {
  readonly filePath: string;
  readonly assetType: IacAssetType;
  readonly exposurePriority: ExposurePriority;
  readonly appliedHardeningRules: readonly string[];
  readonly unifiedDiff: string;
}

export interface FilteredFinding {
  readonly finding: VulnerabilityFinding;
  readonly reason: "test-fixture" | "mock-fixture" | "dead-code" | "benign-low-confidence";
}

export interface RootCauseGroup {
  readonly rootCauseKey: string;
  readonly rootCauseKind: "rule" | "dependency" | "base-image" | "tainted-helper" | "architectural-root-cause";
  readonly findingCount: number;
  readonly filePaths: readonly string[];
  readonly findingIds: readonly string[];
  readonly masterPr: boolean;
}

export type GovernanceDecisionState =
  | "approved-for-pr"
  | "requires-human-approval"
  | "blocked-by-policy";

export interface GovernancePolicy {
  readonly protectedPaths: readonly string[];
  readonly protectedBranches: readonly string[];
  readonly autoPrSeverities: readonly FindingSeverity[];
  readonly humanApprovalSeverities: readonly FindingSeverity[];
  readonly minimumConfidenceBySeverity: Readonly<Partial<Record<FindingSeverity, number>>>;
  readonly excludedRules: readonly string[];
  readonly excludedPaths: readonly string[];
  readonly maxPrBatch: number;
}

export interface GovernanceDecision {
  readonly rootCauseKey: string;
  readonly state: GovernanceDecisionState;
  readonly reasons: readonly string[];
}

export interface CodeOwnershipResult {
  readonly filePath: string;
  readonly startLine: number;
  readonly endLine: number;
  readonly primaryAuthor: string;
  readonly repositoryHandle: string | null;
  readonly reviewerMentions: readonly string[];
}

export interface ExecutiveAuditReport {
  readonly reportId: string;
  readonly generatedAt: string;
  readonly brand: "Safe Patch";
  readonly jsonReport: string;
  readonly pdfBuffer: Uint8Array;
  readonly pdfSha256: string;
  readonly zdrAttestation: {
    readonly ramOnly: true;
    readonly secretScanClean: boolean;
    readonly signature: string;
  };
}

export interface SafePatchPlugin {
  readonly id: ModuleId;
  readonly name: string;
  run(context: PatchContext): Promise<PluginResult>;
}

export interface ExecResult {
  readonly stdout: string;
  readonly stderr: string;
  readonly exitCode: number;
}
