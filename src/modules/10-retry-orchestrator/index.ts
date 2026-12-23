import { execFile } from "node:child_process";
import type {
  PatchContext,
  PluginResult,
  RetryAttemptRecord,
  SafePatchPlugin,
} from "../../core/types.js";

export const MAX_RETRY_ATTEMPTS = 3;

type FailedCheck = "post-fix" | "exploit-replay" | "regression";

export interface RetryLifecycle {
  readonly patchId: string;
  readonly failedCheck: FailedCheck;
  readonly diagnostics: string;
  readonly containerId: string;
  readonly passed: boolean;
}

export type ContainerRunner = (
  file: string,
  args: readonly string[],
  callback: (error: Error | null) => void,
) => unknown;

export function redactRetryDiagnostics(value: string): string {
  return value
    .replace(/(?:gh(?:p|o|u|s|r)_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{20,})/g, "[REDACTED]")
    .replace(/(Authorization\s*:\s*(?:Bearer\s+|Basic\s+)?)\S+/gi, "$1[REDACTED]")
    .replace(/((?:api[_-]?key|token|password|secret)\s*[=:]\s*)\S+/gi, "$1[REDACTED]")
    .replace(/AIza[0-9A-Za-z_-]{35}/g, "[REDACTED]")
    .replace(/eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g, "[REDACTED]");
}

export function sanitizeRetryDiagnostics(value: string): string {
  const redacted = redactRetryDiagnostics(value).replace(/\s+/g, " ").trim();
  return redacted.length <= 4000 ? redacted : `${redacted.slice(0, 3997)}...`;
}

export function destroyContainerArgs(containerId: string): string[] {
  return ["rm", "--force", containerId];
}

export function runContainerDestroy(
  containerId: string,
  runner: ContainerRunner = (file, args, callback) => {
    execFile(file, [...args], { shell: false, windowsHide: true }, (error) => callback(error));
  },
): Promise<boolean> {
  return new Promise((resolve) => {
    runner("docker", destroyContainerArgs(containerId), (error) => resolve(error === null));
  });
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function parseLifecycle(value: unknown): RetryLifecycle[] {
  if (!Array.isArray(value)) return [];
  const lifecycles: RetryLifecycle[] = [];
  for (const item of value) {
    if (!isRecord(item)) continue;
    if (
      typeof item["patchId"] !== "string" ||
      typeof item["diagnostics"] !== "string" ||
      typeof item["containerId"] !== "string" ||
      typeof item["passed"] !== "boolean" ||
      (item["failedCheck"] !== "post-fix" && item["failedCheck"] !== "exploit-replay" && item["failedCheck"] !== "regression")
    ) continue;
    lifecycles.push({
      patchId: item["patchId"],
      failedCheck: item["failedCheck"],
      diagnostics: item["diagnostics"],
      containerId: item["containerId"],
      passed: item["passed"],
    });
  }
  return lifecycles;
}

export function lifecycleOutcome(attempt: number, passed: boolean): RetryAttemptRecord["outcome"] {
  if (passed) return "passed";
  return attempt >= MAX_RETRY_ATTEMPTS ? "retry-cap-reached" : "retry";
}

export function createRetryOrchestratorPlugin(runner?: ContainerRunner): SafePatchPlugin {
  return {
    id: "10-retry-orchestrator",
    name: "10-retry-orchestrator",
    async run(context: PatchContext): Promise<PluginResult> {
      const lifecycles = parseLifecycle(context.data["retryLifecycles"]);
      if (lifecycles.length === 0) return { ok: false, error: "retryLifecycles is required" };

      const records: RetryAttemptRecord[] = [];
      const attemptCounts = new Map<string, number>();
      for (const lifecycle of lifecycles) {
        const prior = attemptCounts.get(lifecycle.patchId) ?? 0;
        const attempt = prior + 1;
        if (attempt > MAX_RETRY_ATTEMPTS) break;
        attemptCounts.set(lifecycle.patchId, attempt);
        const destroyed = runner === undefined
          ? await runContainerDestroy(lifecycle.containerId)
          : await runContainerDestroy(lifecycle.containerId, runner);
        records.push({
          patchId: lifecycle.patchId,
          attempt,
          failedCheck: lifecycle.failedCheck,
          sanitizedDiagnostics: sanitizeRetryDiagnostics(lifecycle.diagnostics),
          containerDestroyed: destroyed,
          outcome: lifecycle.passed ? "passed" : attempt >= MAX_RETRY_ATTEMPTS ? "retry-cap-reached" : "retry",
        });
        if (lifecycle.passed) continue;
        if (attempt >= MAX_RETRY_ATTEMPTS) continue;
      }
      context.data["retryAttemptRecords"] = records;
      return records.every((record) => record.containerDestroyed)
        ? { ok: true, output: `Processed ${records.length} bounded retry lifecycle(s)` }
        : { ok: false, error: "One or more failed containers could not be destroyed" };
    },
  };
}

export const retryOrchestratorPlugin = createRetryOrchestratorPlugin();
