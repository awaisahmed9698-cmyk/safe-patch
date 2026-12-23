import { execFile } from "node:child_process";
import type {
  PatchContext,
  PluginResult,
  RegressionRunner,
  RegressionTestResult,
  SafePatchPlugin,
} from "../../core/types.js";

export interface ManifestFile {
  readonly path: string;
  readonly text: string;
}

export interface SandboxRunOutput {
  readonly stdout: string;
  readonly stderr: string;
  readonly exitCode: number;
  readonly durationMs: number;
}

export type RegressionSandboxRunner = (
  runner: RegressionRunner,
  args: readonly string[],
  dockerArgs: readonly string[],
) => Promise<SandboxRunOutput>;

export type ExecFileRunner = (
  file: string,
  args: readonly string[],
  options: Readonly<{ cwd: string; shell: false; encoding: "utf8"; windowsHide: true }>,
) => Promise<SandboxRunOutput>;

export function detectRegressionRunner(manifests: readonly ManifestFile[]): RegressionRunner | undefined {
  const names = manifests.map((manifest) => manifest.path.toLowerCase());
  if (names.some((name) => name === "package.json" || name.endsWith("/package.json"))) return "npm test";
  if (names.some((name) => name === "pom.xml" || name.endsWith("/pom.xml"))) return "mvn test";
  if (names.some((name) => name === "go.mod" || name.endsWith("/go.mod"))) return "go test";
  if (names.some((name) => name.endsWith(".csproj") || name.endsWith(".sln"))) return "dotnet test";
  if (names.some((name) => name === "pytest.ini" || name === "pyproject.toml" || name === "requirements.txt" || name.endsWith("/pytest.ini") || name.endsWith("/pyproject.toml"))) return "pytest";
  return undefined;
}

export function runnerCommand(runner: RegressionRunner): readonly string[] {
  if (runner === "npm test") return ["npm", "test"];
  if (runner === "pytest") return ["pytest"];
  if (runner === "go test") return ["go", "test", "./..."];
  if (runner === "mvn test") return ["mvn", "test"];
  return ["dotnet", "test"];
}

export function buildRegressionDockerArgs(
  image: string,
  runner: RegressionRunner,
  mounts: readonly { readonly hostPath: string; readonly containerPath: string }[] = [],
): string[] {
  const args = [
    "run",
    "--read-only",
    "--network=none",
    "--rm",
    "--tmpfs",
    "/tmp:rw,noexec,nosuid,size=64m",
    "--memory=512m",
    "--cpus=1",
    "--pids-limit=64",
    "--cap-drop=ALL",
    "--security-opt=no-new-privileges",
  ];
  for (const mount of mounts) {
    args.push("--volume", `${mount.hostPath}:${mount.containerPath}:ro`);
  }
  args.push(image, ...runnerCommand(runner));
  return args;
}

export function verifyRegressionDockerArgs(args: readonly string[]): boolean {
  if (!args.includes("--read-only") || !args.includes("--network=none") || !args.includes("--rm") || !args.includes("--tmpfs")) return false;
  if (args[args.indexOf("--tmpfs") + 1] !== "/tmp:rw,noexec,nosuid,size=64m") return false;
  for (let index = 0; index < args.length; index += 1) {
    if (args[index] !== "--volume") continue;
    const mount = args[index + 1];
    if (mount === undefined || !/:ro$/.test(mount)) return false;
  }
  return true;
}

function parseManifests(value: unknown): ManifestFile[] {
  if (!Array.isArray(value)) return [];
  const manifests: ManifestFile[] = [];
  for (const item of value) {
    if (typeof item !== "object" || item === null || Array.isArray(item)) continue;
    const record = item as Record<string, unknown>;
    if (typeof record["path"] === "string" && typeof record["text"] === "string") {
      manifests.push({ path: record["path"], text: record["text"] });
    }
  }
  return manifests;
}

function parseMounts(value: unknown): { readonly hostPath: string; readonly containerPath: string }[] {
  if (!Array.isArray(value)) return [];
  const mounts: { readonly hostPath: string; readonly containerPath: string }[] = [];
  for (const item of value) {
    if (typeof item !== "object" || item === null || Array.isArray(item)) continue;
    const record = item as Record<string, unknown>;
    if (typeof record["hostPath"] === "string" && typeof record["containerPath"] === "string") {
      mounts.push({ hostPath: record["hostPath"], containerPath: record["containerPath"] });
    }
  }
  return mounts;
}

export function parseTestCounts(output: string): { readonly totalTests: number; readonly failedTests: number } {
  const failedMatch = output.match(/(\d+)\s+failed/i);
  const passedMatch = output.match(/(\d+)\s+passed/i);
  const testsMatch = output.match(/Tests:\s*(\d+)(?:\s+\w+)?(?:,\s*)?/i);
  const genericTestMatch = output.match(/(\d+)\s+tests?/i);
  const failed = failedMatch?.[1] === undefined ? 0 : Number(failedMatch[1]);
  const passed = passedMatch?.[1] === undefined ? 0 : Number(passedMatch[1]);
  const explicitTotal = testsMatch?.[1] ?? genericTestMatch?.[1];
  const total = explicitTotal === undefined ? passed + failed : Number(explicitTotal);
  return { totalTests: Number.isFinite(total) ? total : 0, failedTests: Number.isFinite(failed) ? failed : 0 };
}

const defaultExecFileRunner: ExecFileRunner = (
  file,
  args,
  options,
) => new Promise((resolve, reject) => {
  execFile(
    file,
    [...args],
    {
      cwd: options.cwd,
      shell: false,
      encoding: "utf8",
      windowsHide: true,
    },
    (error, stdout, stderr) => {
      if (error !== null) {
        reject(error);
        return;
      }
      resolve({ stdout, stderr, exitCode: 0, durationMs: 0 });
    },
  );
});

export function createDefaultSandboxRunner(
  cwd: string,
  image: string,
  mounts: readonly { readonly hostPath: string; readonly containerPath: string }[],
  runner: ExecFileRunner = defaultExecFileRunner,
): RegressionSandboxRunner {
  return async (regressionRunner, _args, dockerArgs) => {
    if (!verifyRegressionDockerArgs(dockerArgs)) throw new Error("Regression Docker arguments are not isolated");
    const start = Date.now();
    const output = await runner("docker", dockerArgs, { cwd, shell: false, encoding: "utf8", windowsHide: true });
    return { ...output, durationMs: Date.now() - start };
  };
}

export function createRegressionRunnerPlugin(sandboxRunner?: RegressionSandboxRunner): SafePatchPlugin {
  return {
    id: "12-regression-runner",
    name: "12-regression-runner",
    async run(context: PatchContext): Promise<PluginResult> {
      const manifests = parseManifests(context.data["projectManifests"]);
      const runner = detectRegressionRunner(manifests);
      if (runner === undefined) return { ok: false, error: "Unable to auto-detect project test runner" };
      const image = context.env["SAFE_PATCH_REGRESSION_IMAGE"] ?? (
        runner === "npm test" ? "node:20"
          : runner === "pytest" ? "python:3"
            : runner === "go test" ? "golang:1"
              : runner === "mvn test" ? "maven:3"
                : "mcr.microsoft.com/dotnet/sdk:8.0"
      );
      const mounts = parseMounts(context.data["dependencyCaches"]);
      const dockerArgs = buildRegressionDockerArgs(image, runner, mounts);
      if (!verifyRegressionDockerArgs(dockerArgs)) return { ok: false, error: "Regression Docker arguments are not isolated" };
      const start = Date.now();
      const execute = sandboxRunner ?? createDefaultSandboxRunner(context.cwd, image, mounts);
      let output: SandboxRunOutput;
      try {
        output = await execute(runner, runnerCommand(runner), dockerArgs);
      } catch (error: unknown) {
        const message = error instanceof Error ? error.message : "Regression sandbox execution failed";
        return { ok: false, error: message };
      }
      const combined = `${output.stdout}\n${output.stderr}`;
      const counts = parseTestCounts(combined);
      const result: RegressionTestResult = {
        passed: output.exitCode === 0,
        totalTests: counts.totalTests,
        failedTests: counts.failedTests,
        runnerUsed: runner,
        durationMs: output.durationMs > 0 ? output.durationMs : Date.now() - start,
      };
      context.data["regressionTestResults"] = [result];
      return result.passed
        ? { ok: true, output: `Regression suite passed using ${runner}` }
        : { ok: false, error: `Regression suite failed using ${runner}` };
    },
  };
}

export const regressionRunnerPlugin = createRegressionRunnerPlugin();
