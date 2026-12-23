import { execFile } from "node:child_process";
import type { PatchContext, PluginResult, SafePatchPlugin, SandboxExecutionResult } from "../../core/types.js";

type ExecFileCallback = (
  error: Error & { readonly code?: string | number } | null,
  stdout: string,
  stderr: string,
) => void;

export type ExecFileRunner = (
  file: string,
  args: readonly string[],
  options: Readonly<{ cwd: string; shell: false; encoding: "utf8"; windowsHide: true }>,
  callback: ExecFileCallback,
) => unknown;

export interface SandboxRequest {
  readonly image: string;
  readonly command: readonly string[];
  readonly mounts?: readonly { readonly hostPath: string; readonly containerPath: string }[];
}

export const REQUIRED_DOCKER_FLAGS = Object.freeze([
  "--read-only",
  "--network=none",
  "--memory=512m",
  "--cpus=1",
  "--pids-limit=64",
  "--cap-drop=ALL",
  "--security-opt=no-new-privileges",
  "--rm",
  "--tmpfs",
  "/tmp:rw,noexec,nosuid,size=64m",
] as const);

export function readOnlyMount(hostPath: string, containerPath: string): string {
  return `${hostPath}:${containerPath}:ro`;
}

export function buildDockerArgs(request: SandboxRequest): string[] {
  const args = ["run", ...REQUIRED_DOCKER_FLAGS];
  for (const mount of request.mounts ?? []) {
    args.push("--volume", readOnlyMount(mount.hostPath, mount.containerPath));
  }
  args.push(request.image, ...request.command);
  return args;
}

export function verifyHostProtectionFlags(args: readonly string[]): boolean {
  const requiredPairs: readonly (readonly [string, string])[] = [
    ["--tmpfs", "/tmp:rw,noexec,nosuid,size=64m"],
  ];
  for (const flag of REQUIRED_DOCKER_FLAGS) {
    if (flag === "--tmpfs" || flag === "/tmp:rw,noexec,nosuid,size=64m") continue;
    if (!args.includes(flag)) return false;
  }
  for (const [flag, value] of requiredPairs) {
    const index = args.indexOf(flag);
    if (index < 0 || args[index + 1] !== value) return false;
  }
  for (const arg of args) {
    if (arg === "--volume" || arg.startsWith("--volume=") || arg.startsWith("-v")) {
      const mount = args[args.indexOf(arg) + 1];
      if (arg === "--volume" && (mount === undefined || !/:ro$/.test(mount))) return false;
    }
  }
  for (let index = 0; index < args.length; index += 1) {
    if (args[index] !== "--volume") continue;
    const mount = args[index + 1];
    if (mount === undefined || !/:ro$/.test(mount)) return false;
  }
  return true;
}

export function runDockerExecFile(
  request: SandboxRequest,
  cwd: string,
  runner: ExecFileRunner = execFile as unknown as ExecFileRunner,
): Promise<{ readonly stdout: string; readonly stderr: string; readonly exitCode: number }> {
  const args = buildDockerArgs(request);
  if (!verifyHostProtectionFlags(args)) {
    return Promise.reject(new Error("Docker host-protection flags are incomplete"));
  }
  return new Promise((resolve, reject) => {
    runner("docker", args, { cwd, shell: false, encoding: "utf8", windowsHide: true }, (error, stdout, stderr) => {
      if (error !== null) {
        reject(error);
        return;
      }
      resolve({ stdout, stderr, exitCode: 0 });
    });
  });
}

function parseRequests(value: unknown): SandboxRequest[] {
  if (!Array.isArray(value)) return [];
  const requests: SandboxRequest[] = [];
  for (const item of value) {
    if (typeof item !== "object" || item === null || Array.isArray(item)) continue;
    const record = item as Record<string, unknown>;
    if (typeof record["image"] !== "string" || !Array.isArray(record["command"])) continue;
    const command = record["command"].flatMap((valueItem) => typeof valueItem === "string" ? [valueItem] : []);
    let mounts: readonly { readonly hostPath: string; readonly containerPath: string }[] | undefined;
    if (Array.isArray(record["mounts"])) {
      mounts = record["mounts"].flatMap((mount) => {
        if (typeof mount !== "object" || mount === null || Array.isArray(mount)) return [];
        const mountRecord = mount as Record<string, unknown>;
        return typeof mountRecord["hostPath"] === "string" && typeof mountRecord["containerPath"] === "string"
          ? [{ hostPath: mountRecord["hostPath"], containerPath: mountRecord["containerPath"] }]
          : [];
      });
    }
    requests.push(mounts === undefined ? { image: record["image"], command } : { image: record["image"], command, mounts });
  }
  return requests;
}

export function createDockerSandboxPlugin(runner?: ExecFileRunner): SafePatchPlugin {
  return {
    id: "09-docker-sandbox",
    name: "09-docker-sandbox",
    async run(context: PatchContext): Promise<PluginResult> {
      const requests = parseRequests(context.data["sandboxRequests"]);
      if (requests.length === 0) return { ok: false, error: "sandboxRequests is required" };
      const results: SandboxExecutionResult[] = [];
      for (const request of requests) {
        const args = buildDockerArgs(request);
        if (!verifyHostProtectionFlags(args)) return { ok: false, error: "Docker host-protection flags are incomplete" };
        let execution: { readonly stdout: string; readonly stderr: string; readonly exitCode: number };
        try {
          execution = runner === undefined
            ? await runDockerExecFile(request, context.cwd)
            : await runDockerExecFile(request, context.cwd, runner);
        } catch (error: unknown) {
          const message = error instanceof Error ? error.message : "Docker sandbox execution failed";
          return { ok: false, error: message };
        }
        results.push({
          image: request.image,
          command: Object.freeze([...request.command]),
          exitCode: execution.exitCode,
          stdout: execution.stdout,
          stderr: execution.stderr,
          flags: Object.freeze([...args.slice(0, args.length - request.command.length - 1)]),
        });
      }
      context.data["sandboxExecutionResults"] = results;
      return { ok: true, output: `Executed ${results.length} isolated sandbox request(s)` };
    },
  };
}

export const dockerSandboxPlugin = createDockerSandboxPlugin();
