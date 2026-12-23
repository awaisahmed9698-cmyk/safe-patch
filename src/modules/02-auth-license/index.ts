import type { PatchContext, PluginResult, SafePatchPlugin } from "../../core/types.js";

export type LicenseMode = "trial-bsl" | "open-source" | "commercial";
export type GitHubCredentialKind = "oauth-token" | "session";

export interface LicenseGateInput {
  readonly mode: LicenseMode;
  readonly commercialLicense?: string;
  readonly trialStartedAt?: string;
  readonly now?: string;
}

export type LicenseGateResult =
  | { readonly allowed: true; readonly reason: "commercial-license" | "open-source" | "trial" }
  | { readonly allowed: false; readonly reason: "trial-expired" | "invalid-commercial-license" };

const TRIAL_MS = 90 * 24 * 60 * 60 * 1000;

export function isGitHubOAuthToken(value: string): boolean {
  return /^(?:gh(?:p|o|u|s|r)_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})$/.test(value);
}

export function isGitHubSession(value: string): boolean {
  return /^[A-Za-z0-9%._~\-]{20,}$/.test(value);
}

export function isBslCommercialLicense(value: string): boolean {
  return /^SAFE-PATCH-BSL1\.1-[A-Za-z0-9]{32}$/.test(value);
}

export function redactSecrets(message: string, secrets: readonly string[] = []): string {
  let redacted = message;
  for (const secret of secrets) {
    if (secret.length > 0) {
      redacted = redacted.split(secret).join("[REDACTED]");
    }
  }
  return redacted
    .replace(/(?:gh(?:p|o|u|s|r)_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})/g, "[REDACTED]")
    .replace(/(Authorization:\s*(?:Bearer|token)\s+)[^\s]+/gi, "$1[REDACTED]")
    .replace(/(user_session=)[^;\s]+/gi, "$1[REDACTED]");
}

export function evaluateLicenseGate(input: LicenseGateInput): LicenseGateResult {
  if (input.mode === "open-source") {
    return { allowed: true, reason: "open-source" };
  }
  if (input.mode === "commercial") {
    return input.commercialLicense !== undefined && isBslCommercialLicense(input.commercialLicense)
      ? { allowed: true, reason: "commercial-license" }
      : { allowed: false, reason: "invalid-commercial-license" };
  }

  const now = input.now === undefined ? Date.now() : Date.parse(input.now);
  const started = input.trialStartedAt === undefined ? now : Date.parse(input.trialStartedAt);
  if (!Number.isFinite(now) || !Number.isFinite(started) || now - started > TRIAL_MS) {
    return { allowed: false, reason: "trial-expired" };
  }
  return { allowed: true, reason: "trial" };
}

export async function validateGitHubCredential(
  credential: string,
  kind: GitHubCredentialKind,
  fetchImpl: typeof fetch = fetch,
): Promise<boolean> {
  if (kind === "oauth-token" && !isGitHubOAuthToken(credential)) {
    return false;
  }
  if (kind === "session" && !isGitHubSession(credential)) {
    return false;
  }

  const headers: Record<string, string> = {
    Accept: "application/vnd.github+json",
    "X-Github-Api-Version": "2022-11-28",
  };
  if (kind === "oauth-token") {
    headers["Authorization"] = `Bearer ${credential}`;
  } else {
    headers["Cookie"] = `user_session=${credential}`;
  }

  try {
    const response = await fetchImpl("https://api.github.com/user", { headers });
    return response.ok;
  } catch {
    return false;
  }
}

function toLicenseMode(value: string | undefined): LicenseMode {
  if (value === "open-source" || value === "commercial") {
    return value;
  }
  return "trial-bsl";
}

export const authLicensePlugin: SafePatchPlugin = {
  id: "02-auth-license",
  name: "02-auth-license",
  async run(context: PatchContext): Promise<PluginResult> {
    const oauthToken = context.env["GITHUB_TOKEN"] ?? context.env["GH_TOKEN"];
    const session = context.env["SAFE_PATCH_GITHUB_SESSION"];
    const credential = oauthToken ?? session;
    const kind: GitHubCredentialKind = oauthToken !== undefined ? "oauth-token" : "session";
    if (credential === undefined) {
      return { ok: false, error: "GitHub OAuth credential or session is required" };
    }

    const authenticated = await validateGitHubCredential(credential, kind);
    if (!authenticated) {
      return { ok: false, error: "GitHub OAuth credential or session validation failed" };
    }

    const mode = toLicenseMode(context.env["SAFE_PATCH_LICENSE_MODE"]);
    const dataTrialStart = context.data["trialStartedAt"];
    const trialStartedAt =
      context.env["SAFE_PATCH_TRIAL_STARTED_AT"] ??
      (typeof dataTrialStart === "string" ? dataTrialStart : undefined);
    const commercialLicense = context.env["SAFE_PATCH_COMMERCIAL_LICENSE"];
    const now = context.env["SAFE_PATCH_NOW"];
    const gate = evaluateLicenseGate({
      mode,
      ...(commercialLicense !== undefined ? { commercialLicense } : {}),
      ...(trialStartedAt !== undefined ? { trialStartedAt } : {}),
      ...(now !== undefined ? { now } : {}),
    });
    if (!gate.allowed) {
      return { ok: false, error: gate.reason };
    }

    return { ok: true, output: `Authenticated; license gate passed (${gate.reason})` };
  },
};
