import assert from "node:assert/strict";
import { test } from "node:test";
import {
  evaluateLicenseGate,
  isBslCommercialLicense,
  isGitHubOAuthToken,
  redactSecrets,
  validateGitHubCredential,
  authLicensePlugin,
} from "./index.js";
import type { PatchContext } from "../../core/types.js";

test("recognizes GitHub OAuth token formats", () => {
  assert.equal(isGitHubOAuthToken(`gho_${"a".repeat(36)}`), true);
  assert.equal(isGitHubOAuthToken("not-a-github-token"), false);
});

test("allows an in-memory three-month trial only for 90 days", () => {
  assert.deepEqual(
    evaluateLicenseGate({
      mode: "trial-bsl",
      trialStartedAt: "2026-01-01T00:00:00.000Z",
      now: "2026-03-31T00:00:00.000Z",
    }),
    { allowed: true, reason: "trial" },
  );
  assert.deepEqual(
    evaluateLicenseGate({
      mode: "trial-bsl",
      trialStartedAt: "2026-01-01T00:00:00.000Z",
      now: "2026-04-02T00:00:00.000Z",
    }),
    { allowed: false, reason: "trial-expired" },
  );
});

test("commercial gate accepts BSL 1.1 formatted licenses only", () => {
  const license = `SAFE-PATCH-BSL1.1-${"A1".repeat(16)}`;
  assert.equal(isBslCommercialLicense(license), true);
  assert.deepEqual(evaluateLicenseGate({ mode: "commercial", commercialLicense: license }), {
    allowed: true,
    reason: "commercial-license",
  });
  assert.deepEqual(evaluateLicenseGate({ mode: "commercial" }), {
    allowed: false,
    reason: "invalid-commercial-license",
  });
});

test("redacts known credentials and GitHub token patterns", () => {
  const token = `ghp_${"s".repeat(36)}`;
  const message = `Authorization: Bearer ${token} user_session=abcdefghi`;
  const redacted = redactSecrets(message, [token]);
  assert.doesNotMatch(redacted, /ghp_|Bearer s|user_session=abcdefghi/);
  assert.match(redacted, /\[REDACTED\]/);
});

test("validates GitHub credentials through injected fetch", async () => {
  const fetchImpl = (async () => new Response("{}", { status: 200 })) as typeof fetch;
  assert.equal(await validateGitHubCredential(`gho_${"a".repeat(36)}`, "oauth-token", fetchImpl), true);
  assert.equal(await validateGitHubCredential("invalid", "oauth-token", fetchImpl), false);
});

test("auth plugin runs license gate after credential validation", async () => {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async () => new Response("{}", { status: 200 })) as typeof fetch;
  const context: PatchContext = {
    cwd: "/tmp",
    args: [],
    env: {
      GITHUB_TOKEN: `gho_${"a".repeat(36)}`,
      SAFE_PATCH_LICENSE_MODE: "open-source",
    },
    data: {},
  };
  try {
    assert.equal((await authLicensePlugin.run(context)).ok, true);
  } finally {
    globalThis.fetch = originalFetch;
  }
});
