import assert from "node:assert/strict";
import { test } from "node:test";
import type { GeneratedPatch, PatchContext, VulnerabilityFinding } from "../../core/types.js";
import { duplicateKey, owaspMapping, prDescription, prBotPlugin, redactLog, safeBranchName } from "./index.js";

const finding: VulnerabilityFinding = {
  ruleId: "SQL-001",
  severity: "high",
  filePath: "src/db.ts",
  startLine: 42,
  endLine: 44,
  message: "SQL injection sink",
  scannerSource: "semgrep",
};

const patch: GeneratedPatch = {
  filePath: "src/db.ts",
  originalText: "query(userInput)",
  replacementText: "query(parameter)",
  rationale: "Parameterize the query",
  provider: "openai",
  model: "gpt-5",
};

test("builds safe branch and duplicate identity", () => {
  assert.match(safeBranchName(finding), /^safe-patch\/sql-001-src-db-ts-42$/);
  assert.equal(duplicateKey(finding), "SQL-001|src/db.ts|42");
});

test("PR description includes explanation, OWASP, attestation, and feedback", () => {
  const description = prDescription(finding, patch, "owner/repo");
  assert.match(description, /Security explanation/);
  assert.match(description, /A03:2021 Injection/);
  assert.match(description, /Zero-retention attestation/);
  assert.match(description, /github\.com\/owner\/repo\/issues\/new/);
});

test("OWASP mapping recognizes injection", () => {
  assert.equal(owaspMapping(finding), "A03:2021 Injection");
});

test("log redaction removes GitHub and GitLab tokens", () => {
  const text = `GITHUB_TOKEN=ghp_${"a".repeat(36)} glpat-${"b".repeat(24)} Authorization: Bearer secret`;
  const redacted = redactLog(text);
  assert.doesNotMatch(redacted, /ghp_|glpat-|Bearer secret/);
  assert.match(redacted, /\[REDACTED\]/);
});

test("PR bot creates a feature-branch pull request through mocked GitHub API", async () => {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async (input) => {
    const url = String(input);
    if (url.includes("/search/issues")) return new Response(JSON.stringify({ items: [] }), { status: 200 });
    return new Response(JSON.stringify({ number: 12, html_url: "https://github.com/owner/repo/pull/12" }), { status: 200 });
  }) as typeof fetch;
  const context: PatchContext = {
    cwd: "/tmp",
    args: [],
    env: {
      GITHUB_TOKEN: "mock-token",
      GITHUB_REPOSITORY: "owner/repo",
      SAFE_PATCH_BASE_BRANCH: "feature/security",
    },
    data: {
      vulnerabilityFindings: [finding],
      generatedPatches: [patch],
    },
  };
  try {
    assert.equal((await prBotPlugin.run(context)).ok, true);
    assert.equal(Array.isArray(context.data["pullRequestResults"]), true);
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("PR bot handles GitLab and missing repository credentials", async () => {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async () => new Response(
    JSON.stringify({ iid: 7, web_url: "https://gitlab.com/owner/repo/-/merge_requests/7" }),
    { status: 200 },
  )) as typeof fetch;
  const gitlabContext: PatchContext = {
    cwd: "/tmp",
    args: [],
    env: {
      GITLAB_TOKEN: "mock-gitlab-token",
      CI_PROJECT_PATH: "owner/repo",
      CI_API_V4_URL: "https://gitlab.com/api/v4",
    },
    data: { vulnerabilityFindings: [finding], generatedPatches: [patch] },
  };
  try {
    assert.equal((await prBotPlugin.run(gitlabContext)).ok, true);
  } finally {
    globalThis.fetch = originalFetch;
  }
  assert.equal((await prBotPlugin.run({
    cwd: "/tmp", args: [], env: {}, data: { vulnerabilityFindings: [finding], generatedPatches: [patch] },
  })).ok, false);
});
