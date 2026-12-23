import assert from "node:assert/strict";
import { test } from "node:test";
import type { PatchContext, VulnerabilityFinding } from "../../core/types.js";
import {
  blameArgs,
  codeownersHandle,
  createOwnershipPlugin,
  parseCodeowners,
  parsePorcelainAuthors,
  primaryAuthor,
  redactOwnershipLog,
  reviewerMentions,
  type GitRunner,
} from "./index.js";

const finding: VulnerabilityFinding = {
  ruleId: "RULE-1",
  severity: "high",
  filePath: "src/a.ts",
  startLine: 10,
  endLine: 12,
  message: "sink",
  scannerSource: "semgrep",
};

test("git blame args target exact file and line range with porcelain output", () => {
  assert.deepEqual(blameArgs("src/a.ts", 10, 12), [
    "blame", "--porcelain", "-L", "10,12", "--", "src/a.ts",
  ]);
});

test("porcelain blame parser resolves primary author", () => {
  const authors = parsePorcelainAuthors("author Alice\nauthor Alice\nauthor Bob\n");
  assert.deepEqual(authors, ["Alice", "Bob"]);
  assert.equal(primaryAuthor(authors), "Alice");
});

test("CODEOWNERS maps file to repository handle and clean mention", () => {
  const codeowners = parseCodeowners("/src/* @org/security @alice\n");
  assert.equal(codeownersHandle("src/a.ts", codeowners), "org/security");
  assert.deepEqual(reviewerMentions("org/security"), ["@org/security"]);
});

test("private emails and tokens are redacted from logs", () => {
  const text = `Alice alice@example.com gh${"p"}_${"abcdefghijklmnopqrstuvwxyz123456"}`;
  assert.doesNotMatch(redactOwnershipLog(text), /alice@example\.com|ghp_/);
  assert.match(redactOwnershipLog(text), /\[REDACTED_EMAIL\]/);
});

test("mocked git runner stores typed ownership in PatchContext", async () => {
  const runner: GitRunner = async (file, args, cwd) => {
    assert.equal(file, "git");
    assert.equal(args.includes("blame"), true);
    assert.equal(cwd, "/repo");
    return "author Alice\n";
  };
  const context: PatchContext = {
    cwd: "/repo",
    args: [],
    env: {},
    data: {
      vulnerabilityFindings: [finding],
      codeowners: "src/* @security-team\n",
    },
  };
  const plugin = createOwnershipPlugin(runner);
  const result = await plugin.run(context);
  assert.equal(result.ok, true);
  assert.equal(Array.isArray(context.data["codeOwnershipResults"]), true);
});
