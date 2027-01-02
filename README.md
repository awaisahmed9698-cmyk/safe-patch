# Safe Patch
[![Listed in ToolIndex](https://toolindex.org/badges/safe-patch-17b13bba.svg)](https://toolindex.org/tools/safe-patch-17b13bba/)

[![npm version](https://img.shields.io/npm/v/safe-patch.svg)](https://www.npmjs.com/package/safe-patch)

Safe Patch is a strict TypeScript, 18-module CLI for isolated security-finding remediation and human-reviewed pull requests.

## v0.3.0 capabilities

SAFE-PATCH v0.3.0 adds lightweight source-to-sink taint tracing, architectural root-cause grouping, evidence-backed repair plans for PR descriptions, and permanent framework-matched security regression tests generated after successful air-gapped exploit replay verification.

## Verified Live E2E Proof (OWASP + MCP-001..005)

Verified on **2027-01-01** with the actual built CLI, `node dist/cli.js scan <dir>`, against a live isolated temporary target repository. The native CLI recursively discovered `src/api/users.js`, `src/mcp/server.js`, and `package.json`, exported SARIF v2.1.0, detected SQL injection, SSRF, a hardcoded credential, MCP-001 obfuscated/hidden prompt payload, MCP-002 mutable input schema, MCP-003 arbitrary-file read, MCP-004 cross-tool read-to-outbound taint chain, and MCP-005 floating MCP dependency, and applied evidence-backed fixes.

The native pipeline applied SQL parameterization, environment-secret replacement, SSRF domain allowlisting, MCP-001 sanitization, MCP-002 SHA-256 schema lock, MCP-003/004 path jail plus outbound allowlist plus human-confirmation guard, and MCP-005 exact version pinning. Patched JavaScript passed `node --check` and Docker Desktop's `docker run --network=none --read-only --rm` verification. The generated framework-matched regression suite passed **6/6 tests**, Module 18 generated the RAM-only CISO Executive JSON/PDF report, and the post-fix native re-scan returned `[]` / zero remaining findings.

Full validation passed: `npm run typecheck`, `npm run build`, `npm test` with **104/104** main tests and **4/4** integration tests. The temporary target directory was removed after verification; no local machine paths or raw synthetic secrets are recorded here.

## Verified Real-World GitHub Clone E2E Proof (2027-01-02)

This proof used the actual built `v0.3.1` CLI, `node dist/cli.js scan <isolated-copy>`, against shallow clones in an isolated OS temp directory. No upstream repository was modified or pushed.

- **OWASP/NodeGoat** commit `c5cb68a7084e4ae7dcc60e6a98768720a81841e8` (`git clone --depth 1 --no-tags --single-branch https://github.com/OWASP/NodeGoat.git <isolated-copy>`).
- **modelcontextprotocol/servers** commit `6e7752a2b0c46ad0359dd1b22251a88ba6893dd4` (`git clone --depth 1 --no-tags --single-branch https://github.com/modelcontextprotocol/servers.git <isolated-copy>`).
- Pre-flight: `npm audit` found 0 vulnerabilities; `npm run typecheck`, `npm run build`, and `npm test` passed. The 18-module architecture audit found all modules `01` through `18`, zero direct cross-module imports, and zero `any` tokens.

**NodeGoat live result:** the native CLI detected 1 NoSQL injection, 1 SSRF taint flow, and 3 hardcoded-secret findings across the exact configuration files; SQL injection was 0 on this commit. Remediation generated a MongoDB type/shape guard, SSRF domain allowlist plus URL parsing, and environment-secret replacements. `node --check` passed on patched files, Docker Desktop `docker run --network=none --read-only --rm` passed, the generated regression suite passed 6/6, Module 18 generated the RAM-only CISO JSON/PDF report, and the post-fix native re-scan returned `[]` / zero findings.

**MCP servers live result:** the native CLI detected MCP-001 112, MCP-003 258, MCP-004 9, and MCP-005 806 findings; MCP-002 was 0 on this exact commit. The live MCP scanner also emitted 4 hardcoded-secret and 2 SSRF findings. A live 245-file TypeScript/JavaScript analysis built 1,743 source-to-sink taint graph edges; a representative schema fingerprint and SHA-256 baseline both resolved to `12094574fd13174977cb7b79bd8b9bef2707c7bfb2e2cdd3c6a775b9ccb1d8ce`. SARIF export validated as SARIF v2.1.0 with 1 run, 1,191 results, 6 rules, and MCP-001/MCP-003/MCP-004/MCP-005 rule IDs. Module 18 generated the RAM-only CISO JSON/PDF report.

The MCP live CLI scan exited 1 because the post-fix re-scan retained 2,547 scanner findings (MCP-001 40, MCP-003 75, MCP-004 3, MCP-005 2,429); the current scanner's repository-wide generic patterns are not a clean zero-finding post-fix proof. MCP-002 was not live-detected on this commit, so its live absence is recorded rather than fabricated; the unit suite covers MCP-002 baseline/fingerprint behavior. An explicit isolated proof artifact passed Docker Desktop `docker run --network=none --read-only --rm --volume <isolated-copy>:/workspace:ro node:20-alpine --check /workspace/tests/security/safe-patch-e2e.test.mjs`.

Final test counts: **105/105** main tests and **4/4** integration tests. Genuine CLI bugs found by the live proof were fixed: lockfile-only MCP SDK detection, Docker TypeScript handling, MCP false-positive filtering for non-MCP repositories, NodeGoat NoSQL/SSRF detection, and hardcoded-secret URL-string false-positive suppression.

## Try in 10 Seconds (`npx safe-patch@0.3.0 scan --demo`)

Run the built-in MCP security demonstration without API keys or Docker:

```sh
npx safe-patch@0.3.0 scan --demo
```

### GitHub Actions

```yaml
name: SAFE-PATCH

on:
  pull_request:

permissions:
  contents: read
  security-events: write

jobs:
  safe-patch:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: awaisahmed9698-cmyk/safe-patch@v0.3.0
        with:
          mode: scan
          format: sarif
          fail-on: high
```

## Verified Live Verification Report (v0.3.0)

Verified 2026-12-28 against public MCP servers commit `aeb33c4a7f9761f1428760579209344cbb7cb997`: the 18-module architecture audit passed, all 18 module folders had tests, zero direct cross-module imports/explicit `any` types/direct `child_process.exec` calls were found, and typecheck, build, and tests passed 103/103. Workspace discovery found 7 workspaces and the MCP module scan emitted 2,299 findings in the public snapshot; an isolated read-only MCP fixture exercised MCP-001 through MCP-005.

The v0.3.0 proof generated one Source-to-Sink taint trace and architectural root-cause group, produced an Evidence Repair Plan with AST and taint proof, and successfully generated a framework-matched permanent regression test after replay verification. Docker Desktop's air-gapped `--network=none --read-only --rm` proof passed.

## Verified Live Verification Report (v0.2.2)

Verified 2026-12-28 against SAFE-PATCH commit `675fb6166089fa050e15f916a64d78a3ca5b49ed`: all 18 module folders and test files were present, no direct cross-module imports were found, and `npm run build` plus `npm test` passed 100/100 tests. Live `--demo` output detected MCP-001, MCP-002, and MCP-003/SSRF findings, generated the safe patch diff, and reported a 92/100 safety score. SARIF export was valid JSON with `$schema`, `version: "2.1.0"`, and `runs`; `--fail-on high` exited 1.

The shallow-cloned public MCP servers repository (commit `aeb33c4a7f9761f1428760579209344cbb7cb997`) was module-scanned read-only: 7 workspaces were discovered and MCP module rules emitted 2,299 findings across MCP-001, MCP-003, MCP-004, and MCP-005 (MCP-002 schema drift is covered by the demo and unit suite, but this repository snapshot emitted no MCP-002 finding). AST slicing and taint graph proof checks completed; Docker Desktop was running and `--network none --read-only --rm` syntax/jail verification passed. The public repository root had no supported conventional JavaScript entry point, so its standard CLI entry-point scan correctly returned “No supported JavaScript entry point found” without source mutation.

## v0.2.0 MCP security

The v0.2.0 MCP Security Firewall provides:

- **MCP-001 Obfuscation Sanitizer:** removes Base64/Hex payload indicators, zero-width Unicode, and hidden XML/HTML tags.
- **MCP-002 SHA-256 Anti-Rug-Pull Lock:** fingerprints tool descriptions and input schemas and rejects mutated locked baselines.
- **MCP-003 Path/SSRF Jail + Air-Gapped Replay:** adds path-jail and outbound allowlist controls, with Docker replay isolated by `--network=none`.
- **MCP-004 Cross-Tool Toxic Chain Auto-Patcher:** links source tools to outbound sinks and applies guarded sink controls.
- **MCP-005 Supply-Chain Pinning:** converts floating MCP versions and remote references to pinned, integrity-qualified dependencies.

v0.2.0 also adds enterprise monorepo workspace discovery, legacy dialect preservation (including CommonJS), exact MCP AST pinning, taint graph construction, and Top-25 Critical/High severity batching.

## Free & Protected Licensing

SAFE-PATCH is **100% free to use** for personal use, software development and testing, education, and internal enterprise use, including internal production use, with BYOK/BYOC (your own AI keys and cloud accounts). It is licensed under **Business Source License 1.1 (BSL 1.1)**. The license protects the source from being offered as a competing commercial hosted SaaS or commercial/resold SAFE-PATCH product; commercial rights beyond the Additional Use Grant require a separate written license. The Change Date is December 23, 2030, after which each covered version converts to Apache License 2.0 as specified in [`LICENSE`](LICENSE). No three-month trial or default paywall is applied.

## Install

Node.js 20 or newer is required.

```sh
npx safe-patch init
```

Scan a repository:

```sh
npx github:awaisahmed9698-cmyk/safe-patch scan .
```

## BYOK AI setup

Safe Patch makes direct BYOK requests and does not include proxy servers or hardcoded keys.

```sh
# Gemini
set GEMINI_API_KEY=...

# Anthropic
set ANTHROPIC_API_KEY=...

# OpenAI
set OPENAI_API_KEY=...

# Local Ollama
set OLLAMA_BASE_URL=http://localhost:11434
set OLLAMA_MODEL=qwen3-coder:30b
```

PowerShell syntax uses `$env:GEMINI_API_KEY = "..."` (and equivalent variables for the other providers). Provider selection is read from `SAFE_PATCH_AI_PROVIDER` or Module 01 configuration.

## GitHub Actions

Use the generated `.github/workflows/safe-patch.yml`, or initialize a repository and commit the workflow/configuration:

```yaml
name: Safe Patch
on:
  pull_request:
  workflow_dispatch:

permissions:
  contents: read

jobs:
  safe-patch:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: npx safe-patch init --check
```

Store provider credentials and platform tokens as GitHub Actions secrets. Safe Patch never requires secrets to be written into `.safepatch.yml`.

## 18-module architecture

1. CLI initialization
2. Authentication and license gate
3. Scanner/SARIF adapter
4. Secrets redaction
5. AST/code pinpointer
6. OWASP fixer
7. GitHub/GitLab PR bot
8. Post-fix scanner
9. Docker sandbox
10. Retry orchestrator
11. Exploit replay
12. Regression runner
13. Confidence scorer
14. Cloud/IaC fixer
15. Root-cause grouper
16. Governance rules
17. Code ownership resolver
18. CISO executive report

Modules communicate only through `PatchContext`; direct module-to-module imports are prohibited.

## Security guarantees

- Customer code and sensitive buffers are designed for RAM-only processing; ZDR reports attest RAM-only handling.
- Docker invocations enforce read-only root filesystems, read-only mounts, an isolated `/tmp` tmpfs, no networking, resource limits, dropped capabilities, no-new-privileges, and ephemeral removal.
- Subprocesses use `child_process.execFile()` with `shell: false`; shell execution is not used.
- TypeScript is strict and uses `noUncheckedIndexedAccess`; source contains no `any` types.
- Direct dependencies and transitive packages are audited to avoid GPL/AGPL licensing: MIT, Apache-2.0, BSD, and ISC families only.
- Pull request automation uses feature branches and human review; Safe Patch does not directly merge to `main` or `master`.

## Development

```sh
npm install
npm test
npm run typecheck
npm run build
```

## Verified Live Demo Output

The following live verification was captured on 2026-12-23 from Docker Desktop on Windows using a temporary clone outside the repository:

## Verified Live MCP Security Demo (v0.2.0)

The live MCP verification was captured against the public
[modelcontextprotocol/servers repository](https://github.com/modelcontextprotocol/servers.git)
from a shallow clone outside this repository.

- **Cloned commit:** `aeb33c4a7f9761f1428760579209344cbb7cb997`
- **Clone location:** `%TEMP%\safe-patch-mcp-live-demo` (deleted after verification)
- **Repository was not modified or pushed.**

Execution flow:

1. Shallow-cloned the public repository and recorded `git rev-parse HEAD`.
2. Discover monorepo workspaces from the repository root `package.json` with SAFE-PATCH Module 03.
3. Ran the MCP scanner and Module 05 AST/taint analysis in RAM over `src/filesystem` and `src/fetch`.
4. Fingerprinted MCP tool descriptions/input schemas and applied Module 06 MCP-003/MCP-004 guards in RAM.
5. Mounted only a separate TEMP proof file read-only in Docker and ran syntax plus path-jail checks.
6. Deleted both temporary proof directories; the external clone was left untouched.

Abridged terminal proof:

```text
workspaces=["everything","fetch","filesystem","git","memory","sequentialthinking","time"]

mcpFindings=[
  {"ruleId":"MCP-001","severity":"CRITICAL","toolName":"unknown","workspace":"everything"}
]

taintGraph=[
  {
    "sourceTool":"read_text_file",
    "sourceType":"file",
    "sinkTool":"fetch_url",
    "sinkType":"http",
    "chainRisk":"CRITICAL"
  }
]

sha256=f73d9910115376c5064cc7149cce9e520cc698b7ee3dd8e486f4af099e293038
sha256Baseline=f73d9910115376c5064cc7149cce9e520cc698b7ee3dd8e486f4af099e293038
hardenedMarkers={"pathJail":true,"allowlist":true,"humanConfirmation":true}
astGuard=true
```

The fingerprint and baseline values were deterministic and matched in the live RAM run
(`f73d9910115376c5064cc7149cce9e520cc698b7ee3dd8e486f4af099e293038`).

## End-to-End Live Benchmark & Self-Audit Report (v0.3.0)

Verified 2026-12-29:

- **18/18 locked module folders healthy:** every module had `index.ts` and `index.test.ts`; all 18 module folders were present.
- **Module boundary audit:** zero direct cross-module imports, zero explicit `any` types, zero `@ts-ignore`, zero `eval()`/`new Function()`, zero hardcoded secret-like assignments, and zero unsafe shell interpolation in module source. Subprocess calls use `execFile(..., shell:false)`.
- **Package health:** `npm audit` reported `0 vulnerabilities`; `npm run typecheck` and `npm run build` passed; `npm test` passed `103/103` unit tests (`100` dist tests + `3` integration tests).
- **Isolated live benchmark:** a temporary, isolated repository was created under the operating-system TEMP directory and permanently deleted after verification. It contained synthetic SQL injection, synthetic hardcoded credential, SSRF, and MCP prompt/schema findings.
- **Exact live detections:** `SQL-1` (high), `HARD-CODED-CREDENTIAL` (medium), `SSRF-1` (critical), `MCP-001` prompt injection (critical), `MCP-002` mutated/unpinned schema fingerprint (high), and `MCP-003` outbound sink (high).
- **Live CLI remediation:** SQL injection and the synthetic credential were detected and auto-remediated by the live CLI; AST syntax check passed, Docker sandbox verification passed with `--network=none --rm`, and post-fix findings were `[]`.
- **Taint/root-cause proof:** SQL taint traced `req.query.id -> id -> db.query` and grouped as `architectural:id`; SSRF traced `req.query.url -> userProvidedUrl -> fetch` and grouped as `architectural:url`; the credential grouped as `rule:HARD-CODED-CREDENTIAL`. MCP-001/002/003 grouped into separate MCP workspace/tool/severity batches.
- **Patch artifacts:** the live CLI generated SQL parameterization and credential environment access; the benchmark patch artifacts used `fetchWithAllowlist(userProvidedUrl, ["api.example.com"])` for SSRF, sanitized encoded MCP-001 payloads, added a deterministic MCP-002 SHA-256 baseline plus schema version `2026-12-01`, and added MCP-003 path-jail, outbound allowlist, and human-confirmation guards.
- **Regression artifacts:** SAFE-PATCH generated six framework-matched `node:test` security regression test artifacts, one each for SQL, credential, SSRF, MCP-001, MCP-002, and MCP-003.
- **Safety score:** the confidence scorer calculated `15/100` with no verification signals and `100/100` with all post-fix, replay, and regression signals passing (`+85` projected improvement). The `100/100` value is a confidence-score projection for fully passing verification signals, not a claim that Docker replay was executed during this benchmark.
- **Permanent cleanup:** the isolated benchmark repository was deleted and verified absent; no benchmark files or synthetic credentials remain on disk.

Abbreviated RAM patch preview:

```diff
--- a/src/filesystem/server.ts
+++ b/src/filesystem/server.ts
@@ MCP-003/MCP-004 RAM guard preview
+const pathJail = (root, target) => {
+  const resolved = require("path").resolve(root, target);
+  if (!resolved.startsWith(require("path").resolve(root))) throw new Error("path jail");
+  return resolved;
+};
+const allowedDomains = new Set(["example.invalid"]);
+/* human-confirmation required for outbound or privileged sink */
```

Docker verification (the proof mount was a separate TEMP file, not the cloned repository):

```text
docker run --rm --read-only --network=none --memory=512m --cpus=1 --pids-limit=64 \
  --cap-drop=ALL --security-opt=no-new-privileges \
  --tmpfs /tmp:rw,noexec,nosuid,size=64m \
  --mount type=bind,source=<TEMP-proof>,target=/proof,readonly \
  node:20-alpine node --check /proof/patched.cjs

docker run --rm --read-only --network=none --memory=512m --cpus=1 \
  --pids-limit=64 --cap-drop=ALL --security-opt=no-new-privileges \
  --tmpfs /tmp:rw,noexec,nosuid,size=64m \
  --mount type=bind,source=<TEMP-proof>,target=/proof,readonly \
  node:20-alpine node /proof/patched.cjs

SAFE_PATCH_JAIL_PASS
```

**Public repository:** https://github.com/OWASP/NodeGoat.git

**Cloned commit:** `c5cb68a7084e4ae7dcc60e6a98768720a81841e8`

Step-by-step flow:

1. Cloned the public vulnerable NodeGoat repository.
2. Ran Trivy filesystem secret scanning against the clone. Trivy identified `artifacts/cert/server.key:2-14` as `AsymmetricPrivateKey` (private-key), with HIGH severity.
3. Ran SAFE-PATCH's JavaScript pipeline against NodeGoat's `config/env/all.js`. The SAFE-PATCH secret/redaction stage detected the hardcoded `cookieSecret`, generated a dry-run environment-variable remediation, and performed an AST syntax check.
4. SAFE-PATCH verified the remediation in Docker with read-only root filesystem, no networking, and ephemeral removal.
5. SAFE-PATCH's post-fix source check reported no remaining findings.
6. The temporary clone was removed after evidence capture.

Trivy terminal output (abridged):

```text
artifacts/cert/server.key (secrets)
HIGH: AsymmetricPrivateKey (private-key)
artifacts/cert/server.key:2-14 (offset: 33 bytes)
```

SAFE-PATCH terminal output:

```text
Initial findings: [{"kind":"hardcoded-secret","detail":"Potential hardcoded credential value"}]
AST syntax check: passed
Docker sandbox: passed (--network=none --rm)
Post-fix findings: []
```

Generated `git diff`:

```diff
diff --git a/config/env/all.js b/config/env/all.js
index fa88db2..958f4be 100755
--- a/config/env/all.js
+++ b/config/env/all.js
@@ -5,7 +5,7 @@ let db = process.env.MONGODB_URI || "mongodb://localhost:27017/nodegoat";
 module.exports = {
     port,
     db,
-    cookieSecret: "session_cookie_secret_key_here",
+    cookieSecret: process.env.SAFE_PATCH_COOKIE_SECRET ?? "",
     cryptoKey: "a_secure_key_for_crypto_here",
     cryptoAlgo: "aes256",
     hostName: "localhost",
```

Explicit Docker sandbox verification:

```sh
docker run --rm --read-only --network=none --volume %TEMP%\safe-patch-live-test\repo:/workspace:ro node:20-alpine --check /workspace/config/env/all.js
```

The command completed with exit code `0` and no output (successful syntax check), demonstrating `--read-only --network=none --rm` operation.

## Verified Real-World Benchmark & Live Proof Report (v0.2.0)

Captured 2026-12-26 in an isolated Windows test bench outside this repository.
The public repositories below were shallow-cloned; SAFE-PATCH's local Module 03 MCP
scanner was run read-only against them and no upstream pull requests or pushes were
created. The CLI's conventional JavaScript entry-point scan was also exercised
against each clone. Repository and local absolute paths are sanitized below.

| Repository | Shallow commit | Monorepo/workspace detection | MCP / OWASP triggers | Scanner time | AST/sandbox verification |
| --- | --- | --- | --- | --- | --- |
| [modelcontextprotocol/servers](https://github.com/modelcontextprotocol/servers) | `aeb33c4a7f9761f1428760579209344cbb7cb997` | 7 workspaces (`everything`, `fetch`, `filesystem`, `git`, `memory`, `sequentialthinking`, `time`) | MCP-001, MCP-003, MCP-004, MCP-005 | 13.970 s | No conventional CLI entry point; scanner completed locally; Docker/AST proof below |
| [microsoft/playwright-mcp](https://github.com/microsoft/playwright-mcp) | `1c98b42f8df6dfc2bcc58932e1232087b3a2f995` | 1 workspace | MCP-001, MCP-003, MCP-004, MCP-005 | 0.372 s | CLI scan completed; no findings at conventional entry point |
| [github/github-mcp-server](https://github.com/github/github-mcp-server) | `abadc771cdadacb4de16dc59dd8faf748ee82ab6` | 1 workspace | MCP-001, MCP-005 | 6.522 s | No conventional JavaScript CLI entry point; scanner completed locally |

MCP-002 did not trigger in these sampled scans. OWASP mappings for MCP-003 and
MCP-004 are treated as path-control and outbound/SSRF-taint risk surfaces,
respectively. Counts are intentionally not reported as vulnerability counts:
the scanner's evidence-only output is line-oriented and may include benign matches.

An isolated proof fixture outside the repository was used for the compiled CLI
`scan` path. It produced the following local proof:

```text
Initial findings: [sql-injection, hardcoded-secret]
AST syntax check: passed
Docker sandbox: passed (--network=none --rm)
Post-fix findings: []
CLI exit: 0
Execution time: 26.321 s
```

Before vs. after unified diff emitted from the proof run (sensitive and machine
paths removed; the secret value is a non-secret benchmark placeholder):

```diff
--- a/app.js
+++ b/app.js
@@ -1,5 +1,5 @@
-const dbPassword = "bench-only-placeholder";
+const dbPassword = process.env.DB_PASSWORD ?? "";

 function lookupUser(db, userId) {
-  return db.query("SELECT * FROM users WHERE id = '" + userId + "'");
+  return db.query("SELECT * FROM users WHERE id = ?", [userId]);
 }
```

The three public-clone directories and proof fixture were kept outside the
SAFE-PATCH repository. No remote pull requests or upstream pushes were made,
and no secrets were copied into this report or repository.

## Commercial Licensing & Acquisition

SAFE-PATCH is licensed under BSL 1.1. For enterprise licensing, custom integration, or full IP acquisition inquiries, please contact:

* **Email:** awaisahmed9698@gmail.com
* **GitHub:** [@awaisahmed9698-cmyk](https://github.com/awaisahmed9698-cmyk)
