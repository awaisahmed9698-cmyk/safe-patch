# Safe Patch

[![npm version](https://img.shields.io/npm/v/safe-patch.svg)](https://www.npmjs.com/package/safe-patch)

Safe Patch is a strict TypeScript, 18-module CLI for isolated security-finding remediation and human-reviewed pull requests.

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
docker run --rm --read-only --network=none --volume C:\tmp\safe-patch-live-test\repo:/workspace:ro node:20-alpine --check /workspace/config/env/all.js
```

The command completed with exit code `0` and no output (successful syntax check), demonstrating `--read-only --network=none --rm` operation.
