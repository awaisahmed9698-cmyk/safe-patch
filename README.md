# Safe Patch

Safe Patch is a strict TypeScript, 18-module CLI for isolated security-finding remediation and human-reviewed pull requests.

## Install

Node.js 20 or newer is required.

```sh
npx github:awaisahmed9698-cmyk/safe-patch init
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

The following evidence was captured on 2026-12-22 from a fresh git-tracked vulnerable sample repository created outside the workspace. SAFE-PATCH ran against the repository in Docker Desktop on Windows.

```text
Initial findings: [{"kind":"sql-injection","detail":"SQL appears to concatenate/ interpolate untrusted input"},{"kind":"hardcoded-secret","detail":"Potential hardcoded credential value"}]

AST syntax check: passed
Docker sandbox: passed (--network=none --rm)
Post-fix findings: []
```

The sandbox invocation included `--network=none`, `--rm`, read-only root and workspace mounts, resource limits, capability dropping, `no-new-privileges`, and an ephemeral `/tmp` tmpfs.

```diff
diff --git a/app.js b/app.js
index 5a1b3df..e8e6484 100644
--- a/app.js
+++ b/app.js
@@ -1,7 +1,7 @@
-const dbPassword = "demo-hardcoded-password";
+const dbPassword = process.env.DB_PASSWORD ?? "";
 
 function findUser(db, id) {
-  return db.query("SELECT * FROM users WHERE id = '" + id + "'");
+  return db.query("SELECT * FROM users WHERE id = ?", [id]);
 }
 
 module.exports = { findUser };
```
