# snag

**Zero-bloat, AI-assisted AppSec pre-commit scanner and auto-patcher for Git diffs.**

<p align="center">
  <img src="assets/demo.gif" alt="snag demo" width="700" />
</p>

`snag` inspects your staged or unstaged `git diff` before you commit, combining deterministic local SAST heuristics with semantic LLM review (`gemini-3.5-flash-lite`) to catch both classic vulnerabilities (SQLi, XSS, hardcoded secrets) and project-specific business logic flaws (missing auth middleware, unintended role escalation) — with colorized diff previews, interactive `--fix` patching, and byte-exact `--undo` rollback.

---

## Why snag?

Traditional AST-based SAST tools like Semgrep and CodeQL excel at deterministic, repository-wide pattern and dataflow analysis, but they require rule maintenance and rarely catch project-specific logic mistakes (e.g., adding `'admin'` to a `PUBLIC_ROLES` array or commenting out a custom `requireRole('admin')` middleware).

`snag` is built as a lightweight **pre-commit second pair of eyes**:

- **Zero Bloat:** Only one runtime dependency (`google-genai`). No third-party packages for `.env` loading, ANSI colors, diff previews, i18n, or SARIF generation.
- **Hybrid SAST + Retry:** Runs a deterministic local regex pre-scan on added lines (`+`) and passes hints alongside the diff. If local heuristics flag a suspicious pattern and the model returns clean, `snag` automatically triggers a strict second-pass verification to reduce false negatives.
- **OWASP LLM01 Defense:** Wraps diffs inside strict `<untrusted_git_diff>` boundaries and detects indirect prompt-injection attempts (`APPSEC-PROMPT-INJECTION`) hidden inside code comments or strings.
- **Interactive Auto-Fix & Offline `--undo`:** Shows colorized unified diff previews before modifying files. Every patch creates a base64 byte-exact snapshot inside `.git/snag-last-backup.json` (preserving CRLF/LF line endings and unrelated unstaged edits) so `snag --undo` works instantly and offline.
- **CI/CD Ready:** Exports structured **JSON** and **SARIF 2.1.0** reports for GitHub Code Scanning.
- **Cross-Platform & Multilingual:** Handles Windows CRLF diff noise (`--ignore-cr-at-eol`), scans from the Git repository root regardless of your current subdirectory, and supports persistent English (`en`) and Turkish (`tr`) UI.

---

## Installation

Requires **Python 3.10+** and Git.

```bash
pip install git+https://github.com/acimisk/snag.git
```

For local development (editable install):

```bash
git clone https://github.com/acimisk/snag.git
cd snag
pip install -e ".[dev]"
```

### API Key Setup

Get a free Gemini API key from [Google AI Studio](https://aistudio.google.com/apikey) and set it as an environment variable or place it in a `.env` file in your project root:

```bash
export GEMINI_API_KEY="your-api-key-here"
```

---

## Usage

```bash
# Scan unstaged changes in the current repository
snag

# Scan staged changes only (ideal for pre-commit hooks)
snag --staged

# Scan and interactively apply suggested security patches
snag --fix

# Roll back the last applied patches (offline, byte-exact)
snag --undo

# Fail with a non-zero exit code on any finding (including LOW/MEDIUM)
snag --staged --strict

# Export a SARIF 2.1.0 report for GitHub Code Scanning or VS Code SARIF Viewer
snag --format sarif -o snag.sarif

# Export raw JSON
snag --format json -o report.json

# View or change the persistent CLI language (en / tr)
snag --lang
snag --lang en
snag --lang tr

# Update snag to the latest version from GitHub
snag --update

# Show installed version
snag --version
```

### CLI Options

| Flag | Description |
| :--- | :--- |
| `--staged` | Scan staged (`git diff --cached`) changes instead of unstaged changes. |
| `--fix` | Interactively preview and apply suggested patches to affected files. |
| `--undo` | Restore files to their exact pre-patch state (works offline without an API key). |
| `--strict` | Exit with code `1` on any severity level (default fails on `HIGH` / `CRITICAL`). |
| `--format {text,json,sarif}` | Output format (default: `text`). |
| `-o, --output PATH` | Write report output directly to a file. |
| `--lang [en\|tr]` | List available languages, set the persistent default, or override for a single run (`SNAG_LANG` also supported). |
| `--no-color` | Disable ANSI terminal colors. |
| `--update` | Self-update via `git pull --ff-only` (editable install) or `pip install --upgrade` (standard install). |
| `-V, --version` | Print the installed version and exit. |

---

## Example Output

```text
🔍 [snag] Running AppSec scan... (unstaged, 2848 chars)
──────────────────────────────────────────────────────────────────────────────────
 2 FINDINGS DETECTED  [CRITICAL]  (1 CRITICAL · 1 HIGH)
──────────────────────────────────────────────────────────────────────────────────

1. [CRITICAL] Injection (APPSEC-SQLI)
   Location : backend/src/modules/auth/auth.service.js:40
   Issue    : SQL Injection vulnerability introduced by using a template literal
              instead of a parameterized query.
   Fix      : Use a parameterized query ($1).
   Preview  :
   │ @@ -38,5 +38,5 @@
   │  async function findByEmail(email) {
   │ -  const { rows } = await db.query(`SELECT * FROM users WHERE email = '${email}'`);
   │ +  const { rows } = await db.query('SELECT * FROM users WHERE email = $1', [email]);
   │    return rows[0] || null;
   │  }

2. [HIGH] Hardcoded Secrets (APPSEC-SECRET)
   Location : backend/src/modules/auth/auth.service.js:27
   Issue    : Hardcoded fallback secret defined in JWT signing logic.
   Fix      : Remove the fallback secret and require process.env.JWT_SECRET.

──────────────────────────────────────────────────────────────────────────────────
Apply these 2 patches to files? (y/n): y
✔ Patch applied: backend/src/modules/auth/auth.service.js
✔ Patch applied: backend/src/modules/auth/auth.service.js

✔ 2/2 patches applied. Review with: `git diff` | Roll back with: `snag --undo`
```

---

## Git Pre-Commit Hook

Block commits automatically when `HIGH` or `CRITICAL` issues are found in staged changes:

```bash
cat << 'EOF' > .git/hooks/pre-commit
#!/usr/bin/env bash
snag --staged
EOF
chmod +x .git/hooks/pre-commit
```

---

## GitHub Actions (SARIF Upload)

Upload `snag` findings directly to the **Security > Code Scanning** tab on pull requests:

```yaml
name: snag AppSec Scan

on: [pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  snag-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - uses: actions/setup-python@v5
        with:
          python-version: "3.11"

      - name: Install snag
        run: pip install git+[https://github.com/acimisk/snag.git](https://github.com/acimisk/snag.git)

      - name: Run snag (SARIF)
        env:
          GEMINI_API_KEY: ${{ secrets.GEMINI_API_KEY }}
        run: snag --format sarif -o snag.sarif || true

      - name: Upload SARIF to GitHub Security
        uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: snag.sarif
```

---

## Running Tests

```bash
pytest -v
```

---

## Limitations & Design Trade-offs

- **Diff-scoped context:** `snag` analyzes `git diff` hunks (`-U5`) rather than building a whole-repository AST or cross-file taint graph. It complements — rather than replaces — deterministic SAST engines like Semgrep or CodeQL.
- **External API:** Diffs are sent to the Gemini API (`gemini-3.5-flash-lite`). Do not use on proprietary codebases where sending source diffs to an external LLM API violates data-handling policies.
- **Best-effort determinism:** Uses `temperature=0.0`, `seed=42`, structured JSON schemas, and local regex pre-scanning with retry to maximize consistency, though LLM outputs can still vary slightly across runs.
