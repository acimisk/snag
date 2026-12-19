# snag

[![CI](https://github.com/acimisk/snag/actions/workflows/ci.yml/badge.svg)](https://github.com/acimisk/snag/actions/workflows/ci.yml)
[![PyPI version](https://img.shields.io/pypi/v/snag-appsec.svg)](https://pypi.org/project/snag-appsec/)
[![Python versions](https://img.shields.io/pypi/pyversions/snag-appsec.svg)](https://pypi.org/project/snag-appsec/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Zero-bloat, AI-assisted AppSec pre-commit scanner and auto-patcher for Git diffs and local files.**

<img src="assets/demo.gif" alt="snag demo" width="700" />

`snag` inspects your staged/unstaged `git diff` — or any local file/directory via `--path` — combining deterministic local SAST heuristics with semantic LLM review (`gemini-3.5-flash-lite` or 100% offline local **Ollama**) to catch both classic vulnerabilities (SQLi, XSS, CMDi, Path Traversal, SSRF, Weak Crypto, hardcoded secrets) and project-specific business logic flaws (missing auth middleware, unintended role escalation) — with colorized diff previews, interactive `--fix` patching, and byte-exact `--undo` rollback.

---

## Why snag?

Traditional AST-based SAST tools like Semgrep and CodeQL excel at deterministic, repository-wide pattern and dataflow analysis, but they require rule maintenance and rarely catch project-specific logic mistakes (e.g., adding `'admin'` to a `PUBLIC_ROLES` array or commenting out a custom `requireRole('admin')` middleware).

`snag` is built as a lightweight **pre-commit second pair of eyes**:

- **Zero Bloat:** Only one runtime dependency (`google-genai`). No third-party packages for `.env` loading, ANSI colors, diff previews, i18n, SARIF generation, or local Ollama HTTP calls (`urllib.request`).
- **100% Offline Mode (`--ollama`):** Run completely locally against Ollama (`qwen2.5-coder:7b` or any model via `--model`) so sensitive source code never leaves your machine.
- **Git-Optional Scanning (`--path`):** Scan any single file or directory directly without needing a `.git` repository (automatically skips `node_modules`, `.venv`, lockfiles, minified bundles, and binary assets).
- **Hybrid SAST + Retry:** Runs a deterministic local regex pre-scan on added lines (`+`) covering OWASP Top 10 core patterns (SQLi, XSS, CMDi, Secrets/Private Keys, Weak Crypto, Path Traversal, SSRF, Deserialization, Misconfig) and automatically triggers a strict second-pass verification if local hints flag a pattern that the initial pass missed.
- **OWASP LLM01 Defense:** Wraps diffs inside strict `<untrusted_git_diff>` boundaries and detects indirect prompt-injection attempts (`APPSEC-PROMPT-INJECTION`) hidden inside code comments or strings.
- **Interactive Auto-Fix & Offline `--undo`:** Shows colorized unified diff previews before modifying files. Every patch creates a base64 byte-exact snapshot inside `.git/snag-last-backup.json` (or `.snag-last-backup.json` in non-Git folders), preserving CRLF/LF line endings and unrelated edits.
- **CI/CD Ready:** Exports structured **JSON** and **SARIF 2.1.0** reports for GitHub Code Scanning.
- **Cross-Platform & Multilingual:** Handles Windows CRLF diff noise (`--ignore-cr-at-eol`), Windows-safe self-updating (`--update`), and persistent English (`en`) / Turkish (`tr`) UI.

---

## Installation

Requires **Python 3.10+**.

```bash
pip install snag-appsec
```

Or install the latest development build directly from GitHub:

```bash
pip install git+https://github.com/acimisk/snag.git
```

For local development (editable install):

```bash
git clone https://github.com/acimisk/snag.git
cd snag
pip install -e ".[dev]"
```

### API Key Setup (Gemini Mode)

Get a free Gemini API key from [Google AI Studio](https://aistudio.google.com/apikey) and save it directly into `snag`'s private local config (`~/.config/snag/config.json`):

```bash
snag --set-key
```

Alternatively, set `GEMINI_API_KEY` in your shell or `.env` file. For **100% offline** usage with `--ollama`, no API key is required.

---

## Usage

```bash
# Scan unstaged changes in the current Git repository
snag

# Scan staged changes only (ideal for pre-commit hooks)
snag --staged

# Scan a specific file or directory without Git
snag --path auth.service.js --fix
snag --path src/

# Scan 100% offline using a local Ollama server
snag --ollama
snag --ollama --model deepseek-coder-v2:16b --fix

# Scan and interactively apply suggested security patches
snag --fix

# Roll back the last applied patches (offline, byte-exact)
snag --undo

# Fail with exit code 1 if HIGH or CRITICAL findings are detected
snag --staged --strict

# Export a SARIF 2.1.0 report for GitHub Code Scanning or VS Code SARIF Viewer
snag --format sarif -o snag.sarif

# Export raw JSON
snag --format json -o report.json

# View or change the persistent CLI language (en / tr)
snag --lang
snag --lang en
snag --lang tr

# Update snag to the latest version
snag --update

# Show installed version
snag --version
```

### CLI Options

| Flag | Description |
| :--- | :--- |
| `--path PATH` | Scan a specific file or directory directly without requiring a Git repository. |
| `--staged` | Scan staged (`git diff --cached`) changes instead of unstaged changes. |
| `--ollama` | Run 100% offline using a local Ollama server instead of Gemini API. |
| `--model MODEL` | Override the LLM model name (default: `gemini-3.5-flash-lite` or `qwen2.5-coder:7b` with `--ollama`). |
| `--ollama-url URL` | Base URL for local Ollama server (default: `http://localhost:11434` or `OLLAMA_HOST`). |
| `--fix` | Interactively preview and apply suggested patches to affected files. |
| `--undo` | Restore files to their exact pre-patch state (works offline without an API key). |
| `--strict` | Exit with code `1` if `HIGH` or `CRITICAL` findings are detected. |
| `--format {text,json,sarif}` | Output format (default: `text`). |
| `-o, --output PATH` | Write report output directly to a file. |
| `--lang [en\|tr]` | List available languages, set the persistent default, or override for a single run (`SNAG_LANG` also supported). |
| `--set-key` | Save your Gemini API key securely into `~/.config/snag/config.json`. |
| `--no-color` | Disable ANSI terminal colors. |
| `--update` | Self-update via `git pull --ff-only` (editable install) or `pip install --upgrade` (standard install, Windows-safe). |
| `-V, --version` | Print the installed version and exit. |

---

## Git Pre-Commit Hook

Block commits automatically when `HIGH` or `CRITICAL` issues are found in staged changes:

```bash
cat << 'EOF' > .git/hooks/pre-commit
#!/usr/bin/env bash
snag --staged --strict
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
        run: pip install snag-appsec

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

- **Diff-scoped context:** `snag` analyzes `git diff` hunks (`-U5`) or targeted `--path` files rather than building a whole-repository AST or cross-file taint graph. It complements — rather than replaces — deterministic SAST engines like Semgrep or CodeQL.
- **External vs. local LLM:** In default Gemini mode, diffs are sent to the Gemini API (`gemini-3.5-flash-lite`). For proprietary codebases where source code cannot leave your machine, use `--ollama`.
- **Best-effort determinism:** Uses `temperature=0.0`, `seed=42`, structured JSON schemas, and local regex pre-scanning with retry to maximize consistency, though LLM outputs can still vary slightly across runs.

---

## License

MIT — see [LICENSE](LICENSE).
