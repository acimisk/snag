# bugfind

Zero-bloat, AppSec-focused pre-commit code reviewer and **patch-based** auto-fixer powered by Gemini.

Unlike naive LLM wrappers that rewrite entire files (burning tokens and breaking formatting), `bugfind` inspects your `git diff` from the repository root, generates structured findings with exact line numbers, previews colorized unified diffs, and applies targeted search/replace patches with one-command rollback.

## Highlights

- **AppSec-First Detection:** Catches SQL Injection, XSS, Command Injection, hardcoded secrets/fallbacks, auth & role bypasses, sensitive debug leaks, and stray broken code.
- **Anti-Prompt-Injection Defense (OWASP LLM01):** Treats `git diff` strictly as untrusted input wrapped in `<untrusted_git_diff>` boundaries and actively flags manipulative instructions embedded in code or comments (`APPSEC-PROMPT-INJECTION`).
- **Patch-Based Auto-Fix (`--fix`):** Shows a colorized unified diff preview before applying changes, edits only the offending lines, and preserves Windows (`CRLF`) and Unix (`LF`) line endings.
- **Safe Offline Rollback (`--undo`):** Snapshots modified files to `.git/bugfind-last-backup.json` before patching, letting you revert `bugfind`'s changes without losing your own unstaged work.
- **CI & GitHub Code Scanning Ready:** Export reports in `text`, structured `json`, or **SARIF 2.1.0** (`--format sarif -o report.sarif`) with exact file line locations and `--strict` exit codes.
- **Zero Bloat:** Single runtime dependency (`google-genai`). Built-in `.env` loader, ANSI color engine, `difflib` previews, and SARIF serializer.

## Installation

Requires **Python 3.10+** and `git`.

```bash
git clone https://github.com/acimisk/bug-finder.git
cd bug-finder
pip install -e ".[dev]"
```

Configure your Gemini API key once via environment variable or `.env`:

```bash
cp .env.example .env
# Add GEMINI_API_KEY="your_api_key_here" to .env
# or export it in your shell:
export GEMINI_API_KEY="your_api_key_here"
```

## Usage

Run `bugfind` from any directory inside a Git repository:

```bash
# Scan unstaged changes (falls back to staged if unstaged is empty)
bugfind

# Scan, preview colorized patches, and interactively apply fixes
bugfind --fix

# Revert the last `bugfind --fix` (offline, keeps your other unstaged edits)
bugfind --undo

# Strict mode for pre-commit hooks (exits with code 1 on HIGH/CRITICAL)
bugfind --staged --strict

# Machine-readable JSON output (stdout stays pure JSON for piping)
bugfind --format json | jq '.summary'

# Generate a SARIF 2.1.0 report for GitHub Code Scanning / CI
bugfind --format sarif -o bugfind.sarif --strict
```

### CLI Options

| Flag | Description |
| --- | --- |
| `--fix` | Show colorized unified diff previews and interactively apply search/replace patches |
| `--undo` | Restore files touched by the last `bugfind --fix` from `.git/bugfind-last-backup.json` |
| `--staged` | Scan only staged (`git add`) changes |
| `--strict` | Exit with status code `1` if overall severity is `HIGH` or `CRITICAL` |
| `--format {text,json,sarif}` | Output format (default: `text`) |
| `-o, --output PATH` | Write report to a file (e.g. `-o report.sarif`) |
| `--no-color` | Disable ANSI terminal colors (also respects `NO_COLOR`) |

### Example Output

```text
🔍 [bugfind] AppSec taraması yapılıyor... (unstaged, 2848 karakter)
──────────────────────────────────────────────────────────────────────────────────
 2 BULGU TESPİT EDİLDİ  [CRITICAL]  (1 CRITICAL · 1 HIGH)
──────────────────────────────────────────────────────────────────────────────────

1. [CRITICAL] Injection (APPSEC-SQLI)
   Konum  : backend/src/modules/auth/auth.service.js:40
   Sorun  : Parametreli sorgu yerine template literal kullanılarak SQL Injection
            zafiyetine yol açılmıştır.
   Çözüm  : Parametreli sorgu ($1) kullanın.
   Önizleme:
   │ @@ -38,5 +38,5 @@
   │  async function findByEmail(email) {
   │ -  const { rows } = await db.query(`SELECT * FROM users WHERE email = '${email}'`);
   │ +  const { rows } = await db.query('SELECT * FROM users WHERE email = $1', [email]);
   │    return rows[0] || null;
   │  }

2. [HIGH] Hardcoded Secrets (APPSEC-SECRET)
   Konum  : backend/src/modules/auth/auth.service.js:27
   Sorun  : JWT imzalama işleminde koda gömülü fallback secret tanımlanmıştır.
   Çözüm  : Fallback anahtarı kaldırıp process.env.JWT_SECRET değerini zorunlu kılın.

──────────────────────────────────────────────────────────────────────────────────
Bu 2 patch dosyalara uygulansın mı? (e/h): e
✔ Patch uygulandı: backend/src/modules/auth/auth.service.js
✔ Patch uygulandı: backend/src/modules/auth/auth.service.js

✔ 2/2 patch uygulandı. Kontrol için: `git diff` | Geri almak için: `bugfind --undo`
```

## Pre-Commit Hook Setup

Block commits containing `HIGH` or `CRITICAL` vulnerabilities automatically by adding `.git/hooks/pre-commit` in any target repository:

```bash
cat << 'EOF' > .git/hooks/pre-commit
#!/usr/bin/env bash
set -e

bugfind --staged --strict
EOF

chmod +x .git/hooks/pre-commit
```

> **Note:** On Windows Git Bash, `chmod +x` works directly inside `.git/hooks/`. To bypass the hook in an emergency, use `git commit --no-verify`.

## GitHub Actions (SARIF Upload)

Upload `bugfind` findings directly to the GitHub **Security -> Code scanning** tab:

```yaml
- name: Run bugfind AppSec scan
  env:
    GEMINI_API_KEY: ${{ secrets.GEMINI_API_KEY }}
  run: bugfind --format sarif -o bugfind.sarif --strict

- name: Upload SARIF report
  if: always()
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: bugfind.sarif
```

## Architecture

```text
bug-finder/
├── pyproject.toml        # Package metadata & `bugfind` CLI entry point
├── .env.example          # GEMINI_API_KEY template
├── src/
│   └── bugfind/
│       ├── __init__.py   # Package version
│       └── cli.py        # Diff loader, Gemini schema analysis, preview/patch/undo, JSON/SARIF
└── tests/
    └── test_bugfind.py   # pytest unit test suite
```

## Development & Tests

```bash
pytest
```

## License

MIT