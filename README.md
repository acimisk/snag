# bugfind

Zero-bloat, AppSec-focused pre-commit code reviewer and **patch-based** auto-fixer powered by Gemini.

Unlike naive LLM wrappers that rewrite entire files (wasting tokens and breaking formatting), `bugfind` inspects `git diff` and generates targeted search/replace patches.

## Features
- **AppSec Focus:** Catches SQLi, XSS, command injection, hardcoded secrets, and stray debug/test code.
- **Patch-Based Auto-Fix:** Only modifies the exact offending lines via `--fix`.
- **Zero-Bloat:** Only depends on `google-genai`. Built-in `.env` loader.
- **CI / Hook Ready:** Use `--staged` and `--strict` (exits with code `1` on `HIGH`/`CRITICAL` issues).

## Installation
```bash
git clone https://github.com/acimisk/bug-finder.git
cd bug-finder
pip install -e ".[dev]"

Usage

Set your key once in .env or your shell:
Bash

export GEMINI_API_KEY="your_key"

Run in any Git repository:
Bash

# Scan unstaged/staged changes
bugfind

# Scan and interactively apply search/replace patches
bugfind --fix

# Strict mode for pre-commit hooks
bugfind --staged --strict

Running Tests
Bash

pytest


---

### Kurulum ve Çalıştırma (Terminalde)
1. `bug-finder` klasörünün içine girip paketi ve testleri kur:
   ```bash
   cd ~/Desktop/bug-finder
   pip install -e ".[dev]"

    Testlerin geçtiğini doğrula:
    Bash

    pytest

    Kendi projenin içine gidip artık herhangi bir klasörden doğrudan çalıştır:
    Bash

    bugfind --fix