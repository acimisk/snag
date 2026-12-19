"""Self-update handler for editable git checkouts and pip installations."""

import os
import shutil
import subprocess
import sys
from pathlib import Path

from snag.config import get_version
from snag.i18n import msg

DEFAULT_REPO_URL = "https://github.com/acimisk/snag.git"

def detect_editable_repo(module_file: Path | None = None) -> Path | None:
    """Return repo root if snag is running from a local editable git checkout."""
    target = (module_file or Path(__file__)).resolve()
    if len(target.parents) < 3:
        return None
    repo_root = target.parents[2]
    if (repo_root / ".git").exists() and (repo_root / "pyproject.toml").is_file():
        return repo_root
    return None


def _git_head_sha(repo_root: Path) -> str | None:
    try:
        res = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
        )
        return res.stdout.strip() if res.returncode == 0 else None
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return None


def _find_windows_snag_exe() -> Path | None:
    """Locate the currently running snag.exe on Windows."""
    if sys.platform != "win32":
        return None
    candidates: list[Path] = []
    if sys.argv and sys.argv[0]:
        arg0 = Path(sys.argv[0])
        candidates.append(arg0)
        if arg0.suffix.lower() != ".exe":
            candidates.append(arg0.with_suffix(".exe"))
    which_path = shutil.which("snag")
    if which_path:
        candidates.append(Path(which_path))
    candidates.append(Path(sys.executable).parent / "Scripts" / "snag.exe")

    for cand in candidates:
        try:
            resolved = cand.resolve()
            if resolved.is_file() and resolved.name.lower() == "snag.exe":
                return resolved
        except OSError:
            continue
    return None


def _prepare_windows_exe(exe_path: Path | None) -> Path | None:
    """Rename running snag.exe -> snag.exe.old so pip can write a new exe without WinError 32."""
    if exe_path is None or not exe_path.is_file():
        return None
    backup = exe_path.with_name(exe_path.name + ".old")
    try:
        if backup.exists():
            backup.unlink()
    except OSError:
        pass
    try:
        exe_path.rename(backup)
        return backup
    except OSError:
        return None


def _restore_windows_exe_if_missing(exe_path: Path | None, backup: Path | None) -> None:
    """Restore snag.exe from snag.exe.old if pip did not write a replacement."""
    if exe_path is None or backup is None:
        return
    if not exe_path.exists() and backup.exists():
        try:
            backup.rename(exe_path)
        except OSError:
            pass


def self_update(
    lang: str = "en",
    repo_url: str | None = None,
    module_file: Path | None = None,
) -> int:
    """Update snag via git pull (editable install) or pip upgrade from GitHub."""
    url = (repo_url or os.environ.get("SNAG_REPO_URL") or DEFAULT_REPO_URL).strip()
    editable_repo = detect_editable_repo(module_file)
    before_sha = _git_head_sha(editable_repo) if editable_repo is not None else None

    if editable_repo is not None:
        print(msg("updating_git", lang, path=editable_repo))
        cmd = ["git", "pull", "--ff-only"]
        cwd = str(editable_repo)
    else:
        print(msg("updating_pip", lang, url=url))
        cmd = [sys.executable, "-m", "pip", "install", "--upgrade", f"git+{url}"]
        cwd = None

    win_exe = _find_windows_snag_exe() if editable_repo is None else None
    win_backup = _prepare_windows_exe(win_exe) if win_exe is not None else None

    try:
        proc = subprocess.run(
            cmd,
            cwd=cwd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=120,
        )
    except FileNotFoundError:
        print(msg("update_missing_tool", lang, cmd=cmd[0]), file=sys.stderr)
        return 1
    except subprocess.TimeoutExpired:
        print(msg("update_timeout", lang), file=sys.stderr)
        return 1
    finally:
        _restore_windows_exe_if_missing(win_exe, win_backup)

    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or f"exit code {proc.returncode}").strip()
        print(msg("update_failed", lang, error=err), file=sys.stderr)
        if editable_repo is None:
            print(msg("update_manual_hint", lang, url=url), file=sys.stderr)
        return 1

    out_lower = (proc.stdout or "").lower()
    if editable_repo is not None:
        after_sha = _git_head_sha(editable_repo)
        already_up_to_date = (
            (before_sha is not None and after_sha == before_sha)
            or "already up to date" in out_lower
            or "already up-to-date" in out_lower
        )
    else:
        already_up_to_date = (
            "successfully installed" not in out_lower
            and "requirement already satisfied" in out_lower
        )

    if already_up_to_date:
        print(msg("update_up_to_date", lang, version=get_version()))
    else:
        print(msg("update_success", lang))
    return 0

