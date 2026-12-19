"""Patch preview, byte-exact file patching, and offline rollback (--undo)."""

import base64
import difflib
import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path

from snag.console import (
    ANSI_BOLD,
    ANSI_CYAN,
    ANSI_DIM,
    ANSI_GREEN,
    ANSI_RED,
    ANSI_YELLOW,
    _colorize,
)
from snag.i18n import DEFAULT_LANG, msg

BACKUP_FILENAME = "snag-last-backup.json"

def get_backup_path(git_root: Path) -> Path:
    """Yedek dosyasının yolunu döndürür (.git/snag-last-backup.json)."""
    try:
        result = subprocess.run(
            ["git", "rev-parse", "--git-dir"],
            cwd=git_root,
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        if result.returncode == 0 and result.stdout.strip():
            git_dir = Path(result.stdout.strip())
            if not git_dir.is_absolute():
                git_dir = git_root / git_dir
            return git_dir / BACKUP_FILENAME
    except FileNotFoundError:
        pass
    if (git_root / ".git").is_dir():
        return git_root / ".git" / BACKUP_FILENAME
    return git_root / f".{BACKUP_FILENAME}"


def replace_first_match(
    content: str, search_block: str, replace_block: str
) -> tuple[str, bool]:
    """İlk eşleşen bloğu değiştirir; Windows CRLF ve Unix LF farkını korur."""
    if not search_block:
        return content, False

    if search_block in content:
        return content.replace(search_block, replace_block, 1), True

    if "\r\n" in content:
        norm_search = search_block.replace("\r\n", "\n")
        crlf_search = norm_search.replace("\n", "\r\n")
        if crlf_search in content:
            crlf_replace = replace_block.replace("\r\n", "\n").replace("\n", "\r\n")
            return content.replace(crlf_search, crlf_replace, 1), True

    stripped_search = search_block.strip("\r\n")
    if stripped_search and stripped_search != search_block:
        stripped_replace = replace_block.strip("\r\n")
        return replace_first_match(content, stripped_search, stripped_replace)

    return content, False


def locate_finding_lines(
    git_root: Path, rel_file: str, search_block: str
) -> tuple[int | None, int | None]:
    """Bulgunun dosya içindeki 1-tabanlı başlangıç ve bitiş satır numaralarını bulur."""
    if not rel_file or not search_block:
        return None, None
    file_path = git_root / rel_file
    if not file_path.is_file():
        return None, None

    content = (
        file_path.read_bytes().decode("utf-8", errors="replace").replace("\r\n", "\n")
    )
    needle = search_block.replace("\r\n", "\n").strip("\n")
    if not needle:
        return None, None

    idx = content.find(needle)
    if idx == -1:
        return None, None

    start_line = content.count("\n", 0, idx) + 1
    end_line = start_line + needle.count("\n")
    return start_line, end_line


def enrich_findings_with_locations(git_root: Path, findings: list[dict]) -> list[dict]:
    """Her bulguya gerçek satır numarası (line, end_line) ekler."""
    enriched: list[dict] = []
    for f in findings:
        start_line, end_line = locate_finding_lines(
            git_root, f.get("file", ""), f.get("search", "")
        )
        item = dict(f)
        if start_line is not None:
            item["line"] = start_line
            item["end_line"] = end_line
        enriched.append(item)
    return enriched


def format_patch_preview(
    git_root: Path,
    patch: dict,
    use_color: bool = True,
    context_lines: int = 2,
    lang: str = DEFAULT_LANG,
) -> tuple[str, bool]:
    """Patch uygulanmadan önce hizalı, renkli unified diff önizlemesi üretir."""
    rel_file = patch.get("file", "").strip()
    search_block = patch.get("search", "")
    replace_block = patch.get("replace", "")

    if not rel_file or not search_block:
        return (
            _colorize(msg("warn_missing_patch_fields", lang), ANSI_YELLOW, use_color),
            False,
        )

    file_path = git_root / rel_file
    if not file_path.is_file():
        return (
            _colorize(
                msg("warn_file_missing", lang, file=rel_file), ANSI_YELLOW, use_color
            ),
            False,
        )

    original = file_path.read_bytes().decode("utf-8", errors="replace")
    updated, matched = replace_first_match(original, search_block, replace_block)
    if not matched:
        return (
            _colorize(
                msg("warn_no_match", lang, file=rel_file), ANSI_YELLOW, use_color
            ),
            False,
        )

    orig_lines = original.replace("\r\n", "\n").splitlines()
    upd_lines = updated.replace("\r\n", "\n").splitlines()

    diff_lines = list(
        difflib.unified_diff(
            orig_lines,
            upd_lines,
            fromfile=f"a/{rel_file}",
            tofile=f"b/{rel_file}",
            n=context_lines,
            lineterm="",
        )
    )

    if not diff_lines:
        return (
            _colorize(
                msg("info_no_change", lang, file=rel_file), ANSI_DIM, use_color
            ),
            False,
        )

    bar = _colorize("   │ ", ANSI_DIM, use_color)
    rendered: list[str] = []
    for line in diff_lines:
        clean_line = line.rstrip("\r")
        if clean_line.startswith(("---", "+++")):
            continue
        elif clean_line.startswith("@@"):
            rendered.append(bar + _colorize(clean_line, ANSI_CYAN, use_color))
        elif clean_line.startswith("-"):
            rendered.append(bar + _colorize(clean_line, ANSI_RED, use_color))
        elif clean_line.startswith("+"):
            rendered.append(bar + _colorize(clean_line, ANSI_GREEN, use_color))
        else:
            rendered.append(bar + _colorize(clean_line, ANSI_DIM, use_color))

    return "\n".join(rendered), True


def save_patch_backup(backup_path: Path, originals: dict[str, bytes]) -> None:
    """Patch öncesi ham dosya içeriklerini Base64 olarak yedekler."""
    if not originals:
        return
    backup_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "files": {
            rel_file: base64.b64encode(raw).decode("ascii")
            for rel_file, raw in originals.items()
        },
    }
    backup_path.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8"
    )


def undo_last_patches(
    git_root: Path,
    backup_path: Path | None = None,
    use_color: bool = True,
    lang: str = DEFAULT_LANG,
) -> int:
    """Son `snag --fix` ile değiştirilen dosyaları patch öncesi haline döndürür."""
    target_backup = backup_path or get_backup_path(git_root)
    if not target_backup.is_file():
        print(_colorize(msg("undo_empty", lang), ANSI_YELLOW, use_color))
        return 0

    try:
        data = json.loads(target_backup.read_text(encoding="utf-8"))
        files = data.get("files", {})
    except Exception as e:
        print(msg("err_backup_read", lang, err=e), file=sys.stderr)
        return 0

    restored = 0
    for rel_file, b64_content in files.items():
        file_path = git_root / rel_file
        file_path.parent.mkdir(parents=True, exist_ok=True)
        file_path.write_bytes(base64.b64decode(b64_content))
        print(
            _colorize(
                msg("undo_restored_file", lang, file=rel_file), ANSI_CYAN, use_color
            )
        )
        restored += 1

    target_backup.unlink(missing_ok=True)
    print(
        _colorize(
            msg("undo_done", lang, count=restored), ANSI_BOLD + ANSI_GREEN, use_color
        )
    )
    return restored


def apply_patches(
    git_root: Path,
    patches: list[dict],
    use_color: bool = True,
    backup_path: Path | None = None,
    lang: str = DEFAULT_LANG,
) -> int:
    """Sadece hedeflenen satırları değiştirerek patch uygular ve yedek alır."""
    applied_count = 0
    originals: dict[str, bytes] = {}

    for patch in patches:
        rel_file = patch.get("file", "").strip()
        search_block = patch.get("search", "")
        replace_block = patch.get("replace", "")

        if not rel_file or not search_block:
            continue

        file_path = git_root / rel_file
        if not file_path.is_file():
            print(
                _colorize(
                    msg("warn_skip_file", lang, file=rel_file), ANSI_YELLOW, use_color
                )
            )
            continue

        raw_bytes = file_path.read_bytes()
        content = raw_bytes.decode("utf-8", errors="replace")
        updated, matched = replace_first_match(content, search_block, replace_block)
        if not matched:
            print(
                _colorize(
                    msg("warn_skip_match", lang, file=rel_file), ANSI_YELLOW, use_color
                )
            )
            continue

        if rel_file not in originals:
            originals[rel_file] = raw_bytes

        file_path.write_bytes(updated.encode("utf-8"))
        print(
            _colorize(msg("patch_applied", lang, file=rel_file), ANSI_GREEN, use_color)
        )
        applied_count += 1

    if originals:
        target_backup = backup_path or get_backup_path(git_root)
        save_patch_backup(target_backup, originals)

    return applied_count

