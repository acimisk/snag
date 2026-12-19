"""Terminal styling and ANSI color utilities."""

import os
import shutil
import sys

ANSI_RESET = "\033[0m"
ANSI_BOLD = "\033[1m"
ANSI_DIM = "\033[2m"
ANSI_RED = "\033[31m"
ANSI_GREEN = "\033[32m"
ANSI_YELLOW = "\033[33m"
ANSI_CYAN = "\033[36m"


def supports_color(no_color_flag: bool = False) -> bool:
    """Terminalin ANSI renk kodlarını destekleyip desteklemediğini kontrol eder."""
    if no_color_flag or os.getenv("NO_COLOR") is not None:
        return False
    if os.getenv("FORCE_COLOR"):
        return True
    return hasattr(sys.stdout, "isatty") and sys.stdout.isatty()


def _colorize(text: str, code: str, use_color: bool) -> str:
    if not use_color or not code:
        return text
    return f"{code}{text}{ANSI_RESET}"


def _terminal_width() -> int:
    cols = shutil.get_terminal_size(fallback=(100, 24)).columns
    return max(68, min(cols, 110))
