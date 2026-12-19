"""Terminal, JSON, and SARIF 2.1.0 report rendering."""

import json
import re
import textwrap
from datetime import datetime, timezone
from pathlib import Path

from snag import __version__
from snag.console import (
    ANSI_BOLD,
    ANSI_CYAN,
    ANSI_DIM,
    ANSI_GREEN,
    ANSI_RED,
    ANSI_YELLOW,
    _colorize,
    _terminal_width,
)
from snag.i18n import DEFAULT_LANG, msg
from snag.patcher import format_patch_preview
from snag.sast import MODEL_NAME

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

SARIF_LEVEL_MAP = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "NONE": "none",
}

def format_severity_badge(severity: str, use_color: bool = True) -> str:
    """Seviyeye göre renkli etiket döndürür."""
    sev = severity.upper()
    color_map = {
        "CRITICAL": ANSI_BOLD + ANSI_RED,
        "HIGH": ANSI_RED,
        "MEDIUM": ANSI_YELLOW,
        "LOW": ANSI_CYAN,
        "NONE": ANSI_GREEN,
    }
    return _colorize(f"[{sev}]", color_map.get(sev, ""), use_color)


def _wrap_labeled(label: str, text: str, width: int, use_color: bool) -> str:
    """Uzun açıklamaları düzgün girintili satırlara böler."""
    prefix = f"   {label:<7}: "
    indent = " " * len(prefix)
    body = " ".join(text.split())
    wrapped = textwrap.fill(
        body,
        width=max(40, width - len(prefix)),
        initial_indent="",
        subsequent_indent=indent,
    )
    colored_label = _colorize(f"{label:<7}", ANSI_BOLD, use_color)
    return f"   {colored_label}: {wrapped}"


def build_severity_summary(findings: list[dict]) -> dict[str, int]:
    """Seviye bazlı bulgu sayılarını döndürür."""
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in findings:
        sev = f.get("severity", "MEDIUM").upper()
        if sev in counts:
            counts[sev] += 1
    return counts


def build_json_report(
    result: dict, scope: str, diff_chars: int, model_name: str = MODEL_NAME
) -> str:
    """Makine tarafından okunabilir yapılandırılmış JSON raporu üretir."""
    findings = result.get("findings", [])
    payload = {
        "tool": "snag",
        "version": __version__,
        "model": model_name,
        "scope": scope,
        "scanned_chars": diff_chars,
        "has_issues": result.get("has_issues", False),
        "severity": result.get("severity", "NONE"),
        "summary": {
            "total": len(findings),
            **build_severity_summary(findings),
        },
        "findings": findings,
    }
    return json.dumps(payload, ensure_ascii=False, indent=2)


def build_sarif_report(result: dict, lang: str = DEFAULT_LANG) -> str:
    """GitHub Code Scanning / CI uyumlu SARIF 2.1.0 raporu üretir."""
    findings = result.get("findings", [])
    rules_map: dict[str, dict] = {}
    sarif_results: list[dict] = []

    for f in findings:
        rule_id = f.get("rule_id", "APPSEC-FINDING")
        category = f.get("category", "AppSec")
        sev = f.get("severity", "MEDIUM").upper()

        if rule_id not in rules_map:
            rules_map[rule_id] = {
                "id": rule_id,
                "name": re.sub(r"[^A-Za-z0-9]", "", category.title())
                or "AppSecFinding",
                "shortDescription": {"text": category},
                "defaultConfiguration": {"level": SARIF_LEVEL_MAP.get(sev, "warning")},
                "properties": {"tags": ["security", "appsec", "snag"]},
            }

        physical_location: dict = {
            "artifactLocation": {"uri": f.get("file", "")},
        }
        if f.get("line"):
            region = {"startLine": f["line"]}
            if f.get("end_line") and f["end_line"] >= f["line"]:
                region["endLine"] = f["end_line"]
            physical_location["region"] = region

        msg_text = f.get("issue", "")
        if f.get("fix"):
            msg_text = f"{msg_text} {msg('sarif_fix_prefix', lang)}{f['fix']}"

        sarif_results.append(
            {
                "ruleId": rule_id,
                "level": SARIF_LEVEL_MAP.get(sev, "warning"),
                "message": {"text": msg_text},
                "locations": [{"physicalLocation": physical_location}],
                "properties": {
                    "severity": sev,
                    "category": category,
                },
            }
        )

    sarif_doc = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "snag",
                        "version": __version__,
                        "informationUri": "https://github.com/acimisk/snag",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": sarif_results,
            }
        ],
    }
    return json.dumps(sarif_doc, ensure_ascii=False, indent=2)


def render_terminal_report(
    git_root: Path,
    result: dict,
    show_patch_preview: bool = False,
    use_color: bool = True,
    lang: str = DEFAULT_LANG,
) -> tuple[str, int]:
    """Okunaklı, hizalı terminal raporu üretir."""
    width = _terminal_width()
    divider = _colorize("─" * width, ANSI_DIM, use_color)
    findings = result.get("findings", [])
    severity = result.get("severity", "NONE")

    if not result.get("has_issues") or not findings:
        return _colorize(msg("clean", lang), ANSI_BOLD + ANSI_GREEN, use_color), 0

    counts = build_severity_summary(findings)
    breakdown_parts = [
        _colorize(
            f"{cnt} {lvl}",
            ANSI_RED
            if lvl in ("CRITICAL", "HIGH")
            else ANSI_YELLOW
            if lvl == "MEDIUM"
            else ANSI_CYAN,
            use_color,
        )
        for lvl, cnt in counts.items()
        if cnt > 0
    ]
    breakdown = " · ".join(breakdown_parts)
    overall_badge = format_severity_badge(severity, use_color)
    header_title = msg("findings_header", lang, count=len(findings))

    lines: list[str] = [
        divider,
        f" {_colorize(header_title, ANSI_BOLD, use_color)}  "
        f"{overall_badge}  ({breakdown})",
        divider,
    ]

    lbl_loc = msg("lbl_location", lang)
    lbl_issue = msg("lbl_issue", lang)
    lbl_fix = msg("lbl_fix", lang)
    lbl_preview = msg("lbl_preview", lang)

    applicable_count = 0
    for idx, f in enumerate(findings, 1):
        sev_badge = format_severity_badge(f.get("severity", "MEDIUM"), use_color)
        rule_id = _colorize(f.get("rule_id", "APPSEC"), ANSI_DIM, use_color)
        category = _colorize(f.get("category", "AppSec"), ANSI_BOLD, use_color)

        loc = f.get("file", "?")
        if f.get("line"):
            loc = f"{loc}:{f['line']}"
        loc_styled = _colorize(loc, ANSI_CYAN, use_color)

        lines.append(f"\n{idx}. {sev_badge} {category} ({rule_id})")
        lines.append(
            f"   {_colorize(f'{lbl_loc:<7}', ANSI_BOLD, use_color)}: {loc_styled}"
        )
        lines.append(_wrap_labeled(lbl_issue, f.get("issue", ""), width, use_color))
        lines.append(_wrap_labeled(lbl_fix, f.get("fix", ""), width, use_color))

        if show_patch_preview:
            preview, can_apply = format_patch_preview(
                git_root, f, use_color=use_color, lang=lang
            )
            if can_apply:
                applicable_count += 1
            lines.append(f"   {_colorize(lbl_preview, ANSI_BOLD, use_color)}:")
            lines.append(preview)

    lines.append(f"\n{divider}")
    return "\n".join(lines), applicable_count

