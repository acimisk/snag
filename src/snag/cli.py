"""CLI entrypoint for snag."""

import argparse
import os
import sys
from pathlib import Path

from google import genai

from snag import __version__
from snag.config import (
    FALLBACK_VERSION,
    configure_api_key,
    get_config_path,
    get_version,
    load_env_file,
    load_saved_api_key,
    load_user_config,
    resolve_api_key,
    resolve_language,
    save_api_key,
    save_user_config,
)
from snag.console import (
    ANSI_BOLD,
    ANSI_CYAN,
    ANSI_DIM,
    ANSI_GREEN,
    ANSI_RED,
    ANSI_RESET,
    ANSI_YELLOW,
    _colorize,
    _terminal_width,
    supports_color,
)
from snag.i18n import (
    DEFAULT_LANG,
    MESSAGES,
    SUPPORTED_LANGUAGES,
    msg,
    print_languages,
)
from snag.patcher import (
    BACKUP_FILENAME,
    apply_patches,
    enrich_findings_with_locations,
    format_patch_preview,
    get_backup_path,
    locate_finding_lines,
    replace_first_match,
    save_patch_backup,
    undo_last_patches,
)
from snag.reporter import (
    SARIF_LEVEL_MAP,
    SARIF_SCHEMA,
    _wrap_labeled,
    build_json_report,
    build_sarif_report,
    build_severity_summary,
    format_severity_badge,
    render_terminal_report,
)
from snag.sast import (
    ANALYSIS_RESPONSE_SCHEMA,
    LOCAL_SAST_PATTERNS,
    DEFAULT_OLLAMA_MODEL,
    DEFAULT_OLLAMA_URL,
    MODEL_NAME,
    _call_ollama_analysis,
    PATCH_SAFETY_RULES,
    SEVERITY_ORDER,
    _call_gemini_analysis,
    analyze_diff,
    build_path_diff,
    detect_local_hints,
    get_git_diff,
    get_git_root,
    normalize_analysis_result,
    sanitize_patch,
)
from snag.updater import (
    DEFAULT_REPO_URL,
    _find_windows_snag_exe,
    _git_head_sha,
    _prepare_windows_exe,
    _restore_windows_exe_if_missing,
    detect_editable_repo,
    self_update,
)

def main() -> None:
    parser = argparse.ArgumentParser(
        prog="snag",
        description="AppSec-focused pre-commit reviewer & patch-based auto-fixer powered by Gemini.",
    )
    parser.add_argument(
        "--fix",
        action="store_true",
        help="Show colorized patch previews and interactively apply fixes",
    )
    parser.add_argument(
        "--undo",
        action="store_true",
        help="Revert files modified by the last `snag --fix` (offline)",
    )
    parser.add_argument(
        "--path",
        type=Path,
        default=None,
        help="Scan a specific file or directory directly without requiring a Git repository.",
    )
    parser.add_argument(
        "--staged",
        action="store_true",
        help="Scan only staged (`git add`) changes",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit with code 1 if HIGH or CRITICAL issues are found",
    )
    parser.add_argument(
        "--format",
        choices=["text", "json", "sarif"],
        default="text",
        help="Report output format: text (default), json, or sarif",
    )
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=None,
        help="Write report to a file (e.g. -o snag.sarif)",
    )
    parser.add_argument(
        "--lang",
        nargs="?",
        const="__LIST__",
        default=None,
        help="List languages (`snag --lang`) or set default language (`snag --lang en|tr`)",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI terminal colors",
    )
    parser.add_argument(
        "--update",
        action="store_true",
        help="Update snag to the latest version from GitHub.",
    )
    parser.add_argument(
        "--ollama",
        action="store_true",
        help="Run 100%% offline using a local Ollama server instead of Gemini API.",
    )
    parser.add_argument(
        "--model",
        default=None,
        help="Override LLM model name (default: gemini-3.5-flash-lite or qwen2.5-coder:7b with --ollama).",
    )
    parser.add_argument(
        "--ollama-url",
        default=None,
        help="Base URL for local Ollama server (default: http://localhost:11434 or OLLAMA_HOST).",
    )
    parser.add_argument(
        "--set-key",
        action="store_true",
        help="Save your Gemini API key into snag's local user config.",
    )
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"snag {get_version()}",
        help="Show snag version and exit.",
    )
    args = parser.parse_args()

    machine_stdout = args.format in ("json", "sarif") and args.output is None
    log_stream = sys.stderr if machine_stdout else sys.stdout
    use_color = supports_color(no_color_flag=args.no_color) and not machine_stdout

    if args.lang == "__LIST__":
        active_lang = resolve_language(interactive=False)
        print_languages(active_lang, use_color=use_color)
        sys.exit(0)

    if args.lang is not None:
        chosen = args.lang.strip().lower()
        if chosen not in SUPPORTED_LANGUAGES:
            active_lang = resolve_language(interactive=False)
            print(
                msg(
                    "err_invalid_lang",
                    active_lang,
                    lang=args.lang,
                    choices=", ".join(SUPPORTED_LANGUAGES.keys()),
                ),
                file=sys.stderr,
            )
            sys.exit(1)

        standalone_lang_cmd = not any(
            [
                args.fix,
                args.undo,
                args.update,
                args.set_key,
                args.path is not None,
                args.staged,
                args.strict,
                args.format != "text",
                args.output is not None,
            ]
        )
        if standalone_lang_cmd:
            cfg = load_user_config()
            cfg["lang"] = chosen
            save_user_config(cfg)
            print(
                _colorize(
                    msg(
                        "lang_saved",
                        chosen,
                        name=SUPPORTED_LANGUAGES[chosen],
                        code=chosen,
                    ),
                    ANSI_GREEN,
                    use_color,
                )
            )
            sys.exit(0)
        lang = chosen
    else:
        lang = resolve_language(interactive=not machine_stdout)

    if args.update:
        sys.exit(self_update(lang=lang))

    if args.set_key:
        sys.exit(configure_api_key(lang=lang))

    if args.undo:
        if args.path is not None:
            resolved_target = args.path.resolve()
            undo_root = resolved_target.parent if resolved_target.is_file() else resolved_target
        elif (Path.cwd() / f".{BACKUP_FILENAME}").is_file():
            undo_root = Path.cwd()
        else:
            undo_root = get_git_root(lang=lang)
        undo_last_patches(undo_root, use_color=use_color, lang=lang)
        sys.exit(0)

    provider = "ollama" if args.ollama else "gemini"
    active_model = (
        args.model
        or os.getenv("SNAG_MODEL", "").strip()
        or (DEFAULT_OLLAMA_MODEL if args.ollama else MODEL_NAME)
    )
    report_model_label = f"ollama/{active_model}" if args.ollama else active_model
    ollama_url = args.ollama_url or os.getenv("OLLAMA_HOST", "").strip() or DEFAULT_OLLAMA_URL

    if args.path is not None:
        diff, git_root, scope = build_path_diff(args.path, lang=lang)
    else:
        git_root = get_git_root(lang=lang)
        diff, scope = get_git_diff(git_root, staged_only=args.staged, lang=lang)

    if not args.ollama and diff:
        resolve_api_key(lang=lang)

    if not diff:
        if args.format == "json":
            empty_report = build_json_report(
                {"has_issues": False, "severity": "NONE", "findings": []},
                scope,
                0,
                model_name=report_model_label,
            )
            if args.output:
                args.output.write_text(empty_report + "\n", encoding="utf-8")
            else:
                print(empty_report)
        elif args.format == "sarif":
            empty_report = build_sarif_report(
                {"has_issues": False, "severity": "NONE", "findings": []}, lang=lang
            )
            if args.output:
                args.output.write_text(empty_report + "\n", encoding="utf-8")
            else:
                print(empty_report)
        else:
            if args.path is not None:
                print(msg("no_path_files", lang, path=args.path))
            else:
                print(msg("no_diff", lang))
        sys.exit(0)

    if args.ollama:
        print(
            msg("scanning_ollama", lang, model=active_model, scope=scope, chars=len(diff)),
            file=log_stream,
        )
        client = None
    else:
        print(
            msg("scanning", lang, scope=scope, chars=len(diff)),
            file=log_stream,
        )
        client = genai.Client()

    try:
        result = analyze_diff(
            client,
            diff,
            lang=lang,
            provider=provider,
            model_name=active_model,
            ollama_url=ollama_url,
        )
    except Exception as e:
        print(msg("err_analysis", lang, err=e), file=sys.stderr)
        sys.exit(1)

    result["findings"] = enrich_findings_with_locations(
        git_root, result.get("findings", [])
    )
    findings = result["findings"]
    severity = result.get("severity", "NONE")

    if args.format == "json":
        report_text = build_json_report(result, scope, len(diff), model_name=report_model_label)
        if args.output:
            args.output.write_text(report_text + "\n", encoding="utf-8")
            print(
                _colorize(
                    msg("saved_json", lang, path=args.output), ANSI_CYAN, use_color
                )
            )
        else:
            print(report_text)
    elif args.format == "sarif":
        report_text = build_sarif_report(result, lang=lang)
        if args.output:
            args.output.write_text(report_text + "\n", encoding="utf-8")
            print(
                _colorize(
                    msg("saved_sarif", lang, path=args.output), ANSI_CYAN, use_color
                )
            )
        else:
            print(report_text)

    applicable_count = 0
    if args.format == "text" or args.output is not None:
        if args.format == "text" and args.output is not None:
            plain_report, applicable_count = render_terminal_report(
                git_root, result, show_patch_preview=args.fix, use_color=False, lang=lang
            )
            args.output.write_text(plain_report + "\n", encoding="utf-8")
            print(
                _colorize(
                    msg("saved_text", lang, path=args.output), ANSI_CYAN, use_color
                )
            )
        terminal_report, applicable_count = render_terminal_report(
            git_root, result, show_patch_preview=args.fix, use_color=use_color, lang=lang
        )
        print(terminal_report)

    if args.fix and findings:
        if machine_stdout:
            print(msg("warn_fix_machine", lang), file=sys.stderr)
        elif applicable_count == 0:
            print(_colorize(msg("warn_no_applicable", lang), ANSI_YELLOW, use_color))
        else:
            answer = (
                input(msg("confirm_apply", lang, count=applicable_count))
                .strip()
                .lower()
            )
            if answer in ("y", "yes", "e", "evet"):
                applied = apply_patches(
                    git_root, findings, use_color=use_color, lang=lang
                )
                print(
                    _colorize(
                        msg(
                            "applied_summary",
                            lang,
                            applied=applied,
                            total=len(findings),
                        ),
                        ANSI_BOLD + ANSI_GREEN,
                        use_color,
                    )
                )
            else:
                print(msg("patch_cancelled", lang))

    if args.strict and severity in ("HIGH", "CRITICAL"):
        sys.exit(1)


if __name__ == "__main__":
    main()
