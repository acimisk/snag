import json
import os
from pathlib import Path
from bugfind.cli import (
    ANSI_GREEN,
    ANSI_RED,
    apply_patches,
    build_json_report,
    build_sarif_report,
    enrich_findings_with_locations,
    format_patch_preview,
    load_env_file,
    normalize_analysis_result,
    render_terminal_report,
    undo_last_patches,
)


def test_load_env_file(tmp_path: Path, monkeypatch):
    env_file = tmp_path / ".env"
    env_file.write_text('TEST_BUGFIND_KEY="secret123"\n# yorum satiri\n', encoding="utf-8")
    monkeypatch.delenv("TEST_BUGFIND_KEY", raising=False)

    load_env_file(env_file)
    assert os.environ["TEST_BUGFIND_KEY"] == "secret123"


def test_apply_patches_replaces_only_target_line(tmp_path: Path):
    target = tmp_path / "app.py"
    target.write_text("print('ok')\nos.system(input())\nprint('done')\n", encoding="utf-8")
    backup = tmp_path / ".git" / "bugfind-last-backup.json"

    patches = [
        {
            "file": "app.py",
            "search": "os.system(input())\n",
            "replace": "",
        }
    ]
    applied = apply_patches(tmp_path, patches, use_color=False, backup_path=backup)

    assert applied == 1
    assert target.read_text(encoding="utf-8") == "print('ok')\nprint('done')\n"
    assert backup.is_file()


def test_apply_patches_preserves_crlf_line_endings(tmp_path: Path):
    target = tmp_path / "win.js"
    target.write_bytes(b"const a = 1;\r\nconst secret = 'hardcoded';\r\nconst b = 2;\r\n")
    backup = tmp_path / ".git" / "bugfind-last-backup.json"

    patches = [
        {
            "file": "win.js",
            "search": "const secret = 'hardcoded';\n",
            "replace": "const secret = process.env.SECRET;\n",
        }
    ]
    applied = apply_patches(tmp_path, patches, use_color=False, backup_path=backup)

    assert applied == 1
    assert (
        target.read_bytes()
        == b"const a = 1;\r\nconst secret = process.env.SECRET;\r\nconst b = 2;\r\n"
    )


def test_undo_last_patches_restores_multiple_patches_and_clears_backup(tmp_path: Path):
    target = tmp_path / "auth.js"
    original_bytes = (
        b"const roles = ['student', 'admin'];\r\n"
        b"const secret = 'hardcoded';\r\n"
        b"// kullanicinin kendi unstaged kodu\r\n"
    )
    target.write_bytes(original_bytes)
    backup = tmp_path / ".git" / "bugfind-last-backup.json"

    patches = [
        {
            "file": "auth.js",
            "search": "const roles = ['student', 'admin'];\n",
            "replace": "const roles = ['student'];\n",
        },
        {
            "file": "auth.js",
            "search": "const secret = 'hardcoded';\n",
            "replace": "const secret = process.env.SECRET;\n",
        },
    ]
    assert apply_patches(tmp_path, patches, use_color=False, backup_path=backup) == 2
    assert target.read_bytes() != original_bytes

    restored = undo_last_patches(tmp_path, backup_path=backup, use_color=False)
    assert restored == 1
    assert target.read_bytes() == original_bytes
    assert not backup.exists()

    # İkinci kez --undo çağrılınca güvenle 0 döner
    assert undo_last_patches(tmp_path, backup_path=backup, use_color=False) == 0


def test_apply_patches_skips_missing_match(tmp_path: Path):
    target = tmp_path / "app.py"
    target.write_text("print('safe')\n", encoding="utf-8")
    backup = tmp_path / ".git" / "bugfind-last-backup.json"

    patches = [{"file": "app.py", "search": "NON_EXISTENT", "replace": "X"}]
    assert apply_patches(tmp_path, patches, use_color=False, backup_path=backup) == 0
    assert not backup.exists()


def test_format_patch_preview_shows_colored_unified_diff(tmp_path: Path):
    target = tmp_path / "auth.js"
    target.write_text(
        "const a = 1;\nconst secret = '12345';\nconst b = 2;\n",
        encoding="utf-8",
    )
    patch = {
        "file": "auth.js",
        "search": "const secret = '12345';",
        "replace": "const secret = process.env.JWT_SECRET;",
    }

    preview, can_apply = format_patch_preview(tmp_path, patch, use_color=True)
    assert can_apply is True
    assert f"{ANSI_RED}-const secret = '12345';" in preview
    assert f"{ANSI_GREEN}+const secret = process.env.JWT_SECRET;" in preview


def test_format_patch_preview_missing_match(tmp_path: Path):
    target = tmp_path / "auth.js"
    target.write_text("const ok = true;\n", encoding="utf-8")

    preview, can_apply = format_patch_preview(
        tmp_path,
        {"file": "auth.js", "search": "NOT_FOUND", "replace": "X"},
        use_color=False,
    )
    assert can_apply is False
    assert "Eşleşen kod bloğu bulunamadı" in preview


def test_normalize_analysis_result_deduplicates_sorts_and_recalculates_severity():
    raw = {
        "has_issues": True,
        "severity": "LOW",
        "findings": [
            {
                "rule_id": "APPSEC-SECRET",
                "file": "b/auth.js",
                "severity": "HIGH",
                "category": "Hardcoded Secrets",
                "issue": "Sabit secret",
                "fix": "Env kullan",
                "search": "const s = '123';",
                "replace": "const s = process.env.S;",
            },
            {
                "rule_id": "APPSEC-SQLI",
                "file": "a/auth.js",
                "severity": "CRITICAL",
                "category": "SQL Injection",
                "issue": "SQLi açığı",
                "fix": "Parametreli sorgu kullan",
                "search": "SELECT * FROM users WHERE id = ${id}",
                "replace": "SELECT * FROM users WHERE id = $1",
            },
            {
                "rule_id": "APPSEC-SQLI",
                "file": "auth.js",
                "severity": "HIGH",
                "category": "SQL Injection",
                "issue": "SQLi açığı tekrar",
                "fix": "Parametreli sorgu kullan",
                "search": "SELECT * FROM users WHERE id = ${id}",
                "replace": "SELECT * FROM users WHERE id = $1",
            },
        ],
    }

    normalized = normalize_analysis_result(raw)
    assert normalized["has_issues"] is True
    assert normalized["severity"] == "CRITICAL"
    assert len(normalized["findings"]) == 2
    assert normalized["findings"][0]["severity"] == "CRITICAL"
    assert normalized["findings"][0]["file"] == "auth.js"


def test_enrich_locations_and_json_sarif_reports(tmp_path: Path):
    target = tmp_path / "auth.js"
    target.write_text(
        "line1\nline2\nconst q = `SELECT * FROM users WHERE email='${email}'`;\nline4\n",
        encoding="utf-8",
    )
    result = {
        "has_issues": True,
        "severity": "CRITICAL",
        "findings": [
            {
                "rule_id": "APPSEC-SQLI",
                "file": "auth.js",
                "severity": "CRITICAL",
                "category": "SQL Injection",
                "issue": "Parametresiz SQL sorgusu.",
                "fix": "Parametreli sorgu ($1) kullanın.",
                "search": "const q = `SELECT * FROM users WHERE email='${email}'`;",
                "replace": "const q = 'SELECT * FROM users WHERE email = $1';",
            }
        ],
    }
    result["findings"] = enrich_findings_with_locations(tmp_path, result["findings"])
    assert result["findings"][0]["line"] == 3

    json_data = json.loads(build_json_report(result, scope="unstaged", diff_chars=120))
    assert json_data["tool"] == "bugfind"
    assert json_data["summary"]["total"] == 1
    assert json_data["summary"]["CRITICAL"] == 1
    assert json_data["findings"][0]["line"] == 3

    sarif_data = json.loads(build_sarif_report(result))
    assert sarif_data["version"] == "2.1.0"
    run = sarif_data["runs"][0]
    assert run["tool"]["driver"]["name"] == "bugfind"
    assert run["results"][0]["ruleId"] == "APPSEC-SQLI"
    assert run["results"][0]["level"] == "error"
    loc = run["results"][0]["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"] == "auth.js"
    assert loc["region"]["startLine"] == 3

    text_out, applicable = render_terminal_report(
        tmp_path, result, show_patch_preview=True, use_color=False
    )
    assert applicable == 1
    assert "auth.js:3" in text_out
    assert "APPSEC-SQLI" in text_out
