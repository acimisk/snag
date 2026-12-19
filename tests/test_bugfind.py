import os
from pathlib import Path
from bugfind.cli import apply_patches, extract_json_array, load_env_file


def test_load_env_file(tmp_path: Path, monkeypatch):
    env_file = tmp_path / ".env"
    env_file.write_text('TEST_BUGFIND_KEY="secret123"\n# yorum satiri\n', encoding="utf-8")
    monkeypatch.delenv("TEST_BUGFIND_KEY", raising=False)

    load_env_file(env_file)
    assert os.environ["TEST_BUGFIND_KEY"] == "secret123"


def test_apply_patches_replaces_only_target_line(tmp_path: Path):
    target = tmp_path / "app.py"
    target.write_text("print('ok')\nos.system(input())\nprint('done')\n", encoding="utf-8")

    patches = [
        {
            "file": "app.py",
            "search": "os.system(input())\n",
            "replace": "",
        }
    ]
    applied = apply_patches(tmp_path, patches)

    assert applied == 1
    assert target.read_text(encoding="utf-8") == "print('ok')\nprint('done')\n"


def test_apply_patches_skips_missing_match(tmp_path: Path):
    target = tmp_path / "app.py"
    target.write_text("print('safe')\n", encoding="utf-8")

    patches = [{"file": "app.py", "search": "NON_EXISTENT", "replace": "X"}]
    assert apply_patches(tmp_path, patches) == 0


def test_extract_json_array_with_fences():
    raw = '```json\n[{"file": "a.py", "search": "x", "replace": "y"}]\n```'
    result = extract_json_array(raw)
    assert len(result) == 1
    assert result[0]["file"] == "a.py"