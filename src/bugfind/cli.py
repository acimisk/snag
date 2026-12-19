import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from google import genai
from google.genai import types

MODEL_NAME = "gemini-3.5-flash-lite"


def load_env_file(env_path: Path) -> None:
    """Ekstra paket olmadan .env dosyasından ortam değişkenlerini yükler."""
    if not env_path.is_file():
        return
    for line in env_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


def resolve_api_key() -> str:
    """GEMINI_API_KEY değerini env veya .env dosyasından bulur."""
    load_env_file(Path.cwd() / ".env")
    # Paketin kendi ana klasöründeki .env dosyasına da bak
    load_env_file(Path(__file__).resolve().parents[2] / ".env")

    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    if not api_key:
        print(
            "Hata: GEMINI_API_KEY bulunamadı!\n"
            "Çözüm: Terminalde `export GEMINI_API_KEY=\"...\"` yapın veya `.env` dosyasına ekleyin.",
            file=sys.stderr,
        )
        sys.exit(1)
    return api_key


def get_git_root() -> Path:
    """Git reposunun ana (root) klasör yolunu bulur."""
    result = subprocess.run(
        ["git", "rev-parse", "--show-toplevel"],
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    if result.returncode != 0:
        print("Hata: Bu klasör bir Git reposu değil.", file=sys.stderr)
        sys.exit(1)
    return Path(result.stdout.strip())


def get_git_diff(staged_only: bool = False) -> str:
    """Lock ve binary dosyaları yoksayarak git diff çıktısını döndürür."""
    excludes = [
        "--",
        ".",
        ":!package-lock.json",
        ":!yarn.lock",
        ":!pnpm-lock.yaml",
        ":!*.lock",
        ":!*.min.js",
        ":!*.min.css",
    ]
    try:
        if staged_only:
            cmd = ["git", "diff", "--cached", *excludes]
            return subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", check=True).stdout.strip()

        diff = subprocess.run(
            ["git", "diff", *excludes],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=True,
        ).stdout.strip()

        if not diff:
            diff = subprocess.run(
                ["git", "diff", "--cached", *excludes],
                capture_output=True,
                text=True,
                encoding="utf-8",
                check=True,
            ).stdout.strip()

        return diff
    except FileNotFoundError:
        print("Hata: Sistemde 'git' bulunamadı.", file=sys.stderr)
        sys.exit(1)


def extract_json_array(text: str) -> list[dict]:
    """Model çıktısından güvenli şekilde JSON dizisi ayıklar."""
    cleaned = text.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned)
        cleaned = re.sub(r"\s*```$", "", cleaned)
    data = json.loads(cleaned)
    if not isinstance(data, list):
        raise ValueError("JSON çıktısı bir liste (array) olmalıdır.")
    return data


def apply_patches(git_root: Path, patches: list[dict]) -> int:
    """Sadece hedeflenen satırları değiştirerek patch uygular."""
    applied_count = 0
    for patch in patches:
        rel_file = patch.get("file", "").strip()
        search_block = patch.get("search", "")
        replace_block = patch.get("replace", "")

        if not rel_file or not search_block:
            continue

        file_path = git_root / rel_file
        if not file_path.is_file():
            print(f"⚠️  Dosya bulunamadı, atlanıyor: {rel_file}")
            continue

        content = file_path.read_text(encoding="utf-8")
        if search_block not in content:
            print(f"⚠️  Eşleşen kod bloğu bulunamadı ({rel_file}), manuel kontrol gerekli.")
            continue

        # Sadece ilk eşleşmeyi değiştir ki aynı satırdan başka yerde varsa bozmasın
        updated = content.replace(search_block, replace_block, 1)
        file_path.write_text(updated, encoding="utf-8")
        print(f"✅ Patch uygulandı: {rel_file}")
        applied_count += 1

    return applied_count


def analyze_diff(client: genai.Client, diff_text: str) -> dict:
    """Ajan 1: AppSec & Bug incelemesi yapar, yapılandırılmış JSON döner."""
    system_prompt = (
        "Sen kıdemli bir Uygulama Güvenliği (AppSec) ve yazılım mühendisisin.\n"
        "Sana verilen 'git diff' çıktısını incele. Sadece şunlara odaklan:\n"
        "1. Güvenlik açıkları (SQLi, XSS, Command Injection, hardcoded API key/secret, güvensiz auth/eval)\n"
        "2. Kritik bug'lar, mantık hataları ve unutulmuş test metinleri (ör. 'asdasd', debug print)\n"
        "3. Çökme riski olan yerler\n\n"
        "ÇIKTI FORMATI: Sadece geçerli bir JSON nesnesi döndür. Markdown kod bloğu EKLEME.\n"
        "{\n"
        '  "has_issues": true/false,\n'
        '  "severity": "NONE" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL",\n'
        '  "findings": [\n'
        "    {\n"
        '      "file": "göreli/dosya/yolu",\n'
        '      "issue": "kısa Türkçe açıklama",\n'
        '      "fix": "kısa çözüm önerisi",\n'
        '      "search": "dosyadaki tam ve birebir eski satır/blok",\n'
        '      "replace": "düzeltilmiş yeni satır/blok (silinecekse boş string)"\n'
        "    }\n"
        "  ]\n"
        "}"
    )

    response = client.models.generate_content(
        model=MODEL_NAME,
        contents=f"Aşağıdaki git diff çıktısını incele:\n\n{diff_text}",
        config=types.GenerateContentConfig(
            system_instruction=system_prompt,
            temperature=0.1,
            response_mime_type="application/json",
        ),
    )

    return json.loads(response.text.strip())


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="bugfind",
        description="AppSec-focused pre-commit reviewer & patch-based auto-fixer powered by Gemini.",
    )
    parser.add_argument("--fix", action="store_true", help="Bulunan sorunlar için patch uygulamayı öner")
    parser.add_argument("--staged", action="store_true", help="Sadece 'git add' yapılmış (staged) değişiklikleri incele")
    parser.add_argument("--strict", action="store_true", help="HIGH veya CRITICAL bulgu varsa exit code 1 döndür")
    args = parser.parse_args()

    resolve_api_key()
    git_root = get_git_root()
    diff = get_git_diff(staged_only=args.staged)

    if not diff:
        print("İncelenecek bir değişiklik (git diff) bulunamadı.")
        sys.exit(0)

    print(f"🔍 [bugfind] AppSec taraması yapılıyor... ({len(diff)} karakter)\n")

    client = genai.Client()
    try:
        result = analyze_diff(client, diff)
    except Exception as e:
        print(f"Hata: Analiz sırasında sorun oluştu -> {e}", file=sys.stderr)
        sys.exit(1)

    findings = result.get("findings", [])
    severity = result.get("severity", "NONE")

    if not result.get("has_issues") or not findings:
        print("✅ Kod temiz. Kritik bir güvenlik açığı veya bug tespit edilmedi.")
        sys.exit(0)

    print(f"🚨 {len(findings)} bulgu tespit edildi (Genel Seviye: {severity})\n")
    for idx, f in enumerate(findings, 1):
        print(f"{idx}. [{f.get('file', '?')}] {f.get('issue', '')}")
        print(f"   💡 Çözüm: {f.get('fix', '')}\n")

    if args.fix:
        answer = input("Bu patch'ler dosyalara uygulansın mı? (e/h): ").strip().lower()
        if answer == "e":
            applied = apply_patches(git_root, findings)
            print(f"\n🎉 {applied}/{len(findings)} patch başarıyla uygulandı. Kontrol için: `git diff`")
        else:
            print("Patch uygulaması iptal edildi.")

    if args.strict and severity in ("HIGH", "CRITICAL"):
        sys.exit(1)


if __name__ == "__main__":
    main()